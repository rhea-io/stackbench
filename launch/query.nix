# Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
# Pure Nix `query { role, options }` for any StackBench launcher package (launch/ and launch/record/).
# Reads stack facts from launch/stacks/meta.json (the single source of truth shared with launch/stacks/).
{ lib }:
let
  meta = builtins.fromJSON (builtins.readFile ./stacks/meta.json);
  ceilDiv = a: b: (a + b - 1) / b;
  uint32Max = 4294967295;

  makeQuery = { app, backend, fixed ? false, workload, recorder ? null, defaultDelayMs ? null }:
    let
      stackMeta = meta.stacks.${backend};
      recordMeta =
        if recorder == null then null
        else if recorder == "ebpf" then meta.record.${backend}.ebpf
        else meta.record.${backend};
      # options.record is one of record_modes, not a window of time.
      sniffed = recorder != null && recordMeta.sniffer or false;
      appBinds = !(builtins.elem app [ "memcached" "knot" ]);
      stackAppPins = builtins.elem backend [ "linux" "rdma" ];
      allowedThreads =
        if recorder != null then [ 1 ]
        else if stackAppPins && !appBinds then [ 1 ]
        else stackMeta.owners;

      baseProps = {
        threads = {
          type = "integer";
          enum = allowedThreads;
          default = 1;
        };
        connections = {
          type = "integer";
          minimum = 1;
          default = workload.connections;
        };
        mtu = {
          type = "integer";
          minimum = stackMeta.mtu_min;
          default = 1500;
        } // lib.optionalAttrs (stackMeta.mtu_max != null) {
          maximum = stackMeta.mtu_max;
        };
      };

      appProps = lib.optionalAttrs (app == "spdk") {
        bdev = { type = "string"; enum = [ "null" "malloc" ]; default = workload.bdev; };
        blocks = { type = "integer"; minimum = 1; default = workload.blocks; };
        block_size = { type = "integer"; minimum = 1; default = workload.block_size; };
        max_queue_depth = { type = "integer"; minimum = 2; maximum = 65535; default = 128; };
        max_io_size = { type = "integer"; minimum = 1; default = 131072; };
        in_capsule_data_size = { type = "integer"; minimum = 0; default = workload.in_capsule_data_size; };
      };

      stackProps =
        lib.optionalAttrs (backend == "caladan")
          {
            datapath = { type = "string"; enum = [ "directpath" "iokernel" ]; default = "directpath"; };
            modules = { type = "string"; default = ""; };
          }
        // lib.optionalAttrs (backend == "rdma") {
          slots = { type = "integer"; minimum = 1; maximum = 65535; default = 32; };
          spare = { type = "integer"; minimum = 0; default = 128; };
        };

      mlx5ForStack =
        if stackMeta.mlx5 or false then
          builtins.removeAttrs meta.mlx5_settings (stackMeta.mlx5_exclude or [ ])
        else { };
      allTuning = (stackMeta.settings or { }) // mlx5ForStack;
      tuningAllowed = fixed || !(stackMeta.has_fixed or false);
      appTuning = lib.filterAttrs (_: spec: !(spec ? apps) || builtins.elem app spec.apps) allTuning;
      tuningProp = spec:
        if spec ? values then {
          type = spec.type;
          enum = spec.values;
          default = spec.default;
        } else {
          type = "integer";
          minimum = spec.min;
          maximum = spec.max;
          default = spec.default;
        };
      tuningProps = lib.optionalAttrs tuningAllowed (lib.mapAttrs (_: tuningProp) appTuning);

      recordObject = {
        type = "object";
        additionalProperties = false;
        required = [ "duration_ms" ];
        properties = {
          delay_ms = { type = "integer"; minimum = 0; maximum = uint32Max; default = defaultDelayMs; };
          duration_ms = { type = "integer"; minimum = 1; maximum = uint32Max; };
        };
      };
      recordProps = lib.optionalAttrs (recorder != null) {
        record = if sniffed then {
          type = "string";
          enum = meta.record_modes;
          default = "off";
        } else {
          oneOf = [
            { type = "null"; }
            { type = "boolean"; const = false; }
            recordObject
          ];
          default = null;
        };
      };

      optionsSchema = {
        type = "object";
        additionalProperties = false;
        properties = baseProps // appProps // stackProps // tuningProps // recordProps;
      };

      allowedOptionKeys = builtins.attrNames optionsSchema.properties;

      hugepagesFor = options: threads: connections:
        let
          base2M = stackMeta.hugepages_2m;
          base1G = stackMeta.hugepages_1g;
          rawBuffers = if app == "spdk" then 33554432 else 65536;
          buffers =
            if rawBuffers == 65536
              && !(builtins.elem backend [ "linux" "gvisor" "ntcp" "tas" "mtcp" "fstack" "vpp" "demikernel" "iip" ])
            then null
            else rawBuffers;
          spdkOwn2M =
            if app == "spdk" && builtins.elem backend [ "linux" "gvisor" "caladan" "vpp" ] then
              let
                bdev = options.bdev or workload.bdev;
                blocks = options.blocks or workload.blocks;
                blockSize = options.block_size or workload.block_size;
                depth = options.max_queue_depth or 128;
                largest = options.max_io_size or 131072;
                capsule = options.in_capsule_data_size or workload.in_capsule_data_size;
                unit = if 131072 < largest then 131072 else largest;
                bufs = connections * depth * ceilDiv largest unit;
                large = bufs + (threads + 1) * 96;
                small = lib.max 8192 (lib.max large (connections * depth + (threads + 1) * 320));
                qpair = depth * capsule + (2 * depth + 1) * 1072;
                device = if bdev == "malloc" then blocks * blockSize else 0;
                pools = (small * 8 + large * 132) * 1024;
                memMib = 512 + ceilDiv (pools + 2 * connections * qpair + device) 1048576;
              in
              ceilDiv (memMib * 1024) 2048
            else 0;
          extra =
            if backend == "mtcp" then
              let
                smallPage = 2097152;
                largePage = 1073741824;
                needed = 2 * connections;
                isSmall = buffers == null || buffers == 65536;
                count = if isSmall then lib.max 10000 needed else 2 * needed;
                size = if isSmall then 65536 else buffers;
              in
              if size < smallPage then
                let
                  pool = ceilDiv count (smallPage / (size + 64));
                  pages = threads * (2 * pool + 10) + 512;
                in
                { "2M" = lib.max 0 (pages - base2M); "1G" = 0; }
              else
                let
                  pool = count * (size / smallPage + 1) * smallPage / largePage + 1;
                  packets = ceilDiv (threads * 10 * smallPage) largePage;
                in
                { "2M" = 0; "1G" = lib.max 0 (threads * 2 * pool + packets - base1G); }
            else if backend == "ix" && fixed && buffers != null then
              let flows = lib.max 64 (2 * connections); in
              { "2M" = (flows - 64) * buffers / 2097152; "1G" = 0; }
            else if backend == "tas" then
              let
                buf = if fixed && buffers != null then buffers else 65536;
                needed = 2 * connections * 2 * buf;
                gib = lib.max 4 (1 + ceilDiv needed 1073741824);
              in
              { "2M" = (gib - 4) * 512; "1G" = 0; }
            else if backend == "seastar" && fixed then
              let mem = lib.max 4096 (1024 + 12 * connections); in
              { "2M" = lib.max 0 (mem / 2 + 256 - base2M); "1G" = 0; }
            else
              { "2M" = 0; "1G" = 0; };
        in
        {
          "1G" = base1G + extra."1G";
          "2M" = base2M + spdkOwn2M + extra."2M";
        };
    in
    { role ? "server", options ? { } }:
    let
      optionNames = builtins.attrNames options;
      notFixed = builtins.filter (k: !tuningAllowed && (allTuning ? ${k})) optionNames;
      wrongApp = builtins.filter (k: tuningAllowed && (allTuning ? ${k}) && !(appTuning ? ${k})) optionNames;
      unknown = builtins.filter (k: !(builtins.elem k allowedOptionKeys)) optionNames;
      checkTuning = name:
        let
          spec = appTuning.${name};
          value = options.${name};
        in
        if spec.type == "integer" && !(builtins.isInt value) then
          "query: setting '${name}' must be an integer, got ${builtins.toJSON value}"
        else if spec.type != "integer" && !(builtins.isString value) then
          "query: setting '${name}' must be a string, got ${builtins.toJSON value}"
        else if spec ? values then
          if !(builtins.elem value spec.values) then
            "query: setting '${name}' value ${builtins.toJSON value} must be one of ${builtins.toJSON spec.values}"
          else null
        else if value < spec.min || value > spec.max then
          "query: setting '${name}' value ${toString value} is out of range ${toString spec.min}..${toString spec.max}"
        else null;
      tuningErrors = builtins.filter (e: e != null) (map checkTuning
        (builtins.filter (k: tuningAllowed && (appTuning ? ${k})) optionNames));
      threads = options.threads or 1;
      connections = options.connections or workload.connections;
      mtu = options.mtu or 1500;
      recordOpt = options.record or (if sniffed then "off" else null);
      recording =
        if recorder == null then false
        else if sniffed then
          assert lib.assertMsg (builtins.elem recordOpt meta.record_modes)
            "query: options.record must be one of ${builtins.toJSON meta.record_modes}";
          recordOpt != "off"
        else if recordOpt == null || recordOpt == false then false
        else
          assert lib.assertMsg (builtins.isAttrs recordOpt)
            "query: options.record must be null, false, or an object";
          let
            unknownRec = builtins.filter (k: !(builtins.elem k [ "delay_ms" "duration_ms" ])) (builtins.attrNames recordOpt);
            dur = recordOpt.duration_ms or null;
            del = recordOpt.delay_ms or defaultDelayMs;
          in
          assert lib.assertMsg (unknownRec == [ ])
            "query: options.record has unknown fields: ${lib.concatStringsSep ", " unknownRec}";
          assert lib.assertMsg (builtins.isInt dur && dur >= 1 && dur <= uint32Max)
            "query: options.record.duration_ms must be an integer in 1..${toString uint32Max}";
          assert lib.assertMsg (builtins.isInt del && del >= 0 && del <= uint32Max)
            "query: options.record.delay_ms must be an integer in 0..${toString uint32Max}";
          true;
      daemon = stackMeta.daemon_base + stackMeta.daemon_per_owner * threads;
      extraCpus = if recording then recordMeta.recorder_cpus else 0;
    in
    assert lib.assertMsg (role == "server")
      "query: unsupported role '${role}' (expected \"server\")";
    assert lib.assertMsg (builtins.isAttrs options)
      "query: options must be an attribute set";
    assert lib.assertMsg (notFixed == [ ])
      "query: setting(s) ${lib.concatStringsSep ", " notFixed} require ${backend}-fixed, not original ${backend}";
    assert lib.assertMsg (wrongApp == [ ])
      "query: setting(s) ${lib.concatStringsSep ", " wrongApp} are not available for application ${app}";
    assert lib.assertMsg (unknown == [ ])
      "query: unknown option(s): ${lib.concatStringsSep ", " unknown}";
    assert lib.assertMsg (tuningErrors == [ ])
      (lib.concatStringsSep "; " tuningErrors);
    assert lib.assertMsg (builtins.isInt threads && builtins.elem threads allowedThreads)
      "query: threads must be one of ${builtins.toJSON allowedThreads}";
    assert lib.assertMsg (builtins.isInt connections && connections >= 1)
      "query: connections must be a positive integer";
    assert lib.assertMsg
      (builtins.isInt mtu && mtu >= stackMeta.mtu_min
        && (stackMeta.mtu_max == null || mtu <= stackMeta.mtu_max))
      "query: mtu must be an integer in ${toString stackMeta.mtu_min}..${if stackMeta.mtu_max == null then "inf" else toString stackMeta.mtu_max}";
    {
      version = 1;
      needs = {
        cpus = threads + daemon + stackMeta.housekeeping + extraCpus;
        hugepages = hugepagesFor options threads connections;
        device = {
          kind = "nic";
          driver = stackMeta.device_driver;
        };
      };
      inherit optionsSchema;
      planArgv = [ "bin/stackbench-plan" ];
    };
in
{
  inherit meta makeQuery;
}
