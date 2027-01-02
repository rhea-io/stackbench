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
      # The modes that measure the recorder's own cost, of this application on this stack alone.
      calibration = if sniffed then recordMeta.calibration.${app} or { } else { };
      recordModes = lib.unique (meta.record_modes ++ builtins.attrNames calibration);
      stretchModes = builtins.filter (name: calibration.${name} ? stretch) (builtins.attrNames calibration);
      # A stretch mode may carry its distance in us: "<mode>@<every_us>" (record.py).
      splitRecord = value:
        let parts = if builtins.isString value then builtins.match "([^@]*)@([1-9][0-9]{0,8})" value else null; in
        if parts == null then { mode = value; every = null; }
        else { mode = builtins.head parts; every = lib.toInt (lib.last parts); };
      goodEvery = { mode, every }:
        let stretch = calibration.${mode}.stretch or null; in
        every == null || (stretch != null && every > builtins.elemAt stretch 1 + builtins.elemAt stretch 2);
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
        record = if sniffed && stretchModes != [ ] then {
          type = "string";
          oneOf = [
            { enum = recordModes; }
            { pattern = "^(${lib.concatStringsSep "|" stretchModes})@[1-9][0-9]{0,8}$"; }
          ];
          default = "off";
        } else if sniffed then {
          type = "string";
          enum = recordModes;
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
        properties = baseProps // appProps // stackProps // recordProps;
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
      unknown = builtins.filter (k: !(builtins.elem k allowedOptionKeys)) (builtins.attrNames options);
      threads = options.threads or 1;
      connections = options.connections or workload.connections;
      mtu = options.mtu or 1500;
      recordGiven = options.record or (if sniffed then "off" else null);
      recordSplit = splitRecord recordGiven;
      recordOpt = if sniffed then recordSplit.mode else recordGiven;
      recording =
        if recorder == null then false
        else if sniffed then
          assert lib.assertMsg (builtins.elem recordOpt recordModes)
            "query: options.record must be one of ${builtins.toJSON recordModes}";
          assert lib.assertMsg (goodEvery recordSplit)
            "query: options.record: only stretch modes take @<every_us>, more than their stretch's length";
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
      calMode = if recording && sniffed then calibration.${recordOpt} or null else null;
      stretchMode = calMode != null && (calMode.stretch or null) != null;
      burstTimesMode = calMode != null && (calMode.burst_times or false);
      setMode = calMode != null && (calMode.set or false);
      stampsMode = calMode != null && (calMode.stamps or false);
      # A calibration mode without the sniffer uses its own recorder_cpus (0 when omitted); with the sniffer, its own replaces the stack's.
      withSniffer = recording && (!sniffed || (calMode == null || calMode.sniffer));
      modeRecorderCpus =
        if calMode != null && calMode ? recorder_cpus then calMode.recorder_cpus
        else if withSniffer then recordMeta.recorder_cpus
        else 0;
      extraCpus = if recording then modeRecorderCpus else 0;
      snifferCpus = if withSniffer then 1 else 0;
    in
    assert lib.assertMsg (role == "server")
      "query: unsupported role '${role}' (expected \"server\")";
    assert lib.assertMsg (builtins.isAttrs options)
      "query: options must be an attribute set";
    assert lib.assertMsg (unknown == [ ])
      "query: unknown option(s): ${lib.concatStringsSep ", " unknown}";
    assert lib.assertMsg (builtins.isInt threads && builtins.elem threads allowedThreads)
      "query: threads must be one of ${builtins.toJSON allowedThreads}";
    assert lib.assertMsg (builtins.isInt connections && connections >= 1)
      "query: connections must be a positive integer";
    assert lib.assertMsg
      (builtins.isInt mtu && mtu >= stackMeta.mtu_min
        && (stackMeta.mtu_max == null || mtu <= stackMeta.mtu_max))
      "query: mtu must be an integer in ${toString stackMeta.mtu_min}..${if stackMeta.mtu_max == null then "inf" else toString stackMeta.mtu_max}";
    assert lib.assertMsg (!recording || (builtins.isInt modeRecorderCpus && modeRecorderCpus >= 0))
      "query: recorder_cpus for '${toString recordOpt}' must be a non-negative integer";
    assert lib.assertMsg (!sniffed || !recording || modeRecorderCpus == snifferCpus || modeRecorderCpus == snifferCpus + 1)
      "query: recorder_cpus for '${toString recordOpt}' must be ${toString snifferCpus} or ${toString (snifferCpus + 1)}";
    assert lib.assertMsg (calMode == null || builtins.isBool (calMode.stamps or false))
      "query: calibration mode '${toString recordOpt}' has non-boolean stamps";
    assert lib.assertMsg (!stampsMode || setMode)
      "query: stamps mode '${toString recordOpt}' requires set";
    assert lib.assertMsg (!(stretchMode && burstTimesMode))
      "query: calibration mode '${toString recordOpt}' sets both stretch and burst_times";
    assert lib.assertMsg (!(setMode && (stretchMode || burstTimesMode)))
      "query: calibration mode '${toString recordOpt}' combines set with stretch or burst_times";
    assert lib.assertMsg (!setMode || calMode.extra_marks == null)
      "query: set mode '${toString recordOpt}' must not set extra_marks";
    assert lib.assertMsg (!stretchMode || (withSniffer && calMode.extra_marks == null && builtins.elem (builtins.head calMode.stretch) [ "none" "least" "all" ]))
      "query: stretch mode '${toString recordOpt}' requires sniffer, no extra_marks and set in none/least/all";
    assert lib.assertMsg (!burstTimesMode || (!withSniffer && extraCpus == 0 && calMode.extra_marks == null))
      "query: burst_times mode '${toString recordOpt}' must have neither sniffer nor extra_marks";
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
