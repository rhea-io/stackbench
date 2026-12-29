# Layouts by shifting (layouts.py): a package with the same functions in the same order and filler between them, drawn from
# the layout's number and each file's name. One more build of the package keeps its links' inputs (the kit); every layout
# is a link of those.
{ pkgs }:
let
  inherit (pkgs) lib;
  tool = "${pkgs.python3}/bin/python3 -I ${./layouts.py}";
  key = package: builtins.unsafeDiscardStringContext package.drvPath;

  # The packages that move with `root`: those that native's compiler wrapper compiled, found through what each is built of
  # and what the launcher takes beside the application, and the joins that hold them. Both nixpkgs' jemalloc and
  # Masstree's customized libjemalloc.so.2 stay fixed across layouts 1–60. Static DPDK functions move with the program.
  moved = root: builtins.filter
    (package: package ? shifted || package ? joined || (lib.getName package != "jemalloc" && !(lib.elem "-Ddefault_library=static" (package.mesonFlags or [ ]))
      && lib.any (lib.hasPrefix "-march=") (package.stdenv.cc.nixSupport.cc-cflags or [ ])))
    (map (item: item.package) (builtins.genericClosure {
      startSet = [{ key = key root; package = root; }];
      operator = item: map (package: { key = key package; inherit package; })
        (builtins.filter lib.isDerivation (lib.concatMap (name: lib.toList (item.package.${name} or [ ]))
          [ "buildInputs" "propagatedBuildInputs" "joined" "backendLibs" "custom_dpdk" ]));
    }));

  # GCC saves each LTO debug object beside its archive. Only Caladan Release exports LTO to the application.
  recordCommand = package:
    if (package.stackbenchBackend or null) == "caladan" && debugKit package
      && package.stdenv.cc.isGNU && package.backendLibs.cmakeBuildType == "Release"
    then "${pkgs.python3}/bin/python3 -I ${./record-caladan.py} ${./layouts.py} ${package.backendLibs}/lib"
    else "${tool} record";

  recorder = bintools: record: pkgs.runCommand "recording-ld" { } ''
    mkdir -p $out/bin
    substitute ${bintools}/bin/ld $out/bin/ld --replace-fail ${bintools.bintools}/bin/ld '${record} ${bintools.bintools}/bin/ld'
    # rustc has gcc take the LLD of its toolchain: the next one where gcc looks.
    echo 'for dir in ''${COMPILER_PATH//:/ }; do
      [ $dir/ld.lld -ef $0 ] || [ ! -x $dir/ld.lld ] || exec ${tool} record $dir/ld.lld "$@"
    done; exit 1' > $out/bin/ld.lld
    sed -i '1i #!${pkgs.runtimeShell}' $out/bin/ld.lld
    chmod +x $out/bin/ld{,.lld}
  '';

  # Native's debug hook sets dontStrip in the shell. Export it to record() in debug kits only, keeping measured kit.sh unchanged.
  debugKit = package: lib.any (flag: lib.elem flag [ "-g" "-gline-tables-only" ]) (package.stdenv.cc.nixSupport.cc-cflags or [ ]);

  # The package's own build as far as its links, with the package's store path as its $out: the compiler's seed, the
  # RUNPATHs and the paths compiled in are the package's. Nothing is compiled for a package without an ELF file to load.
  # (.out: overrideAttrs of another output, libevent-mux's "dev", would give that output, which is the ordinary one here.)
  kit = program: package: package.out.overrideAttrs (_: lib.genAttrs (lib.remove "out" package.outputs) (output: "${package.${output}}") // {
    outputs = [ "out" ];
    __structuredAttrs = false;
    ordinary = "${package}";
    NIX_CFLAGS_COMPILE_BEFORE = "-B${recorder package.stdenv.cc.bintools (recordCommand package)}/bin/";
    args = [
      "-e"
      (pkgs.writeText "kit.sh" ''
        kit=$out
        export out=$ordinary
        source $stdenv/setup${lib.optionalString (debugKit package) "\nexport dontStrip"}
        phases="''${prePhases[*]:-} unpackPhase patchPhase ''${preConfigurePhases[*]:-} configurePhase ''${preBuildPhases[*]:-} buildPhase"
        if ${tool} any $ordinary ${program}; then genericBuild; fi
        ${tool} kit $ordinary ${program} $kit
      '')
    ];
  });

  # number: the layout's; program: the one of root's programs that a launcher starts. Gives the function from a package
  # that the launcher names to that package in the layout.
  layout = number: program: root:
    let
      twins = lib.listToAttrs (map (package: lib.nameValuePair (key package) (twin package)) (moved root));
      is = package: other: lib.isDerivation other && key package == key other;
      twin = package:
        let
          others = builtins.filter (other: !(is package other)) (moved package);
          # Of the stack its daemon, too; of the other packages the shared libraries alone (DPDK and SPDK have programs).
          programs = if is package root then program else if is package (root.backendLibs or null) then "''" else "-";
          recorded = if package ? joined then "''" else package.layoutKit or (kit programs package);
        in
        # Go's own linker and Demikernel's debug wrapper bring their layouts.
        if package ? shifted then package.shifted number
        else
        # Named as the output that is used (libevent-mux's is "dev"): the paths must be of one length.
          pkgs.runCommandCC (builtins.unsafeDiscardStringContext (lib.substring 33 (-1) (baseNameOf "${package}")))
            {
              nativeBuildInputs = [ pkgs.patchelf ];
              # No ordinary file of ours is left to load, neither by RUNPATH nor by a path compiled in (DPDK's drivers). Not
              # disallowedRequisites: a program names the static DPDK in it, which has ordinary libraries of its own.
              disallowedReferences =
                lib.concatMap (ordinary: map (output: ordinary.${output}) ordinary.outputs) ([ package ] ++ others);
            } ''
            ${tool} link ${toString number} ${package} ${programs} ${recorded} $out ${package} $out \
              ${lib.concatMapStringsSep " " (other: "${other} ${twins.${key other}}") others}
          '';
    in
    package: twins.${key package} or package;

  # Read the actual link commands against the launcher's key. Both sides could have selected the same wrong number.
  # Go links through -toolexec. Demikernel's debug wrapper takes its line tables from the donor's link.
  hasLayout = expected: app:
    let
      correct = package:
        let shifted = app.shift package; in
        shifted.outPath != package.outPath &&
        (if package ? shifted && !(package ? debugBuild) then
          lib.hasInfix "-go-shift-layout-${expected} -o libgvisor_netstack.so " (shifted.buildPhase or "")
        else
          lib.hasPrefix "${tool} link ${expected} ${package.debugBuild or package} "
            ((shifted.debugBuild or shifted).buildCommand or ""));
    in
    app.outPath != app.unshifted.outPath && app.outPath == (app.shift app.unshifted).outPath
    && lib.all correct (moved app.unshifted);

  # The donor's ordinary link pins .init, then the layout puts .text before it. Pin both in the replay:
  # moving .eh_frame past .bss also changes where LLD would start .text. Share the recorded objects across numbers.
  demikernelDonor = number: measured: donor:
    let
      recorded = kit "''" donor;
      # layouts.py writes the order script just before invoking LLD. Leave its section order and filler intact.
      linker = pkgs.writeShellScriptBin "ld.lld" ''
        set -eu
        ld=$1 text=$2 order=$NIX_BUILD_TOP/layout.ld
        shift 2
        [[ ''${!#} == "-T$order" && $(grep -Fxc '.text :' "$order") == 1 ]] || {
          echo "layouts: unexpected Demikernel .text order script" >&2; exit 1
        }
        sed -i "s/^\.text :$/.text $text :/" "$order"
        exec "$ld" "$@"
      '';
      layoutKit = pkgs.runCommand "demikernel-donor-kit" { nativeBuildInputs = [ pkgs.binutils-unwrapped pkgs.python3 ]; } ''
        mkdir $out
        ln -s ${recorded}/tree $out/tree
        python3 -I - ${recorded} "$out" ${measured}/lib/libdemikernel.so <<'PY'
        import json, re, subprocess, sys
        from pathlib import Path

        kit, out, measured = map(Path, sys.argv[1:])
        links = json.loads((kit / "links.json").read_text())
        item = links["lib/libdemikernel.so"]
        if not item["ld"].endswith("/ld.lld") or item["strip"]:
            sys.exit("layouts: expected an unstripped Demikernel donor linked by LLD")
        args = item["args"]
        scripts = [i for i, arg in enumerate(args) if arg.endswith("/demikernel.ld")]
        if len(scripts) != 1 or not scripts[0] or args[scripts[0] - 1] != "-T" or args[scripts[0]] not in item["files"]:
            sys.exit("layouts: expected one recorded -T $TMPDIR/demikernel.ld for the Demikernel donor")
        index = scripts[0]
        original = Path(f"{kit}/tree{args[index]}").read_text()
        if not re.fullmatch(r"SECTIONS { \.eh_frame : { \*\(\.eh_frame\) } } INSERT AFTER \.bss;\n"
                            r"SECTIONS { \.init 0x[0-9a-f]+ : { KEEP\(\*\(\.init\)\) } } INSERT BEFORE \.fini;\n", original):
            sys.exit("layouts: unexpected Demikernel donor linker script")
        sections = subprocess.check_output(["objdump", "-h", measured], text=True)
        addresses = re.findall(r"^\s*\d+\s+\.(init|text)\s+\w+\s+([0-9a-f]+)\s", sections, re.M)
        if sorted(name for name, _ in addresses) != ["init", "text"]:
            sys.exit(f"layouts: expected one .init and one .text in {measured}")
        vma = dict(addresses)
        revised = out / "demikernel.ld"
        revised.write_text(re.sub(r"0x[0-9a-f]+", "0x" + vma["init"], original))
        args[index] = str(revised)
        args[:0] = [item["ld"], "0x" + vma["text"]]
        item["ld"] = "${linker}/bin/ld.lld"
        (out / "links.json").write_text(json.dumps(links))
        PY
      '';
    in
    layout number "''" (donor // { inherit layoutKit; });
in
{ inherit layout kit moved hasLayout demikernelDonor; }
