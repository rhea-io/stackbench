# Layouts by shifting (layouts.py): a package with the same functions in the same order and filler between them, drawn from
# the layout's number and each file's name. One more build of the package keeps its links' inputs (the kit); every layout
# is a link of those.
{ pkgs }:
let
  inherit (pkgs) lib;
  tool = "${pkgs.python3}/bin/python3 -I ${./layouts.py}";
  key = package: builtins.unsafeDiscardStringContext package.drvPath;

  # The packages that move with `root`: those that native's compiler wrapper compiled, found through what each is built of
  # and what the launcher takes beside the application, and the joins that hold them. jemalloc is nixpkgs' and stays, and
  # nothing loads a file of a static DPDK (ntcp's): its functions are in the program.
  moved = root: builtins.filter
    (package: package ? joined || (lib.getName package != "jemalloc" && !(lib.elem "-Ddefault_library=static" (package.mesonFlags or [ ]))
      && lib.any (lib.hasPrefix "-march=") (package.stdenv.cc.nixSupport.cc-cflags or [ ])))
    (map (item: item.package) (builtins.genericClosure {
      startSet = [{ key = key root; package = root; }];
      operator = item: map (package: { key = key package; inherit package; })
        (builtins.filter lib.isDerivation (lib.concatMap (name: lib.toList (item.package.${name} or [ ]))
          [ "buildInputs" "propagatedBuildInputs" "joined" "backendLibs" "custom_dpdk" ]));
    }));

  recorder = bintools: pkgs.runCommand "recording-ld" { } ''
    mkdir -p $out/bin
    substitute ${bintools}/bin/ld $out/bin/ld --replace-fail ${bintools.bintools}/bin/ld '${tool} record ${bintools.bintools}/bin/ld'
    # rustc has gcc take the LLD of its toolchain: the next one where gcc looks.
    echo 'for dir in ''${COMPILER_PATH//:/ }; do
      [ $dir/ld.lld -ef $0 ] || [ ! -x $dir/ld.lld ] || exec ${tool} record $dir/ld.lld "$@"
    done; exit 1' > $out/bin/ld.lld
    sed -i '1i #!${pkgs.runtimeShell}' $out/bin/ld.lld
    chmod +x $out/bin/ld{,.lld}
  '';

  # The package's own build as far as its links, with the package's store path as its $out: the compiler's seed, the
  # RUNPATHs and the paths compiled in are the package's. Nothing is compiled for a package without an ELF file to load.
  # (.out: overrideAttrs of another output, libevent-mux's "dev", would give that output, which is the ordinary one here.)
  kit = program: package: package.out.overrideAttrs (_: lib.genAttrs (lib.remove "out" package.outputs) (output: "${package.${output}}") // {
    outputs = [ "out" ];
    __structuredAttrs = false;
    ordinary = "${package}";
    NIX_CFLAGS_COMPILE_BEFORE = "-B${recorder package.stdenv.cc.bintools}/bin/";
    args = [
      "-e"
      (pkgs.writeText "kit.sh" ''
        kit=$out
        export out=$ordinary
        source $stdenv/setup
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
        in
        # A stack whose functions its own compiler moves (Go) brings its layouts.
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
            ${tool} link ${toString number} ${package} ${programs} ${if package ? joined then "''" else kit programs package} $out ${package} $out \
              ${lib.concatMapStringsSep " " (other: "${other} ${twins.${key other}}") others}
          '';
    in
    package: twins.${key package} or package;
in
{ inherit layout kit moved; }
