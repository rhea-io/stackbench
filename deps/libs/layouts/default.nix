# Layouts by shifting (layouts.py): a package with the same functions in the same order and filler between them, drawn from
# the layout's number and each file's name. The package's own first build keeps its links' inputs in its layoutKit output;
# every layout relinks those once into `out` and finalizes `full` and `out` via `finalize`.
{ pkgs }:
let
  inherit (pkgs) lib;
  tool = "${pkgs.python3}/bin/python3 -I ${./layouts.py}";
  key = package: builtins.unsafeDiscardStringContext package.drvPath;

  # Copy finalized `$out` to `$full`, then strip debug info from runtime ELF files in `$out` except IX.
  finalize = package: ''
    cp -a "$out" "$full"
  '' + lib.optionalString ((package.stackbenchBackend or null) != "ix") ''
    ${tool} strip "$out"
  '';

  # The packages that move with `root`: those that native built a layoutKit for, Go packages with `shifted`,
  # and the joins that hold them, found through what each is built of and what the launcher takes beside the application.
  moved = root: builtins.filter
    (package: package ? layoutKit || package ? shifted || package ? joined)
    (map (item: item.package) (builtins.genericClosure {
      startSet = [{ key = key root; package = root; }];
      operator = item: map (package: { key = key package; inherit package; })
        (builtins.filter lib.isDerivation (lib.concatMap (name: lib.toList (item.package.${name} or [ ]))
          [ "buildInputs" "propagatedBuildInputs" "joined" "backendLibs" "custom_dpdk" ]));
    }));

  # GCC saves each LTO debug object beside its archive. Only Caladan Release exports LTO to the application.
  recorder = bintools: caladanLib:
    let
      record =
        if caladanLib != null
        then "${pkgs.python3}/bin/python3 -I ${./record-caladan.py} ${./layouts.py} ${caladanLib}/lib"
        else "${tool} record";
    in
    pkgs.runCommand "recording-ld" { } ''
      mkdir -p $out/bin
      substitute ${bintools}/bin/ld $out/bin/ld --replace-fail ${bintools.bintools}/bin/ld '${record} ${bintools.bintools}/bin/ld'
      chmod +x $out/bin/ld
    '';

  # number: the layout's; program: the one of root's programs that a launcher starts. Gives the function from a package
  # that the launcher names to that package in the layout.
  layout = number: program: root:
    let
      shifted = lib.listToAttrs (map (package: lib.nameValuePair (key package) (shift package)) (moved root));
      is = package: other: lib.isDerivation other && key package == key other;
      shift = package:
        let
          others = builtins.filter (other: !(is package other)) (moved package);
          # Of the stack its daemon, too; of the other packages the shared libraries alone (DPDK and SPDK have programs).
          programs = if is package root then program else if is package (root.backendLibs or null) then "''" else "-";
          recorded = if package ? joined then "''" else package.layoutKit;
        in
        # Go's own linker brings its layouts.
        if package ? shifted then package.shifted number
        else
        # Named as the output that is used (libevent-mux's is "dev"): the paths must be of one length.
          pkgs.runCommandCC (builtins.unsafeDiscardStringContext (lib.substring 33 (-1) (baseNameOf "${package}")))
            {
              outputs = [ "out" "full" ];
              nativeBuildInputs = [ pkgs.patchelf ];
              # No ordinary file of ours is left to load, neither by RUNPATH nor by a path compiled in (DPDK's drivers). Not
              # disallowedRequisites: a program names the static DPDK in it, which has ordinary libraries of its own.
              disallowedReferences =
                lib.concatMap (ordinary: map (output: ordinary.${output}) ordinary.outputs) ([ package ] ++ others);
            } (''
            ${tool} link ${toString number} ${package} ${programs} ${recorded} $out ${package} $out \
              ${lib.concatMapStringsSep " " (other: "${other} ${shifted.${key other}}") others}
          '' + finalize package);
    in
    package: shifted.${key package} or package;
in
{ inherit tool recorder finalize layout moved; }
