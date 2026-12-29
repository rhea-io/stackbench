{ pkgs, twin }:
let
  jemalloc = pkgs.lib.findSingle (input: pkgs.lib.getName input == "jemalloc")
    (throw "missing Masstree jemalloc")
    (throw "ambiguous Masstree jemalloc")
    twin.buildInputs;
  python = pkgs.python3.withPackages (ps: [ ps.pyelftools ]);
in
assert jemalloc.stdenv.cc.isClang;
jemalloc.overrideAttrs (old: {
  pname = "jemalloc-unreachable";
  # After namespace generation and the normal PIC build, replay the C rule
  # with the configured compiler, headers and flags, emitting optimized IR.
  postBuild = (old.postBuild or "") + ''
    make -s -f Makefile -f - allocator-ir <<'MAKE'
    .RECIPEPREFIX := >
    IR_FILES := $(C_PIC_OBJS:.pic.o=.pic.ll)
    $(IR_FILES): CFLAGS += $(PIC_CFLAGS)
    $(IR_FILES): $(objroot)src/%.pic.ll: $(srcroot)src/%.c
    >$(CC) $(CFLAGS) -S -emit-llvm $(CPPFLAGS) $(CTARGET) $<
    .PHONY: allocator-ir
    allocator-ir: $(IR_FILES)
    >printf '%s\n' $(C_SRCS) > ir-sources
    >printf '%s\n' $(CPP_PIC_OBJS) > ir-cpp-members
    MAKE
  '';
  installPhase = ''
    ${python}/bin/python3 -IB ${./jemalloc-unreachable.py} ${jemalloc}/lib > "$out"
  '';
  doInstallCheck = false;
  dontFixup = true;
})
