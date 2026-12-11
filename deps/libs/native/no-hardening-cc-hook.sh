# The cc wrapper's nix-support/cc-wrapper-hook (deps/libs/native): sourced by
# cc-wrapper.sh after it has assembled a compile's whole command line (its own
# flags before and after, and the build system's), just before it runs the
# compiler. The build rule has compiler hardening off, so a stack protector,
# _FORTIFY_SOURCE, call-used register zeroing or stack clash protection from
# the wrapper or from a build system fails the compile here.
stackbenchHardening=()
stackbenchPrevious=
for stackbenchArg in ${extraBefore+"${extraBefore[@]}"} ${params+"${params[@]}"} ${extraAfter+"${extraAfter[@]}"}; do
  # -D _FORTIFY_SOURCE=N, split in two arguments
  if [[ $stackbenchPrevious == -D ]]; then
    stackbenchArg=-D$stackbenchArg
  fi
  case "$stackbenchArg" in
    -D_FORTIFY_SOURCE=0 | -Wp,-D_FORTIFY_SOURCE=0 | -fzero-call-used-regs=skip) ;;
    -fstack-protector* | -fstack-clash-protection | -fhardened | -fzero-call-used-regs=* | -D_FORTIFY_SOURCE* | -Wp,*-D_FORTIFY_SOURCE*)
      stackbenchHardening+=("$stackbenchArg") ;;
  esac
  stackbenchPrevious=$stackbenchArg
done
if [[ ${#stackbenchHardening[@]} -gt 0 ]]; then
  echo "stackbench: compiler hardening ${stackbenchHardening[*]} in a compile by $compiler; the build rule (deps/libs/native) has it off" >&2
  exit 1
fi
unset stackbenchHardening stackbenchPrevious stackbenchArg
