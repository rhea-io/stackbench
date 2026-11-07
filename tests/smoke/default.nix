# The framework's smoke plugin: the echo server and client (the `linux`
# variant) and the plugin's guest module, as derivations delivered to the guest.
{ pkgs }:
let
  python = "${pkgs.python3}/bin/python3";
in
{
  echo = pkgs.runCommand "stackbench-smoke-echo" { } ''
    install -Dm444 ${./echo.py} $out/lib/stackbench-smoke/echo.py
    mkdir -p $out/bin
    printf '#!%s\nexec %s -B -E -s %s "$@"\n' ${pkgs.runtimeShell} ${python} \
      $out/lib/stackbench-smoke/echo.py > $out/bin/stackbench-smoke-echo
    chmod 555 $out/bin/stackbench-smoke-echo
  '';
  guest = pkgs.runCommand "stackbench-smoke-guest" { } ''
    install -Dm444 ${./guest.py} $out/share/stackbench-plugin/guest.py
  '';
}
