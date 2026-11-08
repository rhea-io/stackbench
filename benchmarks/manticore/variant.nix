# makeVariant { backend } builds searchd on socket-mux for one backend.
{ pkgs, lib, libs, socket-mux, stock }:

{
  makeVariant = { backend }: throw "variant.nix: not implemented yet";
  tests = { };
}
