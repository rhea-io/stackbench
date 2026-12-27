# The framework's own tests in the Nix sandbox: no hardware, no root, no network.
# Host-side code must run on Python 3.10 (the oldest supported host Python) and the
# guest agent on the guest's python3, so both run the whole suite. Per kernel it
# also checks that the guest's module tree has the mlx5 VF and RDMA drivers, that
# perf matches the kernel and that Caladan's modules carry the kernel's vermagic.
# Every plugin's test_*.py (tests/smoke, tests/benchmarks/<name>) runs here too,
# and a plugin's own `selftest` derivation is built as a dependency, as is the provenance gate (tests/provenance).
{ pkgs, kernelPackages, guests, plugins, profileTools, traceTools, recordTools, provenance, workload }:
let
  inherit (pkgs) lib;

  common = builtins.fromTOML (builtins.readFile ../../workloads/common.toml);
  example = builtins.readFile ../../workloads/memcached.toml;
  app = builtins.fromTOML example;
  original = workload common app;
  changed = edit: (workload common (lib.recursiveUpdate app edit)).hash;
  longer = lib.recursiveUpdate common { run.window_s.value = original.run.window_s + 1; };

  src = lib.fileset.toSource {
    root = ../..;
    fileset = lib.fileset.unions [
      ../run.py
      ../harness
      ../guest/agent
      ../stacks
      ../smoke
      ../trace
      ../launch
      ../../launch
      (lib.fileset.maybeMissing ../benchmarks)
      ./.
    ];
  };

  kernelCheck = name: kp:
    assert lib.assertMsg (kp.perf.version == kp.kernel.version)
      "tests.kernels.${name}: perf ${kp.perf.version} does not match kernel ${kp.kernel.version}";
    let
      release = kp.kernel.modDirVersion;
      modules = guests.${name}.caladanModules;
    in
    ''
      echo "kernel ${name}: ${release}"
      for module in mlx5_core mlx5_ib ib_uverbs rdma_ucm; do
        modinfo -b ${kp.kernel} -k ${release} -F filename $module > /dev/null \
          || { echo "kernel ${name}: $module missing from the module tree"; exit 1; }
      done
      for module in ksched fake_idle; do
        vermagic=$(modinfo -F vermagic ${modules}/lib/modules/${release}/extra/$module.ko)
        [ "''${vermagic%% *}" = "${release}" ] \
          || { echo "kernel ${name}: $module vermagic '$vermagic'"; exit 1; }
      done
    '';
in
assert original.hash == (workload common (builtins.fromTOML (example + "\n# comment"))).hash;
assert original.hash == changed { client.mix.reason = "rewritten"; };
assert original.hash == changed { client.mix.source = "another source"; };
assert original.hash != changed { client.mix.value.get = original.client.mix.get + 0.01; };
assert original.hash != changed { fixed.flags.value = original.fixed.flags + 1; };
assert original.hash == (workload longer app).hash;
assert original.hash != (workload (lib.recursiveUpdate common { client.client_threads.value = 4; }) app).hash;
pkgs.runCommand "stackbench-tests-selftest"
{
  # stdenv's C compiler, which builds the trace tools' joiner (tests/trace), for
  # test_latency_trace's band driver around that joiner's source
  nativeBuildInputs = [ pkgs.python310 pkgs.python3 pkgs.kmod pkgs.stdenv.cc recordTools ];
  # the profiling pipeline's tools, for its test on a canned perf script
  STACKBENCH_PROFILE_TOOLS = profileTools;
  # the latency-breakdown tracer tools, for offline ctrl/join selftests
  STACKBENCH_TRACE_TOOLS = traceTools;
  # the ntcp shim's sources that emit a DPDK owner's shim "tx", for test_stacks' ShimTxSourceTest
  STACKBENCH_NTCP_SRC = lib.fileset.toSource {
    root = ../../stacks/ntcp/src;
    fileset = lib.fileset.unions [ ../../stacks/ntcp/src/status.rs ../../stacks/ntcp/src/engine.rs ];
  };
  # the definition of a latency recorder's file, for test_latency_record's DefinitionTest
  STACKBENCH_LATENCY_RECORD = ../../deps/latency-record;
  # Caladan's sources that size its hugepages, for test_stacks' CaladanHugepagesTest
  STACKBENCH_CALADAN_SRC = lib.fileset.toSource {
    root = ../../stacks/caladan;
    fileset = lib.fileset.unions (map (file: ../../stacks/caladan + "/${file}") [
      "inc/asm/cpu.h"
      "inc/net/ethernet.h"
      "inc/net/mbuf.h"
      "inc/base/tcache.h"
      "inc/base/lrpc.h"
      "inc/base/page.h"
      "inc/iokernel/shm.h"
      "inc/iokernel/control.h"
      "runtime/ioqueues.c"
      "runtime/net/defs.h"
      "runtime/net/tcp.h"
      "runtime/net/directpath/defs.h"
      "runtime/net/directpath/common.c"
      "iokernel/dpdk.c"
      "iokernel/control.c"
      "base/page.c"
    ]);
  };
  pluginSelftests = lib.concatStringsSep " " (lib.mapAttrsToList (_: p: toString (p.selftest or "")) plugins);
  inherit provenance;
} ''
  ${lib.concatStrings (lib.mapAttrsToList kernelCheck kernelPackages)}
  cp -r ${src} work
  chmod -R u+w work
  cd work/tests
  # By store path: both packages put a python3 on PATH.
  for python in ${pkgs.python310}/bin/python3.10 ${pkgs.python3}/bin/python3; do
    echo "selftest: $($python --version)"
    PYTHONPATH=$PWD/../launch:$PWD:$PWD/stacks $python -B -m unittest discover -s selftest -t . -v
    for plugin in smoke benchmarks/*/; do
      ls "$plugin"/test_*.py > /dev/null 2>&1 || continue
      echo "selftest: plugin $plugin"
      PYTHONPATH=$PWD/../launch:$PWD:$PWD/stacks $python -B -m unittest discover -s "$plugin" -t "$plugin" -v
    done
  done
  touch $out
''
