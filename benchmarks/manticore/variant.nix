# makeVariant { backend } builds searchd on socket-mux network owners for one
# backend from the vendored tree, upstream/: stock's upstream (upstream.json)
# with stock's build fixes committed, built with stock's dependency bundle,
# compiler and configure flags (stock.nix passthru). Our changes are commits
# to that tree:
# - coroutines homed at a run-to-completion owner run only there (strand
#   sections keep their serialization but run on the owner), and owners never
#   fan a query out (ExecuteN, dispatchers, pseudo-sharding threads);
# - net_workers owners replace the netloops; sessions use owner sockets;
#   settings the owners do not serve are refused;
# - src/mux_owner.{h,cpp}: the backend-neutral glue (owner scheduler, owner
#   sockets), and src/mux_owner/: the C owner core, the only code calling
#   socket-mux and the stack executor, linked through socket-mux's CMake
#   config. Only the owner core and these build settings differ per backend;
# - for seastar, MANTICORE_THREAD_STACK_TLS_RESERVE: searchd's threads get
#   their 128 KiB stack on top of the static TLS, which libseastar.so's
#   thread-locals alone exceed (glibc then refuses every thread, and the work
#   pool, left without threads, never runs searchd's startup).
{ pkgs, lib, libs, socket-mux, stock, build_type }:

let
  core = stock.stock;
  inherit (stock) version;

  # These backends follow the tree's compiler. The others always use Clang.
  treeCompilerBackends = [ "caladan" "fstack" "demikernel" "ix" "ntcp" ];
  # searchd is a clang PIE; GCC's socket-mux and executor archives are not PIC
  # unless asked (IX's link is non-PIE, ix.ld).
  picBackends = [ "caladan" "fstack" "demikernel" "ntcp" ];

  # Named as stock's source: the build directory's name is in searchd's
  # compile commands (__FILE__).
  src = builtins.path { path = ./upstream; name = "manticore-source-${version}"; };

  makeVariant = { backend }:
    let
      mux = socket-mux.makeSocketMux {
        inherit backend;
        compiler = if builtins.elem backend treeCompilerBackends then libs.compiler else "clang";
        # searchd's type
        inherit build_type;
        # as HAProxy, Knot and ClickHouse: Seastar's allocator stays private
        # to Seastar, searchd allocates with the C library's malloc (its
        # operator new/delete, src/std/mem.cpp, are plain malloc/free; behind
        # the executor's --wrap=_Znwm... the C++ runtime's are linked)
        seastarPrivateAllocator = backend == "seastar";
        pic = builtins.elem backend picBackends;
      };
      # The DPDK the stack itself was built with, as HAProxy and Knot select
      # it: older stacks expose it as an input rather than passthru.
      nativeDpdkInputs = lib.unique (lib.filter
        (dep: lib.isDerivation dep && lib.getName dep == lib.getName mux.custom_dpdk)
        ((mux.backendLibs.buildInputs or [ ]) ++ (mux.backendLibs.propagatedBuildInputs or [ ])));
      custom_dpdk =
        if mux.backendLibs ? dpdk then mux.backendLibs.dpdk
        else if nativeDpdkInputs == [ ] then mux.custom_dpdk
        else assert builtins.length nativeDpdkInputs == 1; builtins.head nativeDpdkInputs;
      # F-Stack's archive is not PIC; searchd is a PIE. As ClickHouse and TF
      # Serving: the same F-Stack rebuilt with -fPIC, found first by pkg-config.
      picFstack = if backend != "fstack" then null else
      mux.backendLibs.overrideAttrs (old: {
        pname = "fstack-pic";
        env = (old.env or { }) // {
          NIX_CFLAGS_COMPILE = "${old.env.NIX_CFLAGS_COMPILE or ""} -fPIC";
        };
      });
      # Seastar and Caladan owners run behind the executor's libc wrappers,
      # which need every object running there compiled with the executor's
      # worker options (as HAProxy). Owners run all of searchd's request code,
      # so every compile gets them, the bundled dependencies' too; the owner
      # core's CMakeLists.txt checks them against the executor's.
      managedWorkers = backend == "seastar" || backend == "caladan";
      # The owner unit tests link like searchd, against socket-mux's Linux backend.
      withTests = backend == "linux";
    in
    core.stdenv.mkDerivation {
      pname = "manticore-${backend}";
      inherit version;
      inherit src;

      nativeBuildInputs = core.nativeBuildInputs ++ [ pkgs.pkg-config ];
      # The joined socket-mux package propagates the stack executor and DPDK.
      buildInputs = core.buildInputs ++ [ mux ] ++ lib.optional (picFstack != null) picFstack;
      cmakeFlags = core.cmakeFlags ++ [
        "-DMANTICORE_MUX_BACKEND=${backend}"
        "-DSocketMux_DIR=${mux}/lib/socketmux"
      ] ++ lib.optional (backend == "seastar") "-DMANTICORE_THREAD_STACK_TLS_RESERVE=ON"
      # Clang 18's LLVMgold cannot read Caladan's Clang 19 bitcode. Keep the
      # stock compiler for every source, but link searchd with Caladan's driver.
      ++ lib.optional (backend == "caladan" && libs.compiler == "clang" && build_type == "Release")
        "-DCMAKE_CXX_LINKER_LAUNCHER=${pkgs.writeShellScript "searchd-link" ''
          shift
          exec ${mux.backendLibs.stdenv.cc}/bin/clang++ "$@"
        ''}";
      inherit (core) cmakeBuildType;
      # searchd's and the owner core's compile commands follow the type.
      postBuild = core.check;
      dontStrip = backend == "ix" || core.stackbenchBuild.debug;
      preConfigure = ''
        cmakeFlagsArray+=("-DCACHEB=$NIX_BUILD_TOP/manticore-cache")
      '' + lib.optionalString managedWorkers ''
        cmake -S ${../worker-cflags} -B "$NIX_BUILD_TOP/worker-cflags"
        export NIX_CFLAGS_COMPILE="''${NIX_CFLAGS_COMPILE-} $(<"$NIX_BUILD_TOP/worker-cflags/worker-cflags")"
      '' + lib.optionalString (picFstack != null) ''
        export PKG_CONFIG_PATH="${picFstack}/lib/pkgconfig:''${PKG_CONFIG_PATH-}"
      '';
      postConfigure = lib.optionalString (picFstack != null) ''
        # searchd stays a PIE: it links the PIC F-Stack archive only.
        grep -qF '${picFstack}/lib/libfstack.a' build.ninja
        if grep -F '${mux.backendLibs}/lib/libfstack.a' build.ninja; then
          echo "searchd links the non-PIC F-Stack archive" >&2
          exit 1
        fi
      '';
      ninjaFlags = [ "searchd" ] ++ lib.optional withTests "mux_owner_tests";
      # as HAProxy and Knot build against socket-mux
      NIX_ENFORCE_NO_NATIVE = 0;

      installPhase = ''
        runHook preInstall
        install -Dm755 src/searchd "$out/bin/searchd"
      '' + lib.optionalString withTests ''
        install -Dm755 src/mux_owner_tests "$out/libexec/manticore/mux_owner_tests"
      '' + ''
        runHook postInstall
      '';

      # The stack's runtime libraries and DPDK, which the guest needs beside
      # searchd (daemons, plugins, PMDs), as HAProxy and Knot expose them.
      passthru = {
        inherit backend custom_dpdk;
        inherit (mux) backendLibs;
        socketMux = mux;
        stackbenchBackend = backend;
        stackbenchBuild = core.stackbenchBuild;
        stackbenchVariantBuild = libs.buildType.variant {
          inherit build_type;
          layers = mux.stackbenchLayers // {
            app = core.stackbenchBuild;
            bundled = core.bundledRecord;
            dpdk = libs.buildType.recordOf custom_dpdk;
          };
        };
      };

      meta = core.meta // {
        description = "Manticore Search ${version} searchd on socket-mux network owners (${backend} backend)";
      };
    };

  linux = makeVariant { backend = "linux"; };

  # AC-9: the owner scheduler and its socket-mux integration (Linux backend).
  ownerUnit = pkgs.runCommand "manticore-test-owner-unit-${version}" { } ''
    ${linux}/libexec/manticore/mux_owner_tests
    touch "$out"
  '';

  # searchd on two owners on loopback in the sandbox: an RT table and
  # full-text queries over HTTP (keep-alive and short connections) and the
  # MySQL protocol, one process, exit 0 on SIGTERM, the statistics file; and
  # settings the owners do not serve are refused by name.
  smoke = pkgs.runCommand "manticore-test-linux-smoke-${version}"
    {
      nativeBuildInputs = [ pkgs.curl pkgs.procps pkgs.python3 pkgs.mariadb.client ];
    } ''
    work=$TMPDIR/manticore
    mkdir -p "$work/data"
    conf() {   # conf <file> <extra searchd lines>
      cat > "$1" <<EOF
    searchd {
        listen = 127.0.0.1:19308:http
        listen = 127.0.0.1:19306:mysql
        buddy_path =
        data_dir = $work/data
        pid_file = $work/searchd.pid
        log = $work/searchd.log
        query_log = $work/query.log
        net_workers = 2
        threads = 4
    $2
    }
    EOF
    }
    fail() { echo "linux-smoke: $*"; tail -40 "$work/stdout.log" "$work/searchd.log" || true; exit 1; }

    # refused settings: searchd exits non-zero, naming the setting
    refused() {   # refused <name> <extra line> <expected text>
      conf "$work/$1.conf" "$2"
      rc=0
      timeout 60 ${linux}/bin/searchd --nodetach -c "$work/$1.conf" > "$work/$1.log" 2>&1 || rc=$?
      [ "$rc" -ne 0 ] || fail "$1: searchd started"
      grep -qF -- "$3" "$work/$1.log" "$work/searchd.log" || { cat "$work/$1.log"; fail "$1: refusal does not name $3"; }
      echo "linux-smoke: $1 refused"
    }
    refused unix "    listen = $work/searchd.sock:mysql" "listen = $work/searchd.sock"
    refused vip "    listen = 127.0.0.1:19307:mysql_vip" "VIP listener"
    refused replication "    listen = 127.0.0.1:19310-19320:replication" "replication"
    rm -f "$work/searchd.pid"

    conf "$work/searchd.conf" ""
    MANTICORE_MUX_STATS=$work/stats.json ${linux}/bin/searchd --nodetach -c "$work/searchd.conf" > "$work/stdout.log" 2>&1 &
    pid=$!
    sql() { curl -sS --fail-with-body --data-urlencode "query=$1" 'http://127.0.0.1:19308/sql?mode=raw'; }

    for i in $(seq 60); do
      kill -0 "$pid" 2> /dev/null || fail "searchd exited during startup"
      sql 'SHOW STATUS' > /dev/null 2>&1 && break
      [ "$i" -lt 60 ] || fail "searchd not serving after 60 s"
      sleep 1
    done

    sql 'CREATE TABLE docs(title text, gid int)' > create.json
    sql "INSERT INTO docs(id,title,gid) VALUES (1,'red apple',10),(2,'green apple',20),(3,'red car',30)" > insert.json
    python3 -I - create.json insert.json <<'EOF' || fail "HTTP check failed"
    import http.client, json, sys, urllib.parse
    def result(data):
        data = json.loads(data)
        data = data[0] if isinstance(data, list) else data
        if data.get("error"):
            raise SystemExit(f"server error: {data['error']}")
        return data
    result(open(sys.argv[1]).read()); result(open(sys.argv[2]).read())
    def call(conn, sql, close=False):
        headers = {"Content-Type": "application/x-www-form-urlencoded"}
        if close:
            headers["Connection"] = "close"
        conn.request("POST", "/sql?mode=raw", body=urllib.parse.urlencode({"query": sql}), headers=headers)
        resp = conn.getresponse()
        return resp.read()
    sql = "SELECT id, gid FROM docs WHERE MATCH('red') ORDER BY id ASC"
    keep = http.client.HTTPConnection("127.0.0.1", 19308, timeout=30)
    for _ in range(20):
        rows = [(int(r["id"]), int(r["gid"])) for r in result(call(keep, sql))["data"]]
        if rows != [(1, 10), (3, 30)]:
            raise SystemExit(f"wrong answer over HTTP: {rows}")
    keep.close()
    for _ in range(40):
        c = http.client.HTTPConnection("127.0.0.1", 19308, timeout=30)
        rows = [(int(r["id"]), int(r["gid"])) for r in result(call(c, sql, True))["data"]]
        if rows != [(1, 10), (3, 30)]:
            raise SystemExit(f"wrong answer over a short HTTP connection: {rows}")
        c.close()
    print("linux-smoke: HTTP answers correct")
    EOF

    for i in $(seq 10); do
      count=$(mariadb --protocol=TCP -h 127.0.0.1 -P 19306 --skip-ssl --batch --skip-column-names \
        -e "SELECT COUNT(*) FROM docs WHERE MATCH('apple')") || fail "MySQL protocol query failed"
      [ "$count" = 2 ] || fail "wrong answer over MySQL protocol: $count"
    done
    echo "linux-smoke: MySQL protocol answers correct"

    kids=$(ps -o pid= --ppid "$pid" | tr -d ' ' || true)
    [ -z "$kids" ] || fail "searchd has child processes: $kids"

    kill -TERM "$pid"
    for i in $(seq 60); do kill -0 "$pid" 2> /dev/null || break; sleep 1; done
    kill -0 "$pid" 2> /dev/null && fail "searchd still running 60 s after SIGTERM"
    rc=0; wait "$pid" || rc=$?
    [ "$rc" -eq 0 ] || fail "searchd exited $rc after SIGTERM"

    python3 -I - "$work/stats.json" <<'EOF' || fail "statistics check failed"
    import json, sys
    d = json.load(open(sys.argv[1]))
    rows = d["owners"]
    if d["backend"] != "linux" or len(rows) != 2:
        raise SystemExit(f"statistics: {d}")
    acc = sum(r["accepted"] for r in rows)
    if acc < 50 or sum(r["received_bytes"] for r in rows) <= 0 or sum(r["sent_bytes"] for r in rows) <= 0:
        raise SystemExit(f"statistics: {d}")
    print(f"linux-smoke: statistics {d}")
    EOF
    echo "linux-smoke: ok"
    touch "$out"
  '';
in
{
  inherit makeVariant;
  tests = {
    owner-unit = ownerUnit;
    linux-smoke = smoke;
  };
}
