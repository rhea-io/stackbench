# Upstream Manticore Search searchd on kernel sockets: its own netloop
# (net_workers) and coroutine thread pool (threads), unmodified networking.
#
# src: release-29.9.0 with the mcl (columnar) submodule in place, fetched
# from upstream.json (the vendored tree's upstream, pristine), and the
# build-only patches below. The socket-mux variants build the vendored tree
# (upstream/), which carries these patches' changes as commits; the other
# pinned inputs are exported (passthru) so they build with exactly the same
# dependency bundle, compiler and configure flags:
# - bundle: Manticore's LIBS_BUNDLE, the archives its configure would
#   download, under the file names cmake/Get*.cmake look for. Configure still
#   checks each archive's upstream MD5.
# - cmakeFlags, stdenv, nativeBuildInputs, buildInputs, cmakeBuildType (the
#   build type, libs.buildType) and stackbenchBuild (its record).
{ pkgs, lib, libs, build_type }:

let
  version = "29.9.0";

  upstreamSources = (lib.importJSON ./upstream.json).sources;
  fetchSource = dir: libs.fetchUpstream (lib.findFirst (s: s.dir == dir)
    (throw "upstream.json: no source at ${dir}")
    upstreamSources);

  # release-29.9.0
  manticoreSrc = fetchSource "upstream";
  # The mcl submodule at the commit release-29.9.0 records. GitHub archives
  # omit submodules, and cmake/GetColumnar.cmake requires mcl/CMakeLists.txt.
  columnarSrc = fetchSource "upstream/mcl";

  src = pkgs.runCommand "manticore-source-${version}" { } ''
    cp -r --no-preserve=mode ${manticoreSrc} "$out"
    rmdir "$out/mcl"
    cp -r --no-preserve=mode ${columnarSrc} "$out/mcl"
  '';

  # name = file name in the bundle (cmake/Get*.cmake: *_BUNDLE).
  bundled = [
    {
      name = "nljson-v3.12.0.tar.gz"; # GetNLJSON.cmake
      url = "https://github.com/nlohmann/json/archive/refs/tags/v3.12.0.tar.gz";
      hash = "sha256-S5LrDAbRBoP3RHzpQGy5fNS0U74Y1yeTIPey8CXBAYc=";
    }
    {
      name = "unialgo-v0.7.2.tar.gz"; # GetUniAlgo.cmake
      url = "https://github.com/manticoresoftware/uni-algo/archive/refs/tags/v0.7.2.tar.gz";
      hash = "sha256-TfOhC2+fDMO+mINPCRAMgiuj474T6d/SPPSBDtIpYz8=";
    }
    {
      name = "cctz-8ca8e32.zip"; # GetCCTZ.cmake
      url = "https://github.com/manticoresoftware/cctz/archive/8ca8e32.zip";
      hash = "sha256-8Jbj3boba01QDMODCmMW26rOaEo4Innf2TX3nlOJ1Aw=";
    }
    {
      name = "xxHash-72997b0.zip"; # GetxxHash.cmake
      url = "https://github.com/manticoresoftware/xxHash/archive/72997b0.zip";
      hash = "sha256-d/TrqMlcMSwvYV9zZqkH5TT+xgqTduijMfdyK8NHiZA=";
    }
    {
      name = "roaring-v4.3.2.tar.gz"; # GetRBitmap.cmake
      url = "https://github.com/RoaringBitmap/CRoaring/archive/refs/tags/v4.3.2.tar.gz";
      hash = "sha256-O+LoOyfPu/ZpKyFfnUwdEHa44K33ouDqvSQXYBu6qsM=";
    }
  ];

  bundle = pkgs.linkFarm "manticore-bundle-${version}" (map
    (d: {
      inherit (d) name;
      path = pkgs.fetchurl { inherit (d) name url hash; };
    })
    bundled);

  # Each patch touches build files only (see the patch headers' file names):
  # - stock-boost-shared.patch: link the shared Boost nixpkgs provides
  #   (src/CMakeLists.txt hardcodes Boost_USE_STATIC_LIBS ON).
  # - stock-icu-stubs.patch: compile icu.cpp, which holds the no-ICU stubs,
  #   when WITH_ICU is off (upstream compiles it only with ICU: link error).
  # - stock-croaring.patch: install distinct CRoaring archives and use
  #   RelWithDebInfo for Release builds of searchd.
  # - stock-release-imports.patch: prefer RelWithDebInfo to Debug for cctz
  #   and uni-algo when Release is unavailable.
  # - stock-version.patch: stamp the release number into sphinxversion.h.in,
  #   as upstream's release packaging does (the tag carries 0.0.0).
  patches = [
    ./patches/stock-boost-shared.patch
    ./patches/stock-icu-stubs.patch
    ./patches/stock-croaring.patch
    ./patches/stock-release-imports.patch
    ./patches/stock-version.patch
  ];

  # Without GCC 14's extra source fix (src/sortergroup.cpp access check),
  # clang 18 builds the tree with the patches above.
  stdenv = libs.native.stdenv pkgs.llvmPackages_18.stdenv;

  nativeBuildInputs = [ pkgs.cmake pkgs.ninja pkgs.bison pkgs.flex ];
  buildInputs = [ pkgs.boost ];

  # Optional features off: no TLS, compression, ICU/Jieba/RE2/stemmer,
  # indexer sources, Galera replication, columnar runtime or tests.
  cmakeFlags = [
    "-DCMAKE_EXPORT_COMPILE_COMMANDS=ON"
    "-DBUILD_TESTING=OFF"
    "-DMCL_LOCAL_RUNTIME=OFF"
    "-DWITH_GALERA=0"
    "-DWITH_ICU=OFF"
    "-DWITH_JIEBA=OFF"
    "-DWITH_RE2=OFF"
    "-DWITH_STEMMER=OFF"
    "-DWITH_SSL=OFF"
    "-DWITH_ZLIB=OFF"
    "-DWITH_ZSTD=OFF"
    "-DWITH_CURL=OFF"
    "-DWITH_ODBC=OFF"
    "-DWITH_EXPAT=OFF"
    "-DWITH_MYSQL=OFF"
    "-DWITH_POSTGRESQL=OFF"
    "-DLIBS_BUNDLE=${bundle}"
  ];
  cmakeBuildType = build_type;
  # searchd's own compiles follow the type (checked against its compile commands);
  # cmake/external-build.cmake.in builds the bundled libraries (cctz, CRoaring, ...)
  # RelWithDebInfo and Debug whatever the type.
  record = libs.buildType.follows {
    checked = true;
    inherit build_type;
    source = "CMAKE_BUILD_TYPE=${build_type}, CMake's flags of the type (Manticore's CMakeLists.txt)";
  };
  bundledRecord = libs.buildType.fixed {
    opt = "-O2";
    debug = true;
    source = "Manticore's cmake/external-build.cmake.in builds the bundled libraries (cctz, CRoaring, ...) "
      + "RelWithDebInfo (-O2 -g) and Debug for every type; searchd links CMake's pick of those imported "
      + "configurations, and a release searchd is stripped";
  };
  # The compile commands of searchd's own sources (the bundled libraries build apart).
  check = libs.buildType.check { inherit record; };

  stock = stdenv.mkDerivation {
    pname = "manticore-stock";
    inherit version src patches nativeBuildInputs buildInputs cmakeFlags cmakeBuildType;

    # Unpacked dependency sources and their builds go to the build tree, not
    # next to the read-only bundle (the default CACHEB is bundle/../cache).
    preConfigure = ''
      cmakeFlagsArray+=("-DCACHEB=$NIX_BUILD_TOP/manticore-cache")
    '';

    ninjaFlags = [ "searchd" ];
    postBuild = check;
    dontStrip = record.debug;

    installPhase = ''
      runHook preInstall
      install -Dm755 src/searchd "$out/bin/searchd"
      runHook postInstall
    '';

    passthru = {
      inherit manticoreSrc columnarSrc bundle bundled stdenv cmakeBuildType check;
      stackbenchBuild = record;
      stackbenchVariantBuild = libs.buildType.variant {
        inherit build_type;
        layers = { app = record; bundled = bundledRecord; };
      };
      inherit bundledRecord;
      inherit cmakeFlags nativeBuildInputs buildInputs;
    };

    meta = {
      description = "Manticore Search ${version} searchd, unmodified networking (stock reference)";
      homepage = "https://manticoresearch.com/";
      license = lib.licenses.gpl3Only;
      platforms = lib.platforms.linux;
      mainProgram = "searchd";
    };
  };

  # searchd --nodetach on loopback in the sandbox: an RT table over HTTP
  # /sql, a full-text query over HTTP (raw mode) and the MySQL protocol, no
  # child process, exit 0 on SIGTERM.
  smoke = pkgs.runCommand "manticore-test-stock-smoke-${version}"
    {
      nativeBuildInputs = [ pkgs.curl pkgs.procps pkgs.python3 pkgs.mariadb.client ];
    } ''
    work=$TMPDIR/manticore
    mkdir -p "$work/data"
    cat > "$work/searchd.conf" <<EOF
    searchd {
        listen = 127.0.0.1:19308:http
        listen = 127.0.0.1:19306:mysql
        buddy_path =
        data_dir = $work/data
        pid_file = $work/searchd.pid
        log = $work/searchd.log
        query_log = $work/query.log
    }
    EOF
    ${stock}/bin/searchd --nodetach -c "$work/searchd.conf" > "$work/stdout.log" 2>&1 &
    pid=$!
    fail() { echo "stock-smoke: $*"; tail -40 "$work/stdout.log" "$work/searchd.log" || true; exit 1; }
    sql() { curl -sS --fail-with-body --data-urlencode "query=$1" 'http://127.0.0.1:19308/sql?mode=raw'; }

    for i in $(seq 60); do
      kill -0 "$pid" 2> /dev/null || fail "searchd exited during startup"
      sql 'SHOW STATUS' > /dev/null 2>&1 && break
      [ "$i" -lt 60 ] || fail "searchd not serving after 60 s"
      sleep 1
    done

    sql 'CREATE TABLE docs(title text, gid int)' > create.json
    sql "INSERT INTO docs(id,title,gid) VALUES (1,'red apple',10),(2,'green apple',20),(3,'red car',30)" > insert.json
    sql "SELECT id, gid FROM docs WHERE MATCH('red') ORDER BY id ASC" > select.json
    python3 -I - create.json insert.json select.json <<'EOF' || fail "HTTP check failed"
    import json, sys
    def result(path):
        data = json.load(open(path))
        data = data[0] if isinstance(data, list) else data
        if data.get("error"):
            raise SystemExit(f"{path}: server error: {data['error']}")
        return data
    result(sys.argv[1]); result(sys.argv[2])
    rows = [(int(r["id"]), int(r["gid"])) for r in result(sys.argv[3])["data"]]
    if rows != [(1, 10), (3, 30)]:
        raise SystemExit(f"wrong answer over HTTP: {rows}")
    print("stock-smoke: HTTP answer correct")
    EOF

    count=$(mariadb --protocol=TCP -h 127.0.0.1 -P 19306 --skip-ssl --batch --skip-column-names \
      -e "SELECT COUNT(*) FROM docs WHERE MATCH('apple')") || fail "MySQL protocol query failed"
    [ "$count" = 2 ] || fail "wrong answer over MySQL protocol: $count"
    echo "stock-smoke: MySQL protocol answer correct"

    kids=$(ps -o pid= --ppid "$pid" | tr -d ' ' || true)
    [ -z "$kids" ] || fail "searchd has child processes: $kids"

    kill -TERM "$pid"
    for i in $(seq 60); do kill -0 "$pid" 2> /dev/null || break; sleep 1; done
    kill -0 "$pid" 2> /dev/null && fail "searchd still running 60 s after SIGTERM"
    rc=0; wait "$pid" || rc=$?
    [ "$rc" -eq 0 ] || fail "searchd exited $rc after SIGTERM"
    echo "stock-smoke: ok"
    touch "$out"
  '';
in
{
  inherit stock version;
  tests.stock-smoke = smoke;
}
