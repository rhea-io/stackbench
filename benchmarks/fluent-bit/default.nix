{ pkgs, libs, evalsync, socket-mux }:
let
  makeFluentBit =
    { profiling ? false
    , tracepoint ? false
    , sanitizer ? ""
    , build_type ? "RelWithDebInfo"
    , backend ? "linux"
    , compiler ? "gcc"
    , local_dev ? false
    }:
      assert pkgs.lib.assertMsg (backend == "linux")
        "Fluent Bit requires a native adapter before non-Linux backends can be built";
      assert pkgs.lib.assertMsg (!tracepoint)
        "Fluent Bit does not yet provide evalsync tracepoints";
      assert pkgs.lib.assertMsg (builtins.elem sanitizer [ "" "address" "undefined" "thread" "memory" ])
        "Unsupported Fluent Bit sanitizer";
      let
        stdenv = libs.selectStdenv { inherit compiler profiling build_type sanitizer; };
        # Enumerated from cmake/plugins_options.cmake at the pinned revision.
        disabledPlugins = [
          "FLB_IN_BLOB"
          "FLB_IN_CALYPTIA_FLEET"
          "FLB_IN_COLLECTD"
          "FLB_IN_CPU"
          "FLB_IN_DISK"
          "FLB_IN_DOCKER"
          "FLB_IN_DOCKER_EVENTS"
          "FLB_IN_DUMMY"
          "FLB_IN_ELASTICSEARCH"
          "FLB_IN_EMITTER"
          "FLB_IN_EVENT_TEST"
          "FLB_IN_EVENT_TYPE"
          "FLB_IN_EXEC"
          "FLB_IN_EXEC_WASI"
          "FLB_IN_FLUENTBIT_METRICS"
          "FLB_IN_FLUENTBIT_LOGS"
          "FLB_IN_FORWARD"
          "FLB_IN_GPU_METRICS"
          "FLB_IN_HEAD"
          "FLB_IN_HEALTH"
          "FLB_IN_HTTP"
          "FLB_IN_KAFKA"
          "FLB_IN_KMSG"
          "FLB_IN_KUBERNETES_EVENTS"
          "FLB_IN_LIB"
          "FLB_IN_MEM"
          "FLB_IN_MQTT"
          "FLB_IN_NETIF"
          "FLB_IN_NGINX_EXPORTER_METRICS"
          "FLB_IN_NODE_EXPORTER_METRICS"
          "FLB_IN_OPENTELEMETRY"
          "FLB_IN_PODMAN_METRICS"
          "FLB_IN_PROCESS_EXPORTER_METRICS"
          "FLB_IN_PROC"
          "FLB_IN_PROMETHEUS_REMOTE_WRITE"
          "FLB_IN_PROMETHEUS_SCRAPE"
          "FLB_IN_PROMETHEUS_TEXTFILE"
          "FLB_IN_RANDOM"
          "FLB_IN_SERIAL"
          "FLB_IN_SPLUNK"
          "FLB_IN_STATSD"
          "FLB_IN_STDIN"
          "FLB_IN_STORAGE_BACKLOG"
          "FLB_IN_SYSLOG"
          "FLB_IN_SYSTEMD"
          "FLB_IN_TAIL"
          "FLB_IN_THERMAL"
          "FLB_IN_UDP"
          "FLB_IN_UNIX_SOCKET"
          "FLB_IN_ETW"
          "FLB_IN_WINLOG"
          "FLB_IN_WINDOWS_EXPORTER_METRICS"
          "FLB_IN_WINEVTLOG"
          "FLB_IN_WINSTAT"
          "FLB_IN_EBPF"
          "FLB_PROCESSOR_CONTENT_MODIFIER"
          "FLB_PROCESSOR_CUMULATIVE_TO_DELTA"
          "FLB_PROCESSOR_LABELS"
          "FLB_PROCESSOR_METRICS_SELECTOR"
          "FLB_PROCESSOR_OPENTELEMETRY_ENVELOPE"
          "FLB_PROCESSOR_SQL"
          "FLB_PROCESSOR_SAMPLING"
          "FLB_PROCESSOR_TDA"
          "FLB_FILTER_ALTER_SIZE"
          "FLB_FILTER_AWS"
          "FLB_FILTER_CHECKLIST"
          "FLB_FILTER_ECS"
          "FLB_FILTER_EXPECT"
          "FLB_FILTER_GEOIP2"
          "FLB_FILTER_GREP"
          "FLB_FILTER_KUBERNETES"
          "FLB_FILTER_LOG_TO_METRICS"
          "FLB_FILTER_LUA"
          "FLB_FILTER_MULTILINE"
          "FLB_FILTER_NEST"
          "FLB_FILTER_NIGHTFALL"
          "FLB_FILTER_PARSER"
          "FLB_FILTER_RECORD_MODIFIER"
          "FLB_FILTER_REWRITE_TAG"
          "FLB_FILTER_STDOUT"
          "FLB_FILTER_SYSINFO"
          "FLB_FILTER_THROTTLE"
          "FLB_FILTER_THROTTLE_SIZE"
          "FLB_FILTER_TYPE_CONVERTER"
          "FLB_FILTER_TENSORFLOW"
          "FLB_FILTER_WASM"
          "FLB_OUT_AZURE"
          "FLB_OUT_AZURE_BLOB"
          "FLB_OUT_AZURE_KUSTO"
          "FLB_OUT_AZURE_LOGS_INGESTION"
          "FLB_OUT_BIGQUERY"
          "FLB_OUT_CALYPTIA"
          "FLB_OUT_CHRONICLE"
          "FLB_OUT_CLOUDWATCH_LOGS"
          "FLB_OUT_COUNTER"
          "FLB_OUT_DATADOG"
          "FLB_OUT_ES"
          "FLB_OUT_EXIT"
          "FLB_OUT_FILE"
          "FLB_OUT_FLOWCOUNTER"
          "FLB_OUT_FORWARD"
          "FLB_OUT_GCS"
          "FLB_OUT_GELF"
          "FLB_OUT_HTTP"
          "FLB_OUT_INFLUXDB"
          "FLB_OUT_KAFKA"
          "FLB_OUT_KAFKA_REST"
          "FLB_OUT_KINESIS_FIREHOSE"
          "FLB_OUT_KINESIS_STREAMS"
          "FLB_OUT_LIB"
          "FLB_OUT_LOGDNA"
          "FLB_OUT_LOKI"
          "FLB_OUT_NATS"
          "FLB_OUT_NRLOGS"
          "FLB_OUT_NULL"
          "FLB_OUT_OPENSEARCH"
          "FLB_OUT_OPENTELEMETRY"
          "FLB_OUT_ORACLE_LOG_ANALYTICS"
          "FLB_OUT_PGSQL"
          "FLB_OUT_PLOT"
          "FLB_OUT_PROMETHEUS_EXPORTER"
          "FLB_OUT_PROMETHEUS_REMOTE_WRITE"
          "FLB_OUT_RETRY"
          "FLB_OUT_S3"
          "FLB_OUT_SKYWALKING"
          "FLB_OUT_SLACK"
          "FLB_OUT_SPLUNK"
          "FLB_OUT_STACKDRIVER"
          "FLB_OUT_STDOUT"
          "FLB_OUT_SYSLOG"
          "FLB_OUT_TD"
          "FLB_OUT_TCP"
          "FLB_OUT_UDP"
          "FLB_OUT_VIVO_EXPORTER"
          "FLB_OUT_WEBSOCKET"
          "FLB_OUT_ARVANCLOUD_CLOUDLOGS"
        ];
        disabledFeatures = [
          "FLB_DEBUG"
          "FLB_RELEASE"
          "FLB_EXAMPLES"
          "FLB_SHARED_LIB"
          "FLB_TESTS_RUNTIME"
          "FLB_TESTS_INTERNAL"
          "FLB_TESTS_INTERNAL_FUZZ"
          "FLB_TESTS_OSSFUZZ"
          "FLB_BENCHMARKS"
          "FLB_CHUNK_TRACE"
          "FLB_LUAJIT"
          "FLB_SIGNV4"
          "FLB_AWS"
          "FLB_AWS_ERROR_REPORTER"
          "FLB_WASM"
          "FLB_WAMRC"
          "FLB_KAFKA"
          "FLB_PROXY_GO"
          "FLB_CUSTOM_CALYPTIA"
          "FLB_ZIG"
          "FLB_RIPSER"
          "FLB_STREAM_PROCESSOR"
          "FLB_INOTIFY"
          "FLB_UNICODE_ENCODER"
          "FLB_USE_SIMDUTF"
          "FLB_USE_RIPSER"
        ];
      in
      assert pkgs.lib.assertMsg stdenv.hostPlatform.isLinux "Fluent Bit packaging is Linux-only";
      stdenv.mkDerivation {
        pname = "fluent-bit-${backend}";
        version = "5.1.4";
        src = pkgs.fetchFromGitHub {
          owner = "fluent";
          repo = "fluent-bit";
          rev = "eef172226af2879b24ce61d8d73a874567e465c3";
          hash = "sha256-f6bwMrUPedHFe0nu5u8ItGa6Cqw/Yfc/HtKRbbXnJYc=";
          fetchSubmodules = false;
        };
        stackbenchBackend = backend;
        dontStrip = pkgs.lib.toLower build_type == "debug" || profiling;
        nativeBuildInputs = with pkgs; [ cmake ninja pkg-config flex bison ];
        buildInputs = [ pkgs.libyaml pkgs.openssl ];
        cmakeFlags = [
          "-DCMAKE_BUILD_TYPE=${build_type}"
          "-DFLB_BINARY=ON"
          # Keep upstream's full Monkey configuration; workload config disables HTTP at runtime.
          "-DFLB_HTTP_SERVER=ON"
          "-DFLB_TLS=ON"
          "-DFLB_SQLDB=ON"
          "-DFLB_IN_TCP=ON"
          "-DFLB_FILTER_MODIFY=ON"
        ] ++ map (name: "-D${name}=OFF") (disabledPlugins ++ disabledFeatures)
        ++ pkgs.lib.optional (sanitizer != "") "-DSANITIZE_${pkgs.lib.toUpper sanitizer}=ON";
        doCheck = true;
        checkPhase = ''
          runHook preCheck
          bin/fluent-bit --version | grep -F 'Fluent Bit v5.1.4'
          FLB_LISTEN_ADDR=127.0.0.1 FLB_LISTEN_PORT=5170 bin/fluent-bit --dry-run -c ${./input-only.conf}
          runHook postCheck
        '';
        postInstall = ''
          install -Dm644 ${./input-only.conf} $out/share/fluent-bit/input-only.conf
        '' + pkgs.lib.optionalString local_dev ''
          cp -r . $out/share/fluent-bit/build
        '';
      };
in
{
  inherit makeFluentBit;
  default = makeFluentBit { };
  linux = makeFluentBit { backend = "linux"; };
}
