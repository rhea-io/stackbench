// tfs_engine_main: owners, runtime and gRPC's EventEngine factory around a
// host's entry point (contract in tfs_engine.h).

#include <grpc/event_engine/event_engine.h>

#include <algorithm>
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <thread>

#include "absl/strings/numbers.h"
#include "runtime.h"
#include "tfs_engine.h"
#include "tfs_owner.h"

namespace {

constexpr unsigned kMaxThreads = 4096;

tfs_net_config g_config;
unsigned g_threads;
int (*g_entry)(int, char**);
bool g_entered, g_failed;

// TFS_ENGINE_THREADS: plain decimal digits, 1..kMaxThreads.
bool ThreadsFromEnv(unsigned* threads) {
  const char* text = std::getenv("TFS_ENGINE_THREADS");
  if (text == nullptr) {
    *threads = std::max(4u, std::thread::hardware_concurrency());
    return true;
  }
  uint32_t value = 0;
  if (*text == '\0' || std::strspn(text, "0123456789") != std::strlen(text) || !absl::SimpleAtoi(text, &value) ||
      value < 1 || value > kMaxThreads) {
    std::fprintf(stderr, "tfs-engine: TFS_ENGINE_THREADS must be an integer in 1..%u, not \"%s\"\n", kMaxThreads,
                 text);
    return false;
  }
  *threads = value;
  return true;
}

int RunEntry(int argc, char** argv) {
  g_entered = true;
  tfs_net* net = nullptr;
  int rc = tfs_net_create(&net, &g_config);
  if (rc < 0) {
    std::fprintf(stderr, "tfs-engine: cannot start %u owners on %s: %s\n", g_config.owners, tfs_backend_name(),
                 std::strerror(-rc));
    g_failed = true;
    return 1;
  }
  auto runtime = std::make_shared<tfs_engine::Runtime>(net, g_threads);
  runtime->Start();
  tfs_engine::SetCurrentRuntime(runtime);
  grpc_event_engine::experimental::SetEventEngineFactory([] { return tfs_engine_create(); });

  const int status = g_entry(argc, argv);

  grpc_event_engine::experimental::EventEngineFactoryReset();
  tfs_engine::SetCurrentRuntime(nullptr);
  rc = runtime->Stop();
  if (rc < 0) {
    std::fprintf(stderr, "tfs-engine: stopping the owners: %s\n", std::strerror(-rc));
    g_failed = true;
  }
  return status;
}

}  // namespace

extern "C" int tfs_engine_main(int argc, char** argv, int (*entry)(int, char**)) {
  if (entry == nullptr) return 2;
  char error[256];
  if (tfs_net_config_from_env(&g_config, error, sizeof(error)) < 0) {
    std::fprintf(stderr, "tfs-engine: %s\n", error);
    return 2;
  }
  if (!ThreadsFromEnv(&g_threads)) return 2;
  g_entry = entry;
  const int rc = tfs_backend_run(argc, argv, RunEntry);
  if (!g_entered) {
    std::fprintf(stderr, "tfs-engine: backend %s: %s\n", tfs_backend_name(), std::strerror(rc < 0 ? -rc : EINVAL));
    return 1;
  }
  return g_failed && rc == 0 ? 1 : rc;
}
