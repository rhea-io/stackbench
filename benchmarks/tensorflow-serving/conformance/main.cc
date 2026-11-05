// gRPC 1.74.0's EventEngine conformance suite (timer, client and server
// groups) against the socket-mux engine, with PosixOracleEventEngine as the
// peer. As test/core/event_engine/test_suite/posix_event_engine_test.cc, but
// run inside tfs_engine_main so that the owners exist and TFS_ENGINE_* apply.

#include <grpc/grpc.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

#include <cstdio>
#include <cstdlib>
#include <ctime>
#include <memory>
#include <mutex>
#include <set>

#include "gtest/gtest.h"
#include "test/core/event_engine/test_suite/event_engine_test_framework.h"
#include "test/core/event_engine/test_suite/posix/oracle_event_engine_posix.h"
#include "test/core/event_engine/test_suite/tests/client_test.h"
#include "test/core/event_engine/test_suite/tests/server_test.h"
#include "test/core/event_engine/test_suite/tests/timer_test.h"
#include "test/core/test_util/port.h"
#include "test/core/test_util/test_config.h"
#include "tfs_engine.h"

namespace {

// gRPC's default port picker asks an external port server over HTTP. As in
// test/core/test_util/port_ci.cc for isolated runtimes, ports come from
// 1025..32766 instead (below Linux's ephemeral range), each one checked with
// a plain Linux socket of the harness, never the engine under test.
constexpr int kMinPort = 1025;
constexpr int kMaxPort = 32766;

bool Bindable(int port) {
  int fd = socket(AF_INET6, SOCK_STREAM, 0);
  if (fd < 0) return false;
  int zero = 0;
  setsockopt(fd, IPPROTO_IPV6, IPV6_V6ONLY, &zero, sizeof(zero));
  sockaddr_in6 address{};
  address.sin6_family = AF_INET6;
  address.sin6_port = htons(static_cast<uint16_t>(port));
  address.sin6_addr = in6addr_any;
  const bool ok = bind(fd, reinterpret_cast<const sockaddr*>(&address), sizeof(address)) == 0;
  close(fd);
  return ok;
}

int PickPort() {
  static std::mutex mu;
  static std::set<int> picked;
  static int next = kMinPort + static_cast<int>(std::time(nullptr) % (kMaxPort - kMinPort + 1));
  std::lock_guard<std::mutex> lock(mu);
  for (int tries = 0; tries <= kMaxPort - kMinPort; ++tries) {
    const int port = next;
    next = next == kMaxPort ? kMinPort : next + 1;
    if (picked.count(port) == 0 && Bindable(port)) {
      picked.insert(port);
      return port;
    }
  }
  std::fprintf(stderr, "tfs-engine-conformance: no unused port in %d..%d\n", kMinPort, kMaxPort);
  std::abort();
}

void RecyclePort(int /*port*/) {}

int RunSuite(int argc, char** argv) {
  testing::InitGoogleTest(&argc, argv);
  grpc::testing::TestEnvironment env(&argc, argv);
  grpc_set_pick_port_functions(grpc_pick_port_functions{PickPort, RecyclePort});
  SetEventEngineFactories([]() { return tfs_engine_create(); },
                          []() {
                            return std::make_unique<grpc_event_engine::experimental::PosixOracleEventEngine>();
                          });
  grpc_event_engine::experimental::InitTimerTests();
  grpc_event_engine::experimental::InitClientTests();
  grpc_event_engine::experimental::InitServerTests();
  grpc_init();
  const int status = RUN_ALL_TESTS();
  grpc_shutdown();
  return status;
}

}  // namespace

int main(int argc, char** argv) { return tfs_engine_main(argc, argv, RunSuite); }
