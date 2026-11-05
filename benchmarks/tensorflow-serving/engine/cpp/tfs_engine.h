#ifndef TFS_ENGINE_H
#define TFS_ENGINE_H

// gRPC EventEngine over the socket-mux owner core (tfs_owner.h): the host
// interface. A C++ header; the entry points have C linkage.
//
// Contract:
// - tfs_engine_main(argc, argv, entry) is the process entry of a host such
//   as TensorFlow Serving or the conformance test. It
//   1. validates the TFS_ENGINE_* environment (TFS_ENGINE_OWNERS,
//      TFS_ENGINE_WAIT_MS, TFS_ENGINE_MAX_CONNECTIONS, TFS_ENGINE_STATS and
//      TFS_ENGINE_THREADS, the callback pool size, a positive integer up to
//      4096; default max(4, hardware threads)). On an invalid value it prints
//      the error to stderr and returns 2 without calling entry;
//   2. runs the rest on the backend controller (tfs_backend_run): arguments
//      after a standalone "--" go to the backend, entry gets the others;
//   3. creates the owners and, with TFS_ENGINE_STATS, the stats writer;
//   4. starts the engine runtime: one completion dispatcher, the callback
//      pool and a timer thread, all ordinary threads;
//   5. installs tfs_engine_create as gRPC's EventEngine factory
//      (grpc_event_engine::experimental::SetEventEngineFactory) and calls
//      entry, so call grpc_init and create servers and channels inside entry;
//   6. after entry returns, resets the factory, stops the runtime (the pool
//      first runs every closure already queued; later ones are dropped),
//      destroys the owners, which writes the stats file a last time, and
//      returns entry's status (1 if the engine itself failed).
// - tfs_engine_create() returns a new EventEngine on the running runtime, for
//   example for the conformance suite's SetEventEngineFactories. Valid only
//   inside entry. Every instance shares the owners, the pool and the timer
//   thread; an instance may be destroyed with operations or timers pending,
//   which then still complete on the pool.
// - Every callback (read, write, connect, accept, listener shutdown, Run and
//   RunAfter) runs on the pool, never on an owner and never inline in the
//   call that scheduled it. IsWorkerThread() is true on pool threads only.
// - Endpoints and listeners outliving the runtime stop working: their
//   operations no longer reach the owners and their callbacks are dropped.

#include <memory>

namespace grpc_event_engine {
namespace experimental {
class EventEngine;
}  // namespace experimental
}  // namespace grpc_event_engine

extern "C" {
int tfs_engine_main(int argc, char** argv, int (*entry)(int, char**));
}

std::shared_ptr<grpc_event_engine::experimental::EventEngine> tfs_engine_create();

#endif  // TFS_ENGINE_H
