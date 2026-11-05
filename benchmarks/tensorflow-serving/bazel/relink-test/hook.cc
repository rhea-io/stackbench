// A --wrap=main hook relinked into tensorflow_model_server by tests.relink-kit:
// it runs before TF Serving's main and can reach gRPC's EventEngine API, which
// is how the variant installs its engine.
#include <cstdio>
#include <memory>

#include <grpc/event_engine/event_engine.h>

#include "absl/functional/any_invocable.h"

using grpc_event_engine::experimental::EventEngine;

extern "C" int __real_main(int argc, char** argv);

extern "C" int __wrap_main(int argc, char** argv) {
  void (*volatile set_factory)(absl::AnyInvocable<std::shared_ptr<EventEngine>()>) =
      &grpc_event_engine::experimental::SetEventEngineFactory;
  std::fprintf(stderr, "tfs-relink-hook: SetEventEngineFactory at %p\n",
               reinterpret_cast<void*>(set_factory));
  return __real_main(argc, argv);
}
