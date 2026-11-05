// Relinked into tensorflow_model_server with -Wl,--wrap=main: TF Serving's
// main becomes the entry of tfs_engine_main, which installs the socket-mux
// EventEngine before main (and so grpc_init) runs.
#include "tfs_engine.h"

extern "C" int __real_main(int argc, char** argv);

extern "C" int __wrap_main(int argc, char** argv) { return tfs_engine_main(argc, argv, __real_main); }
