#ifndef SOCKET_PROFILE_H
#define SOCKET_PROFILE_H

#if defined(LIKWID_PERFMON)

#include <likwid-marker.h>

extern int marker_initialized;
extern __thread int thread_marker_initialized;

#define LIKWID_SWITCH_TO_STACK_REGION                                          \
  if (marker_initialized) {                                                    \
    if (!thread_marker_initialized) {                                          \
      LIKWID_MARKER_THREADINIT;                                                \
      LIKWID_MARKER_REGISTER("stack");                                         \
      thread_marker_initialized = 1;                                           \
    }                                                                          \
    LIKWID_MARKER_START("stack");                                              \
  };

#define LIKWID_EXIT_FROM_STACK_REGION                                          \
  if (marker_initialized && thread_marker_initialized) {                       \
    LIKWID_MARKER_STOP("stack");                                               \
  }

static inline void mux_enable_profiling() {
  fprintf(stderr, "enable likwid profiling\n");
  fflush(stderr);

  likwid_markerInit();

  fprintf(stderr, "likwid initialization done...\n");
  fflush(stderr);

  marker_initialized = 1;
}

static inline void mux_disable_profiling() { LIKWID_MARKER_CLOSE; }

#else

#define LIKWID_SWITCH_TO_STACK_REGION
#define LIKWID_EXIT_FROM_STACK_REGION
static inline void mux_enable_profiling() {}
static inline void mux_disable_profiling() {}

#endif

#endif
