#ifndef SOCKET_MUX_TAS_H
#define SOCKET_MUX_TAS_H

#ifdef __cplusplus
extern "C" {
#endif

struct tas_thread_initializer {
    void* context_opaque;
};

#define BACKEND_THREAD_INITIALIZER struct tas_thread_initializer
#define EPOLL_EVENT_TYPE struct epoll_event

int mux_import_context(void* opaque);
void* mux_export_context(void);

extern void* mux_context;

#ifdef __cplusplus
}
#endif

#endif
