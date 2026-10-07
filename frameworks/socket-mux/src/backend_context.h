#ifndef SOCKET_MUX_BACKEND_CONTEXT_H
#define SOCKET_MUX_BACKEND_CONTEXT_H
#if defined(USE_IX) || defined(USE_MTCP)
int mux_context_init(int index);
int mux_context_index(void);
void mux_context_fini(void);
#endif
#endif
