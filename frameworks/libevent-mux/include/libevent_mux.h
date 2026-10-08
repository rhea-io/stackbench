#ifndef LIBEVENT_MUX_H
#define LIBEVENT_MUX_H

#ifdef __cplusplus
extern "C" {
#endif

struct event_base;
struct mux_worker;

int event_base_mux_listener(struct event_base *base, int fd,
    struct mux_worker *worker);

#ifdef __cplusplus
}
#endif

#endif
