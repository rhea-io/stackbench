#include <assert.h>
#include <stddef.h>
#include <stdlib.h>
#include <errno.h>

#include <sys/epoll.h>
#include <sys/queue.h>

#include "internal.h"
#include "log.h"

static inline void es_remove_sock(struct epoll_socket *es);
static inline void es_remove_epoll(struct epoll_socket* es);
static inline void es_add_sock(struct epoll_socket* es);
static inline void es_add_inactive(struct epoll_socket *es);
static inline void es_remove_inactive(struct epoll_socket *es);
static inline void es_activate(struct epoll_socket* es);
static inline void es_deactivate(struct epoll_socket* es);
static inline void es_pushback_active(struct epoll_socket *es);

int ix_sock_epoll_ctl(struct socket* s, struct epoll* e, int op, struct epoll_event* event) {
    struct epoll_socket* es;
    uint32_t em;

    TAILQ_FOREACH(es, &s->epolls, entry_socket) {
        if (es->epoll == e) {
            break;
        }
    }

    if (op == EPOLL_CTL_ADD && es != NULL) {
        log_warn("epoll: try to add one socket (%p) twice to an epoll (%p) \n", s, e);
        raise(SIGABRT);
        errno = EEXIST;
        return -1;
    } else if ((op == EPOLL_CTL_DEL || op == EPOLL_CTL_MOD) && es == NULL) {
        log_warn("epoll: try to remove a non-existent socket (%p) from an epoll (%p) \n", s, e);
        errno = ENOENT;
        return -1;
    }

    // only support EPOLLIN / EPOLLOUT/ EPOLLERR / EPOLLHUP / EPOLLRDHUP
    if (op == EPOLL_CTL_ADD || op == EPOLL_CTL_MOD) {
        em = EPOLLIN | EPOLLOUT | EPOLLERR | EPOLLHUP | EPOLLRDHUP;
        event->events &= ~(EPOLLET);
        if ((event->events & (~em)) != 0) {
            errno = EINVAL;
            return -1;
        }
    }

    if (op == EPOLL_CTL_ADD) {
        if (ix_es_alloc(&es)) {
            return -1;
        }

        es->sock = s;
        es->epoll = e;
        es->data = event->data;
        es->mask = event->events | EPOLLERR;
        es->active = false;

        es_add_sock(es);
        es_add_inactive(es);

        if ((s->ep_events & es->mask) != 0) {
            es_activate(es);
        }
    } else if (op == EPOLL_CTL_MOD) {
        es->data = event->data;
        es->mask = event->events | EPOLLERR;
        if ((s->ep_events & es->mask)) {
            es_activate(es);
        }
    } else if (op == EPOLL_CTL_DEL) {
        es_remove_sock(es);
        es_remove_epoll(es);
        free_epoll_socket(es);
    } else {
        errno = EINVAL;
        return -1;
    }

    return 0;
}

int ix_sock_poll(struct epoll* epoll, struct epoll_event *events, int max_events) {
    struct socket* s;
    struct epoll_socket* es = NULL;
    unsigned i, num_active;
    unsigned n = 0;

    // Note: this loop modifies epoll->num_active in the fly.
    num_active = epoll->num_active;

    for (i = 0; i < num_active && n < max_events; i++) {
        assert(TAILQ_FIRST(&epoll->active) != es);
        es = TAILQ_FIRST(&epoll->active);
        s = es->sock;
        socket_lock(s);
        if ((events[n].events = s->ep_events & es->mask)) {
            events[n].data = es->data;
            n++;
            es_pushback_active(es);
        } else {
            es_deactivate(es);
        }
        socket_unlock(s);
    }

    return n;
}

int ix_sock_epoll_wait(struct epoll* epoll, struct epoll_event *events, int max_events, int timeout) {
    unsigned n = 0;
    uint64_t mtimeout;

    if (max_events < 0) {
        errno = EINVAL;
        return -1;
    }

    ix_loop();

    n = ix_sock_poll(epoll, events, max_events);
    if (n > 0) {
        return n;
    }

    if (timeout > 0) {
        mtimeout = get_msecs() + timeout;
    }

    do {
        // Do some real staff before checking anything new.
        ix_loop();
        n = ix_sock_poll(epoll, events, max_events);
    } while (n == 0 && timeout != 0 && (timeout == -1 || get_msecs() < mtimeout));

    return n;
}


void ix_epoll_sock_close(struct socket* s) {
    struct epoll_socket* es;

    while ((es = TAILQ_FIRST(&s->epolls)) != NULL) {
        TAILQ_REMOVE(&s->epolls, es, entry_socket);
        es_remove_epoll(es);
        free_epoll_socket(es);
    }
}

static inline void es_remove_active(struct epoll_socket *es) {
    struct epoll* e = es->epoll;
    assert(e);
    assert(es->active == true);
    TAILQ_REMOVE(&e->active, es, entry_epoll);
    e->num_active--;
}

static inline void es_add_active(struct epoll_socket* es) {
    struct epoll* e = es->epoll;
    assert(e);
    assert(es->active == true);
    TAILQ_INSERT_TAIL(&e->active, es, entry_epoll);
    e->num_active++;
}

static inline void es_remove_inactive(struct epoll_socket *es) {
    struct epoll *e = es->epoll;
    assert(e);
    assert(es->active == false);
    TAILQ_REMOVE(&e->inactive, es, entry_epoll);
}

static inline void es_add_inactive(struct epoll_socket *es) {
    struct epoll *e = es->epoll;
    assert(e);
    assert(es->active == false);
    TAILQ_INSERT_HEAD(&e->inactive, es, entry_epoll);
}

static inline void es_pushback_active(struct epoll_socket *es) {
    assert(es->active);
    es_remove_active(es);
    es_add_active(es);
}

static inline void es_remove_sock(struct epoll_socket* es)
{
    struct socket *s  = es->sock;
    assert(es->sock);
    TAILQ_REMOVE(&s->epolls, es, entry_socket);
}

static inline void es_add_sock(struct epoll_socket* es) {
    struct socket* s = es->sock;
    assert(es->sock);

    TAILQ_INSERT_HEAD(&s->epolls, es, entry_socket);
}

int ix_epoll_close(struct epoll *e) {
    struct epoll_socket *es;

    while((es = TAILQ_FIRST(&e->active)) != NULL) {
        es_remove_sock(es);
        es_remove_active(es);
        free_epoll_socket(es);
    }

    while((es = TAILQ_FIRST(&e->inactive)) != NULL) {
        es_remove_sock(es);
        es_remove_inactive(es);
        free_epoll_socket(es);
    }

    free_epoll(e);

    return 0;
}

static inline void es_activate(struct epoll_socket* es) {
    if (es->active) {
        return;
    }

    es_remove_inactive(es);
    es->active = true;
    es_add_active(es);
}

static inline void es_deactivate(struct epoll_socket* es) {
    if (!es->active) {
        return;
    }
    es_remove_active(es);
    es->active = false;
    es_add_inactive(es);
}

static inline void es_remove_epoll(struct epoll_socket* es) {
    if (es->active) {
        es_remove_active(es);
    } else {
        es_remove_inactive(es);
    }
}

void ix_epoll_clear(struct socket *s, uint32_t events) {
    // ix_sock_poll() will later deactivate this socket if one
    // epoll is no longer interested in this socket.
    s->ep_events &= ~events;
}

void ix_epoll_set(struct socket *s, uint32_t events) {
    uint32_t new_events;
    struct epoll_socket* es;
    new_events = (~s->ep_events) & events;
    if (new_events == 0) {
        return;
    }

    s->ep_events |= events;

    TAILQ_FOREACH(es, &s->epolls, entry_socket) {
        // this epoll is interested in our new events.
        if (new_events & es->mask) {
            es_activate(es);
        }
    }
}
