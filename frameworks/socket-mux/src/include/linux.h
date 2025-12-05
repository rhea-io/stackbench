#ifndef SOCKET_MUX_LINUX_H
#define SOCKET_MUX_LINUX_H

#if defined (USE_LINUX)
#include <sys/epoll.h>
#include <sys/ioctl.h>
#include <linux/bpf.h>
#include <linux/filter.h>
#include <net/if.h>

extern int portreuse_map;

struct linux_thread_initializer {
	int index;
};

#define BACKEND_THREAD_INITIALIZER struct linux_thread_initializer

#define EPOLL_EVENT_TYPE struct epoll_event

#endif

#endif
