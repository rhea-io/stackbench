
/*
 * Copyright (C) Igor Sysoev
 * Copyright (C) Nginx, Inc.
 */


#ifndef _NGX_SOCKET_H_INCLUDED_
#define _NGX_SOCKET_H_INCLUDED_


#include <ngx_config.h>
#include <socket_mux.h>
#include <socket_mux_worker.h>


#define NGX_WRITE_SHUTDOWN SHUT_WR
#define NGX_READ_SHUTDOWN  SHUT_RD
#define NGX_RDWR_SHUTDOWN  SHUT_RDWR

typedef int  ngx_socket_t;

#define ngx_socket          mux_socket
#define ngx_socket_n        "socket()"


int ngx_nonblocking(ngx_socket_t s);
int ngx_blocking(ngx_socket_t s);

#define ngx_nonblocking_n   "fcntl(O_NONBLOCK)"
#define ngx_blocking_n      "fcntl(!O_NONBLOCK)"

#if (NGX_HAVE_FIONREAD)

#define ngx_socket_nread(s, n)  ioctl(s, FIONREAD, n)
#define ngx_socket_nread_n      "ioctl(FIONREAD)"

#endif

int ngx_tcp_nopush(ngx_socket_t s);
int ngx_tcp_push(ngx_socket_t s);

#if (NGX_LINUX)

#define ngx_tcp_nopush_n   "setsockopt(TCP_CORK)"
#define ngx_tcp_push_n     "setsockopt(!TCP_CORK)"

#else

#define ngx_tcp_nopush_n   "setsockopt(TCP_NOPUSH)"
#define ngx_tcp_push_n     "setsockopt(!TCP_NOPUSH)"

#endif


#define ngx_shutdown_socket    mux_shutdown
#define ngx_shutdown_socket_n  "shutdown()"

#define ngx_close_socket    mux_close
#define ngx_close_socket_n  "close() socket"


#endif /* _NGX_SOCKET_H_INCLUDED_ */
