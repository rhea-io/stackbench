#ifndef IX_EVENT_H
#define IX_EVENT_H

#include "internal.h"

void on_udp_send_return(struct socket* s, int ret);
void on_udp_sendv_return(struct socket* s, int ret);
void on_udp_recv_done_return(struct socket* s, int ret);
int on_tcp_connect_return(int fd, struct socket* s, long ret);
void on_tcp_accept_return(struct socket* s, long ret);
void on_tcp_send_return(struct socket* s, long ret);
void on_tcp_sendv_return(struct socket* s, long ret);
void on_tcp_recv_done_return(struct socket* s, long ret);
void on_tcp_shutdown_return(struct socket* s, long ret);
void on_tcp_close_return(int fd, struct socket* s, long ret);
void on_tcp_listen_return(int fd, struct socket* s, long ret);

void on_udp_recv(void* addr, size_t len, struct ip_tuple *id);
void on_udp_sent(unsigned long cookie);
void on_tcp_connected(hid_t handle, unsigned long cookie, long ret, struct ip_tuple *id);
void on_tcp_knock(hid_t listener_handle, hid_t handle, struct ip_tuple *id);
void on_tcp_recv(hid_t handle, unsigned long cookie, void* addr, size_t len);
void on_tcp_sent(hid_t handle, unsigned long cookie, size_t win_size);
void on_tcp_dead(hid_t handle, unsigned long cookie, int cause);
void on_timer_event(unsigned long cookie);

#endif
