#include "syscall.h"

extern __thread struct bsys_arr *karr;

void ix_flush();

static inline int ix_bsys_idx(void)
{
	return karr->len;
}

static inline void ix_udp_send(void *addr, size_t len, struct ip_tuple *id,
			       unsigned long cookie)
{
	if (karr->len >= karr->max_len)
		ix_flush();

	ksys_udp_send(__bsys_arr_next(karr), addr, len, id, cookie);
}

static inline void ix_udp_sendv(struct sg_entry *ents, unsigned int nrents,
				struct ip_tuple *id, unsigned long cookie)
{
	if (karr->len >= karr->max_len)
		ix_flush();

	ksys_udp_sendv(__bsys_arr_next(karr), ents, nrents, id, cookie);
}

static inline void ix_udp_recv_done(void *addr)
{
	if (karr->len >= karr->max_len)
		ix_flush();

	ksys_udp_recv_done(__bsys_arr_next(karr), addr);
}

static inline void ix_tcp_connect(struct ip_tuple *id, unsigned long cookie)
{
	if (karr->len >= karr->max_len)
		ix_flush();

	ksys_tcp_connect(__bsys_arr_next(karr), id, cookie);
}

static inline void ix_tcp_accept(hid_t handle, unsigned long cookie)
{
	if (karr->len >= karr->max_len)
		ix_flush();

	ksys_tcp_accept(__bsys_arr_next(karr), handle, cookie);
}

static inline void ix_tcp_reject(hid_t handle)
{
	if (karr->len >= karr->max_len)
		ix_flush();

	ksys_tcp_reject(__bsys_arr_next(karr), handle);
}

static inline void ix_tcp_send(hid_t handle, void *addr, size_t len)
{
	if (karr->len >= karr->max_len)
		ix_flush();

	ksys_tcp_send(__bsys_arr_next(karr), handle, addr, len);
}

static inline void ix_tcp_sendv(hid_t handle, struct sg_entry *ents,
				unsigned int nrents)
{
	if (karr->len >= karr->max_len)
		ix_flush();

	ksys_tcp_sendv(__bsys_arr_next(karr), handle, ents, nrents);
}

static inline void ix_tcp_recv_done(hid_t handle, size_t len)
{
	if (karr->len >= karr->max_len)
		ix_flush();

	ksys_tcp_recv_done(__bsys_arr_next(karr), handle, len);
}

static inline void ix_tcp_close(hid_t handle, int force)
{
	if (karr->len >= karr->max_len)
		ix_flush();

	ksys_tcp_close(__bsys_arr_next(karr), handle, force);
}

static inline void ix_tcp_shutdown(hid_t handle)
{
	if (karr->len >= karr->max_len)
		ix_flush();

	ksys_tcp_shutdown(__bsys_arr_next(karr), handle);
}

static inline void ix_tcp_listen(struct ip_tuple *id, unsigned long cookie, int local) {
	if (karr->len >= karr->max_len)
		ix_flush();

	ksys_tcp_listen(__bsys_arr_next(karr), id, cookie, local);
}
