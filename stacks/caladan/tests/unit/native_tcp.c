/* These are TCP unit regressions, NOT a live-network test. Real segmentation
 * and readiness run against synthetic connections; only allocation failure
 * and the IP/NIC handoff are intercepted. */
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include "../../runtime/net/tcp.h"
#include "../../runtime/defs.h"
#define CHECK(c) do { if (!(c)) { \
 fprintf(stderr, "TCP check failed: %s\n", #c); abort(); \
} } while (0)
static void snapshot_set(unsigned long data, unsigned int events)
{
	*(unsigned int *)data |= events;
}

static void snapshot_clear(unsigned long data, unsigned int events)
{
	*(unsigned int *)data &= ~events;
}

static unsigned int snapshot(tcpconn_t *c)
{
	unsigned int events = 0;
	tcp_poll_install_cb(c, snapshot_set, snapshot_clear, (unsigned long)&events);
	/* The callback data is stack-local; do not leave it installed. */
	tcp_poll_install_cb(c, NULL, NULL, 0);
	return events;
}

/* Real TCP segmentation, intercept only allocation failure and IP handoff.
 * Capture bytes, not syscall lengths, and complete the simulated NIC ref. */
static __thread bool capture_tx;
static __thread int fail_alloc_after;
static __thread size_t captured_len, captured_packets;
static __thread char captured[8192];
extern struct mbuf *__real_net_tx_alloc_mbuf(size_t header_len);
struct mbuf *__wrap_net_tx_alloc_mbuf(size_t header_len)
{
	if (capture_tx && fail_alloc_after >= 0 && fail_alloc_after-- == 0)
		return NULL; /* one-shot: a buggy next-iov send would succeed */
	return __real_net_tx_alloc_mbuf(header_len);
}
extern int __real_net_tx_ip(struct mbuf *, uint8_t, uint32_t, uint32_t,
                            const struct aux_tx_pkt_data *);
int __wrap_net_tx_ip(struct mbuf *m, uint8_t proto, uint32_t dst, uint32_t src,
                     const struct aux_tx_pkt_data *aux)
{
	if (!capture_tx)
		return __real_net_tx_ip(m, proto, dst, src, aux);
	CHECK(proto == IPPROTO_TCP);
	struct tcp_hdr *hdr = (void *)mbuf_data(m);
	size_t hlen = hdr->off * 4;
	size_t len = mbuf_length(m) - hlen;
	CHECK(ntoh32(hdr->seq) == captured_len);
	CHECK(captured_len + len <= sizeof(captured));
	memcpy(captured + captured_len, (char *)hdr + hlen, len);
	captured_len += len;
	captured_packets++;
	mbuf_free(m);
	return 0;
}

static void verify_writev(void)
{
	struct tcpconn c = {0};
	char first[3000], second[100];
	struct iovec iov[3];
	unsigned int events = 0;
	spin_lock_init(&c.lock);
	waitq_init(&c.tx_wq);
	waitq_init(&c.rx_wq);
	list_head_init(&c.rxq);
	list_head_init(&c.rxq_ooo);
	list_head_init(&c.txq);
	c.pcb.state = TCP_STATE_CLOSE_WAIT;
	c.pcb.snd_mss = 1460;
	c.pcb.snd_wnd = 512;
	tcp_poll_install_cb(&c, snapshot_set, snapshot_clear, (unsigned long)&events);
	CHECK(events & POLLOUT);
	for (size_t i = 0; i < sizeof(first); i++)
		first[i] = 'A' + i % 26;
	memset(second, '!', sizeof(second));
	capture_tx = true;
	fail_alloc_after = -1;
	captured_len = captured_packets = 0;
	iov[0] = (struct iovec){first, 1024};
	CHECK(tcp_writev2(&c, iov, 1, true) == 512);
	CHECK(captured_len == 512 && captured_packets == 1 && !c.tx_pending);
	CHECK(!(events & POLLOUT));
	CHECK(!memcmp(captured, first, 512));
	mbuf_list_free(&c.txq);

	c.pcb.snd_nxt = captured_len = captured_packets = 0;
	c.pcb.snd_wnd = 8192;
	iov[0] = (struct iovec){first, 100};
	iov[1] = (struct iovec){NULL, 0};
	CHECK(tcp_writev2(&c, iov, 2, true) == 100);
	CHECK(captured_len == 100 && captured_packets == 1 && !c.tx_pending);
	CHECK(events & POLLOUT); /* writer completion restores readiness */
	CHECK(!memcmp(captured, first, 100));
	CHECK(tcp_writev2(&c, NULL, 0, true) == 0);
	CHECK(tcp_writev2(&c, &iov[1], 1, true) == 0);
	CHECK(captured_packets == 1);
	mbuf_list_free(&c.txq);

	c.pcb.snd_nxt = captured_len = captured_packets = 0;
	fail_alloc_after = 1;
	iov[0] = (struct iovec){first, sizeof(first)};
	iov[1] = (struct iovec){second, sizeof(second)};
	CHECK(tcp_writev2(&c, iov, 2, true) == 1460);
	CHECK(captured_len == 1460 && !c.tx_pending);
	CHECK(!memcmp(captured, first, 1460));
	iov[0] = (struct iovec){first + 1460, sizeof(first) - 1460};
	CHECK(tcp_writev2(&c, iov, 2, true) == sizeof(first) - 1460 + sizeof(second));
	CHECK(captured_len == sizeof(first) + sizeof(second) && !c.tx_pending);
	CHECK(!memcmp(captured, first, sizeof(first)));
	CHECK(!memcmp(captured + sizeof(first), second, sizeof(second)));
	mbuf_list_free(&c.txq);

	fail_alloc_after = 0;
	CHECK(tcp_writev2(&c, iov, 2, true) == -ENOBUFS);
	CHECK(captured_len == sizeof(first) + sizeof(second));
	capture_tx = false;
}

/* Synthetic connection state; real native nonblocking TCP entry points. */
void mock_verify_tcp_boundary(void)
{
	verify_writev();
	struct tcpconn c = {0};
	char byte;
	spin_lock_init(&c.lock);
	waitq_init(&c.tx_wq);
	waitq_init(&c.rx_wq);
	list_head_init(&c.rxq);
	list_head_init(&c.rxq_ooo);
	list_head_init(&c.txq);
	c.pcb.state = TCP_STATE_ESTABLISHED;
	c.nonblocking = true;
	c.tx_exclusive = true;
	c.rx_exclusive = true;
	CHECK(tcp_read(&c, &byte, 1) == -EAGAIN);
	CHECK(tcp_write(&c, &byte, 1) == -EAGAIN);
	CHECK(waitq_empty(&c.tx_wq) && waitq_empty(&c.rx_wq));
	CHECK(!c.tx_closed && !c.rx_closed);
	c.tx_exclusive = false;
	c.pcb.snd_wnd = 16;
	CHECK(snapshot(&c) & POLLOUT);
	/* Peer FIN before installation, including reinstallation after a failed
	 * close: CLOSE_WAIT remains writable under real tcp_write3 semantics. */
	spin_lock_np(&c.lock);
	tcp_conn_set_state(&c, TCP_STATE_CLOSE_WAIT);
	tcp_conn_shutdown_rx(&c);
	spin_unlock_np(&c.lock);
	CHECK((snapshot(&c) & (POLLOUT | POLLRDHUP)) == (POLLOUT | POLLRDHUP));
	CHECK(tcp_write3(&c, &byte, 17, true, true) == -ENOSPC);
	CHECK(snapshot(&c) & POLLOUT);
	c.tx_exclusive = true;
	CHECK(!(snapshot(&c) & POLLOUT));
	CHECK(tcp_write(&c, &byte, 1) == -EAGAIN);
	c.tx_exclusive = false;
	c.pcb.snd_nxt = 16;
	CHECK(!(snapshot(&c) & POLLOUT));
	CHECK(tcp_write(&c, &byte, 1) == -EAGAIN);
	c.pcb.snd_nxt = 0;
	c.tx_closed = true;
	CHECK(!(snapshot(&c) & POLLOUT));
	CHECK(snapshot(&c) & POLLHUP);
	CHECK(tcp_write(&c, &byte, 1) == -EPIPE);
	c.tx_closed = false;
	c.pcb.state = TCP_STATE_SYN_SENT;
	CHECK(!(snapshot(&c) & POLLOUT));
	CHECK(tcp_write(&c, &byte, 1) == -EAGAIN);
}


static void close_task(void *arg)
{
	tcp_abort(arg);
	tcp_close(arg);
}

/* The native close caller itself parks while a writer owns tx_exclusive;
 * no external continuation or deferred-close adapter exists. */
void mock_verify_tcp_close(void)
{
	tcpconn_t *c = tcp_conn_alloc();
	struct netaddr local = { .ip = 0, .port = 31000 };
	struct netaddr remote = { .ip = 0xc0000201, .port = 32000 };
	bool parked;
	CHECK(c != NULL);
	CHECK(tcp_conn_attach(c, local, remote, NULL) == 0);
	tcp_conn_get(c); /* state-machine reference */
	tcp_conn_get(c); /* simulated internal writer reference */
	spin_lock_np(&c->lock);
	tcp_conn_set_state(c, TCP_STATE_ESTABLISHED);
	c->tx_exclusive = true;
	spin_unlock_np(&c->lock);
	CHECK(thread_spawn(close_task, c) == 0);
	do {
		thread_yield();
		spin_lock_np(&c->lock);
		parked = !waitq_empty(&c->tx_wq);
		spin_unlock_np(&c->lock);
	} while (!parked);
	spin_lock_np(&c->lock);
	c->tx_exclusive = false;
	waitq_release(&c->tx_wq, &c->lock);
	spin_unlock_np(&c->lock);
	while (atomic_read(&c->ref.cnt) != 1)
		thread_yield();
	tcp_conn_put(c); /* writer completion; reclaim through real RCU */
}
