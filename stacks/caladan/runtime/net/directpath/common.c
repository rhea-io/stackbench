/* Modified for StackBench; see upstream.json. */
#include <base/kref.h>
#include <base/mempool.h>
#include <runtime/sync.h>
#include <base/log.h>

#ifdef DIRECTPATH

#include "defs.h"
#include "../tcp.h"

/* configuration options */
struct pci_addr nic_pci_addr;

struct mempool directpath_buf_mp;
struct tcache *directpath_buf_tcache;
DEFINE_PERTHREAD(struct tcache_perthread, directpath_buf_pt);

int directpath_parse_arg(const char *name, const char *val)
{
	if (strncmp(val, "fs", strlen("fs")) == 0)
		netcfg.directpath_mode = DIRECTPATH_MODE_FLOW_STEERING;
	else if (strncmp(val, "qs", strlen("qs")) == 0)
		netcfg.directpath_mode = DIRECTPATH_MODE_QUEUE_STEERING;
	else if (strncmp(val, "ext", strlen("ext")) == 0)
		netcfg.directpath_mode = DIRECTPATH_MODE_EXTERNAL;
	else
		netcfg.directpath_mode = DIRECTPATH_MODE_ALLOW_ANY;

	return 0;
}

static int parse_directpath_pci(const char *name, const char *val)
{
	log_warn("WARNING: directpath_pci is ignored, using pci address from the IOKernel");
	return 0;
}

static struct cfg_handler directpath_pci_handler = {
	.name = "directpath_pci",
	.fn = parse_directpath_pci,
	.required = false,
};

REGISTER_CFG(directpath_pci_handler);

/*
 * RX is zero-copy: the buffer a frame lands in becomes its mbuf
 * (mbuf_fill_cqe) and goes back to the pool only when TCP frees it, after the
 * application read its bytes or the segment left the out-of-order queue. A
 * refill from an empty pool is a BUG_ON (mlx5_gather_rx), so the pool holds
 * DIRECTPATH_CONNS full receive windows of MSS-sized segments, the posted
 * descriptors of each RX queue and the two tcache magazines of each kthread.
 */
static size_t directpath_rx_buf_nr(unsigned int nrqs)
{
	return DIRECTPATH_CONNS *
	       div_up((size_t)TCP_DEFAULT_WIN, tcp_calculate_mss(net_get_mtu())) +
	       nrqs * (RQ_NUM_DESC + 2 * TCACHE_DEFAULT_MAG_SIZE);
}

size_t directpath_rx_buf_pool_sz(unsigned int nrqs)
{
	size_t buflen = MBUF_DEFAULT_LEN;

	if (!cfg_directpath_strided) {
		/* mempool_create places no buffer across a page */
		return div_up(directpath_rx_buf_nr(nrqs),
			      PGSIZE_2MB / directpath_get_buf_size()) * PGSIZE_2MB;
	}

	buflen *= MAX(8, guaranteedks) * (16 * RQ_NUM_DESC) * 2UL;
	return align_up(buflen, PGSIZE_2MB);
}

/*
 * A TCP data segment's buffer stays on its connection's txq until it is
 * cumulatively acked and the NIC has sent it (tcp_conn_ack,
 * tcp_tx_release_mbuf), and a send from an empty pool fails with -ENOBUFS
 * ("net: out of tx buffers"), so the egress pool holds DIRECTPATH_CONNS full
 * send windows of MSS-sized segments, the sends of each full TX queue and the
 * two tcache magazines of each kthread.
 */
static size_t directpath_tx_buf_nr(unsigned int ntqs)
{
	return DIRECTPATH_CONNS *
	       div_up((size_t)TCP_DEFAULT_WIN, tcp_calculate_mss(net_get_mtu())) +
	       ntqs * (SQ_NUM_DESC + 2 * TCACHE_DEFAULT_MAG_SIZE);
}

size_t directpath_tx_buf_pool_sz(unsigned int ntqs)
{
	/* mempool_create places no buffer across a page */
	return div_up(directpath_tx_buf_nr(ntqs),
		      PGSIZE_2MB / calculate_egress_buf_size()) * PGSIZE_2MB;
}

int directpath_tx_pool_check(const struct mempool *mp)
{
	log_info("directpath: tx pool %zu bufs of %zu B (%zu MiB), "
		 "%zu needed for %d connections",
		 mp->capacity, mp->item_len, mp->len >> 20,
		 directpath_tx_buf_nr(maxks), DIRECTPATH_CONNS);
	if (mp->capacity < directpath_tx_buf_nr(maxks)) {
		log_err("directpath: tx pool is short of %zu bufs",
			directpath_tx_buf_nr(maxks) - mp->capacity);
		return -ENOMEM;
	}

	return 0;
}

void directpath_rx_completion(struct mbuf *m)
{
	preempt_disable();
	tcache_free(perthread_ptr(directpath_buf_pt), (void *)m);
	preempt_enable();
}

static int rx_memory_init(void)
{
	int ret;

	/* for external mode, memory is provided after init */
	if (netcfg.directpath_mode == DIRECTPATH_MODE_EXTERNAL)
		return 0;

	ret = mempool_create(&directpath_buf_mp, iok.rx_buf, iok.rx_len, PGSIZE_2MB,
			     directpath_get_buf_size());
	if (ret)
		return ret;

	if (!cfg_directpath_strided) {
		log_info("directpath: rx pool %zu bufs of %zu B (%zu MiB), "
			 "%zu needed for %d connections",
			 directpath_buf_mp.capacity, directpath_get_buf_size(),
			 iok.rx_len >> 20, directpath_rx_buf_nr(maxks),
			 DIRECTPATH_CONNS);
		if (directpath_buf_mp.capacity < directpath_rx_buf_nr(maxks)) {
			log_err("directpath: rx pool is short of %zu bufs",
				directpath_rx_buf_nr(maxks) -
				directpath_buf_mp.capacity);
			return -ENOMEM;
		}
	}

	directpath_buf_tcache = mempool_create_tcache(&directpath_buf_mp,
		"runtime_rx_bufs", TCACHE_DEFAULT_MAG_SIZE);
	if (!directpath_buf_tcache)
		return -ENOMEM;

	return 0;
}

int directpath_init(void)
{
	int ret;

	if (!cfg_directpath_enabled())
		return 0;

	ret = rx_memory_init();
	if (ret)
		return ret;

	memcpy(&nic_pci_addr, &iok.iok_info->directpath_pci, sizeof(nic_pci_addr));

	log_info("directpath: using pci address from iokernel: %04hx:%02hhx:%02hhx.%hhd",
	         nic_pci_addr.domain, nic_pci_addr.bus,
	         nic_pci_addr.slot, nic_pci_addr.func);

	ret = mlx5_init();
	if (!ret)
		return 0;

	if (getuid() != 0)
		log_err("Could not initialize directpath. Please try again as root.");
	else
		log_err("Could not initialize directpath, ret = %d", ret);

	return ret;
}

int directpath_init_thread(void)
{
	if (!cfg_directpath_enabled())
		return 0;

	if (netcfg.directpath_mode != DIRECTPATH_MODE_EXTERNAL) {
		tcache_init_perthread(directpath_buf_tcache,
		                      perthread_ptr(directpath_buf_pt));
	}

	return mlx5_init_thread();
}

static DEFINE_SPINLOCK(flow_worker_lock);
static thread_t *flow_worker_th;
static LIST_HEAD(flow_to_register);
static LIST_HEAD(flow_to_deregister);

static void flow_registration_worker(void *arg)
{
	int ret;
	struct flow_registration *f;

	while (true) {
		spin_lock_np(&flow_worker_lock);
		f = list_pop(&flow_to_register, struct flow_registration, flow_reg_link);
		if (f) {
			spin_unlock_np(&flow_worker_lock);
			ret = net_ops.register_flow(f->kthread_affinity, f->e, &f->hw_flow_handle);
			WARN_ON(ret);
			continue;
		}

		f = list_pop(&flow_to_deregister, struct flow_registration, flow_dereg_link);
		if (f) {
			spin_unlock_np(&flow_worker_lock);
			ret = net_ops.deregister_flow(f->e, f->hw_flow_handle);
			WARN_ON(ret);
			kref_put(f->ref, f->release);
			continue;
		}

		flow_worker_th = thread_self();
		thread_park_and_unlock_np(&flow_worker_lock);
	}
}

void register_flow(struct flow_registration *f)
{
	thread_t *wth = NULL;

	if (netcfg.directpath_mode != DIRECTPATH_MODE_FLOW_STEERING)
		return;

	/* take a reference for the hardware flow table */
	kref_get(f->ref);

	spin_lock_np(&flow_worker_lock);
	list_add(&flow_to_register, &f->flow_reg_link);
	swapvars(wth, flow_worker_th);
	spin_unlock_np(&flow_worker_lock);

	if (wth)
		thread_ready(wth);
}

void deregister_flow(struct flow_registration *f)
{
	thread_t *wth = NULL;

	if (netcfg.directpath_mode != DIRECTPATH_MODE_FLOW_STEERING)
		return;

	spin_lock_np(&flow_worker_lock);
	list_add(&flow_to_deregister, &f->flow_dereg_link);
	swapvars(wth, flow_worker_th);
	spin_unlock_np(&flow_worker_lock);

	if (wth)
		thread_ready(wth);
}

int directpath_init_late(void)
{
	if (netcfg.directpath_mode != DIRECTPATH_MODE_FLOW_STEERING)
		return 0;

	flow_worker_th = thread_create(flow_registration_worker, NULL);
	if (!flow_worker_th)
		return -ENOMEM;

	return 0;
}

#else

int directpath_init(void)
{
	return 0;
}

int directpath_init_thread(void)
{
	return 0;
}

int directpath_init_late(void)
{
	return 0;
}


#endif
