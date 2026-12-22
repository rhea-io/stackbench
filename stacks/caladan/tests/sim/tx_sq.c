/*
 * tx_sq.c - SIMULATED check of the DirectPath TX send queue and RSS setup
 *
 * Runs this tree's runtime/net/directpath/mlx5/mlx5_init_verbs.c (included,
 * for its static mlx5_create_txq_verbs) and mlx5_rxtx.c against test doubles
 * for verbs and for the NIC: no device, IOKernel or hugepages are used.
 *
 * The verbs doubles size the queues as rdma-core 57's mlx5 provider does
 * (mlx5_calc_send_wqe, mlx5_calc_sq_size, mlx5_create_cq): a raw packet QP
 * with one gather entry and 18 B of max_inline_data has 128 B WQEs, so its SQ
 * has roundup_pow_of_two(max_send_wr * 128) / 64 slots of 64 B, and a CQ
 * asked for n CQEs has roundup_pow_of_two(n + 1). The runtime's sends take one
 * slot each. The NIC double completes the sends the runtime posted by writing
 * one CQE each (sq_sig_all), with the WQE index the runtime put in the send's
 * control segment.
 *
 * The NIC's rings are 1024 frames, so a TX queue must take 1024 sends before
 * it is full, and a transmit must reap the full queue's completions in at most
 * 1024 / 32 transmits.
 *
 * mlx5_verbs_setup_rss runs for one kthread on a device double with a 128-entry
 * indirection table: every entry is that kthread's queue, and one TCP and one
 * UDP rule match the runtime's address. Each verbs call that fails must fail
 * init and be named in the log, also when it leaves errno unset.
 */

#include <asm/prctl.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <base/mempool.h>

#include "directpath/mlx5/mlx5_init_verbs.c"

#define NIC_RING_FRAMES		1024
#define REAP_PER_TRANSMIT	32
#define SIM_MBUFS		(4 * NIC_RING_FRAMES)

/* the runtime state the two files read: one kthread, GS base 0 */
static thread_t sim_thread;
DEFINE_PERTHREAD(thread_t *, __self) = &sim_thread;
DEFINE_PERTHREAD_ALIAS(thread_t * const, __self, __const_self);
DEFINE_PERTHREAD(unsigned int, preempt_cnt) = PREEMPT_NOT_PENDING;
DEFINE_PERTHREAD(unsigned int, thread_id);
DEFINE_PERTHREAD(struct tcache_perthread, directpath_buf_pt);
DEFINE_PERTHREAD(struct tcache_perthread, mbuf_pt);
DEFINE_PERTHREAD(void *, perthread_ptr);
struct kthread ks[NCPU];
struct net_cfg netcfg;
struct net_driver_ops net_ops;
struct iokernel_control iok;
struct mempool directpath_buf_mp;
unsigned int eth_mtu = ETH_DEFAULT_MTU;
unsigned int maxks;
bool cfg_directpath_strided;
int cycles_per_us = 1;
uint64_t start_tsc;

static void __noreturn sim_unexpected(const char *what)
{
	fprintf(stderr, "SIMULATED runtime: unexpected %s\n", what);
	abort();
}

static char sim_log[4096];

void logk(int level, const char *fmt, ...)
{
	va_list ap;

	va_start(ap, fmt);
	vsnprintf(sim_log, sizeof(sim_log), fmt, ap);
	va_end(ap);
	printf("%s\n", sim_log);
}

void logk_bug(bool fatal, const char *expr, const char *file, int line,
	      const char *func)
{
	fprintf(stderr, "SIMULATED runtime: %s: %s at %s:%d (%s)\n",
		fatal ? "BUG" : "WARN", expr, file, line, func);
	abort();
}

void logk_backtrace(void) { }
void preempt(void) { sim_unexpected("preempt"); }
void init_shutdown(int status) { sim_unexpected("init_shutdown"); }
void *__tcache_alloc(struct tcache_perthread *ltc) { sim_unexpected("__tcache_alloc"); }
void __tcache_free(struct tcache_perthread *ltc, void *item) { sim_unexpected("__tcache_free"); }
void __mempool_alloc_debug_check(struct mempool *m, void *item) { sim_unexpected("mempool_alloc"); }
void directpath_rx_completion(struct mbuf *m) { sim_unexpected("directpath_rx_completion"); }
int mlx5_init_rxq_wq_stride(struct mlx5_wq *wq, void *seg_buf, uint32_t *dbr,
			    uint64_t size, uint32_t stride, uint32_t lkey)
{ sim_unexpected("mlx5_init_rxq_wq_stride"); }

/*
 * verbs: the calls of mlx5_create_txq_verbs, sized as rdma-core 57 does, and
 * of mlx5_verbs_setup_rss; the rest of mlx5_init_verbs.c never runs
 */

static struct {
	uint32_t	max_send_wqebb;	/* the device's limit */
	unsigned int	sq_div;		/* a provider with a smaller SQ */
	int		qps, cqs;	/* QPs and CQs created */
	uint32_t	req_send_wr, req_cqe;
	struct ibv_qp	qp;
	struct ibv_cq_ex cq;
	void		*sq_buf;
	uint32_t	wqe_cnt;
	__be32		sq_dbr[2];
	struct mlx5_cqe64 *cqes;
	uint32_t	cqe_cnt;
	__be32		cq_dbr[2];
	char		bf[2 * MLX5_BF_SIZE];
} sim_dev;
static struct ibv_mr sim_mr;
static bool sim_fail_cq;	/* mlx5dv_create_cq fails with this errno */
static int sim_create_errno;

static uint32_t sim_pow2(uint32_t n)
{
	uint32_t p = 1;

	while (p < n)
		p <<= 1;
	return p;
}

struct ibv_cq_ex *mlx5dv_create_cq(struct ibv_context *ctx,
				   struct ibv_cq_init_attr_ex *attr,
				   struct mlx5dv_cq_init_attr *mlx5_attr)
{
	uint32_t i, ncqe = sim_pow2(attr->cqe + 1);

	if (sim_fail_cq) {
		errno = sim_create_errno;
		return NULL;
	}
	sim_dev.req_cqe = attr->cqe;
	if (ncqe > (1 << 24)) {
		errno = EINVAL;
		return NULL;
	}
	sim_dev.cqe_cnt = ncqe;
	sim_dev.cqes = aligned_alloc(PGSIZE_4KB, ncqe * sizeof(struct mlx5_cqe64));
	for (i = 0; i < ncqe; i++) {
		memset(&sim_dev.cqes[i], 0, sizeof(struct mlx5_cqe64));
		sim_dev.cqes[i].op_own = MLX5_CQE_INVALID << 4;
	}
	sim_dev.cqs++;
	return &sim_dev.cq;
}

struct ibv_qp *mlx5dv_create_qp(struct ibv_context *ctx,
				struct ibv_qp_init_attr_ex *attr,
				struct mlx5dv_qp_init_attr *mlx5_attr)
{
	size_t over = sizeof(struct mlx5_wqe_ctrl_seg) +
		      sizeof(struct mlx5_wqe_eth_seg);
	size_t inl = over + align_up(sizeof(struct mlx5_wqe_inl_data_seg) +
				     attr->cap.max_inline_data, 16);
	size_t sge = over + attr->cap.max_send_sge *
			    sizeof(struct mlx5_wqe_data_seg);
	size_t wqe = align_up(MAX(inl, sge), MLX5_SEND_WQE_BB);

	sim_dev.req_send_wr = attr->cap.max_send_wr;
	if (attr->qp_type != IBV_QPT_RAW_PACKET || attr->sq_sig_all != 1)
		sim_unexpected("txq QP type");
	sim_dev.wqe_cnt = sim_pow2(attr->cap.max_send_wr * wqe) /
			  MLX5_SEND_WQE_BB / sim_dev.sq_div;
	if (sim_dev.wqe_cnt > sim_dev.max_send_wqebb) {
		errno = EINVAL;
		return NULL;
	}
	sim_dev.sq_buf = aligned_alloc(PGSIZE_4KB,
				       sim_dev.wqe_cnt * MLX5_SEND_WQE_BB);
	memset(sim_dev.sq_buf, 0, sim_dev.wqe_cnt * MLX5_SEND_WQE_BB);
	sim_dev.qp.qp_num = 0x1234;
	sim_dev.qps++;
	return &sim_dev.qp;
}

int ibv_modify_qp(struct ibv_qp *qp, struct ibv_qp_attr *attr, int attr_mask)
{
	return 0;
}

int mlx5dv_init_obj(struct mlx5dv_obj *obj, uint64_t obj_type)
{
	if (obj_type != (MLX5DV_OBJ_CQ | MLX5DV_OBJ_QP))
		sim_unexpected("mlx5dv_init_obj type");

	memset(obj->cq.out, 0, sizeof(*obj->cq.out));
	obj->cq.out->buf = sim_dev.cqes;
	obj->cq.out->dbrec = sim_dev.cq_dbr;
	obj->cq.out->cqe_cnt = sim_dev.cqe_cnt;
	obj->cq.out->cqe_size = sizeof(struct mlx5_cqe64);

	memset(obj->qp.out, 0, sizeof(*obj->qp.out));
	obj->qp.out->dbrec = sim_dev.sq_dbr;
	obj->qp.out->sq.buf = sim_dev.sq_buf;
	obj->qp.out->sq.wqe_cnt = sim_dev.wqe_cnt;
	obj->qp.out->sq.stride = MLX5_SEND_WQE_BB;
	obj->qp.out->bf.reg = sim_dev.bf;
	obj->qp.out->bf.size = MLX5_BF_SIZE;
	return 0;
}

/* the rest of mlx5_init_verbs.c's verbs calls */
struct ibv_device **ibv_get_device_list(int *num_devices) { sim_unexpected("ibv_get_device_list"); }
void ibv_free_device_list(struct ibv_device **list) { sim_unexpected("ibv_free_device_list"); }
const char *ibv_get_device_name(struct ibv_device *device) { sim_unexpected("ibv_get_device_name"); }
struct ibv_context *mlx5dv_open_device(struct ibv_device *device,
				       struct mlx5dv_context_attr *attr)
{ sim_unexpected("mlx5dv_open_device"); }
int mlx5dv_query_device(struct ibv_context *ctx, struct mlx5dv_context *attrs_out)
{ sim_unexpected("mlx5dv_query_device"); }
int mlx5dv_set_context_attr(struct ibv_context *ctx, enum mlx5dv_set_ctx_attr_type type, void *attr)
{ sim_unexpected("mlx5dv_set_context_attr"); }
struct ibv_pd *ibv_alloc_pd(struct ibv_context *context) { sim_unexpected("ibv_alloc_pd"); }
struct ibv_mr *ibv_reg_mr_iova2(struct ibv_pd *pd, void *addr, size_t length,
				uint64_t iova, unsigned int access)
{ sim_unexpected("ibv_reg_mr_iova2"); }
struct ibv_wq *mlx5dv_create_wq(struct ibv_context *context,
				struct ibv_wq_init_attr *wq_init_attr,
				struct mlx5dv_wq_init_attr *mlx5_wq_attr)
{ sim_unexpected("mlx5dv_create_wq"); }
struct ibv_qp *ibv_create_qp(struct ibv_pd *pd, struct ibv_qp_init_attr *qp_init_attr)
{ sim_unexpected("ibv_create_qp"); }

/*
 * the NIC: completes posted WQEs in order, one CQE each
 */

static uint32_t sim_nic_done;	/* WQEs completed */

static void sim_nic_complete(struct mlx5_txq *v, unsigned int n)
{
	struct mlx5_wqe_ctrl_seg *ctrl;
	struct mlx5_cqe64 *cqe;
	uint32_t i, idx;

	for (i = 0; i < n; i++, sim_nic_done++) {
		if (sim_nic_done == v->wq.head)
			sim_unexpected("completion of an unposted WQE");
		ctrl = sim_dev.sq_buf + (sim_nic_done & (sim_dev.wqe_cnt - 1)) *
					MLX5_SEND_WQE_BB;
		idx = (be32toh(ctrl->opmod_idx_opcode) >> 8) & 0xffff;
		if (idx != (sim_nic_done & 0xffff))
			sim_unexpected("WQE index");
		cqe = &sim_dev.cqes[sim_nic_done & (sim_dev.cqe_cnt - 1)];
		cqe->wqe_counter = htobe16(idx);
		cqe->op_own = MLX5_CQE_REQ << 4 |
			      !!(sim_nic_done & sim_dev.cqe_cnt);
	}
}

/*
 * mbufs: one array, each freed at most once
 */

static struct {
	struct mbuf	m;
	unsigned char	data[64];
	int		freed;
} sim_mbufs[SIM_MBUFS];
static unsigned int sim_next_mbuf, sim_freed;

static void sim_release(struct mbuf *m)
{
	unsigned int i = m->release_data;

	if (sim_mbufs[i].freed++)
		sim_unexpected("double free of a sent mbuf");
	sim_freed++;
}

static struct mbuf *sim_mbuf(void)
{
	unsigned int i = sim_next_mbuf++ % SIM_MBUFS;
	struct mbuf *m = &sim_mbufs[i].m;

	if (sim_next_mbuf > SIM_MBUFS && !sim_mbufs[i].freed)
		sim_unexpected("reuse of an mbuf in flight");
	sim_mbufs[i].freed = 0;
	mbuf_init(m, sim_mbufs[i].data, sizeof(sim_mbufs[i].data), 0);
	mbuf_put(m, sizeof(sim_mbufs[i].data));
	m->release_data = i;
	m->release = sim_release;
	return m;
}

static int failures;

#define CHECK(cond, ...) do {						\
	if (!(cond)) {							\
		printf("FAIL: " __VA_ARGS__);				\
		printf("\n");						\
		failures++;						\
	}								\
} while (0)

/* a ConnectX-like device, then a fresh txq 0 */
static int sim_txq(uint32_t max_qp_wr, unsigned int sq_div)
{
	free(sim_dev.sq_buf);
	free(sim_dev.cqes);
	memset(&sim_dev, 0, sizeof(sim_dev));
	mr = &sim_mr;
	sim_dev.max_send_wqebb = max_qp_wr;
	sim_dev.sq_div = sq_div;
	device_attr.orig_attr.max_qp_wr = max_qp_wr;
	device_attr.orig_attr.max_cqe = (1 << 22) - 1;
	memset(&txqs[0], 0, sizeof(txqs[0]));
	sim_nic_done = 0;
	sim_next_mbuf = sim_freed = 0;
	memset(sim_mbufs, 0, sizeof(sim_mbufs));
	return mlx5_create_txq_verbs(0, &txqs[0]);
}

/* the QP and CQ mlx5_create_txq_verbs asks for and gets */
static void check_sizes(void)
{
	struct mlx5_txq *v = &txqs[0];
	int ret;

	ret = sim_txq(32768, 1);
	printf("txq: asked for %u WQEs and %u CQEs, got %u WQE slots and %u CQEs\n",
	       sim_dev.req_send_wr, sim_dev.req_cqe, v->wq.cnt, v->cq.cnt);
	CHECK(ret == 0, "mlx5_create_txq_verbs returned %d", ret);
	CHECK(sim_dev.req_send_wr == NIC_RING_FRAMES,
	      "the QP asks for %u WQEs, the NIC rings are %d frames",
	      sim_dev.req_send_wr, NIC_RING_FRAMES);
	CHECK(v->wq.cnt >= NIC_RING_FRAMES, "the SQ has %u WQE slots",
	      v->wq.cnt);
	CHECK(v->cq.cnt >= NIC_RING_FRAMES, "the CQ has %u CQEs", v->cq.cnt);
	CHECK(strcmp(sim_log, "directpath: txq 0: 1024 sends, 2048 wqe slots, "
		     "2048 cqes") == 0, "init logged \"%s\"", sim_log);
}

/* a full SQ, then its completions reaped */
static void check_full_and_drain(void)
{
	struct mlx5_txq *v = &txqs[0];
	unsigned int posted = 0, calls = 0;
	int ret;

	ret = sim_txq(32768, 1);
	CHECK(ret == 0, "mlx5_create_txq_verbs returned %d", ret);
	if (ret)
		return;

	/* the NIC sends nothing: the SQ takes NIC_RING_FRAMES sends */
	while (posted <= NIC_RING_FRAMES) {
		struct mbuf *m = sim_mbuf();

		if (mlx5_transmit_one(m)) {
			sim_next_mbuf--;
			break;
		}
		posted++;
	}
	printf("txq: full after %u sends\n", posted);
	CHECK(posted == NIC_RING_FRAMES, "the SQ took %u sends, the NIC "
	      "rings are %d frames", posted, NIC_RING_FRAMES);
	CHECK(be32toh(v->wq.dbr[MLX5_SND_DBR]) == (posted & 0xffff),
	      "doorbell record %u after %u sends",
	      be32toh(v->wq.dbr[MLX5_SND_DBR]), posted);
	CHECK(sim_freed == 0, "%u mbufs freed before any completion",
	      sim_freed);

	/* the NIC sends them all; each further send reaps completions */
	sim_nic_complete(v, posted);
	while (sim_freed < posted && calls < posted) {
		CHECK(mlx5_transmit_one(sim_mbuf()) == 0,
		      "transmit %u after the completions failed", calls);
		calls++;
	}
	printf("txq: %u completions reaped in %u transmits\n", sim_freed,
	       calls);
	CHECK(sim_freed == posted, "%u of %u sent mbufs freed", sim_freed,
	      posted);
	CHECK(calls <= NIC_RING_FRAMES / REAP_PER_TRANSMIT,
	      "a full SQ took %u transmits to reap, want at most %d", calls,
	      NIC_RING_FRAMES / REAP_PER_TRANSMIT);
}

/* the NIC keeps up: past the WQE, CQ and 16-bit WQE counter wraps */
static void check_steady(void)
{
	struct mlx5_txq *v = &txqs[0];
	unsigned int i, sends = 70000, max_inflight = 0;
	int ret;

	ret = sim_txq(32768, 1);
	CHECK(ret == 0, "mlx5_create_txq_verbs returned %d", ret);
	if (ret)
		return;

	for (i = 0; i < sends; i++) {
		if (mlx5_transmit_one(sim_mbuf())) {
			CHECK(0, "send %u failed with the NIC keeping up", i);
			return;
		}
		sim_nic_complete(v, 1);
		max_inflight = MAX(max_inflight, nr_inflight_tx(v));
	}
	printf("txq: %u sends, %u freed, at most %u in flight\n", sends,
	       sim_freed, max_inflight);
	CHECK(sim_freed + nr_inflight_tx(v) == sends,
	      "%u freed and %u in flight of %u sends", sim_freed,
	      nr_inflight_tx(v), sends);
	CHECK(max_inflight <= REAP_PER_TRANSMIT, "%u in flight",
	      max_inflight);
}

/* an IOKernel (external mode) queue of 128 WQEs and CQEs fills at 128 */
static void check_external(void)
{
	struct mlx5_txq *v = &txqs[0];
	static __be32 dbr[2], cq_dbr[2];
	static struct mlx5_cqe64 cqes[128];
	unsigned int i, posted = 0;
	int ret;

	ret = sim_txq(32768, 1);
	CHECK(ret == 0, "mlx5_create_txq_verbs returned %d", ret);
	memset(v, 0, sizeof(*v));
	for (i = 0; i < 128; i++)
		cqes[i].op_own = MLX5_CQE_INVALID << 4;
	ret = mlx5_init_txq_wq(v, sim_dev.sq_buf, dbr, 128, MLX5_SEND_WQE_BB,
			       0, 0x1234, sim_dev.bf, MLX5_BF_SIZE);
	CHECK(ret == 0, "mlx5_init_txq_wq returned %d", ret);
	mlx5_init_cq(&v->cq, cqes, 128, cq_dbr);
	sim_dev.wqe_cnt = sim_dev.cqe_cnt = 128;
	free(sim_dev.cqes);
	sim_dev.cqes = NULL;
	while (posted <= 128 && !mlx5_transmit_one(sim_mbuf()))
		posted++;
	printf("external txq: full after %u sends\n", posted);
	CHECK(posted == 128, "a 128-WQE queue took %u sends", posted);
}

/* a device that cannot hold the SQ fails init, loudly */
static void check_refused(void)
{
	int ret;

	/* the provider needs 2048 slots for 1024 WQEs */
	ret = sim_txq(NIC_RING_FRAMES, 1);
	CHECK(ret == -EINVAL, "a %d-slot device: mlx5_create_txq_verbs "
	      "returned %d", NIC_RING_FRAMES, ret);
	CHECK(sim_dev.qps == 0, "a %d-slot device: %d QPs created",
	      NIC_RING_FRAMES, sim_dev.qps);
	CHECK(strcmp(sim_log, "mlx5_init: txq 0: no QP of 1024 WQEs "
		     "(errno 22)") == 0, "a %d-slot device: init logged \"%s\"",
	      NIC_RING_FRAMES, sim_log);

	ret = sim_txq(32768, 4);
	CHECK(ret == -EINVAL, "a 512-slot SQ: mlx5_create_txq_verbs "
	      "returned %d", ret);
	CHECK(strcmp(sim_log, "mlx5_init: txq 0 has 512 WQE slots and 2048 "
		     "CQEs, needs 1024 of each") == 0,
	      "a 512-slot SQ: init logged \"%s\"", sim_log);
}

/*
 * mlx5_verbs_setup_rss: its five verbs calls, in order, on one kthread
 */

#define SIM_RQT_SIZE	128
#define SIM_RSS_CALLS	5

static struct {
	int		calls, fail_at, err;	/* call fail_at fails with err */
	unsigned int	log_size, own_entries, qps;
	int		flows;
	uint32_t	dst_ip[2], dst_mask[2];
	int		l4[2];
} sim_rss;
static struct ibv_wq sim_wq;
static struct ibv_rwq_ind_table sim_rqt;
static struct ibv_flow sim_flow;
static struct verbs_context sim_vctx;
static struct ibv_qp sim_rss_qps[2];

static bool sim_rss_fails(void)
{
	if (++sim_rss.calls != sim_rss.fail_at)
		return false;
	errno = sim_rss.err;
	return true;
}

static struct ibv_rwq_ind_table *
sim_create_rwq_ind_table(struct ibv_context *ctx,
			 struct ibv_rwq_ind_table_init_attr *attr)
{
	unsigned int i;

	if (sim_rss_fails())
		return NULL;
	sim_rss.log_size = attr->log_ind_tbl_size;
	for (i = 0; i < 1U << attr->log_ind_tbl_size; i++)
		sim_rss.own_entries += attr->ind_tbl[i] == &sim_wq;
	return &sim_rqt;
}

static struct ibv_qp *sim_create_qp_ex(struct ibv_context *ctx,
				       struct ibv_qp_init_attr_ex *attr)
{
	struct ibv_qp *qp;

	if (sim_rss_fails())
		return NULL;
	if (attr->rwq_ind_tbl != &sim_rqt)
		sim_unexpected("rss QP indirection table");
	qp = &sim_rss_qps[sim_rss.qps++];
	qp->context = ctx;
	return qp;
}

static struct ibv_flow *sim_create_flow(struct ibv_qp *qp,
					struct ibv_flow_attr *attr)
{
	struct ibv_flow_spec_ipv4 *ip = (void *)(attr + 1);
	struct ibv_flow_spec_tcp_udp *l4 = (void *)(ip + 1);

	if (sim_rss_fails())
		return NULL;
	if (qp != &sim_rss_qps[sim_rss.flows])
		sim_unexpected("flow rule QP");
	sim_rss.dst_ip[sim_rss.flows] = ip->val.dst_ip;
	sim_rss.dst_mask[sim_rss.flows] = ip->mask.dst_ip;
	sim_rss.l4[sim_rss.flows++] = l4->type;
	return &sim_flow;
}

static int sim_setup_rss(int fail_at, int err)
{
	memset(&sim_rss, 0, sizeof(sim_rss));
	sim_rss.fail_at = fail_at;
	sim_rss.err = err;
	sim_vctx.sz = sizeof(sim_vctx);
	sim_vctx.context.abi_compat = __VERBS_ABI_IS_EXTENDED;
	sim_vctx.create_rwq_ind_table = sim_create_rwq_ind_table;
	sim_vctx.create_qp_ex = sim_create_qp_ex;
	sim_vctx.ibv_create_flow = sim_create_flow;
	context = &sim_vctx.context;
	device_attr.rss_caps.max_rwq_indirection_table_size = SIM_RQT_SIZE;
	rx_wqs[0] = &sim_wq;
	maxks = 1;
	netcfg.addr = MAKE_IP_ADDR(10, 10, 1, 2);
	return mlx5_verbs_setup_rss();
}

static void check_rss(void)
{
	static const char * const names[SIM_RSS_CALLS] = {
		"rss create_rwq_ind_table", "tcp rss create_qp_ex",
		"udp rss create_qp_ex", "tcp create_flow", "udp create_flow",
	};
	static const int errs[] = { EOPNOTSUPP, 0 };
	char want[128];
	int i, j, ret;

	ret = sim_setup_rss(0, 0);
	printf("rss: %u of %d entries are the kthread's queue, %d rules\n",
	       sim_rss.own_entries, SIM_RQT_SIZE, sim_rss.flows);
	CHECK(ret == 0, "mlx5_verbs_setup_rss returned %d", ret);
	CHECK(sim_rss.calls == SIM_RSS_CALLS, "%d verbs calls", sim_rss.calls);
	CHECK(1U << sim_rss.log_size == SIM_RQT_SIZE &&
	      sim_rss.own_entries == SIM_RQT_SIZE,
	      "%u of %u entries are the kthread's queue", sim_rss.own_entries,
	      1U << sim_rss.log_size);
	for (i = 0; i < 2; i++)
		CHECK(sim_rss.dst_ip[i] == hton32(netcfg.addr) &&
		      sim_rss.dst_mask[i] == 0xffffffff, "rule %d matches %08x/%08x",
		      i, ntoh32(sim_rss.dst_ip[i]), sim_rss.dst_mask[i]);
	CHECK(sim_rss.l4[0] == IBV_FLOW_SPEC_TCP &&
	      sim_rss.l4[1] == IBV_FLOW_SPEC_UDP, "rules are of types %x and %x",
	      sim_rss.l4[0], sim_rss.l4[1]);

	for (i = 0; i < SIM_RSS_CALLS; i++) {
		for (j = 0; j < ARRAY_SIZE(errs); j++) {
			int err = errs[j] ? errs[j] : EIO;

			sim_log[0] = '\0';
			ret = sim_setup_rss(i + 1, errs[j]);
			snprintf(want, sizeof(want), "mlx5_init: %s failed "
				 "(errno %d: %s)", names[i], err, strerror(err));
			CHECK(ret == -err, "%s failing with errno %d: "
			      "mlx5_verbs_setup_rss returned %d", names[i],
			      errs[j], ret);
			CHECK(strcmp(sim_log, want) == 0, "%s failing with errno "
			      "%d: init logged \"%s\"", names[i], errs[j], sim_log);
		}
	}

	/* the TX queue's CQ, too */
	sim_fail_cq = true;
	sim_create_errno = 0;
	ret = sim_txq(32768, 1);
	CHECK(ret == -EIO, "no TX CQ and errno 0: mlx5_create_txq_verbs "
	      "returned %d", ret);
	sim_fail_cq = false;
}

int main(void)
{
	unsigned long gs = 1;

	if (syscall(SYS_arch_prctl, ARCH_SET_GS, 0UL) ||
	    syscall(SYS_arch_prctl, ARCH_GET_GS, &gs) || gs != 0)
		sim_unexpected("GS base: per-thread variables need GS base 0");

	check_sizes();
	check_full_and_drain();
	check_steady();
	check_external();
	check_refused();
	check_rss();

	if (failures) {
		printf("SIMULATED: %d Caladan DirectPath TX send queue checks "
		       "failed\n", failures);
		return 1;
	}
	printf("SIMULATED: all Caladan DirectPath TX send queue cases passed\n");
	return 0;
}
