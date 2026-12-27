#if defined(USE_LINUX)
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <getopt.h>
#include <stdarg.h>
#include <stdlib.h>
#include <stdio.h>
#include <sys/types.h>
#include <sys/uio.h>
#include <syscall.h>
#include <unistd.h>
#include <string.h>
#include <sched.h>
#include <netinet/in.h>
#include <linux/net_tstamp.h>
#include <linux/errqueue.h>
#include <linux/sockios.h>

#include "socket_mux.h"
#include "mux_trace.h"
#include "socket_profile.h"
#include "internal.h"
#include "socket_mux_tp.h"

#include <rte_eal.h>

#ifdef MUX_LATENCY_TRACE
static uint32_t linux_trace_next_wid = 0;
static _Thread_local struct mux_trace_worker *mux_trace_tls = NULL;
static _Thread_local int mux_trace_tls_attempted = 0;

static inline struct mux_trace_worker *linux_trace_worker(void) {
  if (__builtin_expect(!mux_trace_tls_attempted, 0)) {
    mux_trace_tls_attempted = 1;
    if (mux_trace_enabled()) {
      uint32_t wid = __atomic_fetch_add(&linux_trace_next_wid, 1U, __ATOMIC_RELAXED);
      mux_trace_tls = mux_trace_worker_init(wid, "linux");
    }
  }
  return mux_trace_tls;
}
#endif

int perfect_locality_enabled = 0;
int busy_polling_enabled = 0;
int timestamp_enabled = 0;
int bpf_loaded = 0;
int portreuse_map = 0;
int raw_syscall_enabled = 0;
const char *lyco_nic = NULL;
int dpdk_enabled = 0;

int create_perfect_locality_map() {
  union bpf_attr map_create_attr;
  memset(&map_create_attr, 0, sizeof(map_create_attr));
  map_create_attr.map_type = BPF_MAP_TYPE_REUSEPORT_SOCKARRAY;
  map_create_attr.key_size = sizeof(__u32);
  map_create_attr.value_size = sizeof(__u64);
  map_create_attr.max_entries = 128;
  portreuse_map = syscall(__NR_bpf, BPF_MAP_CREATE, &map_create_attr,
                          sizeof(map_create_attr));
  if (portreuse_map < 0) {
    fprintf(stderr, "fail to create a REUSEPORT_SOCKARRAY: %d\n", portreuse_map);
  }
  printf("set up reuse port sockarray %d\n", portreuse_map);
  return 0;
}

int insert_locality_bpf_program(int sockfd) {
  static char bpf_log_buf[65536];
  static const char bpf_license[] = "";
  struct bpf_insn prog[] = {
      {BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_6, BPF_REG_1, 0, 0},
      {BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_get_smp_processor_id},
      {BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_1, BPF_REG_6, 0, 0},
      {BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_4, 0, 0, 0},
      {BPF_MEM | BPF_W | BPF_STX, BPF_REG_10, BPF_REG_0, -4, 0},
      {BPF_ALU64 | BPF_MOV | BPF_X, BPF_REG_3, BPF_REG_10, 0, 0},
      {BPF_ALU64 | BPF_ADD | BPF_K, BPF_REG_3, 0, 0, -4},
      {BPF_LD | BPF_DW | BPF_IMM, BPF_REG_2, BPF_PSEUDO_MAP_FD, 0,
       portreuse_map},
      {0, 0, 0, 0, 0},
      {BPF_JMP | BPF_CALL, 0, 0, 0, BPF_FUNC_sk_select_reuseport},
      {BPF_JMP | BPF_JEQ | BPF_K, BPF_REG_0, 0, 2, 0},
      {BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 0},
      {BPF_JMP | BPF_EXIT, 0, 0, 0, 0},
      {BPF_ALU64 | BPF_MOV | BPF_K, BPF_REG_0, 0, 0, 1},
      {BPF_JMP | BPF_EXIT, 0, 0, 0, 0},
  };

  size_t prog_size = sizeof(prog) / sizeof(prog[0]);
  union bpf_attr attr;
  int bpf_fd;

  memset(&attr, 0, sizeof(attr));
  attr.prog_type = BPF_PROG_TYPE_SK_REUSEPORT;
  attr.insn_cnt = prog_size;
  attr.insns = (unsigned long)prog;
  attr.license = (unsigned long)&bpf_license;
  attr.log_buf = (unsigned long)&bpf_log_buf;
  attr.log_size = sizeof(bpf_log_buf);
  attr.log_level = 1;

  bpf_fd = syscall(__NR_bpf, BPF_PROG_LOAD, &attr, sizeof(attr));
  if (bpf_fd < 0)
    printf("syscall BPF_PROG_LOAD failed with errno %d, %s\n", errno, bpf_log_buf);

  if (setsockopt(sockfd, SOL_SOCKET, SO_ATTACH_REUSEPORT_EBPF, &bpf_fd,
                 sizeof(bpf_fd)) == -1)
    fprintf(stderr, "SO_ATTACH_REUSEPORT_EBPF on %d failed with errno %d\n", sockfd, errno);

  close(bpf_fd);

  return 0;
}

int enable_timestamping() {
	struct ifreq ifr = {};
	struct hwtstamp_config config = {};
  int fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);

	config.flags = 0;
	config.tx_type = HWTSTAMP_TX_ON;
	config.rx_filter = HWTSTAMP_FILTER_ALL;

  strcpy(ifr.ifr_name, "data0");
	ifr.ifr_data = (caddr_t)&config;

	if (ioctl(fd, SIOCSHWTSTAMP, &ifr)) {
		fprintf(stderr, "ERROR setting NIC timestamping: ioctl SIOCSHWTSTAMP");
    fflush(stderr);
    exit(-1);

    close(fd);
		return -1;
	}

  fprintf(stderr, "enable timestamping successfully\n");

  close(fd);
  return 0;
}
int linux_init_perfect_locality() { create_perfect_locality_map(); return 0; }

int linux_init_global(int argc, char **argv) {
	char c;
  int option_index = 0;

	static struct option long_options[] = {
		{"enable-perfect-locality", 0, NULL, 0},
    {"enable-busy-polling", 0, NULL, 0},
    {"enable-timestamp-tracking", 0, NULL, 0},
    {"enable-raw-syscall", 0, NULL, 0},
    {"enable-lyco", 1, NULL, 0},
    {"enable-dpdk", 0, NULL, 0},
		{NULL, 0, NULL, 0}
	};
	static const char *optstring = "";

	optind = 0;
	while (1) {
		c = getopt_long(argc, argv, optstring, long_options, &option_index);
		if (c == -1)
			break;
		if (c != 0) {
			perror("unrecognized argument");
		}
		switch (option_index) {
			case 0:
        printf("enable eBPF-based perfect locality\n");
				perfect_locality_enabled = 1;
        linux_init_perfect_locality();
				break;
      case 1:
        printf("enable epoll busy polling\n");
        busy_polling_enabled = 1;
        break;
      case 2:
        printf("enable timestamp tracking\n");
        timestamp_enabled = 1;
        break;
      case 3:
        printf("enable raw syscall\n");
        raw_syscall_enabled = 1;
        break;
      case 4:
        printf("enable lyco on %s\n", optarg);
        lyco_nic = optarg;
        break;
      case 5:
        printf("enable dpdk\n");
        dpdk_enabled = 1;
        break;
      default:
        perror("unrecognized argument");
		}
	}

	return 0;
}

int mux_init(struct mux_initializer *initializer) {
  printf("use Linux backend\n");
  mux_backend = MUX_BACKEND_LINUX;
  construct_argv(initializer);
  cpu_set_t cpuset;
  char hex_string[20];

  if (sched_getaffinity(0, sizeof(cpuset), &cpuset) < 0) {
    perror("sched_getaffinity");
    exit(-1);
  }

  if (dpdk_enabled) {
    CPU_CLR(0, &cpuset);
    cpu_set_to_hex_string(&cpuset, hex_string, sizeof(hex_string));
    fprintf(stderr, "CPU affinity: %s\n", hex_string);

    int dpdk_argc = 4;
    char* dpdk_argv[] = {
        "neper",
        "--no-pci",
        // "--proc-type",
        // "secondary"
        "-c",
        hex_string,
    };
    rte_eal_init(dpdk_argc, dpdk_argv);
  }

  if (timestamp_enabled) {
    enable_timestamping();
    create_stream_tracker();
  }
  return linux_init_global(backend_argc, backend_argv);
}

int mux_fini() {
  return 0;
}

int mux_thread_init(BACKEND_THREAD_INITIALIZER *initializer) {
  if (timestamp_enabled) {
    create_stream_tracker_per_thread(initializer->index);
  }
#ifdef MUX_LATENCY_TRACE
  if (!mux_trace_tls_attempted && mux_trace_enabled()) {
    mux_trace_tls_attempted = 1;
    uint32_t wid = (initializer && initializer->index >= 0)
        ? (uint32_t)initializer->index
        : __atomic_fetch_add(&linux_trace_next_wid, 1U, __ATOMIC_RELAXED);
    uint32_t cur = __atomic_load_n(&linux_trace_next_wid, __ATOMIC_RELAXED);
    while (cur <= wid &&
           !__atomic_compare_exchange_n(&linux_trace_next_wid, &cur, wid + 1U,
                                        1, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
    }
    mux_trace_tls = mux_trace_worker_init(wid, "linux");
  }
#endif
  return 0;
}

int mux_listen_epoll_postprocess(int listenfd, int epollfd, BACKEND_THREAD_INITIALIZER* initializer) {
    int ret = 0;
    if (lyco_nic) {
      int ifindex = if_nametoindex(lyco_nic);
      struct lyco_bind_request lyco = {
        .ifindex = ifindex,
        .rx_queue = initializer->index,
        .tx_queue = initializer->index
      };
      ret = mux_setsockopt(listenfd, SOL_SOCKET, SO_LYCO_BIND, &lyco, sizeof(lyco));
      if (ret < 0) {
        fprintf(stderr, "fail to bind lyco socket, ret: %d, errno: %d\n", ret, errno);
        return ret;
      }

      ret = ioctl(epollfd, FIOLYCO, &listenfd);
      if (ret < 0) {
        fprintf(stderr, "fail to enable lyco on epollfd, ret: %d, errno: %d\n", ret, errno);
        return ret;
      }
    }
    return ret;
}

int mux_listen_postprocess(int sockfd) {
    if (perfect_locality_enabled) {
        if (!bpf_loaded) {
            insert_locality_bpf_program(sockfd);
            bpf_loaded = 1;
        }
        __u32 current_cpu = sched_getcpu();
        __u64 socket = sockfd;

        fprintf(stderr, "[thread %d] assign cpu %u to socket %llu\n", gettid(), current_cpu,
                socket);

        union bpf_attr attr;
        memset(&attr, 0, sizeof(attr));

        attr.map_fd = portreuse_map;
        attr.key = (__u64)(&current_cpu);
        attr.value = (__u64)(&socket);
        attr.flags = BPF_ANY;
        int ret = syscall(__NR_bpf, BPF_MAP_UPDATE_ELEM, &attr, sizeof(attr));
        if (ret < 0) {
            fprintf(stderr, "fail to update the SOCKARRAY map %d: ret: %d, errno: %d\n", portreuse_map, ret, errno);
            return ret;
        }
    }
    return 0;
}

int mux_epoll_timeout(int timeout) {
    if (busy_polling_enabled) {
        return 0;
    } else {
        return timeout;
    }
}

int mux_sync() { return 0; }

int mux_socket(int domain, int type, int protocol) {
  LIKWID_SWITCH_TO_STACK_REGION;
  int rc = socket(domain, type, protocol);
  LIKWID_EXIT_FROM_STACK_REGION;
  return rc;
}

int mux_close(int sockfd) {
  LIKWID_SWITCH_TO_STACK_REGION;
  int rc = close(sockfd);
  if (timestamp_enabled) {
    remove_new_flow(sockfd);
  }
#ifdef MUX_LATENCY_TRACE
  if (rc == 0 && mux_trace_tls) {
    mux_trace_on_close(mux_trace_tls, sockfd);
  }
#endif
  LIKWID_EXIT_FROM_STACK_REGION;
  return rc;
}

int mux_shutdown(int sockfd, int how) {
  LIKWID_SWITCH_TO_STACK_REGION;
  int rc = shutdown(sockfd, how);
  LIKWID_EXIT_FROM_STACK_REGION;
  return rc;
}

int mux_bind(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
  LIKWID_SWITCH_TO_STACK_REGION
  int rc = bind(sockfd, addr, addrlen);
#ifdef MUX_LATENCY_TRACE
  if (rc == 0) {
    struct mux_trace_worker *tw = linux_trace_worker();
    if (tw) {
      mux_trace_on_bind(tw, sockfd, addr, addrlen);
    }
  }
#endif
  LIKWID_EXIT_FROM_STACK_REGION;
  return rc;
}

int mux_connect(int sockfd, const struct sockaddr *addr, socklen_t addrlen) {
  LIKWID_SWITCH_TO_STACK_REGION;
  int rc = connect(sockfd, addr, addrlen);
  if (timestamp_enabled && (rc >= 0)) {
    add_new_flow(rc);
  }
  LIKWID_EXIT_FROM_STACK_REGION;
  return rc;
}

int mux_listen(int sockfd, int backlog) {
  LIKWID_SWITCH_TO_STACK_REGION;
  int ret = listen(sockfd, backlog);
  LIKWID_EXIT_FROM_STACK_REGION;
  return ret;
}

int mux_accept(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
  LIKWID_SWITCH_TO_STACK_REGION;
#ifdef MUX_LATENCY_TRACE
  struct mux_trace_worker *tw = linux_trace_worker();
  struct sockaddr_storage peer_ss;
  socklen_t peer_len = sizeof(peer_ss);
  struct sockaddr *use_addr = addr ? addr : (tw ? (struct sockaddr *)&peer_ss : NULL);
  socklen_t *use_len = addr ? addrlen : (tw ? &peer_len : NULL);
  int rc = accept(sockfd, use_addr, use_len);
  if (rc >= 0 && tw) {
    struct sockaddr_storage local_ss;
    socklen_t local_len = sizeof(local_ss);
    const struct sockaddr *local_p = NULL;
    if (getsockname(rc, (struct sockaddr *)&local_ss, &local_len) == 0) {
      local_p = (const struct sockaddr *)&local_ss;
    }
    mux_trace_on_accept(tw, sockfd, rc, use_addr, use_len ? *use_len : 0,
                        local_p, local_len);
  }
#else
  int rc = accept(sockfd, addr, addrlen);
#endif

  if (timestamp_enabled && (rc > 0)) {
    add_new_flow(rc);

    int ts_mode = 0;

    ts_mode |= SOF_TIMESTAMPING_RX_HARDWARE | SOF_TIMESTAMPING_RAW_HARDWARE;

    ts_mode |= SOF_TIMESTAMPING_TX_HARDWARE | SOF_TIMESTAMPING_OPT_TSONLY | SOF_TIMESTAMPING_OPT_ID;

    if (setsockopt(rc, SOL_SOCKET, SO_TIMESTAMPING, &ts_mode, sizeof(ts_mode)) <
      0) {
      fprintf(stderr, "ERROR enabling socket timestamping: setsockopt SO_TIMESTAMPING.");
      fflush(stderr);
      exit(-1);
    }

    if (setsockopt(rc, SOL_SOCKET, SO_BINDTODEVICE, "data0",
              strlen("data0"))) {
      fprintf(stderr, "setsockopt SO_BINDTODEVICE");
      return -1;
    }
  }

  LIKWID_EXIT_FROM_STACK_REGION;
  return rc;
}

int mux_fcntl(int sockfd, int cmd, ...) {
  LIKWID_SWITCH_TO_STACK_REGION;
  // Since variadic arguments forward is impossible, we have to copy fcntl
  // impletation from musl.
  unsigned long arg;
  va_list ap;
  va_start(ap, cmd);
  arg = va_arg(ap, unsigned long);
  va_end(ap);
  int rc = syscall(SYS_fcntl, sockfd, cmd, arg);
  LIKWID_EXIT_FROM_STACK_REGION;
  return rc;
}

int mux_getsockopt(int sockfd, int level, int optname, void *optval,
                   socklen_t *optlen) {
  LIKWID_SWITCH_TO_STACK_REGION;
  int rc = getsockopt(sockfd, level, optname, optval, optlen);
  LIKWID_EXIT_FROM_STACK_REGION;
  return rc;
}

int mux_setsockopt(int sockfd, int level, int optname, const void *optval,
                   socklen_t optlen) {
  LIKWID_SWITCH_TO_STACK_REGION;
  if ((level == SOL_SOCKET) && (optname == SO_RCVLOWAT) && (*(int *)optval == 1)) {
    return 0;
  }
  int rc = setsockopt(sockfd, level, optname, optval, optlen);
  LIKWID_EXIT_FROM_STACK_REGION;
  return rc;
}

int mux_getsockname(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
  LIKWID_SWITCH_TO_STACK_REGION;
  int rc = getsockname(sockfd, addr, addrlen);
  LIKWID_EXIT_FROM_STACK_REGION;
  return rc;
}

int mux_remote_getsockname(int core, int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
  return -1;
}

int mux_getpeername(int sockfd, struct sockaddr *addr, socklen_t *addrlen) {
  LIKWID_SWITCH_TO_STACK_REGION;
  int rc = getpeername(sockfd, addr, addrlen);
  LIKWID_EXIT_FROM_STACK_REGION;
  return rc;
}

struct timestamp_info {
	struct timespec time;
	uint32_t optid;
};

static int extract_timestamp(struct msghdr *hdr, struct timestamp_info *dest)
{
	struct cmsghdr *cmsg;
	struct scm_timestamping *ts;
	int found = -1;

	for (cmsg = CMSG_FIRSTHDR(hdr); cmsg != NULL;
		 cmsg = CMSG_NXTHDR(hdr, cmsg)) {
		if (cmsg->cmsg_type == SCM_TIMESTAMPING) {
			ts = (struct scm_timestamping *)CMSG_DATA(cmsg);
			if (ts->ts[2].tv_sec != 0) {
				// make sure we don't get multiple timestamps for the same
				dest->time = ts->ts[2];
				found = 1;
			}
		} else if (cmsg->cmsg_type == IP_RECVERR) {
			struct sock_extended_err *se =
				(struct sock_extended_err *)CMSG_DATA(cmsg);
			/*
			 * Make sure we got the timestamp for the right request
			 */
			if (se->ee_errno == ENOMSG &&
				se->ee_origin == SO_EE_ORIGIN_TIMESTAMPING)
				dest->optid = se->ee_data;
			else
				fprintf(stderr, "Received IP_RECVERR: errno = %d %s\n",
							   se->ee_errno, strerror(se->ee_errno));
		} else {
      fprintf(stderr, "Received unknown ancillary data: level: %d, type: %d\n", cmsg->cmsg_level, cmsg->cmsg_type);
    }
	}
	return found;
}

#define TIMESTAMP_CONTROL_LEN 1024

int mux_read_tx_timestamp(int fd) {
  int ret;
	struct msghdr mhdr = {0};
	struct iovec junk_iov = {NULL, 0};
	char tx_control[TIMESTAMP_CONTROL_LEN] = {0};
  struct timestamp_info timestamp = {};

	mhdr.msg_iov = &junk_iov;
	mhdr.msg_iovlen = 1;
	mhdr.msg_control = tx_control;
	mhdr.msg_controllen = TIMESTAMP_CONTROL_LEN;

	ret = recvmsg(fd, &mhdr, MSG_ERRQUEUE);

	if (ret < 0 && (errno == EAGAIN)) {
    // fprintf(stderr, "fd: %d, recv %d bytes from the error queue, errno %d\n", fd, ret, errno);
    return -1;
	}

  ret = extract_timestamp(&mhdr, &timestamp);
  if (ret == 1) {
    struct timespec *ts = &timestamp.time;
    uint32_t optid = timestamp.optid;
#if defined (TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, tx_timestamp)) {
      lttng_ust_do_tracepoint(socket_mux, tx_timestamp, fd, optid, ts->tv_sec, ts->tv_nsec);
    }
#endif
    return 0;
  }

  return 1;
}

int mux_socket_process_error(int fd) {
  int rc = mux_read_tx_timestamp(fd);
  if (rc >= 0) {
    return rc;
  }
  /* No timestamp waits, so the event is the socket's own error, such as a reset. */
  int error = 0;
  socklen_t len = sizeof(error);
  if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &error, &len) < 0) {
    return -1;
  }
  errno = error;
  return error ? -1 : 0;
}

static ssize_t mux_read_rx_timestamp(int fd, void *buf, size_t count) {
	char recv_control[TIMESTAMP_CONTROL_LEN] = {0};
	int nbytes, ret;
	struct msghdr hdr = {0};
	struct iovec recv_iov = {buf, count};
  struct timestamp_info timestamp = {};

	hdr.msg_iov = &recv_iov;
	hdr.msg_iovlen = 1;
	hdr.msg_control = recv_control;
	hdr.msg_controllen = TIMESTAMP_CONTROL_LEN;

  nbytes = recvmsg(fd, &hdr, 0);

	if (nbytes <= 0) {
    fprintf(stderr, "fd: %d, read %d error\n", fd, nbytes);
		return nbytes;
  }

  struct stream_tracker *tracker = get_stream_tracker(fd);
  tracker->rx_bytes += nbytes;

	ret = extract_timestamp(&hdr, &timestamp);
  if (ret == 1) {
    struct timespec *ts = &timestamp.time;
    uint32_t optid = timestamp.optid;
#if defined (TRACEPOINT_ENABLED)
    if (lttng_ust_tracepoint_enabled(socket_mux, rx_timestamp)) {
      lttng_ust_do_tracepoint(socket_mux, rx_timestamp, fd, tracker->rx_bytes, ts->tv_sec, ts->tv_nsec);
    }
#endif
  }

  if (nbytes > 0 && ret < 1) {
    fprintf(stderr, "fd: %d, read %d bytes, but no timestamp found\n", fd, nbytes);
  }

  return nbytes;
}

ssize_t mux_read(int sockfd, void *buf, size_t count) {
  int rc;
  LIKWID_SWITCH_TO_STACK_REGION;
#ifdef MUX_LATENCY_TRACE
  struct mux_trace_worker *tw = linux_trace_worker();
  uint64_t t_enter = tw ? mux_trace_rdtsc() : 0;
#endif
  if (timestamp_enabled) {
    rc = mux_read_rx_timestamp(sockfd, buf, count);
  } else {
    rc = read(sockfd, buf, count);
  }
#ifdef MUX_LATENCY_TRACE
  if (tw && rc > 0) {
    mux_trace_on_recv(tw, sockfd, rc, t_enter);
  }
#endif
  LIKWID_EXIT_FROM_STACK_REGION;
#if defined (TRACEPOINT_ENABLED)
  if (lttng_ust_tracepoint_enabled(socket_mux, rx_message) && (rc > 0)) {
    lttng_ust_do_tracepoint(socket_mux, rx_message, gettid(), sockfd, rc);
  }
#endif
  return rc;
}

ssize_t mux_readv(int sockfd, const struct iovec *iov, int iovcnt) {
#ifdef MUX_LATENCY_TRACE
  struct mux_trace_worker *tw = linux_trace_worker();
  uint64_t t_enter = tw ? mux_trace_rdtsc() : 0;
#endif
  ssize_t rc = readv(sockfd, iov, iovcnt);
#ifdef MUX_LATENCY_TRACE
  if (tw && rc > 0) {
    mux_trace_on_recv(tw, sockfd, rc, t_enter);
  }
#endif
#if defined (TRACEPOINT_ENABLED)
  if (lttng_ust_tracepoint_enabled(socket_mux, rx_message) && (rc > 0)) {
    lttng_ust_do_tracepoint(socket_mux, rx_message, gettid(), sockfd, rc);
  }
#endif
  return rc;
}

ssize_t mux_recv(int sockfd, void *buf, size_t len, int flags) {
  LIKWID_SWITCH_TO_STACK_REGION;
  int rc;
#ifdef MUX_LATENCY_TRACE
  struct mux_trace_worker *tw = linux_trace_worker();
  uint64_t t_enter = (tw && !(flags & MSG_PEEK)) ? mux_trace_rdtsc() : 0;
#endif
  if (raw_syscall_enabled) {
    rc = syscall(__NR_recvfrom, sockfd, buf, len, flags, NULL, NULL);
  } else {
    rc = recv(sockfd, buf, len, flags);
  }
#ifdef MUX_LATENCY_TRACE
  if (tw && rc > 0 && !(flags & MSG_PEEK)) {
    mux_trace_on_recv(tw, sockfd, rc, t_enter);
  }
#endif
  LIKWID_EXIT_FROM_STACK_REGION;
#if defined (TRACEPOINT_ENABLED)
  if (lttng_ust_tracepoint_enabled(socket_mux, rx_message) && (rc > 0)) {
    lttng_ust_do_tracepoint(socket_mux, rx_message, gettid(), sockfd, rc);
  }
#endif
  return rc;
}

ssize_t mux_recvfrom(int sockfd, void *buf, size_t len, int flags,
                     struct sockaddr *src_addr, socklen_t *addrlen) {
  LIKWID_SWITCH_TO_STACK_REGION;
#ifdef MUX_LATENCY_TRACE
  struct mux_trace_worker *tw = linux_trace_worker();
  uint64_t t_enter = (tw && !(flags & MSG_PEEK)) ? mux_trace_rdtsc() : 0;
#endif
  int rc = recvfrom(sockfd, buf, len, flags, src_addr, addrlen);
#ifdef MUX_LATENCY_TRACE
  if (tw && rc > 0 && !(flags & MSG_PEEK)) {
    mux_trace_on_recv(tw, sockfd, rc, t_enter);
  }
#endif
  LIKWID_EXIT_FROM_STACK_REGION;
#if defined (TRACEPOINT_ENABLED)
  if (lttng_ust_tracepoint_enabled(socket_mux, rx_message) && (rc > 0)) {
    lttng_ust_do_tracepoint(socket_mux, rx_message, gettid(), sockfd, rc);
  }
#endif
  return rc;
}

ssize_t mux_recvmsg(int sockfd, struct msghdr *msg, int flags) {
  LIKWID_SWITCH_TO_STACK_REGION;
#ifdef MUX_LATENCY_TRACE
  struct mux_trace_worker *tw = linux_trace_worker();
  uint64_t t_enter = (tw && !(flags & MSG_PEEK)) ? mux_trace_rdtsc() : 0;
#endif
  int rc = recvmsg(sockfd, msg, flags);
#ifdef MUX_LATENCY_TRACE
  if (tw && rc > 0 && !(flags & MSG_PEEK)) {
    mux_trace_on_recv(tw, sockfd, rc, t_enter);
  }
#endif
  LIKWID_EXIT_FROM_STACK_REGION;
#if defined (TRACEPOINT_ENABLED)
  if (lttng_ust_tracepoint_enabled(socket_mux, rx_message) && (rc > 0)) {
    lttng_ust_do_tracepoint(socket_mux, rx_message, gettid(), sockfd, rc);
  }
#endif
  return rc;
}

ssize_t mux_write(int sockfd, const void *buf, size_t count) {
  LIKWID_SWITCH_TO_STACK_REGION;
#ifdef MUX_LATENCY_TRACE
  struct mux_trace_worker *tw = linux_trace_worker();
  uint64_t t_enter = tw ? mux_trace_rdtsc() : 0;
#endif
  int rc = write(sockfd, buf, count);
#ifdef MUX_LATENCY_TRACE
  if (tw && rc > 0) {
    mux_trace_on_send(tw, sockfd, rc, t_enter);
  }
#endif
  LIKWID_EXIT_FROM_STACK_REGION;
#if defined (TRACEPOINT_ENABLED)
  if (lttng_ust_tracepoint_enabled(socket_mux, tx_message) && (rc > 0)) {
    lttng_ust_do_tracepoint(socket_mux, tx_message, gettid(), sockfd, rc);
  }
#endif
  return rc;
}

ssize_t mux_writev(int sockfd, const struct iovec *iov, int iovcnt) {
  LIKWID_SWITCH_TO_STACK_REGION;
#ifdef MUX_LATENCY_TRACE
  struct mux_trace_worker *tw = linux_trace_worker();
  uint64_t t_enter = tw ? mux_trace_rdtsc() : 0;
#endif
  int rc = writev(sockfd, iov, iovcnt);
#ifdef MUX_LATENCY_TRACE
  if (tw && rc > 0) {
    mux_trace_on_send(tw, sockfd, rc, t_enter);
  }
#endif
  LIKWID_EXIT_FROM_STACK_REGION;
#if defined (TRACEPOINT_ENABLED)
  if (lttng_ust_tracepoint_enabled(socket_mux, tx_message) && (rc > 0)) {
    lttng_ust_do_tracepoint(socket_mux, tx_message, gettid(), sockfd, rc);
  }
#endif
  return rc;
}

ssize_t mux_send(int sockfd, const void *buf, size_t len, int flags) {
  LIKWID_SWITCH_TO_STACK_REGION;
  int rc;
#ifdef MUX_LATENCY_TRACE
  struct mux_trace_worker *tw = linux_trace_worker();
  uint64_t t_enter = tw ? mux_trace_rdtsc() : 0;
#endif
  if (raw_syscall_enabled) {
    rc = syscall(__NR_sendto, sockfd, buf, len, flags, NULL, NULL);
  } else {
    rc = send(sockfd, buf, len, flags);
  }
#ifdef MUX_LATENCY_TRACE
  if (tw && rc > 0) {
    mux_trace_on_send(tw, sockfd, rc, t_enter);
  }
#endif

  LIKWID_EXIT_FROM_STACK_REGION;
#if defined (TRACEPOINT_ENABLED)
  if (lttng_ust_tracepoint_enabled(socket_mux, tx_message) && (rc > 0)) {
    lttng_ust_do_tracepoint(socket_mux, tx_message, gettid(), sockfd, rc);
  }
#endif
  return rc;
}

ssize_t mux_sendto(int sockfd, const void *buf, size_t len, int flags,
                   const struct sockaddr *dest_addr, socklen_t addrlen) {
  LIKWID_SWITCH_TO_STACK_REGION;
#ifdef MUX_LATENCY_TRACE
  struct mux_trace_worker *tw = linux_trace_worker();
  uint64_t t_enter = tw ? mux_trace_rdtsc() : 0;
#endif
  int rc = sendto(sockfd, buf, len, flags, dest_addr, addrlen);
#ifdef MUX_LATENCY_TRACE
  if (tw && rc > 0) {
    mux_trace_on_send(tw, sockfd, rc, t_enter);
  }
#endif
  LIKWID_EXIT_FROM_STACK_REGION;
#if defined (TRACEPOINT_ENABLED)
  if (lttng_ust_tracepoint_enabled(socket_mux, tx_message) && (rc > 0)) {
    lttng_ust_do_tracepoint(socket_mux, tx_message, gettid(), sockfd, rc);
  }
#endif
  return rc;
}

ssize_t mux_sendmsg(int sockfd, const struct msghdr *msg, int flags) {
  LIKWID_SWITCH_TO_STACK_REGION;
#ifdef MUX_LATENCY_TRACE
  struct mux_trace_worker *tw = linux_trace_worker();
  uint64_t t_enter = tw ? mux_trace_rdtsc() : 0;
#endif
  int rc = sendmsg(sockfd, msg, flags);
#ifdef MUX_LATENCY_TRACE
  if (tw && rc > 0) {
    mux_trace_on_send(tw, sockfd, rc, t_enter);
  }
#endif
  LIKWID_EXIT_FROM_STACK_REGION;
#if defined (TRACEPOINT_ENABLED)
  if (lttng_ust_tracepoint_enabled(socket_mux, tx_message) && (rc > 0)) {
    lttng_ust_do_tracepoint(socket_mux, tx_message, gettid(), sockfd, rc);
  }
#endif
  return rc;
}

int mux_epoll_create(int size) {
  LIKWID_SWITCH_TO_STACK_REGION;
  int rc = epoll_create(size);
  LIKWID_EXIT_FROM_STACK_REGION;
  return rc;
}

int mux_epoll_create1(int flags) {
  LIKWID_SWITCH_TO_STACK_REGION;
  int rc = epoll_create1(flags);
  LIKWID_EXIT_FROM_STACK_REGION;
  return rc;
}

int mux_epoll_ctl(int epfd, int op, int fd, struct epoll_event *event) {
  LIKWID_SWITCH_TO_STACK_REGION;
  int rc = epoll_ctl(epfd, op, fd, event);
  LIKWID_EXIT_FROM_STACK_REGION;
  return rc;
}

int mux_epoll_wait(int epfd, struct epoll_event *events, int maxevents,
                   int timeout) {
  LIKWID_SWITCH_TO_STACK_REGION;
  int effective_timeout = busy_polling_enabled ? 0 : timeout;
#ifdef MUX_LATENCY_TRACE
  struct mux_trace_worker *tw = linux_trace_worker();
  if (tw && effective_timeout != 0) {
    mux_trace_idle_enter(tw);
  }
#endif
  int rc = epoll_wait(epfd, events, maxevents, effective_timeout);
#ifdef MUX_LATENCY_TRACE
  if (tw) {
    if (effective_timeout != 0) {
      mux_trace_idle_exit(tw);
      if (rc > 0) {
        mux_trace_on_epoll_ret(tw, rc);
      }
    } else if (rc >= 0) {
      mux_trace_on_epoll_poll_ret(tw, rc);
    }
  }
#endif
  LIKWID_EXIT_FROM_STACK_REGION;
  return rc;
}

#endif
