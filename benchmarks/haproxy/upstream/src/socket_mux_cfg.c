/*
 * Configuration restrictions of socket-mux builds.
 *
 * Each HAProxy thread is a socket-mux network owner whose descriptors only
 * exist in its own tables and engine. Everything that would move a
 * descriptor to another thread, put a native descriptor into the owner's
 * polling, or depend on a socket feature the engines do not share is
 * rejected here, once, before any owner binds a listener. The rules are
 * listed in the tables below; each one has a stable identifier which is
 * printed with the rejection so that the tests can match it.
 *
 * This file is part of the StackBench HAProxy port, not of HAProxy itself.
 * Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT
 */

#include <haproxy/action-t.h>
#include <haproxy/api.h>
#include <haproxy/cpu_topo.h>
#include <haproxy/errors.h>
#include <haproxy/filters.h>
#include <haproxy/global.h>
#include <haproxy/listener.h>
#include <haproxy/log.h>
#include <haproxy/mailers.h>
#include <haproxy/net_mux.h>
#include <haproxy/peers.h>
#include <haproxy/proto_tcp.h>
#include <haproxy/protocol.h>
#include <haproxy/proxy.h>
#include <haproxy/resolvers.h>
#include <haproxy/server.h>
#include <haproxy/sink.h>
#include <haproxy/socket_mux_cfg.h>
#include <haproxy/tools.h>

#define SMUX_PREFIX "socket-mux"
#define SMUX_STR2(x) #x
#define SMUX_STR(x) SMUX_STR2(x)

/* Network owners the backend runs at most, 0 for no other limit than one
 * thread group per owner. F-Stack and Demikernel run exactly one: their
 * executor only starts worker 0 (stack-executor stack_exec_dpdk.c), and the
 * Demikernel adapter has one Catnip owner (socket-mux demikernel.c). A build
 * may set it to check the rule on a backend which runs anywhere.
 */
#ifndef SOCKET_MUX_MAX_OWNERS
# if defined(USE_FSTACK) || defined(USE_DEMIKERNEL)
#  define SOCKET_MUX_MAX_OWNERS 1
# else
#  define SOCKET_MUX_MAX_OWNERS 0
# endif
#endif
#if defined(USE_FSTACK) && SOCKET_MUX_MAX_OWNERS != 1
#error "F-Stack runs exactly one network owner"
#endif
#if defined(USE_DEMIKERNEL) && SOCKET_MUX_MAX_OWNERS != 1
#error "Demikernel runs exactly one network owner"
#endif

/* TEST OVERRIDE for the simulation-only build on the socket-mux test double
 * (default.nix ownerDouble): keeps HAProxy's implicit HTTP/2 upgrade, the only
 * path to sock_drain(), so that the contract tests can check the drain.
 */
#if defined(SOCKET_MUX_TEST_KEEP_H2_UPGRADE) && !defined(NET_MUX_TEST_FD_RANGE)
#error "SOCKET_MUX_TEST_KEEP_H2_UPGRADE is only for the socket-mux test double"
#endif

/* Known deviations of a backend, printed at every start and listed as
 * "known_deviations" in the build's share/haproxy/build.json (default.nix).
 *
 * fin-for-reset: HAProxy closes some connections abortively, with SO_LINGER
 * {1,0} (server connections it closes before the server did, connections
 * refused by 'tcp-request connection reject'). Neither Seastar's native TCP
 * nor VCL has an operation sending a reset, and their adapters refuse
 * SO_LINGER on: these closes end with an orderly FIN.
 *
 * TEST OVERRIDE for the simulation-only build on the socket-mux test double:
 * SOCKET_MUX_TEST_FIN_FOR_RESET prints the notice, so that the contract tests
 * can check how it is printed.
 */
#if defined(USE_SEASTAR)
# define SMUX_RESET_ENGINE "the Seastar network engine cannot send one"
#elif defined(USE_VPP)
# define SMUX_RESET_ENGINE "the VPP network engine (VCL) cannot send one"
#elif defined(SOCKET_MUX_TEST_FIN_FOR_RESET)
# if !defined(NET_MUX_TEST_FD_RANGE)
#  error "SOCKET_MUX_TEST_FIN_FOR_RESET is only for the socket-mux test double"
# endif
# define SMUX_RESET_ENGINE "TEST OVERRIDE, the notice of the VPP and Seastar builds printed by the socket-mux test double"
#endif

/* A rejected feature: <hit> returns non-zero when <obj> uses it. */
struct smux_rule {
	const char *id;   /* stable identifier, printed as [socket-mux:<id>] */
	const char *what; /* human-readable name of the rejected feature */
	int (*hit)(const void *obj);
};

/* global rules, <obj> is unused */

static int g_threads(const void *obj)
{
	return global.nbthread != global.nbtgroups;
}

static int g_owners(const void *obj)
{
	return SOCKET_MUX_MAX_OWNERS && global.nbthread > SOCKET_MUX_MAX_OWNERS;
}

#if defined(USE_SEASTAR) || defined(NET_MUX_TEST_SHARDS)
/* Every Seastar shard receives connections, see net_mux_check_owner_count().
 * TEST OVERRIDE: the socket-mux test double simulates the shards of Seastar's
 * executor (NET_MUX_TEST_SHARDS).
 */
static int g_shards(const void *obj)
{
	int ret = net_mux_check_owner_count(global.nbthread);

	if (ret < 0)
		ha_alert("cannot count the Seastar shards: %s.\n", strerror(-ret));
	return ret != 0;
}
#endif

#if defined(USE_MTCP) || defined(NET_MUX_TEST_MTCP_CORES)
/* Every mTCP core receives connections, see net_mux_check_owner_count().
 * TEST OVERRIDE: Linux test builds simulate the core count of an mTCP
 * configuration (NET_MUX_TEST_MTCP_CORES).
 */
static int g_mtcp_cores(const void *obj)
{
	int ret = net_mux_check_owner_count(global.nbthread);

	if (ret < 0)
		ha_alert("cannot read the mTCP configuration: %s.\n", strerror(-ret));
	return ret != 0;
}
#endif

static int g_stats_socket(const void *obj)
{
	return global.cli_fe != NULL;
}

static int g_peers(const void *obj)
{
	return cfg_peers != NULL;
}

static int g_mailers(const void *obj)
{
	return mailers != NULL;
}

static int g_resolvers(const void *obj)
{
	struct resolvers *r;

	/* the implicit "default" section only exists, it never opens a socket
	 * unless something resolves through it, which is rejected below
	 */
	list_for_each_entry(r, &sec_resolvers, list)
		if (!r->conf.implicit)
			return 1;
	return 0;
}

static int g_ring(const void *obj)
{
	struct sink *sink;

	/* "ring" sections own a forwarding proxy, built-in sinks do not */
	list_for_each_entry(sink, &sink_list, sink_list)
		if (sink->forward_px)
			return 1;
	return 0;
}

static int g_log_forward(const void *obj)
{
	return cfg_log_forward != NULL;
}

/* set from the parsed configuration, before HAProxy's CPU policy fills the
 * CPU map on its own
 */
static int smux_cpu_map_configured;

void socket_mux_note_parsed_config(void)
{
#ifdef USE_CPU_AFFINITY
	smux_cpu_map_configured = cpu_map_configured();
#endif
}

static int g_cpu_map(const void *obj)
{
	return smux_cpu_map_configured;
}

static int g_external_check(const void *obj)
{
	return global.external_check != 0;
}

static int g_multi_queue(const void *obj)
{
	return !!(global.tune.options & GTUNE_LISTENER_MQ_ANY);
}

static int g_idle_pool_shared(const void *obj)
{
	return !!(global.tune.options & GTUNE_IDLE_POOL_SHARED);
}

static int g_takeover(const void *obj)
{
	return global.tune.tg_takeover != NO_THREADGROUP_TAKEOVER;
}

static int g_edge_triggered(const void *obj)
{
	return !!(global.tune.options & GTUNE_FD_ET);
}

static int g_socket_buffers(const void *obj)
{
	return global.tune.client_sndbuf || global.tune.client_rcvbuf ||
	       global.tune.server_sndbuf || global.tune.server_rcvbuf ||
	       global.tune.frontend_sndbuf || global.tune.frontend_rcvbuf ||
	       global.tune.backend_sndbuf || global.tune.backend_rcvbuf;
}

static int g_notsent_lowat(const void *obj)
{
	return global.tune.client_notsent_lowat || global.tune.server_notsent_lowat;
}

/* main() applies these before the owners start, so each owner would bind
 * its listeners and initialize its engine without the privileges and
 * outside of the file system HAProxy was started with.
 */
static int g_chroot(const void *obj)
{
	return global.chroot != NULL;
}

static int g_uid(const void *obj)
{
	return global.uid != 0;
}

static int g_gid(const void *obj)
{
	return global.gid != 0;
}

static const struct smux_rule smux_global_rules[] = {
	{ "threads",              "'nbthread' different from 'thread-groups' (each network owner is one thread group)", g_threads },
	{ "owners",               "'nbthread' above " SMUX_STR(SOCKET_MUX_MAX_OWNERS) " (the number of network owners this backend runs)", g_owners },
#if defined(USE_SEASTAR) || defined(NET_MUX_TEST_SHARDS)
	{ "seastar-shards",       "a number of Seastar shards ('--smp', every CPU by default) other than 'nbthread' (each shard needs its own network owner and listener)", g_shards },
#endif
#if defined(USE_MTCP) || defined(NET_MUX_TEST_MTCP_CORES)
	{ "mtcp-cores",           "a number of mTCP cores ('num_cores' of the mTCP configuration) other than 'nbthread' (each core needs its own network owner)", g_mtcp_cores },
#endif
	{ "stats-socket",         "'stats socket' (the CLI indexes other owners' descriptors)", g_stats_socket },
	{ "peers",                "'peers' sections",              g_peers },
	{ "mailers",              "'mailers' sections",            g_mailers },
	{ "resolvers",            "'resolvers' sections",          g_resolvers },
	{ "ring",                 "'ring' sections",               g_ring },
	{ "log-forward",          "'log-forward' sections",        g_log_forward },
	{ "cpu-map",              "'cpu-map' (the engine's executor places its owners)", g_cpu_map },
	{ "external-check",       "'external-check'",              g_external_check },
	{ "listener-multi-queue", "'tune.listener.multi-queue' (connections would move to other owners)", g_multi_queue },
	{ "idle-pool-shared",     "'tune.idle-pool.shared on' (connections would move to other owners)", g_idle_pool_shared },
	{ "takeover-other-tg-connections", "'tune.takeover-other-tg-connections'", g_takeover },
	{ "fd-edge-triggered",    "'tune.fd.edge-triggered on' (polling is level-triggered only)", g_edge_triggered },
	{ "socket-buffers",       "'tune.rcvbuf.*' and 'tune.sndbuf.*'", g_socket_buffers },
	{ "notsent-lowat",        "'tune.*.notsent-lowat'",        g_notsent_lowat },
	{ "chroot",               "'chroot' (the owners bind and start their engine after it)", g_chroot },
	{ "uid",                  "'uid' and 'user' (the owners bind and start their engine after the switch)", g_uid },
	{ "gid",                  "'gid' and 'group' (the owners bind and start their engine after the switch)", g_gid },
	{ NULL }
};

/* logger rules, <obj> is a struct logger */

static int l_fd(const void *obj)
{
	return ((const struct logger *)obj)->target.type == LOG_TARGET_FD;
}

static int l_ring(const void *obj)
{
	return ((const struct logger *)obj)->target.type == LOG_TARGET_BUFFER;
}

static int l_backend(const void *obj)
{
	return ((const struct logger *)obj)->target.type == LOG_TARGET_BACKEND;
}

static const struct smux_rule smux_logger_rules[] = {
	{ "log-fd",      "logging to a file descriptor, stdout or stderr", l_fd },
	{ "log-ring",    "logging to a ring",                             l_ring },
	{ "log-backend", "logging to a backend",                          l_backend },
	{ NULL }
};

/* proxy rules, <obj> is a struct proxy */

static int p_mode(const void *obj)
{
	const struct proxy *px = obj;

	return px->mode != PR_MODE_TCP && px->mode != PR_MODE_HTTP;
}

static int p_splice(const void *obj)
{
	return !!(((const struct proxy *)obj)->options2 & PR_O2_SPLIC_ANY);
}

static int p_nolinger(const void *obj)
{
	return !!(((const struct proxy *)obj)->options & PR_O_TCP_NOLING);
}

static int p_tcpka(const void *obj)
{
	return !!(((const struct proxy *)obj)->options & (PR_O_TCP_CLI_KA | PR_O_TCP_SRV_KA));
}

static int p_transparent(const void *obj)
{
	return !!(((const struct proxy *)obj)->options & PR_O_TRANSP);
}

static int p_dispatch(const void *obj)
{
	const struct proxy *px = obj;

	/* the protocol connect_server() will use for the dispatch address */
	return (px->options & PR_O_DISPATCH) &&
	       protocol_lookup(px->dispatch_addr.ss_family, PROTO_TYPE_STREAM, 0) != &proto_tcpv4;
}

static int p_source(const void *obj)
{
	const struct proxy *px = obj;

	return px->conn_src.opts || px->conn_src.iface_name;
}

static int p_stats(const void *obj)
{
	return ((const struct proxy *)obj)->uri_auth != NULL;
}

static int p_external_check(const void *obj)
{
	return (((const struct proxy *)obj)->options2 & PR_O2_CHK_ANY) == PR_O2_EXT_CHK;
}

static int p_h2_upgrade(const void *obj)
{
	const struct proxy *px = obj;

	return (px->cap & PR_CAP_FE) && (px->no_options2 & PR_O2_NO_H2_UPGRADE);
}

static int p_spoe(const void *obj)
{
	const struct proxy *px = obj;
	const struct flt_conf *fconf;

	list_for_each_entry(fconf, &px->filter_configs, list)
		if (fconf->id == spoe_filter_id)
			return 1;
	return 0;
}

static const struct smux_rule smux_proxy_rules[] = {
	{ "proxy-mode",         "modes other than 'tcp' and 'http'", p_mode },
	{ "option-splice",      "'option splice-*'",                 p_splice },
	{ "option-nolinger",    "'option nolinger'",                 p_nolinger },
	{ "option-tcpka",       "'option tcpka', 'clitcpka' and 'srvtcpka'", p_tcpka },
	{ "option-transparent", "'option transparent'",              p_transparent },
	{ "dispatch-address",   "'dispatch' to addresses other than a literal IPv4 TCP address (IPv6, unix, sockpair, ...)", p_dispatch },
	{ "source",             "'source'",                          p_source },
	{ "stats",              "'stats enable'",                    p_stats },
	{ "external-check",     "external health checks",            p_external_check },
	{ "h2-upgrade",         "'no option disable-h2-upgrade' (HTTP/2 is not supported)", p_h2_upgrade },
	{ "spoe",               "SPOE filters",                      p_spoe },
	{ NULL }
};

/* rule actions acting on the socket or opening other sockets */
static const char *const smux_actions[] = {
	"silent-drop", "set-mark", "set-fc-mark", "set-bc-mark",
	"set-tos", "set-fc-tos", "set-bc-tos", "set-src", "set-src-port",
	"set-dst", "set-dst-port", "do-resolve", "send-spoe-group", NULL
};

/* Returns the rejected action name used by <rule>, or NULL. */
static const char *smux_rule_action(const struct act_rule *rule)
{
	const char *const *name;

	if (rule->action == ACT_TCP_EXPECT_PX)
		return "expect-proxy";
	if (rule->action == ACT_TCP_EXPECT_CIP)
		return "expect-netscaler-cip";
	if (!rule->kw)
		return NULL;
	/* an explicit multiplexer, e.g. HTTP/2 */
	if (strcmp(rule->kw->kw, "switch-mode") == 0 && rule->arg.act.p[1])
		return "switch-mode-proto";
	for (name = smux_actions; *name; name++)
		if (strncmp(rule->kw->kw, *name, strlen(*name)) == 0)
			return *name;
	return NULL;
}

/* listener rules, <obj> is a struct listener */

#define LI(obj) ((const struct listener *)(obj))
#define BC(obj) (LI(obj)->bind_conf)

static int b_address(const void *obj)
{
	return LI(obj)->rx.proto != &proto_tcpv4 || LI(obj)->rx.addr.ss_family != AF_INET;
}

static int b_fd(const void *obj)
{
	return LI(obj)->rx.fd != -1 || (LI(obj)->rx.flags & RX_F_INHERITED);
}

static int b_threads(const void *obj)
{
	return my_popcountl(LI(obj)->rx.bind_thread) != 1 || !LI(obj)->rx.bind_tgroup;
}

static int b_shards(const void *obj)
{
	return LI(obj)->rx.shard_info || (LI(obj)->rx.flags & RX_F_MUST_DUP);
}

static int b_ssl(const void *obj)       { return !!(BC(obj)->options & BC_O_USE_SSL); }
static int b_proto(const void *obj)     { return BC(obj)->mux_proto != NULL; }
static int b_acc_proxy(const void *obj) { return !!(BC(obj)->options & BC_O_ACC_PROXY); }
static int b_acc_cip(const void *obj)   { return !!(BC(obj)->options & BC_O_ACC_CIP); }
static int b_foreign(const void *obj)   { return !!(BC(obj)->settings.options & RX_O_FOREIGN); }
static int b_interface(const void *obj) { return BC(obj)->settings.interface != NULL; }
static int b_namespace(const void *obj) { return BC(obj)->settings.netns != NULL; }
static int b_tfo(const void *obj)       { return !!(BC(obj)->options & BC_O_TCP_FO); }
static int b_defer(const void *obj)     { return !!(BC(obj)->options & BC_O_DEF_ACCEPT); }
static int b_mss(const void *obj)       { return BC(obj)->maxseg != 0; }
static int b_tcp_ut(const void *obj)    { return BC(obj)->tcp_ut != 0; }
static int b_nolinger(const void *obj)  { return !!(BC(obj)->options & BC_O_NOLINGER); }

static const struct smux_rule smux_bind_rules[] = {
	{ "bind-address",       "addresses other than IPv4 TCP (unix, abns, IPv6, UDP, QUIC, sockpair, rhttp)", b_address },
	{ "bind-fd",            "inherited listening descriptors ('fd@')", b_fd },
	{ "bind-threads",       "listeners shared by several threads", b_threads },
	{ "bind-shards",        "listeners shared by several thread groups ('shards', or no SO_REUSEPORT)", b_shards },
	{ "bind-ssl",           "'ssl'",                  b_ssl },
	{ "bind-proto",         "'proto'",                b_proto },
	{ "bind-accept-proxy",  "'accept-proxy'",         b_acc_proxy },
	{ "bind-accept-netscaler-cip", "'accept-netscaler-cip'", b_acc_cip },
	{ "bind-transparent",   "'transparent'",          b_foreign },
	{ "bind-interface",     "'interface'",            b_interface },
	{ "bind-namespace",     "'namespace'",            b_namespace },
	{ "bind-tfo",           "'tfo'",                  b_tfo },
	{ "bind-defer-accept",  "'defer-accept'",         b_defer },
	{ "bind-mss",           "'mss'",                  b_mss },
	{ "bind-tcp-ut",        "'tcp-ut'",               b_tcp_ut },
	{ "bind-nolinger",      "'nolinger'",             b_nolinger },
	{ NULL }
};

#undef BC
#undef LI

/* server rules, <obj> is a struct server */

#define SRV(obj) ((const struct server *)(obj))

static int s_address(const void *obj)
{
	/* the protocol connect_server() will use: plain TCP, not MPTCP */
	return SRV(obj)->addr.ss_family != AF_INET ||
	       protocol_lookup(AF_INET, PROTO_TYPE_STREAM, SRV(obj)->alt_proto) != &proto_tcpv4;
}

static int s_fqdn(const void *obj)
{
	return SRV(obj)->hostname || SRV(obj)->srvrq || SRV(obj)->resolvers_id;
}

/* checks are only marked configured by the post-checks, which run later */
static int s_check(const void *obj)    { return SRV(obj)->do_check || (SRV(obj)->check.state & CHK_ST_CONFIGURED); }
static int s_agent(const void *obj)    { return SRV(obj)->do_agent || (SRV(obj)->agent.state & CHK_ST_CONFIGURED); }
static int s_ssl(const void *obj)      { return SRV(obj)->use_ssl == 1; }
static int s_pp(const void *obj)       { return SRV(obj)->pp_opts != 0; }
static int s_proto(const void *obj)    { return SRV(obj)->mux_proto != NULL; }
static int s_tfo(const void *obj)      { return !!(SRV(obj)->flags & SRV_F_FASTOPEN); }
static int s_tcp_ut(const void *obj)   { return SRV(obj)->tcp_ut != 0; }
static int s_namespace(const void *obj){ return SRV(obj)->netns || (SRV(obj)->flags & SRV_F_USE_NS_FROM_PP); }
static int s_strict(const void *obj)   { return !!(SRV(obj)->flags & SRV_F_STRICT_MAXCONN); }
static int s_socks4(const void *obj)   { return !!(SRV(obj)->flags & SRV_F_SOCKS4_PROXY); }
static int s_source(const void *obj)   { return SRV(obj)->conn_src.opts || SRV(obj)->conn_src.iface_name; }
static int s_rhttp(const void *obj)    { return !!(SRV(obj)->flags & SRV_F_RHTTP); }

static const struct smux_rule smux_server_rules[] = {
	{ "server-address",       "addresses other than a literal IPv4 TCP address (IPv6, unix, MPTCP, ...)", s_address },
	{ "server-fqdn",          "server names resolved at run time", s_fqdn },
	{ "server-check",         "'check'",           s_check },
	{ "server-agent-check",   "'agent-check'",     s_agent },
	{ "server-ssl",           "'ssl'",             s_ssl },
	{ "server-send-proxy",    "'send-proxy'",      s_pp },
	{ "server-proto",         "'proto'",           s_proto },
	{ "server-tfo",           "'tfo'",             s_tfo },
	{ "server-tcp-ut",        "'tcp-ut'",          s_tcp_ut },
	{ "server-namespace",     "'namespace'",       s_namespace },
	{ "server-strict-maxconn", "'strict-maxconn'", s_strict },
	{ "server-socks4",        "'socks4'",          s_socks4 },
	{ "server-source",        "'source'",          s_source },
	{ "server-rhttp",         "reverse HTTP servers", s_rhttp },
	{ NULL }
};

#undef SRV

/* Reports every rule of <rules> hit by <obj>, located at <file>:<line> in
 * <where>. Returns the number of rejections.
 */
static int smux_apply(const struct smux_rule *rules, const void *obj,
                      const char *where, const char *file, int line)
{
	const struct smux_rule *rule;
	int hits = 0;

	for (rule = rules; rule->id; rule++) {
		if (!rule->hit(obj))
			continue;
		if (file)
			ha_alert("parsing [%s:%d] : %s: %s is not supported on socket-mux network owners [" SMUX_PREFIX ":%s].\n",
			         file, line, where, rule->what, rule->id);
		else
			ha_alert("%s: %s is not supported on socket-mux network owners [" SMUX_PREFIX ":%s].\n",
			         where, rule->what, rule->id);
		hits++;
	}
	return hits;
}

#ifdef SMUX_RESET_ENGINE
/* Prints a notice about the build, not about the configuration: quiet mode
 * does not hide it. ha_notice() records it in the startup logs.
 */
static void smux_build_notice(const char *msg)
{
	ha_notice("%s", msg);
	if ((global.mode & MODE_QUIET) && !(global.mode & MODE_VERBOSE)) {
		fprintf(stderr, "[NOTICE]   (%u) : %s", (uint)getpid(), msg);
		fflush(stderr);
	}
}
#endif

static int smux_check_loggers(struct list *loggers, const char *where)
{
	struct logger *logger;
	int hits = 0;

	list_for_each_entry(logger, loggers, list)
		hits += smux_apply(smux_logger_rules, logger, where, logger->conf.file, logger->conf.line);
	return hits;
}

static int smux_check_rules(struct list *rules, const struct proxy *px, const char *where)
{
	struct act_rule *rule;
	const char *name;
	int hits = 0;

	list_for_each_entry(rule, rules, list) {
		name = smux_rule_action(rule);
		if (!name)
			continue;
		ha_alert("parsing [%s:%d] : %s '%s': action '%s' is not supported on socket-mux network owners [" SMUX_PREFIX ":action-%s].\n",
		         rule->conf.file, rule->conf.line, where, px->id, name, name);
		hits++;
	}
	return hits;
}

static int smux_check_proxy(struct proxy *px)
{
	struct listener *l;
	struct server *srv;
	char *where = NULL;
	int hits = 0;

	memprintf(&where, "%s '%s'", proxy_type_str(px), px->id);
	hits += smux_apply(smux_proxy_rules, px, where ? where : px->id, px->conf.file, px->conf.line);
#ifndef SOCKET_MUX_TEST_KEEP_H2_UPGRADE
	/* HTTP/2 is not supported: HTTP/1 clients of a frontend, including a
	 * TCP one switching to HTTP, never upgrade to it, as with 'option
	 * disable-h2-upgrade'.
	 */
	if (px->cap & PR_CAP_FE)
		px->options2 |= PR_O2_NO_H2_UPGRADE;
#endif
	hits += smux_check_loggers(&px->loggers, where ? where : px->id);
	ha_free(&where);

	hits += smux_check_rules(&px->tcp_req.inspect_rules, px, "tcp-request content in");
	hits += smux_check_rules(&px->tcp_req.l4_rules, px, "tcp-request connection in");
	hits += smux_check_rules(&px->tcp_req.l5_rules, px, "tcp-request session in");
	hits += smux_check_rules(&px->tcp_rep.inspect_rules, px, "tcp-response content in");
	hits += smux_check_rules(&px->http_req_rules, px, "http-request in");
	hits += smux_check_rules(&px->http_res_rules, px, "http-response in");
	hits += smux_check_rules(&px->http_after_res_rules, px, "http-after-response in");

	list_for_each_entry(l, &px->conf.listeners, by_fe) {
		memprintf(&where, "'bind %s' in %s '%s'", l->bind_conf->arg, proxy_type_str(px), px->id);
		hits += smux_apply(smux_bind_rules, l, where ? where : px->id, l->bind_conf->file, l->bind_conf->line);
		ha_free(&where);
	}

	for (srv = px->srv; srv; srv = srv->next) {
		memprintf(&where, "server '%s/%s'", px->id, srv->id);
		hits += smux_apply(smux_server_rules, srv, where ? where : srv->id, srv->conf.file, srv->conf.line);
		ha_free(&where);
	}
	return hits;
}

int socket_mux_check_config(void)
{
	struct proxy *px;
	int hits = 0;

	hits += smux_apply(smux_global_rules, NULL, "global section", NULL, 0);
	hits += smux_check_loggers(&global.loggers, "global section");

	for (px = proxies_list; px; px = px->next) {
		/* internal proxies are only used by rejected features */
		if (px->cap & PR_CAP_INT)
			continue;
		hits += smux_check_proxy(px);
	}

	if (hits) {
		ha_alert("%d configuration element%s cannot run on socket-mux network owners.\n",
		         hits, hits > 1 ? "s" : "");
		return ERR_ALERT | ERR_FATAL;
	}
#ifdef SMUX_RESET_ENGINE
	smux_build_notice("abortive closes end with an orderly FIN instead of a reset: " SMUX_RESET_ENGINE
	                  " [" SMUX_PREFIX ":fin-for-reset].\n");
#endif
	return ERR_NONE;
}

int socket_mux_check_modes(int mode, const char *old_unixsocket, int nb_oldpids)
{
	int hits = 0;

	if (mode & MODE_DAEMON) {
		ha_alert("daemon mode ('-D' or 'daemon') is not supported on socket-mux network owners [" SMUX_PREFIX ":daemon].\n");
		hits++;
	}
	if (mode & MODE_MWORKER) {
		ha_alert("master-worker mode ('-W', '-Ws' or 'master-worker') is not supported on socket-mux network owners [" SMUX_PREFIX ":master-worker].\n");
		hits++;
	}
	if (old_unixsocket) {
		ha_alert("listener transfer ('-x') is not supported on socket-mux network owners [" SMUX_PREFIX ":socket-transfer].\n");
		hits++;
	}
	if (nb_oldpids) {
		ha_alert("signaling old processes ('-sf' or '-st') is not supported on socket-mux network owners [" SMUX_PREFIX ":old-pids].\n");
		hits++;
	}
	return hits;
}

/*
 * Local variables:
 *  c-indent-level: 8
 *  c-basic-offset: 8
 * End:
 */
