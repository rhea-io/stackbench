/*
 * Copyright 2013-16 Board of Trustees of Stanford University
 * Copyright 2013-16 Ecole Polytechnique Federale Lausanne (EPFL)
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy
 * of this software and associated documentation files (the "Software"), to deal
 * in the Software without restriction, including without limitation the rights
 * to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
 * copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in
 * all copies or substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
 * IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
 * FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
 * AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
 * LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN
 * THE SOFTWARE.
 */

/*
 * cfg.c - configuration parameters
 *
 * parsing of the configuration file parameters. All existing parameters are
 * defined in struct config_tbl, along with their respective handlers.
 * In order to add a parameter, add a corresponding entry to config_tbl along
 * with an appropriate handler which will store the setting into the global
 * settings data struct.
 */

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <getopt.h>
#include <inttypes.h>
#include <libconfig.h>	/* provides hierarchical config file parsing */

#include <ix/ethqueue.h>
#include <ix/log.h>
#include <ix/types.h>
#include <ix/cfg.h>
#include <ix/cpu.h>

#include <net/ethernet.h>
#include <net/ip.h>

#include <lwipopts.h>	/* TCP_SND_QUEUELEN */


#define DEFAULT_CONF_FILE "./ix.conf"

struct cfg_parameters CFG;

extern int net_cfg(void);
extern int arp_insert(struct ip_addr *addr, struct eth_addr *mac);

static config_t cfg;
static char config_file[256];

static int parse_host_addr(void);
static int parse_gateway_addr(void);
static int parse_arp(void);
static int parse_target_hint(void);
static int parse_target_hint_core(void);
static int parse_target_hint_flow(void);
static int parse_target_hint_rss(void);
static int parse_devices(void);
static int parse_cpu(void);
static int parse_batch(void);
static int parse_loader_path(void);
static int parse_send_buffer(void);
static int parse_recv_buffer(void);
static int parse_mtu(void);
static int parse_tx_descriptor(void);
static int parse_rx_descriptor(void);
static int parse_maximum_flow(void);
static int parse_timestamp(void);
static int parse_packet_buffers(void);
static int parse_pbufs(void);
static int parse_tcp_segs(void);
static int parse_sock_bufs(void);

struct config_vector_t {
	const char *name;
	int (*f)(void);
};

static struct config_vector_t config_tbl[] = {
	{ "host_addr",    parse_host_addr},
	{ "gateway_addr", parse_gateway_addr},
	{ "arp",          parse_arp},
	{ "devices", 	  parse_devices},
	{ "cpu",          parse_cpu},
	{ "batch",        parse_batch},
	{ "loader_path",  parse_loader_path},
	{ "target_hint",  parse_target_hint},
	{ "target_hint_core",  parse_target_hint_core},
	{ "target_hint_flow", parse_target_hint_flow},
	{ "target_hint_rss", parse_target_hint_rss},
	{ "send_buffer",   parse_send_buffer},
	{ "recv_buffer",   parse_recv_buffer},
	{ "mtu",           parse_mtu},
	{ "tx_descriptor", parse_tx_descriptor},
	{ "rx_descriptor", parse_rx_descriptor},
	{ "maximum_flow", parse_maximum_flow},
	{ "timestamp", 	  parse_timestamp},
	{ "packet_buffers", parse_packet_buffers},
	{ "pbufs",         parse_pbufs},
	{ "tcp_segs",      parse_tcp_segs},
	{ "sock_bufs",     parse_sock_bufs},
	{ NULL,           NULL}
};

/**
 * IMPORTANT NOTE about the following parsers: libconfig allocates memory on
 * any 'xx_lookup' calls. According to the docs this memory is managed by the
 * lib and freed "when the setting is destroyed or when the setting’s value
 * is changed; the string must not be freed by the caller."
 * FIXME: ensure the above is true.
*/

static int str_to_eth_addr(const char *src, unsigned char *dst)
{
	struct eth_addr tmp;

	if (sscanf(src, "%hhx:%hhx:%hhx:%hhx:%hhx:%hhx",
		   &tmp.addr[0], &tmp.addr[1], &tmp.addr[2],
		   &tmp.addr[3], &tmp.addr[4], &tmp.addr[5]) != 6)
		return -EINVAL;
	memcpy(dst, &tmp, sizeof(tmp));
	return 0;
}

/**
 * str_to_ip - converts char ip in presentation format to binary format
 * @src: the ip address in presentation format
 * @dst: the buffer to store the 32bit result
 * */
static int str_to_ip_addr(const char *src, unsigned char *dst)
{
	uint32_t addr;
	unsigned char a, b, c, d;
	if (sscanf(src, "%hhu.%hhu.%hhu.%hhu", &a, &b, &c, &d) != 4) {
		return -EINVAL;
	}
	addr = MAKE_IP_ADDR(a, b, c, d);
	memcpy(dst, &addr, sizeof(addr));
	return 0;
}

static int parse_arp(void)
{
	const config_setting_t *arp = NULL, *entry = NULL;
	int i, ret;

	arp = config_lookup(&cfg, "arp");
	if (!arp) {
		log_info("no static arp entries defined in config\n");
		return 0;
	}
	for (i = 0; i < config_setting_length(arp); ++i) {
		const char *ip = NULL, *mac = NULL;
		struct ip_addr ipaddr;
		struct eth_addr macaddr;
		entry = config_setting_get_elem(arp, i);
		config_setting_lookup_string(entry, "ip", &ip);
		config_setting_lookup_string(entry, "mac", &mac);
		if (!ip || !mac)
			return -EINVAL;
		if (str_to_ip_addr(ip, (void *)&ipaddr))
			return -EINVAL;
		if (str_to_eth_addr(mac, (void *)&macaddr))
			return -EINVAL;

		if (CFG.static_arp_entries == (sizeof(CFG.arp_config_table) / sizeof(CFG.arp_config_table[0])))
			return -EINVAL;

		CFG.arp_config_table[CFG.static_arp_entries].addr.addr = ipaddr.addr;
		CFG.arp_config_table[CFG.static_arp_entries].mac = macaddr;
		CFG.static_arp_entries++;
	}
	return 0;
}

static int parse_target_hint(void) {
	char *parsed = NULL, *ip = NULL, *port = NULL, *bitmask = NULL;

	config_lookup_string(&cfg, "target_hint", (const char **)&parsed);
	if (!parsed) {
		return 0;
	}

	fprintf(stderr, "got target hint: %s\n", parsed);

	/* IP */
	ip = strtok(parsed, ":");
	if (!ip) {
		return -EINVAL;
	}

	fprintf(stderr, "got target ip: %s\n", ip);

	if (str_to_ip_addr(ip, (void *)&CFG.target_hint_addr)) {
		return -EINVAL;
	}

	port = strtok(NULL, "\0");
	fprintf(stderr, "got target port: %s\n", port);

	if (!port || !atoi(port)) {
		return -EINVAL;
	}

	CFG.target_hint_port = atoi(port);
	return 0;
}

static int parse_target_hint_core(void)
{
	char *parsed = NULL;
	int ret;

	ret = config_lookup_int(&cfg, "target_hint_core", &CFG.target_hint_core);
	if (ret == CONFIG_FALSE) {
		CFG.target_hint_core = 0;
	}
	return 0;
}

static int parse_target_hint_flow(void)
{
	char *parsed = NULL;
	int ret;

	ret = config_lookup_int(&cfg, "target_hint_flow", &CFG.target_hint_flow);
	if (ret == CONFIG_FALSE) {
		CFG.target_hint_flow = 0;
	}
	return 0;
}

static int parse_target_hint_rss(void)
{
	char *parsed = NULL;
	int ret;

	ret = config_lookup_string(&cfg, "target_hint_rss", (const char **) &parsed);

	if (!parsed)
		return 0;

	fprintf(stderr, "got target rss: %s\n", parsed);

	strncpy(CFG.target_hint_rss, parsed, sizeof(CFG.target_hint_rss));
	return 0;
}

static int parse_gateway_addr(void)
{
	char *parsed = NULL;

	config_lookup_string(&cfg, "gateway_addr", (const char **)&parsed);
	if (!parsed)
		return -EINVAL;
	if (str_to_ip_addr(parsed, (void *)&CFG.gateway_addr))
		return -EINVAL;
	return 0;
}

static int parse_host_addr(void)
{
	char *parsed = NULL, *ip = NULL, *bitmask = NULL;

	config_lookup_string(&cfg, "host_addr", (const char **)&parsed);
	if (!parsed)
		return -EINVAL;
	/* IP */
	ip = strtok(parsed, "/");
	if (!ip)
		return -EINVAL;
	if (str_to_ip_addr(ip, (void *)&CFG.host_addr))
		return -EINVAL;
	/* netmask */
	bitmask = strtok(NULL, "\0");
	if (!bitmask || !atoi(bitmask))
		return -EINVAL;
	CFG.mask = ~(0xFFFFFFFF >> atoi(bitmask));
	/* broadcast */
	CFG.broadcast_addr.addr = CFG.host_addr.addr | ~CFG.mask;
	return 0;
}

static int add_dev(const char *dev)
{
       if (CFG.num_ethdev >= CFG_MAX_ETHDEV)
               return -E2BIG;
       strcpy(CFG.ethdev[CFG.num_ethdev++], dev);
		printf("get device: %s, device: %s\n", dev, CFG.ethdev[0]);
       return 0;
}

static int parse_devices(void)
{
       const config_setting_t *devs = NULL;
       const char *dev = NULL;
       int i, ret;

		CFG.num_ethdev = 0;

       devs = config_lookup(&cfg, "devices");
       if (!devs)
               return -EINVAL;
       dev = config_setting_get_string(devs);
       if (dev)
               return add_dev(dev);
       for (i = 0; i < config_setting_length(devs); ++i) {
               dev = NULL;
               dev = config_setting_get_string_elem(devs, i);
               ret = add_dev(dev);
               if (ret)
                       return ret;
       }
       return 0;
}

static int add_cpu(int cpu)
{
	int i;

	if (cpu < 0 || cpu >= cpu_count) {
		log_err("cfg: cpu %d is invalid (min:0 max:%d)\n",
			cpu, cpu_count);
		return -EINVAL;
	}
	for (i = 0; i < CFG.num_cpus; i++) {
		if (CFG.cpu[i] == cpu)
			return 0;
	}
	if (CFG.num_cpus >= CFG_MAX_CPU)
		return -E2BIG;
	CFG.cpu[CFG.num_cpus++] = (uint32_t)cpu;
	return 0;
}

static int parse_cpu(void)
{
	int i, ret, cpu = -1;
	config_setting_t *cpus = NULL;

	cpus = config_lookup(&cfg, "cpu");
	if (!cpus) {
		return -EINVAL;
	}
	if (!config_setting_get_elem(cpus, 0)) {
		cpu = config_setting_get_int(cpus);
		return add_cpu(cpu);
	}
	for (i = 0; i < config_setting_length(cpus); ++i) {
		cpu = config_setting_get_int_elem(cpus, i);
		ret = add_cpu(cpu);
		if (ret) {
			return ret;
		}
	}

	log_info("init: activate %d cores\n", CFG.num_cpus);
	return 0;
}

static int parse_batch(void)
{
	int batch = -1;
	config_lookup_int(&cfg, "batch", &batch);
	if (!batch || batch <= 0) {
		return -EINVAL;
	}
	eth_rx_max_batch = batch;
	return 0;
}

static int parse_loader_path(void)
{
	char *parsed = NULL;

	config_lookup_string(&cfg, "loader_path", (const char **)&parsed);
	if (!parsed)
		return -EINVAL;
	strncpy(CFG.loader_path, parsed, sizeof(CFG.loader_path));
	CFG.loader_path[sizeof(CFG.loader_path) - 1] = '\0';
	return 0;
}

static int parse_send_buffer(void)
{
	char *parsed = NULL;
	int ret = 0;

	ret = config_lookup_int(&cfg, "send_buffer", &CFG.send_buffer);
	if (ret == CONFIG_FALSE)
		CFG.send_buffer = CFG_DEFAULT_SEND_BUFFER;

	logk(LOG_INFO, "set the length of send buffer to %d\n", CFG.send_buffer);
	return 0;
}

static int parse_recv_buffer(void)
{
	char *parsed = NULL;
	int ret = 0;

	ret = config_lookup_int(&cfg, "recv_buffer", &CFG.recv_buffer);
	if (ret == CONFIG_FALSE) {
		CFG.recv_buffer = CFG_DEFAULT_RECV_BUFFER;
	}

	logk(LOG_INFO, "set the length of send buffer to %d\n", CFG.recv_buffer);

	return 0;
}

static int parse_mtu(void)
{
	char *parsed = NULL;
	int ret;

	ret = config_lookup_int(&cfg, "mtu", &CFG.mtu);
	if (ret == CONFIG_FALSE) {
		CFG.mtu = CFG_DEFAULT_MTU;
	}
	return 0;
}

static int parse_rx_descriptor(void)
{
	char *parsed = NULL;
	int ret;

	ret = config_lookup_int(&cfg, "rx_descriptor", &CFG.rx_descriptor);
	if (ret == CONFIG_FALSE) {
		CFG.rx_descriptor = CFG_DEFAULT_RX_DESCRIPTOR;
	}
	return 0;
}

static int parse_tx_descriptor(void)
{
	char *parsed = NULL;
	int ret;

	ret = config_lookup_int(&cfg, "tx_descriptor", &CFG.tx_descriptor);
	if (ret == CONFIG_FALSE) {
		CFG.tx_descriptor = CFG_DEFAULT_TX_DESCRIPTOR;
	}
	return 0;
}

static int parse_maximum_flow(void)
{
	char *parsed = NULL;
	int ret;

	ret = config_lookup_int(&cfg, "maximum_flow", &CFG.maximum_flow);
	if (ret == CONFIG_FALSE) {
		CFG.maximum_flow = CFG_DEFAULT_MAXIMUM_FLOW;
	}
	return 0;
}

static int parse_timestamp(void)
{
	char *parsed = NULL;
	int ret;

	ret = config_lookup_int(&cfg, "timestamp", &CFG.timestamp);
	if (ret == CONFIG_FALSE) {
		CFG.timestamp = 0;
	}
	return 0;
}

/* The size @name of a pool, a positive integer, or @def without it. */
static int parse_pool(const char *name, int *size, int def)
{
	const config_setting_t *setting = config_lookup(&cfg, name);

	/* 0 for a setting of another type */
	*size = setting ? config_setting_get_int(setting) : def;
	if (*size <= 0) {
		log_err("cfg: %s is not a positive integer\n", name);
		return -EINVAL;
	}
	return 0;
}

static int parse_packet_buffers(void)
{
	CFG.packet_buffers_given = config_lookup(&cfg, "packet_buffers") != NULL;
	return parse_pool("packet_buffers", &CFG.packet_buffers, CFG_DEFAULT_PACKET_BUFFERS);
}

static int parse_pbufs(void)
{
	return parse_pool("pbufs", &CFG.pbufs, CFG_DEFAULT_PBUFS);
}

static int parse_tcp_segs(void)
{
	return parse_pool("tcp_segs", &CFG.tcp_segs, CFG_DEFAULT_TCP_SEGS);
}

static int parse_sock_bufs(void)
{
	return parse_pool("sock_bufs", &CFG.sock_bufs, CFG_DEFAULT_SOCK_BUFS);
}

/*
 * check_pools - refuses a packet pool that can outrun the pools behind it
 *
 * A received segment holds a packet buffer until the application reads it, and
 * with it a pbuf (dp/lwip/misc.c tcp_input_tmp()) and a tcp_seg while out of
 * order, then a sock_buf (sockets/events.c on_tcp_recv()), without which IX
 * panics. Beside a pbuf and a tcp_seg for every packet buffer, one connection's
 * full send queue must fit: at least two pbufs a segment.
 */
static int check_pools(void)
{
	const struct {
		const char *name;
		long size, sending;
	} pools[] = {
		{ "pbufs", CFG.pbufs, TCP_SND_QUEUELEN },
		{ "tcp_segs", CFG.tcp_segs, TCP_SND_QUEUELEN / 2 },
		{ "sock_bufs", CFG.sock_bufs, 0 },
	};
	unsigned int i;

	for (i = 0; i < sizeof(pools) / sizeof(pools[0]); i++) {
		if (pools[i].size < CFG.packet_buffers + pools[i].sending) {
			log_err("cfg: %s %ld is below the %ld that %d packet_buffers need\n", pools[i].name,
				pools[i].size, CFG.packet_buffers + pools[i].sending, CFG.packet_buffers);
			return -EINVAL;
		}
	}
	return 0;
}

static int parse_conf_file(const char *path)
{
	int ret, i;

	log_info("using config :'%s'\n", path);
	config_init(&cfg);
	if (!config_read_file(&cfg, path)) {
		fprintf(stderr, "%s:%d - %s\n",
			config_error_file(&cfg),
			config_error_line(&cfg),
			config_error_text(&cfg));
		config_destroy(&cfg);
		return -EINVAL;
	}

	for (i = 0; config_tbl[i].name; ++i) {
		if (config_tbl[i].f) {
			ret = config_tbl[i].f();
			if (ret) {
				log_err("error parsing parameter '%s'\n",
					config_tbl[i].name);
				config_destroy(&cfg);
				return ret;
			}
		}
	}
	config_destroy(&cfg);
	return 0;
}

static void usage(char *argv[])
{
	fprintf(stderr, "Usage : %s [option] -- ...\n"
		"\n"
		"Options\n"
		"--config|-c [CONFIG_FILE]\n"
		"\tUse CONFIG_FILE as default config.\n"
		"--log|-l\n"
		"\tSets log level: 0:EMERG, 1:CRIT, 2:ERR, 3:WARN, 4:INFO, 5:DEBUG. Default: 5\n"
		, argv[0]);
}

static int parse_arguments(int argc, char *argv[], int *args_parsed)
{
	int c, ret;
	static struct option long_options[] = {
		{"config", required_argument, NULL, 'c'},
		{"log", required_argument, NULL, 'l'},
		{NULL, 0, NULL, 0}
	};
	static const char *optstring = "c:l:";
	optind = 0;
	while (true) {
		c = getopt_long(argc, argv, optstring, long_options, NULL);
		if (c == -1)
			break;

		switch (c) {
		case 'c':
			strncpy(config_file, optarg, sizeof(config_file));
			config_file[sizeof(config_file) - 1] = '\0';
			break;
		case 'l':
			if (atoi(optarg) < 0 || atoi(optarg) > 5) {
				fprintf(stderr, "cfg: invalid log parameter");
				ret = -EINVAL;
				goto fail;
			}
			max_loglevel = atoi(optarg);
			break;
		default:
			fprintf(stderr, "cfg: invalid command option %x\n", c);
			ret = -EINVAL;
			goto fail;
		}
	}
	*args_parsed = optind;
	return 0;

fail:
	usage(argv);
	return ret;
}

/**
 * cfg_init - parses configuration arguments and files
 * @argc: the number of arguments
 * @argv: the argument vector
 * @args_parsed: a pointer to store the number of arguments parsed
 *
 * Returns 0 if successful, otherwise fail.
 */
int cfg_init(int argc, char *argv[], int *args_parsed)
{
	int ret;
	sprintf(config_file, DEFAULT_CONF_FILE);

	ret = parse_arguments(argc, argv, args_parsed);
	if (ret)
		return ret;
	ret = parse_conf_file(config_file);
	if (ret)
		return ret;
	ret = check_pools();
	if (ret)
		return ret;
	ret = net_cfg();
	if (ret)
		return ret;
	return 0;
}
