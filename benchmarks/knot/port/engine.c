#include "knot_bench.h"

#include <assert.h>
#include <pthread.h>
#include <stdlib.h>
#include <time.h>
#include <urcu.h>

#include "contrib/mempattern.h"
#include "contrib/ucw/mempool.h"
#include "knot/common/log.h"
#include "knot/conf/conf.h"
#include "knot/nameserver/process_query.h"
#include "knot/server/server.h"
#include "knot/zone/adjust.h"
#include "knot/zone/zonefile.h"
#include "libknot/libknot.h"

struct kb_engine {
	server_t server;
	zone_t **zones;
	size_t zone_count;
};
struct kb_query {
	knot_mm_t mm;
	struct mempool pool;
	bool native_tls;
};

/* A worker without native TLS of its own answers on whichever native thread
 * carries it, one of Caladan's kthreads. Each registers with RCU at its first
 * query and stays registered until it ends, as Knot's threads do. */
static pthread_key_t reader;
static pthread_once_t reader_once = PTHREAD_ONCE_INIT;
static void reader_end(void *registered) { (void)registered; rcu_unregister_thread(); }
static void reader_init(void)
{
	if (pthread_key_create(&reader, reader_end) != 0) { abort(); }
}
static void reader_begin(void)
{
	if (pthread_getspecific(reader) == NULL) {
		rcu_register_thread();
		if (pthread_setspecific(reader, &reader) != 0) { abort(); }
	}
}

static void *pool_alloc(void *pool, size_t size) { return mp_alloc(pool, size); }
static void pool_free(void *ptr) { (void)ptr; }

static bool configured(conf_val_t value)
{
	return value.code == KNOT_EOK;
}

static int load_zones(struct kb_engine *engine)
{
	conf_t *cfg = conf();
	conf_iter_t it = conf_iter(cfg, C_ZONE);
	int result = KNOT_EINVAL;
	for (; it.code == KNOT_EOK; conf_iter_next(cfg, &it)) {
		conf_val_t id = conf_iter_id(cfg, &it);
		const knot_dname_t *name = conf_dname(&id);
		conf_val_t signing = conf_zone_get(cfg, C_DNSSEC_SIGNING, name);
		conf_val_t catalog = conf_zone_get(cfg, C_CATALOG_ROLE, name);
		if (conf_bool(&signing) || conf_opt(&catalog) != CATALOG_ROLE_NONE ||
		    configured(conf_zone_get(cfg, C_MODULE, name)) ||
		    configured(conf_zone_get(cfg, C_MASTER, name)) ||
		    configured(conf_zone_get(cfg, C_NOTIFY, name))) {
			result = KNOT_ENOTSUP;
			break;
		}
		zone_t *zone = zone_new(name);
		if (zone == NULL) {
			result = KNOT_ENOMEM;
			break;
		}
		zone->server = &engine->server;
		zone_skip_t skip = { 0 };
		conf_val_t conf_skip = conf_zone_get(cfg, C_ZONEFILE_SKIP, name);
		result = zone_skip_from_conf(&skip, &conf_skip);
		if (result == KNOT_EOK) {
			char *file = conf_zonefile(cfg, name);
			conf_val_t ttl = conf_zone_get(cfg, C_DEFAULT_TTL, name);
			zloader_t loader = { 0 };
			sem_handler_t handler = { .cb = err_handler_logger };
			result = zonefile_open(&loader, file, name, conf_int(&ttl), SEMCHECK_MANDATORY_ONLY,
			                       &handler, time(NULL), &skip);
			free(file);
			if (result == KNOT_EOK) {
				zone->contents = zonefile_load(&loader, 1);
				zonefile_close(&loader);
				result = zone->contents ? zone_adjust_full(zone->contents, 1) : KNOT_EINVAL;
			}
			zone_skip_free(&skip);
		}
		if (result == KNOT_EOK) {
			zone_tree_it_t nodes = { 0 };
			result = zone_tree_it_double_begin(zone->contents->nodes, zone->contents->nsec3_nodes, &nodes);
			for (; result == KNOT_EOK && !zone_tree_it_finished(&nodes); zone_tree_it_next(&nodes)) {
				zone_node_t *node = zone_tree_it_val(&nodes);
				if (node_rdataset(node, KNOT_RRTYPE_RRSIG) ||
				    node_rdataset(node, KNOT_RRTYPE_NSEC) ||
				    node_rdataset(node, KNOT_RRTYPE_NSEC3) ||
				    node_rdataset(node, KNOT_RRTYPE_NSEC3PARAM)) {
					result = KNOT_ENOTSUP;
					break;
				}
			}
			zone_tree_it_free(&nodes);
		}
		if (result == KNOT_EOK) {
			result = knot_zonedb_insert(engine->server.zone_db, zone);
		}
		if (result != KNOT_EOK) {
			zone_free(&zone);
			break;
		}
		engine->zones[engine->zone_count++] = zone;
	}
	conf_iter_finish(cfg, &it);
	return result;
}

struct kb_engine *kb_engine_load(const char *path)
{
	/* This runs only on the native controller, before managed workers exist. */
	pthread_once(&reader_once, reader_init);
	log_init();
	for (int target = LOG_TARGET_SYSLOG; target <= LOG_TARGET_STDOUT; ++target) {
		log_levels_set(target, LOG_SOURCE_ANY, 0);
	}
	dnssec_crypto_init();
	conf_t *cfg = NULL;
	struct kb_engine *engine = calloc(1, sizeof(*engine));
	if (engine == NULL) {
		dnssec_crypto_cleanup();
		log_close();
		return NULL;
	}
	int ret = conf_new(&cfg, conf_schema, NULL, 16 * 1024 * 1024, CONF_FNONE);
	if (ret == KNOT_EOK) {
		ret = conf_import(cfg, path, IMPORT_FILE | IMPORT_REINIT_CACHE);
	}
	if (ret == KNOT_EOK &&
	    (configured(conf_default_get(cfg, C_GLOBAL_MODULE)) ||
	     configured(conf_get(cfg, C_SRV, C_LISTEN_TLS)) ||
	     configured(conf_get(cfg, C_SRV, C_LISTEN_QUIC)) ||
	     configured(conf_get(cfg, C_XDP, C_LISTEN)))) {
		ret = KNOT_ENOTSUP;
	}
	if (ret != KNOT_EOK) {
		fprintf(stderr, "Knot configuration rejected: %s\n", knot_strerror(ret));
		conf_free(cfg);
		free(engine);
		dnssec_crypto_cleanup();
		log_close();
		return NULL;
	}
	conf_update(cfg, CONF_UPD_FNONE);
	engine->server.zone_db = knot_zonedb_new();
	size_t count = conf_id_count(cfg, C_ZONE);
	engine->zones = count ? calloc(count, sizeof(*engine->zones)) : NULL;
	if (engine->server.zone_db == NULL || engine->zones == NULL || load_zones(engine) != KNOT_EOK) {
		fprintf(stderr, "Knot static unsigned zone load failed\n");
		kb_engine_free(engine);
		return NULL;
	}
	return engine;
}

void kb_engine_free(struct kb_engine *engine)
{
	if (engine == NULL) {
		return;
	}
	/* Direct zone_free avoids the production zonedb shutdown's journal/zonefile
	 * flush. These immutable static zones have no background lifecycle. */
	for (size_t i = 0; i < engine->zone_count; ++i) {
		zone_free(&engine->zones[i]);
	}
	free(engine->zones);
	knot_zonedb_free(&engine->server.zone_db);
	conf_free(conf_update(NULL, CONF_UPD_FNONE));
	free(engine);
	dnssec_crypto_cleanup();
	log_close();
}

__attribute__((noinline)) struct kb_query *kb_query_new(bool native_tls)
{
	int guard = kb_guard_enter();
	struct kb_query *query = calloc(1, sizeof(*query));
	if (query) {
		/* mp_init allocates nothing; avoid upstream mp_new's unchecked first
		 * chunk. Subsequent mp_alloc failures are handled by packet/begin. */
		mp_init(&query->pool, MM_DEFAULT_BLKSIZE);
		query->mm = (knot_mm_t){ .ctx = &query->pool, .alloc = pool_alloc, .free = pool_free };
		query->native_tls = native_tls;
		if (native_tls) {
			rcu_register_thread();
		}
	}
	kb_guard_exit(guard);
	return query;
}

__attribute__((noinline)) void kb_query_free(struct kb_query *query)
{
	if (query == NULL) {
		return;
	}
	int guard = kb_guard_enter();
	if (query->native_tls) {
		rcu_unregister_thread();
	}
	mp_delete(query->mm.ctx);
	free(query);
	kb_guard_exit(guard);
}

/* No network operation, cooperative yield, future, or retained pool pointer is
 * allowed here. Caladan disables preemption before touching actual native TLS.
 * Registration/allocation can still block internally in libc/liburcu. */
__attribute__((noinline)) size_t kb_answer(struct kb_engine *engine, struct kb_query *ctx,
                                         const uint8_t *input, size_t size, uint8_t *output,
                                         const struct sockaddr_storage *remote,
                                         const struct sockaddr_storage *local)
{
	int guard = kb_guard_enter();
	if (!ctx->native_tls) {
		reader_begin();
	}
	size_t result = 0;
	knot_layer_t layer;
	knot_layer_init(&layer, &ctx->mm, process_query_layer());
	knot_pkt_t *query = knot_pkt_new((void *)input, size, &ctx->mm);
	knot_pkt_t *answer = knot_pkt_new(output, KB_WIRE_MAX, &ctx->mm);
	if (query == NULL || answer == NULL) {
		goto done;
	}
	int parsed = knot_pkt_parse(query, 0);
	/* Reject before dispatch: UPDATE can dup sockets; transfers/TSIG can enter
	 * background or crypto paths. Malformed ordinary queries still use Knot. */
	if (size < KNOT_WIRE_HEADER_SIZE || knot_wire_get_opcode(query->wire) != KNOT_OPCODE_QUERY ||
	    query->tsig_rr != NULL || knot_pkt_qtype(query) == KNOT_RRTYPE_AXFR ||
	    knot_pkt_qtype(query) == KNOT_RRTYPE_IXFR) {
		goto done;
	}
	for (unsigned i = 0; i < query->rrset_count; ++i) {
		if (query->rr[i].type == KNOT_RRTYPE_TSIG) {
			goto done;
		}
	}
	if (parsed != KNOT_EOK && query->parsed > 0) {
		query->parsed--;
	}
	knotd_qdata_params_t params = {
		.proto = KNOTD_QUERY_PROTO_TCP,
		.remote = remote,
		.local = local,
		.socket = -1,
		.server = &engine->server,
	};
	knot_layer_begin(&layer, &params);
	if (layer.data == NULL) {
		goto done;
	}
	knot_layer_consume(&layer, query);
	/* Ordinary queries produce a single answer, including an upstream error. */
	if (layer.state == KNOT_STATE_PRODUCE || layer.state == KNOT_STATE_FAIL) {
		knot_layer_produce(&layer, answer);
	}
	if (layer.state == KNOT_STATE_DONE) {
		result = answer->size;
	}
	knot_layer_finish(&layer);
done:
	mp_flush(ctx->mm.ctx);
	kb_guard_exit(guard);
	return result;
}
