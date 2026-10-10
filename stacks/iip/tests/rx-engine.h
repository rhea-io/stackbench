/* Redirect only application callbacks and the wire sink, not native TCP logic. */
#define iip_ops_tcp_accept test_accept
#define iip_ops_tcp_accepted test_accepted
#define iip_ops_tcp_payload test_payload
#define iip_ops_l2_push test_tx
#define iip_ops_l2_flush test_flush
#define iip_ops_util_now_ns test_now
#include <iip/main.c>
#undef iip_ops_tcp_accept
#undef iip_ops_tcp_accepted
#undef iip_ops_tcp_payload
#undef iip_ops_l2_push
#undef iip_ops_l2_flush
#undef iip_ops_util_now_ns
