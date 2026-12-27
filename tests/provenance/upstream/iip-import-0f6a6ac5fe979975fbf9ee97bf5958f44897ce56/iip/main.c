#ifndef IIP_CONF_TCP_RX_BUF_CAPACITY
#define IIP_CONF_TCP_RX_BUF_CAPACITY (0x100000)
#endif
#ifndef IIP_CONF_TCP_MSL_SEC
#define IIP_CONF_TCP_MSL_SEC (1) /* RFC specifies more than 2 min, but we keep this short so that we can stop a process after 1 second wait */
#endif
#ifndef IIP_CONF_TCP_INIT_MSS
#define IIP_CONF_TCP_INIT_MSS (1460)
#endif
#ifndef II_CONF_IPV4_FRAG_CNT_MAX
#define II_CONF_IPV4_FRAG_CNT_MAX (4)
#endif
#if II_CONF_IPV4_FRAG_CNT_MAX <= 1
#error "II_CONF_IPV4_FRAG_CNT_MAX must be larger than 1"
#endif
#ifndef II_CONF_EXTENT_QUEUE_SIZE
#define II_CONF_EXTENT_QUEUE_SIZE (4)
#endif
#ifndef II_CONF_TCP_RING_SLOT_LEN
#define II_CONF_TCP_RING_SLOT_LEN (8)
#endif
#ifndef II_CONF_IPV4_FRAG_ARRAY_LEN
#define II_CONF_IPV4_FRAG_ARRAY_LEN (2)
#endif
#ifndef II_CONF_POOL_NUM_PB
#define II_CONF_POOL_NUM_PB (512)
#endif
#ifndef II_CONF_POOL_NUM_TCP_CONN
#define II_CONF_POOL_NUM_TCP_CONN (64)
#endif
#ifndef II_CONF_TCP_OPT_TS_OK
#define II_CONF_TCP_OPT_TS_OK (1)
#endif
#ifndef II_CONF_TCP_OPT_SACK_OK
#define II_CONF_TCP_OPT_SACK_OK (1)
#endif
#ifndef IIP_CONF_TCP_CONN_HT_SIZE
#define IIP_CONF_TCP_CONN_HT_SIZE	(829) /* generally bigger is faster at the cost of memory consumption */
#endif
						ii_ipv4_hdr_craft_minimal(ipv4_hdr,
								II_IPV4_HDR_LEN_MINIMAL + ipv4_opt_len, diffserv,
								tx_bytes, 0 /* TODO: id randomization  */, xmit_len,
								(xmit_len + tx_bytes == total_len ? 0 : 0x20 /* more flag */)
								| ((xmit_len == 0 && tx_bytes == total_len) ? 0x40 /* DF */ : 0),
								64, proto,
								src_ipv4_be, dst_ipv4_be);
						if (ii_call_pkt_data_write(tx_pkt, ipv4_hdr, II_IPV4_HDR_LEN_MINIMAL, II_ETH_HDR_LEN, opaque) < 0) {
							is_err = 1;
							break;
						}
	II_TCP_CONN(conn_id).dup_ack_received = 0;
	II_TCP_CONN(conn_id).retrans_cnt = 0;
	II_TCP_CONN(conn_id).retrans_r1 = 3;
	II_TCP_CONN(conn_id).retrans_r2 = 12; /* retransmission must continue longer than 180 seconds */
	II_TCP_CONN(conn_id).rx_cnt = 0;
	II_TCP_CONN(conn_id).my_ws = 0;
	II_TCP_CONN(conn_id).ws = 0;
	II_TCP_CONN(conn_id).diffserv = 0;
	II_TCP_CONN(conn_id).mss = IIP_CONF_TCP_INIT_MSS;
	II_TCP_CONN(conn_id).path_mtu = 1360; /* TODO */
	II_TCP_CONN(conn_id).seq_next_expected = ii_ntohl(seq_next_expected_be);
	II_TCP_CONN(conn_id).ack_seq_pushed = 0;
	II_TCP_CONN(conn_id).ack_seq_xmitted = 0;
	II_TCP_CONN(conn_id).iss = w->tcp.iss;
	II_TCP_CONN(conn_id).ts = 0;
	II_TCP_CONN(conn_id).retx_bytes = 0;
	II_TCP_CONN(conn_id).seq = II_TCP_CONN(conn_id).iss;
	II_TCP_CONN(conn_id).ack_seq = 0;
	II_TCP_CONN(conn_id).acked_seq = II_TCP_CONN(conn_id).iss;
	II_TCP_CONN(conn_id).flow_win = 0;
	II_TCP_CONN(conn_id).peer_win = 0;
	II_TCP_CONN(conn_id).peer_win_seq = 0;
	II_TCP_CONN(conn_id).peer_win_ack = 0;
	II_TCP_CONN(conn_id).max_peer_win = 0;
	II_TCP_CONN(conn_id).sent_seq = II_TCP_CONN(conn_id).iss;
	II_TCP_CONN(conn_id).sent_seq_when_loss_detected = 0;
	II_TCP_CONN(conn_id).fin_ack_seq = 0;
	II_TCP_CONN(conn_id).time_wait_ts_ms = 0;
	II_TCP_CONN(conn_id).keepalive_ts = 0;
	II_TCP_CONN(conn_id).keepalive_interval_ms = 7200000;
	II_TCP_CONN(conn_id).rto_ms = 0;
	II_TCP_CONN(conn_id).rto_expire = UINT16_MAX;
	II_TCP_CONN(conn_id).snd_sws_ts = 0;
	II_TCP_CONN(conn_id).probe_ts = 0;
	II_TCP_CONN(conn_id).probe_rto_ms = 0;
	II_TCP_CONN(conn_id).tx_ring.head = II_TCP_CONN(conn_id).tx_ring.tail = 0;
	II_TCP_CONN(conn_id).sent_ring.head = II_TCP_CONN(conn_id).sent_ring.tail = 0;
	II_TCP_CONN(conn_id).pending_ring.head = II_TCP_CONN(conn_id).pending_ring.tail = 0;
	II_TCP_CONN(conn_id).sack.cnt = 0;
	II_TCP_CONN(conn_id).buf.capacity = IIP_CONF_TCP_RX_BUF_CAPACITY;
	II_TCP_CONN(conn_id).buf.used = 0;
	II_TCP_CONN(conn_id).buf.adv_cnt = 0;
	II_TCP_CONN(conn_id).rtt.srtt = 0;
	II_TCP_CONN(conn_id).rtt.rttvar = 0;
	II_TCP_CONN(conn_id).cc.win = 10;
	II_TCP_CONN(conn_id).cc.ssthresh = 65535;
	II_TCP_CONN(conn_id).cc.acked_bytes = 0;
	II_TCP_CONN(conn_id).fastopen_cookie.len = 0;
	IIP_OPS_TCP_CONN_INIT();
}
				|| II_TCP_CONN(conn_id).state == II_TCP_STATE_SYN_RECVD)) {
		if (II_PB(pb_id).tcp.info_flags & II_PB_FLAGS_TCP_OPT_HAS_WS) {
			II_TCP_CONN(conn_id).flags |= II_TCP_CONN_FLAGS_OPT_WS;
			II_TCP_CONN(conn_id).my_ws = 7;
			II_TCP_CONN(conn_id).ws = II_PB(pb_id).tcp.opt.ws;
			if (II_TCP_CONN(conn_id).ws > 14)
				II_TCP_CONN(conn_id).ws = 14;
		} else if (II_TCP_CONN(conn_id).state == II_TCP_STATE_SYN_SENT) {
			II_TCP_CONN(conn_id).flags &= ~II_TCP_CONN_FLAGS_OPT_WS;
			II_TCP_CONN(conn_id).my_ws = 0;
			II_TCP_CONN(conn_id).ws = 0;
		}
	}
