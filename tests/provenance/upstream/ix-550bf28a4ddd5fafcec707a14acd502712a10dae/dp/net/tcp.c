//static u16_t tcp_port = TCP_LOCAL_PORT_RANGE_START;

const u8_t tcp_backoff[13] =
    { 1, 2, 3, 4, 5, 6, 7, 7, 7, 7, 7, 7, 7};
 /* Times per slowtmr hits */
const u8_t tcp_persist_backoff[7] = { 3, 6, 12, 24, 48, 96, 120 };

#define NUM_TCP_PCB_LISTS               4

		if (pcb->snd_wnd == 0) {
			pcb->rto = (pcb->sa >> 3) + pcb->sv;
			pcb->timer_retransmit_expires = now_us + pcb->rto * RTO_UNITS;
			goto next;
		}

		pcb_remove = 0;
		}
		tcp_zero_window_probe(cur_fg,pcb);
		pcb->timer_persist_expires = now_us + tcp_persist_backoff[pcb->persist_backoff - 1] * RTO_UNITS;
	}

	tcp_recompute_timers(cur_fg,pcb);

}
       The send MSS is updated when an MSS option is received. */
    pcb->mss = (TCP_MSS > 536) ? 536 : TCP_MSS;
    pcb->rto = 3000 / TCP_SLOW_INTERVAL;
    pcb->sa = 0;
    pcb->sv = 3000 / TCP_SLOW_INTERVAL;
    pcb->cwnd = 1;
    iss = tcp_next_iss(cur_fg);
    pcb->snd_wl2 = iss;
