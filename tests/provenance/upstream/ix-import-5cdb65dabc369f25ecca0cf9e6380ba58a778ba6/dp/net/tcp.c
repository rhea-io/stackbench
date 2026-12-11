/* last local TCP port */
//static u16_t tcp_port = TCP_LOCAL_PORT_RANGE_START;

const u8_t tcp_backoff[15] =
    { 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
 /* Times per slowtmr hits */
const u8_t tcp_persist_backoff[7] = { 3, 6, 12, 24, 48, 96, 120 };

			goto next;

		if (pcb->snd_wnd == 0) {
			pcb->rto = max(100 * ONE_MS, (pcb->sa >> 3) + pcb->sv);
			pcb->timer_retransmit_expires = now_us + pcb->rto;
			goto next;
		}
		if (pcb->persist_backoff < sizeof(tcp_persist_backoff)) {
			pcb->persist_backoff++;
		}
		tcp_zero_window_probe(cur_fg, pcb);
		pcb->timer_persist_expires = now_us + tcp_persist_backoff[pcb->persist_backoff - 1] * 10 * ONE_MS;
	}
    /* As initial send MSS, we use TCP_MSS but limit it to 536.
       The send MSS is updated when an MSS option is received. */
    pcb->mss = (TCP_MSS > 536) ? 536 : TCP_MSS;
    pcb->rto = 1000 * ONE_MS;
    pcb->sa = 0;
    pcb->sv = 1000 * ONE_MS;
    pcb->lrecv = 0;
