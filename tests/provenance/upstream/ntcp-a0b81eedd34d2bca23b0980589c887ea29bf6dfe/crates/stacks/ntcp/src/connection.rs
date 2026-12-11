}

impl Default for ConnectionConfig {
    fn default() -> Self {
        Self {
            send_capacity: 65536,
            receive_capacity: 65536,
            // Linux's tcp_wmem[0] and tcp_rmem[0], PAGE_SIZE.
            send_capacity_min: 4096,
            receive_capacity_min: 4096,
            // Below any initial size: each direction stays fixed at the
            // initial size a configuration chooses, so that one which sets
            // only `send_capacity` or `receive_capacity` is not tuned.
            send_capacity_max: 0,
            receive_capacity_max: 0,
            mss: 1460,
            user_mss: None,
            advertised_mss: None,
            pmtud: None,
            receive_ip_payload_limit: u16::MAX,
            send_ip_payload_limit: u16::MAX,
            nagle: true,
            ecn: true,
            ecn_initiate: true,
            recovery_algorithm: RecoveryAlgorithm::default(),
            congestion_algorithm: CongestionAlgorithm::default(),
            cubic_hystart: true,
            cubic_fast_convergence: true,
            initial_window: InitialWindow::default(),
            abort_with_ack: false,
            fast_open_early_response: false,
            output_group_flush: false,
            timestamps: false,
            timestamp_granularity: TimestampGranularity::default(),
            timebase: CallerTimebase::default(),
            timestamp_bytes_per_tick: (1 << 30) - 1,
            sack: false,
            rack: false,
            prr: false,
            prr_pacing: true,
            pacing: None,
            tlp: false,
            tlp_timer_margin_us: 2_000,
            peer_max_ack_delay_us: 499_999,
            rto_min_us: 1_000_000,
            retransmit_beyond_window: false,
            delayed_ack_us: 200_000,
            adaptive_ack: false,
            coalesce_read_window_updates: true,
            challenge_ack_limit: 100,
            challenge_ack_interval_us: 1_000_000,
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.3
            //= reason=Default R2; applications may override the per-connection timeout.
            //# The value of R2 SHOULD correspond to at least 100 seconds (SHLD-11).
            user_timeout_us: 300_000_000,
            time_wait_us: 120_000_000,
            //= https://www.rfc-editor.org/rfc/rfc9293#section-3.8.4
            //# If keep-alives are included, the application MUST be able to turn them
            //# on or off for each TCP connection (MUST-24), and they MUST default to
            //# off (MUST-25).
            keepalive: None,
            tcp_checksum_offload: false,
        }
    }
}

#[derive(Copy, Clone, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub struct Tuple {
    pub local: SocketAddr,
    pub remote: SocketAddr,
}
    fn single_tlp_interval(&self, packets: u32) -> Option<u64> {
        if packets != 1 {
            return None;
        }
        let srtt = self.rtt.srtt()?;
        Some(
            srtt.saturating_mul(2)
                .saturating_add(self.peer_max_ack_delay_ticks)
                .max(1),
        )
    }
