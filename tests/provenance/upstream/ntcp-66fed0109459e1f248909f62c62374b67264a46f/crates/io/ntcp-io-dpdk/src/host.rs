}

impl PortConfig {
    pub fn new(device: impl Into<String>) -> Self {
        Self {
            device: device.into(), queues: 1, rx_desc: 1024, tx_desc: 1024, mtu: 1500,
            mbufs_per_queue: 16383, mbuf_data_size: 2048, isolate: false, rx_timestamps: false,
            #[cfg(feature = "arrival-log")]
            arrival_stamps: false,
            rss: false, rss_key: None, tcp_segmentation: false, checksum_offload: true,
            fast_free_tx: false, tcp_lro: false,
        }
    }
}
