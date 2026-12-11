}

impl PortConfig {
    pub fn new(device: impl Into<String>) -> Self {
        Self {
            device: device.into(),
            queues: 1,
            rx_desc: 1024,
            tx_desc: 1024,
            mtu: 1500,
            // 2^n - 1: the ring mempool driver's ring has n + 1 slots,
            // rounded up to a power of two. About 14,000 mbufs beyond the
            // default rings for frames held by reference.
            mbufs_per_queue: 16383,
            // RTE_MBUF_DEFAULT_DATAROOM.
            mbuf_data_size: 2048,
            isolate: false,
            rx_timestamps: false,
            rss: false,
            rss_key: None,
            tcp_segmentation: false,
            checksum_offload: true,
            fast_free_tx: false,
            tcp_lro: false,
        }
    }
}
