
impl Default for EndpointConfig {
    fn default() -> Self {
        Self {
            max_connections: 1024,
            preallocate_connections: 0,
            ipv4_options_enabled: false,
            error_reports: true,
            reuse_time_wait: false,
            // Linux's default for a 2^17-bucket established hash (half of it).
            max_time_wait: 65_536,
            max_listeners: 64,
            max_control_packets: 64,
            max_setup_cache_entries: 64,
            max_route_policies: 64,
            max_buffer_bytes: 256 * 1024 * 1024,
            buffer_pressure_bytes: None,
            buffer_low_bytes: None,
            hop_limit: 64,
            dscp: 0,
            autocorking: true,
            connection: ConnectionConfig::default(),
            timer_wheel: crate::TimerWheel::Internet,
        }
    }
