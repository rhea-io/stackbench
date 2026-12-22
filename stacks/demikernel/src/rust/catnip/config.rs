// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//======================================================================================================================
// Imports
//======================================================================================================================

use crate::{
    demikernel::config::Config,
    runtime::network::types::MacAddress,
};
use ::anyhow::Error;
use ::std::{
    collections::HashMap,
    ffi::CString,
    net::Ipv4Addr,
};
use ::yaml_rust::Yaml;

//======================================================================================================================
// Associated Functions
//======================================================================================================================

/// Catnip associated functions for Demikernel configuration object.
impl Config {
    /// Reads the "ARP table" parameter from the underlying configuration file.
    pub fn arp_table(&self) -> HashMap<Ipv4Addr, MacAddress> {
        // FIXME: this function should return a Result.
        let mut arp_table: HashMap<Ipv4Addr, MacAddress> = HashMap::new();
        if let Some(arp_table_obj) = self.0["catnip"]["arp_table"].as_hash() {
            for (k, v) in arp_table_obj {
                let link_addr_str: &str = k
                    .as_str()
                    .ok_or_else(|| anyhow::format_err!("Couldn't find ARP table link_addr in config"))
                    .unwrap();
                let link_addr = MacAddress::parse_str(link_addr_str).unwrap();
                let ipv4_addr: Ipv4Addr = v
                    .as_str()
                    .ok_or_else(|| anyhow::format_err!("Couldn't find ARP table link_addr in config"))
                    .unwrap()
                    .parse()
                    .unwrap();
                arp_table.insert(ipv4_addr, link_addr);
            }
        }
        arp_table
    }

    /// Reads the "DPDK EAL" parameter from the underlying configuration file.
    pub fn eal_init_args(&self) -> Vec<CString> {
        // FIXME: this function should return a Result.

        match self.0["dpdk"]["eal_init"] {
            Yaml::Array(ref arr) => arr
                .iter()
                .map(|a| {
                    a.as_str()
                        .ok_or_else(|| anyhow::format_err!("Non string argument"))
                        .and_then(|s| CString::new(s).map_err(|e| e.into()))
                })
                .collect::<Result<Vec<_>, Error>>()
                .unwrap(),
            _ => panic!("Malformed YAML config"),
        }
    }

    /// Reads the "ARP Disable" parameter from the underlying configuration file.
    pub fn disable_arp(&self) -> bool {
        // TODO: this should be unified with arp_table().
        // FIXME: this function should return a Result.
        let mut disable_arp: bool = false;
        if let Some(arp_disabled) = self.0["catnip"]["disable_arp"].as_bool() {
            disable_arp = arp_disabled;
        }
        disable_arp
    }

    /// Reads the receive window of a TCP connection, as a header without a window scale carries it.
    pub fn receive_window_size(&self) -> Option<u16> {
        self.catnip_size("receive_window_size")
    }

    /// Reads the window scale of the receive window.
    pub fn window_scale(&self) -> Option<u8> {
        self.catnip_size("window_scale")
    }

    /// Reads the bytes that a TCP connection holds for sending, unsent and unacknowledged together.
    pub fn send_buffer_size(&self) -> Option<u32> {
        self.catnip_size("send_buffer_size")
    }

    /// Reads the number of buffers in the body pool.
    pub fn body_pool_size(&self) -> Option<usize> {
        self.catnip_size("body_pool_size")
    }

    /// Reads an optional size from the underlying configuration file.
    fn catnip_size<T: TryFrom<i64>>(&self, name: &str) -> Option<T> {
        match &self.0["catnip"][name] {
            Yaml::BadValue => None,
            value => match value.as_i64().map(T::try_from) {
                Some(Ok(size)) => Some(size),
                _ => panic!("catnip: {} can't be {:?}", name, value),
            },
        }
    }

    /// Gets the "MTU" parameter from environment variables.
    pub fn mtu(&self) -> u16 {
        // FIXME: this function should return a Result.
        ::std::env::var("MTU").unwrap().parse().unwrap()
    }

    /// Gets the "MSS" parameter from environment variables.
    pub fn mss(&self) -> usize {
        // FIXME: this function should return a Result.
        ::std::env::var("MSS").unwrap().parse().unwrap()
    }

    /// Gets the "TCP_CHECKSUM_OFFLOAD" parameter from environment variables.
    pub fn tcp_checksum_offload(&self) -> bool {
        ::std::env::var("TCP_CHECKSUM_OFFLOAD").is_ok()
    }

    /// Gets the "UDP_CHECKSUM_OFFLOAD" parameter from environment variables.
    pub fn udp_checksum_offload(&self) -> bool {
        ::std::env::var("UDP_CHECKSUM_OFFLOAD").is_ok()
    }

    /// Gets the "USE_JUMBO" parameter from environment variables.
    pub fn use_jumbo_frames(&self) -> bool {
        ::std::env::var("USE_JUMBO").is_ok()
    }
}

//======================================================================================================================
// Unit Tests
//======================================================================================================================

#[cfg(test)]
mod tests {
    use crate::demikernel::config::Config;
    use ::yaml_rust::YamlLoader;

    fn config(catnip: &str) -> Config {
        let text: String = format!("catnip:\n  my_ipv4_addr: \"10.0.0.1\"\n{}", catnip);
        Config(YamlLoader::load_from_str(&text).unwrap()[0].clone())
    }

    #[test]
    fn test_sizes() {
        let none: Config = config("");
        assert_eq!((none.receive_window_size(), none.window_scale()), (None, None));
        assert_eq!((none.send_buffer_size(), none.body_pool_size()), (None, None));

        let sizes: Config = config(
            "  receive_window_size: 32768\n  window_scale: 10\n  send_buffer_size: 33554432\n  body_pool_size: 1503679\n",
        );
        assert_eq!((sizes.receive_window_size(), sizes.window_scale()), (Some(32768), Some(10)));
        assert_eq!((sizes.send_buffer_size(), sizes.body_pool_size()), (Some(33554432), Some(1503679)));
    }

    #[test]
    #[should_panic(expected = "catnip: receive_window_size can't be Integer(65536)")]
    fn test_size_out_of_range() {
        config("  receive_window_size: 65536\n").receive_window_size();
    }

    #[test]
    #[should_panic(expected = "catnip: send_buffer_size can't be String(\"32M\")")]
    fn test_size_not_a_number() {
        config("  send_buffer_size: 32M\n").send_buffer_size();
    }
}
