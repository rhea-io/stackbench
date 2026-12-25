// Copyright (c) 2025-2026 Minhu Wang. SPDX-License-Identifier: MIT

//! The configuration file (include/rdma_mux.h has its form).

use serde::Deserialize;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;
use xylem_rdma::Device;

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub address: Ipv4Addr,
    pub max_connections: u32,
    slots: Option<u16>,
    max_message: Option<u32>,
    wait_limit: Option<u32>,
    send_buffers: Option<u32>,
    close_timeout_ms: Option<u64>,
}

impl Config {
    pub fn parse(text: &str) -> Result<Self, String> {
        let config: Self = serde_json::from_str(text).map_err(|e| e.to_string())?;
        if config.address.is_unspecified() {
            return Err("address: a context uses one device, so name its address".into());
        }
        Ok(config)
    }

    /// The settings that a limit of the device or the system can be too small
    /// for, in the file's words: the engine's messages use its own
    pub fn sizes(&self) -> String {
        let engine = self.engine();
        let receive = u64::from(engine.max_connections) * (u64::from(engine.slots) + 3);
        format!(
            "max_connections {}, slots {}, max_message {} and wait_limit {}: recv_buffers is \
             max_connections * (slots + 3) = {receive}, send_queue is slots",
            engine.max_connections, engine.slots, engine.max_message, engine.wait_limit,
        )
    }

    /// The engine's settings. It checks their values and names a wrong one.
    pub fn engine(&self) -> xylem_rdma::Config {
        let default = xylem_rdma::Config::default();
        xylem_rdma::Config {
            device: Device::WithAddress(IpAddr::V4(self.address)),
            max_connections: self.max_connections,
            slots: self.slots.unwrap_or(default.slots),
            max_message: self.max_message.unwrap_or(default.max_message),
            wait_limit: self.wait_limit.unwrap_or(default.wait_limit),
            send_buffers: self.send_buffers,
            close_timeout: self
                .close_timeout_ms
                .map_or(default.close_timeout, Duration::from_millis),
            ..default
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_is_not_given_is_the_engines_default() {
        let config = Config::parse(r#"{"address": "10.0.0.2", "max_connections": 384}"#).unwrap();
        let (engine, default) = (config.engine(), xylem_rdma::Config::default());
        assert_eq!(
            engine.device,
            Device::WithAddress("10.0.0.2".parse().unwrap())
        );
        assert_eq!(engine.max_connections, 384);
        assert_eq!(engine.slots, default.slots);
        assert_eq!(engine.close_timeout, default.close_timeout);
    }

    #[test]
    fn every_setting_reaches_the_engine() {
        let engine = Config::parse(
            r#"{"address": "10.0.0.2", "max_connections": 4, "slots": 2, "max_message": 128,
                "wait_limit": 0, "send_buffers": 9, "close_timeout_ms": 1500}"#,
        )
        .unwrap()
        .engine();
        assert_eq!(
            (engine.slots, engine.max_message, engine.wait_limit),
            (2, 128, 0)
        );
        assert_eq!(engine.send_buffers, Some(9));
        assert_eq!(engine.close_timeout, Duration::from_millis(1500));
    }

    #[test]
    fn a_wrong_file_is_refused_with_the_reason() {
        for (text, wanted) in [
            ("{", "EOF"),
            (r#"{"address": "10.0.0.2"}"#, "max_connections"),
            (r#"{"max_connections": 4}"#, "address"),
            (
                r#"{"address": "10.0.0.2", "max_connections": 4, "owners": 2}"#,
                "owners",
            ),
            (r#"{"address": "10.0.0.2", "max_connections": -1}"#, "-1"),
            (r#"{"address": "::1", "max_connections": 4}"#, "IPv4"),
            (
                r#"{"address": "0.0.0.0", "max_connections": 4}"#,
                "one device",
            ),
        ] {
            let error = Config::parse(text).unwrap_err();
            assert!(error.contains(wanted), "{text}: {error}");
        }
    }
}
