// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

pub use crate::runtime::network::consts::{
    DEFAULT_MSS,
    FALLBACK_MSS,
    MAX_MSS,
    MAX_WINDOW_SCALE,
    MIN_MSS,
    UNSENT_QUEUE_CUTOFF,
};

/// Smallest peer MSS we send with.  A peer advertising less (down to 1) would otherwise split every buffer into
/// thousands of segments, each holding a reference to it.
pub const MIN_SEND_MSS: usize = 88;

/// Returns the scales of our receive window and of the peer's.  They hold only if both sides offered one, which we always
/// do unless the peer opened the connection without.  A peer that offers more than the maximum means the maximum.
pub fn negotiate_window_scales(advertised_scale: u8, peer_scale: Option<u8>) -> (u8, u8) {
    match peer_scale {
        Some(peer_scale) => (advertised_scale, peer_scale.min(MAX_WINDOW_SCALE)),
        None => (0, 0),
    }
}

/// Clamps the MSS a peer advertised (or the fallback) to between [MIN_SEND_MSS] and the MSS we advertise, so that we
/// never send segments larger than our own MTU allows.
pub fn clamp_send_mss(peer_mss: usize, advertised_mss: usize) -> usize {
    peer_mss.clamp(MIN_SEND_MSS, advertised_mss)
}
