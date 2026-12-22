// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//==============================================================================
// Constants
//==============================================================================

/// Fallback MSS Parameter for TCP
pub const FALLBACK_MSS: usize = 536;

/// Minimum MSS Parameter for TCP
pub const MIN_MSS: usize = FALLBACK_MSS;

/// Maximum MSS Parameter for TCP
pub const MAX_MSS: usize = u16::max_value() as usize;

/// Default MSS Parameter for TCP
///
/// TODO: Auto-Discovery MTU Size
pub const DEFAULT_MSS: usize = 1450;

/// Maximum Window Scale for TCP (RFC 7323 section 2.3)
pub const MAX_WINDOW_SCALE: u8 = 14;

/// Maximum Send Buffer Size for TCP: the largest window a peer can advertise
pub const MAX_SEND_BUFFER_SIZE: u32 = 1 << 30;

/// Hard limit for unsent queue.
/// TODO: Remove this.  We should limit the unsent queue by either having a (configurable) send buffer size (in bytes,
/// not segments) and rejecting send requests that exceed that, or by limiting the user's send buffer allocations.
/// A configured send buffer size (TcpConfig) takes its place.
pub const UNSENT_QUEUE_CUTOFF: usize = 1024;

/// Length of a [crate::memory::DemiBuffer] batch.
///
/// TODO: This Should be Generic
// Vector RX PMDs return nothing for bursts below their per-loop count (i40e AVX2 needs >= 8).
pub const RECEIVE_BATCH_SIZE: usize = 32;
