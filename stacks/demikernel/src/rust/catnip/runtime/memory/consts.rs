// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//==============================================================================
// Imports
//==============================================================================

use crate::runtime::libdpdk::{
    RTE_MBUF_DEFAULT_BUF_SIZE,
    RTE_PKTMBUF_HEADROOM,
};

//==============================================================================
// Constants
//==============================================================================

/// Default size for inline body buffers.
pub const DEFAULT_INLINE_BODY_SIZE: usize = 1024;

/// Default number of buffers in the header pool.
pub const DEFAULT_HEADER_POOL_SIZE: usize = 8192 - 1;

/// RX descriptors and concurrent TCP receive queues share this pool.
/// Leave room for bursts of small segments alongside the RX ring.
pub const DEFAULT_BODY_POOL_SIZE: usize = 32768 - 1;

/// Default value for maximum body size.
pub const DEFAULT_MAX_BODY_SIZE: usize = (RTE_MBUF_DEFAULT_BUF_SIZE + RTE_PKTMBUF_HEADROOM) as usize;

/// Default per-thread cache size.
pub const DEFAULT_CACHE_SIZE: usize = 250;
