// Copyright (c) Microsoft Corporation.
// Licensed under the MIT license.

//======================================================================================================================
// Imports
//======================================================================================================================

use crate::runtime::{
    fail::Fail,
    libdpdk::{
        rte_errno, rte_mbuf, rte_mempool, rte_pktmbuf_alloc, rte_pktmbuf_free, rte_pktmbuf_pool_create, rte_socket_id,
    },
};
use ::std::ffi::CString;

//======================================================================================================================
// Structures
//======================================================================================================================

/// DPDK Memory Pool
#[derive(Debug)]
pub struct MemoryPool {
    /// Underlying memory pool.
    pool: *mut rte_mempool,
}

//======================================================================================================================
// Associate Functions
//======================================================================================================================

impl MemoryPool {
    pub fn new(name: CString, data_room_size: usize, pool_size: usize, cache_size: usize) -> Result<Self, Fail> {
        let pool = unsafe {
            rte_pktmbuf_pool_create(
                name.as_ptr(),
                pool_size as u32,
                cache_size as u32,
                0,
                data_room_size as u16,
                rte_socket_id() as i32,
            )
        };

        // Failed to create memory pool.
        if pool.is_null() {
            let rte_errno = unsafe { rte_errno() };
            let cause = format!("failed to create memory pool: {:?}", rte_errno);
            error!("new(): {}", cause);
            return Err(Fail::new(libc::EAGAIN, &cause));
        }

        Ok(Self { pool })
    }

    /// Gets a raw pointer to the underlying memory pool.
    pub fn into_raw(&self) -> *mut rte_mempool {
        self.pool
    }

    pub fn alloc_mbuf(&self, size: Option<usize>) -> Result<*mut rte_mbuf, Fail> {
        // TODO: Drop the following warning once DPDK memory management is more stable.
        warn!("allocating mbuf from DPDK pool");

        let mbuf_ptr = unsafe { rte_pktmbuf_alloc(self.pool) };

        if mbuf_ptr.is_null() {
            let rte_errno = unsafe { rte_errno() };
            let cause = format!("cannot allocate an mbuf at this time: {:?}", rte_errno);
            warn!("alloc_mbuf(): {}", cause);
            return Err(Fail::new(libc::ENOMEM, &cause));
        }

        // Fill out some fields of the underlying mbuf.
        unsafe {
            let fields = &mut (*mbuf_ptr).__bindgen_anon_2.__bindgen_anon_1;
            let mut num_bytes = fields.buf_len - (*mbuf_ptr).__bindgen_anon_1.__bindgen_anon_1.data_off;

            if let Some(size) = size {
                // Check if allocated buffer is big enough.
                if size > (num_bytes as usize) {
                    // Allocated buffer is not big enough, rollback allocation.
                    rte_pktmbuf_free(mbuf_ptr);
                    return Err(Fail::new(libc::EFAULT, "cannot allocate a mbuf this big"));
                }
                num_bytes = size as u16;
            }
            fields.data_len = num_bytes;
            fields.pkt_len = num_bytes as u32;
        }

        Ok(mbuf_ptr)
    }
}
