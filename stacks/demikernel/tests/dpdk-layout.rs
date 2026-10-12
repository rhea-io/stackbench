#![allow(dead_code, non_camel_case_types, non_snake_case, non_upper_case_globals)]

use std::{mem::{align_of, size_of, MaybeUninit}, ptr::{addr_of, NonNull}};

// These are the actual bindgen output and verbatim native MetaData declaration,
// supplied by check-dpdk-layout.sh, not a handwritten copy of either layout.
mod dpdk {
    include!(env!("DEMI_DPDK_BINDINGS"));
}
include!(env!("DEMI_METADATA"));

fn field_layout<T>(base: usize, field: *const T) -> (usize, usize) {
    (field as usize - base, size_of::<T>())
}

fn main() {
    use dpdk::{rte_eth_link, rte_mbuf};
    assert_eq!(size_of::<MetaData>(), size_of::<rte_mbuf>());
    assert_eq!(align_of::<MetaData>(), align_of::<rte_mbuf>());
    println!("mbuf size-align {} {}", size_of::<rte_mbuf>(), align_of::<rte_mbuf>());
    let mbuf = MaybeUninit::<rte_mbuf>::uninit();
    let metadata = MaybeUninit::<MetaData>::uninit();
    let m = mbuf.as_ptr();
    let md = metadata.as_ptr();
    macro_rules! field {
        ($name:literal, $($path:ident).+, $meta:ident) => {{
            // addr_of! projects into allocated storage without reading it or
            // constructing references to uninitialized fields, including unions.
            let native = unsafe { field_layout(m as usize, addr_of!((*m).$($path).+)) };
            let overlay = unsafe { field_layout(md as usize, addr_of!((*md).$meta)) };
            assert_eq!(native, overlay, "MetaData overlay: {}", $name);
            println!("mbuf {} {} {}", $name, native.0, native.1);
        }};
    }
    field!("buf_addr", buf_addr, buf_addr);
    field!("buf_iova", buf_iova, _buf_iova);
    field!("data_off", __bindgen_anon_1.__bindgen_anon_1.data_off, data_off);
    field!("refcnt", __bindgen_anon_1.__bindgen_anon_1.refcnt, refcnt);
    field!("nb_segs", __bindgen_anon_1.__bindgen_anon_1.nb_segs, nb_segs);
    field!("port", __bindgen_anon_1.__bindgen_anon_1.port, _port);
    field!("ol_flags", ol_flags, ol_flags);
    field!("packet_type", __bindgen_anon_2.__bindgen_anon_1.__bindgen_anon_1.packet_type, _packet_type);
    field!("pkt_len", __bindgen_anon_2.__bindgen_anon_1.pkt_len, pkt_len);
    field!("data_len", __bindgen_anon_2.__bindgen_anon_1.data_len, data_len);
    field!("vlan_tci", __bindgen_anon_2.__bindgen_anon_1.vlan_tci, _vlan_tci);
    field!("hash.rss", __bindgen_anon_2.__bindgen_anon_1.__bindgen_anon_2.hash.rss, _various1);
    field!("hash.fdir.hi", __bindgen_anon_2.__bindgen_anon_1.__bindgen_anon_2.hash.fdir.hi, _various2);
    field!("vlan_tci_outer", __bindgen_anon_2.__bindgen_anon_1.vlan_tci_outer, _vlan_tci_outer);
    field!("buf_len", __bindgen_anon_2.__bindgen_anon_1.buf_len, buf_len);
    field!("pool", pool, _pool);
    field!("next", next, next);
    field!("tx_offload", __bindgen_anon_3.tx_offload, _tx_offload);
    field!("shinfo", shinfo, _shinfo);
    field!("priv_size", priv_size, _priv_size);
    field!("timesync", timesync, _timesync);
    field!("dynfield1", dynfield1, _dynfield);
    println!("indirect {}", METADATA_F_INDIRECT);

    println!("link size-align {} {}", size_of::<rte_eth_link>(), align_of::<rte_eth_link>());
    let link = MaybeUninit::<rte_eth_link>::uninit();
    let p = link.as_ptr();
    let speed = unsafe { field_layout(p as usize, addr_of!((*p).__bindgen_anon_1.__bindgen_anon_1.link_speed)) };
    println!("link speed {} {}", speed.0, speed.1);
    println!("link constants {} {}", dpdk::RTE_ETH_LINK_UP, dpdk::RTE_ETH_LINK_FULL_DUPLEX);
    for speed in [0, 0x12345678, u32::MAX] {
        for flags in 0..8 {
            // Zero initialization is valid for this integer-only C union.
            let mut link: rte_eth_link = unsafe { std::mem::zeroed() };
            unsafe {
                let fields = &mut link.__bindgen_anon_1.__bindgen_anon_1;
                fields.link_speed = speed;
                fields.set_link_status(flags & 1);
                fields.set_link_duplex((flags >> 1) & 1);
                fields.set_link_autoneg((flags >> 2) & 1);
                assert_eq!(fields.link_status(), flags & 1);
                assert_eq!(fields.link_duplex(), (flags >> 1) & 1);
                assert_eq!(fields.link_autoneg(), (flags >> 2) & 1);
                let values = (fields.link_speed, fields.link_status(), fields.link_duplex(), fields.link_autoneg());
                println!("link values {} {} {} {} {}", values.0, values.1, values.2, values.3,
                         link.__bindgen_anon_1.val64);
            }
        }
    }
}
