#![no_std]
#![no_main]

use aya_ebpf::{
    bindings::xdp_action,
    macros::{map, xdp},
    maps::HashMap,
    programs::XdpContext,
};
use core::mem;
use network_types::{
    eth::{EthHdr, EtherType},
    ip::Ipv4Hdr,
};

// This map is shared with userspace. 
// 100,000 max entries for a large student body.
#[map]
static BLOCKLIST: HashMap<u32, u32> = HashMap::with_max_entries(100_000, 0);

#[xdp]
pub fn uni_firewall(ctx: XdpContext) -> u32 {
    match try_uni_firewall(ctx) {
        Ok(ret) => ret,
        Err(_) => xdp_action::XDP_ABORTED,
    }
}

fn try_uni_firewall(ctx: XdpContext) -> Result<u32, ()> {
    let data = ctx.data();
    let data_end = ctx.data_end();

    let eth = data as *const EthHdr;
    if eth as usize + mem::size_of::<EthHdr>() > data_end {
        return Ok(xdp_action::XDP_PASS);
    }

    // FIX 1: Added .into()
    if unsafe { (*eth).ether_type } != EtherType::Ipv4.into() {
        return Ok(xdp_action::XDP_PASS);
    }

    let ip = (data + mem::size_of::<EthHdr>()) as *const Ipv4Hdr;
    if ip as usize + mem::size_of::<Ipv4Hdr>() > data_end {
        return Ok(xdp_action::XDP_PASS);
    }

    // FIX 2: Convert [u8; 4] to u32
    let src_addr = unsafe { (*ip).src_addr };
    let src_addr_u32 = u32::from_be_bytes(src_addr);

    if unsafe { BLOCKLIST.get(&src_addr_u32).is_some() } {
        return Ok(xdp_action::XDP_DROP);
    }

    Ok(xdp_action::XDP_PASS)
}

#[panic_handler]
fn panic(_info: &core::panic::PanicInfo) -> ! {
    loop {}
}
