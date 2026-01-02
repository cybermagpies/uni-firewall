use aya::maps::HashMap;
use aya::programs::{Xdp, XdpFlags};
use aya::{include_bytes_aligned, Bpf};
use std::net::Ipv4Addr;
use tokio::signal;

#[tokio::main]
async fn main() -> Result<(), anyhow::Error> {
    // 1. Load the compiled eBPF bytecode
    let mut bpf = Bpf::load(include_bytes_aligned!(
        "../../target/bpfel-unknown-none/debug/uni-firewall"
    ))?;

    // 2. Attach the XDP program to your network interface
    // Note: Ensure "eth0" matches your interface name from 'ip link show'
    let program: &mut Xdp = bpf.program_mut("uni_firewall").unwrap().try_into()?;
    program.load()?;
    program.attach("eth0", XdpFlags::default())?;

    // 3. Access the BLOCKLIST map
    let mut blocklist: HashMap<_, u32, u32> = HashMap::try_from(bpf.map_mut("BLOCKLIST").unwrap())?;

    // 4. Block a test IP (8.8.8.8)
    let ip = u32::from(Ipv4Addr::new(8, 8, 8, 8)).to_be();
    blocklist.insert(ip, 1, 0)?;

    println!("Firewall Active! Blocking 8.8.8.8. Press Ctrl+C to stop.");

    signal::ctrl_c().await?;
    println!("Exiting and detaching firewall...");

    Ok(())
}
