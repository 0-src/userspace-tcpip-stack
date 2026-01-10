mod arp;
mod eth;
mod tap;

use std::{
    io::{Read, Write},
    process::Command,
};

const TAP_NAME: &str = "tap0";
const TAP_CIDR: &str = "10.0.0.1/24";
const TAP_IP: [u8; 4] = [10, 0, 0, 1];

fn main() -> std::io::Result<()> {
    let (mut tap, actual_name) = tap::create(TAP_NAME)?;
    println!("Created TAP device: {actual_name}");

    configure_interface(&actual_name, TAP_CIDR)?;
    let our_mac = read_mac(&actual_name)?;
    println!(
        "Interface {actual_name} up at {TAP_CIDR}, mac={}",
        eth::format_mac(&our_mac)
    );
    println!("Reading frames... (Ctrl-C to stop)");

    let mut buf = [0u8; 1514]; // standard Ethernet MTU (1500) + 14-byte header
    loop {
        let n = tap.read(&mut buf)?;
        let Some(frame) = eth::EthernetFrame::parse(&buf[..n]) else {
            continue;
        };

        match frame.ethertype {
            eth::ETHERTYPE_ARP => {
                let Some(request) = arp::ArpPacket::parse(frame.payload) else {
                    continue;
                };
                let Some(reply) = arp::reply_to(&request, our_mac, TAP_IP) else {
                    continue;
                };
                let reply_frame = eth::build_frame(frame.src, our_mac, eth::ETHERTYPE_ARP, &reply.serialize());
                tap.write_all(&reply_frame)?;
                println!("ARP: replied to who-has {TAP_IP:?} from {}", eth::format_mac(&frame.src));
            }
            other => {
                println!(
                    "frame: {n} bytes  dst={}  src={}  ethertype=0x{other:04x}",
                    eth::format_mac(&frame.dst),
                    eth::format_mac(&frame.src),
                );
            }
        }
    }
}

fn configure_interface(name: &str, cidr: &str) -> std::io::Result<()> {
    run(&["ip", "addr", "add", cidr, "dev", name])?;
    run(&["ip", "link", "set", "dev", name, "up"])?;
    Ok(())
}

fn run(args: &[&str]) -> std::io::Result<()> {
    let status = Command::new(args[0]).args(&args[1..]).status()?;
    if !status.success() {
        return Err(std::io::Error::other(format!("command failed: {args:?}")));
    }
    Ok(())
}

fn read_mac(iface: &str) -> std::io::Result<[u8; 6]> {
    let content = std::fs::read_to_string(format!("/sys/class/net/{iface}/address"))?;
    let mut mac = [0u8; 6];
    for (dst, part) in mac.iter_mut().zip(content.trim().split(':')) {
        *dst = u8::from_str_radix(part, 16).map_err(std::io::Error::other)?;
    }
    Ok(mac)
}
