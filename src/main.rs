mod arp;
mod eth;
mod icmp;
mod ipv4;
mod tap;
mod tcp;

use std::{
    io::{Read, Write},
    process::Command,
};

const TAP_NAME: &str = "tap0";
// The host end of the link keeps its own address, purely so the kernel has
// a route for the subnet via tap0. Our stack answers as a *different*
// address in that subnet (STACK_IP) — pinging an address the host doesn't
// own itself is what actually forces traffic onto the wire instead of
// being loopback-shortcut by the routing table.
const HOST_CIDR: &str = "10.0.0.1/24";
const STACK_IP: [u8; 4] = [10, 0, 0, 2];
const DEFAULT_TTL: u8 = 64;

fn main() -> std::io::Result<()> {
    let (mut tap, actual_name) = tap::create(TAP_NAME)?;
    println!("Created TAP device: {actual_name}");

    configure_interface(&actual_name, HOST_CIDR)?;
    let our_mac = read_mac(&actual_name)?;
    println!(
        "Interface {actual_name} up at {HOST_CIDR}, stack answers as {STACK_IP:?}, mac={}",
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
            eth::ETHERTYPE_ARP => handle_arp(&mut tap, &frame, our_mac)?,
            eth::ETHERTYPE_IPV4 => handle_ipv4(&mut tap, &frame, our_mac)?,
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

fn handle_arp(tap: &mut std::fs::File, frame: &eth::EthernetFrame, our_mac: [u8; 6]) -> std::io::Result<()> {
    let Some(request) = arp::ArpPacket::parse(frame.payload) else {
        return Ok(());
    };
    let Some(reply) = arp::reply_to(&request, our_mac, STACK_IP) else {
        return Ok(());
    };
    let reply_frame = eth::build_frame(frame.src, our_mac, eth::ETHERTYPE_ARP, &reply.serialize());
    tap.write_all(&reply_frame)?;
    println!("ARP: replied to who-has {STACK_IP:?} from {}", eth::format_mac(&frame.src));
    Ok(())
}

fn handle_ipv4(tap: &mut std::fs::File, frame: &eth::EthernetFrame, our_mac: [u8; 6]) -> std::io::Result<()> {
    let Some(packet) = ipv4::Ipv4Packet::parse(frame.payload) else {
        return Ok(());
    };
    if packet.dst != STACK_IP {
        return Ok(());
    }
    if packet.protocol != ipv4::PROTO_ICMP {
        return Ok(());
    }
    let Some(request) = icmp::IcmpEcho::parse(packet.payload) else {
        return Ok(());
    };
    let Some(icmp_reply) = icmp::reply_to(&request) else {
        return Ok(());
    };

    let ip_header = ipv4::build_header(DEFAULT_TTL, ipv4::PROTO_ICMP, STACK_IP, packet.src, icmp_reply.len());
    let mut ip_packet = ip_header.to_vec();
    ip_packet.extend_from_slice(&icmp_reply);

    let reply_frame = eth::build_frame(frame.src, our_mac, eth::ETHERTYPE_IPV4, &ip_packet);
    tap.write_all(&reply_frame)?;
    println!("ICMP: echo reply to {:?} (seq={})", packet.src, request.sequence);
    Ok(())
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
