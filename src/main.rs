mod arp;
mod eth;
mod icmp;
mod ipv4;
mod tap;
mod tcp;

use std::{
    collections::HashMap,
    io::{Read, Write},
    os::fd::AsRawFd,
    process::Command,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

use tcp::{ConnKey, Connection, connection::OutgoingSegment};

const TAP_NAME: &str = "tap0";
// The host end of the link keeps its own address, purely so the kernel has
// a route for the subnet via tap0. Our stack answers as a *different*
// address in that subnet (STACK_IP) — pinging an address the host doesn't
// own itself is what actually forces traffic onto the wire instead of
// being loopback-shortcut by the routing table.
const HOST_CIDR: &str = "10.0.0.1/24";
const STACK_IP: [u8; 4] = [10, 0, 0, 2];
const DEFAULT_TTL: u8 = 64;
const HTTP_PORT: u16 = 80;
// How often we wake up (even with no incoming traffic) to check
// retransmit timers. Short enough to keep retransmission responsive
// without busy-looping.
const POLL_TIMEOUT_MS: i32 = 200;

/// A connection plus the L2 address to reach it — kept out of
/// `tcp::connection::Connection` itself, which stays Ethernet-agnostic.
struct ConnEntry {
    conn: Connection,
    peer_mac: [u8; 6],
}

struct Stack {
    connections: HashMap<ConnKey, ConnEntry>,
    next_isn: u32,
}

impl Stack {
    fn new() -> Self {
        let seed = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.subsec_nanos())
            .unwrap_or(0);
        Self {
            connections: HashMap::new(),
            next_isn: seed,
        }
    }

    fn fresh_isn(&mut self) -> u32 {
        // Real TCP's ISN is roughly a free-running clock; an incrementing
        // counter is enough here to keep concurrent connections distinct.
        self.next_isn = self.next_isn.wrapping_add(250_000);
        self.next_isn
    }
}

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

    let mut stack = Stack::new();
    let mut buf = [0u8; 1514]; // standard Ethernet MTU (1500) + 14-byte header
    let tap_fd = tap.as_raw_fd();
    loop {
        if wait_readable(tap_fd)? {
            let n = tap.read(&mut buf)?;
            if let Some(frame) = eth::EthernetFrame::parse(&buf[..n]) {
                match frame.ethertype {
                    eth::ETHERTYPE_ARP => handle_arp(&mut tap, &frame, our_mac)?,
                    eth::ETHERTYPE_IPV4 => handle_ipv4(&mut tap, &frame, our_mac, &mut stack)?,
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
        tick_retransmissions(&mut tap, our_mac, &mut stack)?;
    }
}

fn wait_readable(fd: std::os::fd::RawFd) -> std::io::Result<bool> {
    let mut fds = [libc::pollfd {
        fd,
        events: libc::POLLIN,
        revents: 0,
    }];
    let ret = unsafe { libc::poll(fds.as_mut_ptr(), 1, POLL_TIMEOUT_MS) };
    if ret < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(fds[0].revents & libc::POLLIN != 0)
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

fn handle_ipv4(tap: &mut std::fs::File, frame: &eth::EthernetFrame, our_mac: [u8; 6], stack: &mut Stack) -> std::io::Result<()> {
    let Some(packet) = ipv4::Ipv4Packet::parse(frame.payload) else {
        return Ok(());
    };
    if packet.dst != STACK_IP {
        return Ok(());
    }

    match packet.protocol {
        ipv4::PROTO_ICMP => handle_icmp(tap, frame, our_mac, &packet),
        ipv4::PROTO_TCP => handle_tcp(tap, frame, our_mac, &packet, stack),
        _ => Ok(()),
    }
}

fn handle_icmp(
    tap: &mut std::fs::File,
    frame: &eth::EthernetFrame,
    our_mac: [u8; 6],
    packet: &ipv4::Ipv4Packet,
) -> std::io::Result<()> {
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

fn handle_tcp(
    tap: &mut std::fs::File,
    frame: &eth::EthernetFrame,
    our_mac: [u8; 6],
    packet: &ipv4::Ipv4Packet,
    stack: &mut Stack,
) -> std::io::Result<()> {
    let Some(seg) = tcp::TcpSegment::parse(packet.payload) else {
        return Ok(());
    };
    let key = ConnKey {
        peer_ip: packet.src,
        peer_port: seg.src_port,
        local_port: seg.dst_port,
    };

    let mut just_established = false;
    let mut now_closed = false;
    let reply = if let Some(entry) = stack.connections.get_mut(&key) {
        let was_established = entry.conn.state == tcp::connection::State::Established;
        let reply = entry.conn.on_segment(&seg, &http_response(), Instant::now());
        just_established = !was_established && entry.conn.state == tcp::connection::State::Established;
        now_closed = entry.conn.state == tcp::connection::State::Closed;
        reply
    } else if seg.has_flag(tcp::segment::FLAG_SYN) && !seg.has_flag(tcp::segment::FLAG_ACK) && seg.dst_port == HTTP_PORT {
        let isn = stack.fresh_isn();
        let (conn, syn_ack) = Connection::accept_syn(&seg, isn, Instant::now());
        println!("TCP: SYN from {:?}:{} — accepting, our isn={isn}", packet.src, seg.src_port);
        stack.connections.insert(
            key,
            ConnEntry {
                conn,
                peer_mac: frame.src,
            },
        );
        Some(syn_ack)
    } else {
        None
    };

    if just_established {
        println!("TCP: {:?}:{} is now ESTABLISHED", key.peer_ip, key.peer_port);
    }

    if let Some(reply) = reply {
        send_tcp_segment(tap, our_mac, frame.src, &key, &reply)?;
    }

    if now_closed {
        stack.connections.remove(&key);
        println!("TCP: {:?}:{} closed", key.peer_ip, key.peer_port);
    }
    Ok(())
}

fn tick_retransmissions(tap: &mut std::fs::File, our_mac: [u8; 6], stack: &mut Stack) -> std::io::Result<()> {
    let now = Instant::now();
    let mut to_send = Vec::new();
    let mut to_drop = Vec::new();

    for (key, entry) in stack.connections.iter_mut() {
        match entry.conn.tick(now) {
            tcp::connection::Tick::Idle => {}
            tcp::connection::Tick::Resend(seg) => to_send.push((*key, entry.peer_mac, seg)),
            tcp::connection::Tick::GiveUp => to_drop.push(*key),
        }
    }

    for (key, peer_mac, seg) in to_send {
        println!("TCP: retransmitting to {:?}:{}", key.peer_ip, key.peer_port);
        send_tcp_segment(tap, our_mac, peer_mac, &key, &seg)?;
    }
    for key in to_drop {
        stack.connections.remove(&key);
        println!("TCP: {:?}:{} gave up retransmitting, dropping connection", key.peer_ip, key.peer_port);
    }
    Ok(())
}

fn http_response() -> Vec<u8> {
    let body = b"Hello from the userspace TCP/IP stack!\n";
    format!(
        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        String::from_utf8_lossy(body)
    )
    .into_bytes()
}

fn send_tcp_segment(
    tap: &mut std::fs::File,
    our_mac: [u8; 6],
    peer_mac: [u8; 6],
    key: &ConnKey,
    seg: &OutgoingSegment,
) -> std::io::Result<()> {
    let tcp_bytes = tcp::segment::build(
        key.local_port,
        key.peer_port,
        seg.seq,
        seg.ack,
        seg.flags,
        seg.window,
        &seg.payload,
        STACK_IP,
        key.peer_ip,
    );
    let ip_header = ipv4::build_header(DEFAULT_TTL, ipv4::PROTO_TCP, STACK_IP, key.peer_ip, tcp_bytes.len());
    let mut ip_packet = ip_header.to_vec();
    ip_packet.extend_from_slice(&tcp_bytes);

    let frame = eth::build_frame(peer_mac, our_mac, eth::ETHERTYPE_IPV4, &ip_packet);
    tap.write_all(&frame)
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
