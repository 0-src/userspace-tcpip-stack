mod eth;
mod tap;

use std::{io::Read, process::Command};

const TAP_NAME: &str = "tap0";
const TAP_CIDR: &str = "10.0.0.1/24";

fn main() -> std::io::Result<()> {
    let (mut tap, actual_name) = tap::create(TAP_NAME)?;
    println!("Created TAP device: {actual_name}");

    configure_interface(&actual_name, TAP_CIDR)?;
    println!("Interface {actual_name} up at {TAP_CIDR}");
    println!("Reading frames... (Ctrl-C to stop)");

    let mut buf = [0u8; 1514]; // standard Ethernet MTU (1500) + 14-byte header
    loop {
        let n = tap.read(&mut buf)?;
        let Some(frame) = eth::EthernetFrame::parse(&buf[..n]) else {
            continue;
        };
        println!(
            "frame: {n} bytes  dst={}  src={}  ethertype=0x{:04x}",
            eth::format_mac(&frame.dst),
            eth::format_mac(&frame.src),
            frame.ethertype
        );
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
