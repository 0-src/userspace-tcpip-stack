# Userspace TCP/IP Stack

A TCP/IP stack implemented from raw Ethernet frames up: ARP, IPv4, ICMP, and
a full TCP state machine, reading and writing a Linux TAP device. The bar
for correctness is real interop — unmodified `ping` and `curl` completing
against this stack, not just internal tests.

## Status

Early. TAP device creation, a raw Ethernet frame read loop, and ARP replies
are up (`arping`/`ping`'s ARP resolution against the stack's IP works).
IPv4, ICMP, and TCP are not implemented yet.

## Architecture

```
TAP device  (kernel hands you raw Ethernet frames)
    │
 ┌── ethernet / ARP ──┐   answer "who has this IP?"
 │                    │
 ├── IPv4 ────────────┤   parse, checksum, route, reassemble
 │                    │
 ├── ICMP ────────────┤   echo reply → `ping` works
 │                    │
 └── TCP ─────────────┘   the state machine:
        LISTEN → SYN_RCVD → ESTABLISHED → ... → TIME_WAIT
        sequence/ack tracking · retransmit · sliding window
```

A TAP device operates at the Ethernet frame level (unlike a TUN device,
which only sees IP packets) — that's the point: ARP has to be answered
ourselves, since there's no OS network stack doing it for us on this
interface.

## Build & run

Plain stable Rust, no special toolchain:

```sh
cargo build
```

Creating and configuring a TAP device needs `CAP_NET_ADMIN`:

```sh
sudo target/debug/tcpip-stack
```

This creates `tap0`, assigns it `10.0.0.1/24`, brings it up, and prints
every Ethernet frame it receives. Generate traffic from another terminal
(e.g. `ping 10.0.0.1`, `arping 10.0.0.1`) to see ARP requests arrive.

## Study targets

smoltcp (Rust) and lwIP (C) as production references; the "Let's code a
TCP/IP stack" series and Jon Gjengset's TCP implementation streams, which
build exactly this against a TUN/TAP device.
