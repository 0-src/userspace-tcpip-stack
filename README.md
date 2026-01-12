# Userspace TCP/IP Stack

A TCP/IP stack implemented from raw Ethernet frames up: ARP, IPv4, ICMP, and
a full TCP state machine, reading and writing a Linux TAP device. The bar
for correctness is real interop — unmodified `ping` and `curl` completing
against this stack, not just internal tests.

## Status

A full request/response/close TCP lifecycle works end to end: handshake →
request data ACKed and answered with a real HTTP response (our FIN piggybacks
on that same segment, since the server always closes right after responding)
→ teardown to CLOSED, connection removed from the table. `curl` against the
stack gets a complete, correct response.

Simplified relative to full RFC 793 (see `tcp/connection.rs`'s module
comment): CLOSE_WAIT/LAST_ACK collapse into one path since our server always
closes proactively, and CLOSED is immediate rather than a real 2MSL
TIME_WAIT delay. Not implemented: retransmission (no timeout/retry for
unacked segments yet) and real sliding-window enforcement for transfers
larger than one segment (not exercised yet — the canned response is small).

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

This creates `tap0` and assigns the **host** end `10.0.0.1/24` — that's
just so the kernel has a route for the subnet via `tap0`. The **stack**
itself answers ARP and ICMP echo (ping) as a *different* address,
`10.0.0.2`, deliberately not one the host owns: pinging an address the host
already owns gets silently loopback-shortcut by the routing table and never
reaches the wire at all (a real, easy-to-hit gotcha — don't ping `10.0.0.1`
expecting the stack to answer). From another terminal:

```sh
ping -c 3 10.0.0.2
sudo arping -I tap0 -c 3 10.0.0.2
```

Both should get real replies from the stack, not the kernel — non-ICMP/ARP
traffic (e.g. TCP, until that lands) is still just logged as a raw frame.

## Study targets

smoltcp (Rust) and lwIP (C) as production references; the "Let's code a
TCP/IP stack" series and Jon Gjengset's TCP implementation streams, which
build exactly this against a TUN/TAP device.
