# Userspace TCP/IP Stack

A TCP/IP stack implemented from raw Ethernet frames up: ARP, IPv4, ICMP, and
a full TCP state machine, reading and writing a Linux TAP device. The bar
for correctness is real interop — unmodified `ping` and `curl` completing
against this stack, not just internal tests.

## Status

Complete, per the original scope: ARP, IPv4, ICMP echo, and a full TCP
lifecycle — handshake → request data ACKed and answered with a real HTTP
response, sized to respect whatever window the peer advertises and resent
on a timeout if lost → clean teardown. `curl` against the stack gets a
complete, correct response.

Sending is stop-and-wait, not pipelined: at most one unacked segment in
flight per connection at a time. This still correctly respects the peer's
advertised window (each chunk is capped to whatever currently fits) and
retries on loss, just without the throughput of true window pipelining —
a deliberate simplification for a single-demo-client project, not a
production stack. See `tcp/connection.rs`'s module comment for this and the
other RFC 793 simplifications (CLOSE_WAIT/LAST_ACK collapsed into one path;
CLOSED is immediate rather than a real 2MSL TIME_WAIT delay).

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

Both get real replies from the stack, not the kernel. For TCP, the stack
listens on port 80:

```sh
nc -zv 10.0.0.2 80       # handshake only, no data
curl -v http://10.0.0.2/ # full request/response/close
```

`curl` should print a complete `HTTP/1.1 200 OK` response and exit cleanly
on its own — no hang, no Ctrl-C needed. The tracer's own log shows each
phase: `SYN ... accepting`, `... is now ESTABLISHED`, and finally
`... closed`.

## Demo

[`demo/curl-demo.txt`](demo/curl-demo.txt) is an annotated packet capture of
exactly this — real `curl` against the stack, from ARP resolution through
teardown, every checksum tcpdump independently verified as correct. The raw
capture is [`demo/curl-demo.pcap`](demo/curl-demo.pcap) (open in Wireshark
for the full detail).

## Study targets

smoltcp (Rust) and lwIP (C) as production references; the "Let's code a
TCP/IP stack" series and Jon Gjengset's TCP implementation streams, which
build exactly this against a TUN/TAP device.
