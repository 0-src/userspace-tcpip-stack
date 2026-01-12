use std::time::{Duration, Instant};

use super::segment::{FLAG_ACK, FLAG_FIN, FLAG_PSH, FLAG_SYN, TcpSegment};

const OUR_WINDOW: u16 = 65535;
// No IP/TCP options, no fragmentation support — keep every segment well
// under a standard 1500-byte Ethernet frame (1500 - 20 IP - 20 TCP = 1460).
const MAX_SEGMENT_PAYLOAD: usize = 1400;
const RETRANSMIT_TIMEOUT: Duration = Duration::from_millis(1000);
const MAX_RETRIES: u32 = 5;

/// Simplified relative to full RFC 793 in a few ways:
/// - CLOSE_WAIT/LAST_ACK collapse into one path since our server always
///   closes proactively right after responding (matching the
///   `Connection: close` header it advertises).
/// - CLOSED is immediate rather than a real 2MSL TIME_WAIT delay.
/// - Sending is stop-and-wait, not pipelined: at most one unacked segment
///   in flight at a time. This still correctly respects the peer's
///   advertised window (never sends more than currently fits) and retries
///   on loss, just without the throughput of true window pipelining.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum State {
    SynReceived,
    Established,
    FinWait1, // we've sent our FIN, waiting for it to be acked
    FinWait2, // our FIN was acked; waiting for the peer's FIN
    LastAck,  // peer FIN'd first (or our response was empty); waiting for our FIN to be acked
    Closed,
}

#[derive(Debug, PartialEq, Eq, Clone, Copy, Hash)]
pub struct ConnKey {
    pub peer_ip: [u8; 4],
    pub peer_port: u16,
    pub local_port: u16,
}

/// A segment to send — plain fields; wire encoding and IP/Ethernet
/// wrapping happen in the caller, not here.
#[derive(Clone)]
pub struct OutgoingSegment {
    pub flags: u8,
    pub seq: u32,
    pub ack: u32,
    pub window: u16,
    pub payload: Vec<u8>,
}

struct InFlight {
    segment: OutgoingSegment,
    covers_bytes: u32,
    includes_syn: bool,
    includes_fin: bool,
    sent_at: Instant,
    retries: u32,
}

impl InFlight {
    /// The ack value that would confirm this whole segment received — SYN
    /// and FIN each consume one sequence number, same as a data byte.
    fn full_ack(&self) -> u32 {
        self.segment
            .seq
            .wrapping_add(self.covers_bytes)
            .wrapping_add(self.includes_syn as u32)
            .wrapping_add(self.includes_fin as u32)
    }
}

/// What to do after checking a connection's retransmit timer.
pub enum Tick {
    Idle,
    Resend(OutgoingSegment),
    /// Retried past `MAX_RETRIES` — caller should drop this connection.
    GiveUp,
}

pub struct Connection {
    pub state: State,
    pub peer_window: u16,
    peer_seq: u32, // next byte we expect from the peer (our ack value)
    next_seq: u32, // next sequence number we'll use for new data/control bits
    in_flight: Option<InFlight>,
    response: Vec<u8>,
    response_offset: usize, // bytes of `response` acked so far
    response_started: bool, // guards against re-triggering on a retransmitted request
}

fn ack_only(seq: u32, ack: u32) -> OutgoingSegment {
    OutgoingSegment {
        flags: FLAG_ACK,
        seq,
        ack,
        window: OUR_WINDOW,
        payload: Vec::new(),
    }
}

impl Connection {
    /// A brand new connection replying to a SYN with our SYN-ACK, landing
    /// in SYN_RECEIVED. `our_isn` is our chosen initial sequence number.
    pub fn accept_syn(syn: &TcpSegment, our_isn: u32, now: Instant) -> (Self, OutgoingSegment) {
        let peer_seq = syn.seq.wrapping_add(1); // the SYN itself consumes one sequence number
        let syn_ack = OutgoingSegment {
            flags: FLAG_SYN | FLAG_ACK,
            seq: our_isn,
            ack: peer_seq,
            window: OUR_WINDOW,
            payload: Vec::new(),
        };
        let conn = Self {
            state: State::SynReceived,
            peer_window: syn.window,
            peer_seq,
            next_seq: our_isn.wrapping_add(1), // our SYN also consumes one
            in_flight: Some(InFlight {
                segment: syn_ack.clone(),
                covers_bytes: 0,
                includes_syn: true,
                includes_fin: false,
                sent_at: now,
                retries: 0,
            }),
            response: Vec::new(),
            response_offset: 0,
            response_started: false,
        };
        (conn, syn_ack)
    }

    /// Feed one more segment for this connection. `response` is the bytes
    /// to send back the first time real request data arrives — this
    /// module doesn't know or care that it's HTTP, that's the caller's
    /// concern. Returns a reply to send, if any. When `state` becomes
    /// `Closed`, the caller should drop this connection from its table.
    pub fn on_segment(&mut self, seg: &TcpSegment, response: &[u8], now: Instant) -> Option<OutgoingSegment> {
        self.peer_window = seg.window;

        // Does this ack fully cover whatever we currently have in flight?
        if let Some(p) = &self.in_flight {
            if seg.has_flag(FLAG_ACK) && seg.ack == p.full_ack() {
                let (covers_bytes, includes_fin) = (p.covers_bytes, p.includes_fin);
                self.in_flight = None;
                self.response_offset += covers_bytes as usize;
                match self.state {
                    State::SynReceived => self.state = State::Established,
                    State::FinWait1 if includes_fin => self.state = State::FinWait2,
                    State::LastAck if includes_fin => self.state = State::Closed,
                    _ => {}
                }
            }
        }

        if self.state == State::Closed {
            return None;
        }

        // Any FIN from the peer once we're already past Established (i.e.
        // we've started or finished our own close) is enough to consider
        // things done — see the module doc comment on this simplification.
        if seg.has_flag(FLAG_FIN) && matches!(self.state, State::FinWait1 | State::FinWait2) {
            self.peer_seq = self.peer_seq.wrapping_add(seg.payload.len() as u32).wrapping_add(1);
            self.in_flight = None;
            self.state = State::Closed;
            return Some(ack_only(self.next_seq, self.peer_seq));
        }

        if self.state == State::Established {
            if seg.has_flag(FLAG_FIN) && !self.response_started {
                // Peer closing before/without us having responded.
                self.peer_seq = self.peer_seq.wrapping_add(seg.payload.len() as u32).wrapping_add(1);
                self.response_started = true;
                self.response = Vec::new();
            } else if !self.response_started && !seg.payload.is_empty() && seg.seq == self.peer_seq {
                self.peer_seq = self.peer_seq.wrapping_add(seg.payload.len() as u32);
                self.response_started = true;
                self.response = response.to_vec();
            }
        }

        self.try_send(now)
    }

    /// Check whether our currently in-flight segment (if any) has timed
    /// out and needs resending.
    pub fn tick(&mut self, now: Instant) -> Tick {
        let Some(p) = &mut self.in_flight else {
            return Tick::Idle;
        };
        if now.duration_since(p.sent_at) < RETRANSMIT_TIMEOUT {
            return Tick::Idle;
        }
        if p.retries >= MAX_RETRIES {
            return Tick::GiveUp;
        }
        p.retries += 1;
        p.sent_at = now;
        Tick::Resend(p.segment.clone())
    }

    /// Send the next chunk of the response (sized to fit whatever window
    /// the peer currently advertises), or our own FIN once the response is
    /// fully sent — but only if nothing is currently unacked (stop-and-wait).
    fn try_send(&mut self, now: Instant) -> Option<OutgoingSegment> {
        if self.in_flight.is_some() || self.state != State::Established || !self.response_started {
            return None;
        }

        let remaining = self.response.len() - self.response_offset;
        if remaining == 0 {
            // Response (possibly zero bytes, e.g. the early-FIN case) is
            // fully sent; now send our own FIN.
            let segment = OutgoingSegment {
                flags: FLAG_ACK | FLAG_FIN,
                seq: self.next_seq,
                ack: self.peer_seq,
                window: OUR_WINDOW,
                payload: Vec::new(),
            };
            self.next_seq = self.next_seq.wrapping_add(1);
            self.in_flight = Some(InFlight {
                segment: segment.clone(),
                covers_bytes: 0,
                includes_syn: false,
                includes_fin: true,
                sent_at: now,
                retries: 0,
            });
            self.state = State::LastAck;
            return Some(segment);
        }

        let window = self.peer_window as usize;
        if window == 0 {
            return None; // peer's out of room; wait for a window update
        }
        let chunk_len = remaining.min(window).min(MAX_SEGMENT_PAYLOAD);
        let is_last = self.response_offset + chunk_len == self.response.len();
        let flags = FLAG_ACK | FLAG_PSH | if is_last { FLAG_FIN } else { 0 };
        let payload = self.response[self.response_offset..self.response_offset + chunk_len].to_vec();
        let segment = OutgoingSegment {
            flags,
            seq: self.next_seq,
            ack: self.peer_seq,
            window: OUR_WINDOW,
            payload,
        };
        self.next_seq = self.next_seq.wrapping_add(chunk_len as u32).wrapping_add(is_last as u32);
        self.in_flight = Some(InFlight {
            segment: segment.clone(),
            covers_bytes: chunk_len as u32,
            includes_syn: false,
            includes_fin: is_last,
            sent_at: now,
            retries: 0,
        });
        if is_last {
            self.state = State::FinWait1;
        }
        Some(segment)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OUR_ISN: u32 = 1000;

    fn syn(seq: u32, window: u16) -> Vec<u8> {
        super::super::segment::build(5000, 80, seq, 0, FLAG_SYN, window, &[], [10, 0, 0, 3], [10, 0, 0, 2])
    }

    fn ack(seq: u32, ack: u32, window: u16) -> Vec<u8> {
        super::super::segment::build(5000, 80, seq, ack, FLAG_ACK, window, &[], [10, 0, 0, 3], [10, 0, 0, 2])
    }

    fn data(seq: u32, ack: u32, payload: &[u8], window: u16) -> Vec<u8> {
        super::super::segment::build(5000, 80, seq, ack, FLAG_ACK | FLAG_PSH, window, payload, [10, 0, 0, 3], [10, 0, 0, 2])
    }

    fn fin(seq: u32, ack: u32) -> Vec<u8> {
        super::super::segment::build(5000, 80, seq, ack, FLAG_ACK | FLAG_FIN, 65535, &[], [10, 0, 0, 3], [10, 0, 0, 2])
    }

    fn established_at(peer_isn: u32, now: Instant) -> Connection {
        let syn_bytes = syn(peer_isn, 65535);
        let (mut conn, _reply) = Connection::accept_syn(&TcpSegment::parse(&syn_bytes).unwrap(), OUR_ISN, now);
        let ack_bytes = ack(peer_isn.wrapping_add(1), OUR_ISN.wrapping_add(1), 65535);
        conn.on_segment(&TcpSegment::parse(&ack_bytes).unwrap(), b"", now);
        conn
    }

    fn established(peer_isn: u32) -> Connection {
        established_at(peer_isn, Instant::now())
    }

    const REQUEST: &[u8] = b"GET / HTTP/1.1\r\n\r\n";

    #[test]
    fn accept_syn_produces_a_correct_syn_ack() {
        let now = Instant::now();
        let syn_bytes = syn(500, 65535);
        let syn_seg = TcpSegment::parse(&syn_bytes).unwrap();
        let (conn, reply) = Connection::accept_syn(&syn_seg, OUR_ISN, now);

        assert_eq!(conn.state, State::SynReceived);
        assert_eq!(reply.flags, FLAG_SYN | FLAG_ACK);
        assert_eq!(reply.seq, OUR_ISN);
        assert_eq!(reply.ack, 501); // peer's ISN + 1
    }

    #[test]
    fn correct_final_ack_moves_to_established() {
        let now = Instant::now();
        let syn_bytes = syn(500, 65535);
        let (mut conn, _reply) = Connection::accept_syn(&TcpSegment::parse(&syn_bytes).unwrap(), OUR_ISN, now);

        let ack_bytes = ack(501, OUR_ISN.wrapping_add(1), 65535);
        let result = conn.on_segment(&TcpSegment::parse(&ack_bytes).unwrap(), b"", now);

        assert_eq!(conn.state, State::Established);
        assert!(result.is_none(), "a plain ACK shouldn't itself trigger a reply");
    }

    #[test]
    fn wrong_ack_number_does_not_advance_state() {
        let now = Instant::now();
        let syn_bytes = syn(500, 65535);
        let (mut conn, _reply) = Connection::accept_syn(&TcpSegment::parse(&syn_bytes).unwrap(), OUR_ISN, now);

        // Acks some sequence number that isn't ours+1 — e.g. a stray/replayed segment.
        let bad_ack_bytes = ack(501, 99999, 65535);
        conn.on_segment(&TcpSegment::parse(&bad_ack_bytes).unwrap(), b"", now);

        assert_eq!(conn.state, State::SynReceived);
    }

    #[test]
    fn request_data_gets_acked_and_a_response_sent_with_fin() {
        let now = Instant::now();
        let mut conn = established_at(500, now);
        let request = data(501, OUR_ISN.wrapping_add(1), REQUEST, 65535);
        let reply = conn
            .on_segment(&TcpSegment::parse(&request).unwrap(), b"hello", now)
            .expect("request data should get a response");

        assert_eq!(reply.flags, FLAG_ACK | FLAG_PSH | FLAG_FIN);
        assert_eq!(reply.seq, OUR_ISN.wrapping_add(1));
        assert_eq!(reply.ack, 501 + REQUEST.len() as u32);
        assert_eq!(reply.payload, b"hello");
        assert_eq!(conn.state, State::FinWait1);
    }

    #[test]
    fn retransmitted_request_does_not_get_a_second_response() {
        let now = Instant::now();
        let mut conn = established_at(500, now);
        let request = data(501, OUR_ISN.wrapping_add(1), REQUEST, 65535);
        let seg = TcpSegment::parse(&request).unwrap();
        assert!(conn.on_segment(&seg, b"hello", now).is_some());
        assert!(
            conn.on_segment(&seg, b"hello", now).is_none(),
            "a second copy of the same request (e.g. a retransmit) shouldn't re-trigger the response"
        );
    }

    #[test]
    fn out_of_order_data_is_ignored() {
        let now = Instant::now();
        let mut conn = established_at(500, now);
        // Wrong starting sequence number — not what we're expecting next.
        let request = data(9999, OUR_ISN.wrapping_add(1), REQUEST, 65535);
        assert!(conn.on_segment(&TcpSegment::parse(&request).unwrap(), b"hello", now).is_none());
    }

    #[test]
    fn ack_of_our_fin_alone_moves_to_fin_wait_2() {
        let now = Instant::now();
        let mut conn = established_at(500, now);
        let request = data(501, OUR_ISN.wrapping_add(1), REQUEST, 65535);
        let reply1 = conn.on_segment(&TcpSegment::parse(&request).unwrap(), b"hello", now).unwrap();

        let ack_bytes = ack(501 + REQUEST.len() as u32, reply1.seq + reply1.payload.len() as u32 + 1, 65535);
        let result = conn.on_segment(&TcpSegment::parse(&ack_bytes).unwrap(), b"", now);

        assert_eq!(conn.state, State::FinWait2);
        assert!(result.is_none());
    }

    #[test]
    fn peers_fin_after_fin_wait_2_closes_the_connection() {
        let now = Instant::now();
        let mut conn = established_at(500, now);
        let request = data(501, OUR_ISN.wrapping_add(1), REQUEST, 65535);
        let reply1 = conn.on_segment(&TcpSegment::parse(&request).unwrap(), b"hello", now).unwrap();
        let our_fin_ack = reply1.seq + reply1.payload.len() as u32 + 1;
        let peer_seq = 501 + REQUEST.len() as u32;

        let ack_bytes = ack(peer_seq, our_fin_ack, 65535);
        conn.on_segment(&TcpSegment::parse(&ack_bytes).unwrap(), b"", now);
        assert_eq!(conn.state, State::FinWait2);

        let fin_bytes = fin(peer_seq, our_fin_ack);
        let reply = conn
            .on_segment(&TcpSegment::parse(&fin_bytes).unwrap(), b"", now)
            .expect("peer's FIN should get a final ack");

        assert_eq!(conn.state, State::Closed);
        assert_eq!(reply.flags, FLAG_ACK);
        assert_eq!(reply.ack, peer_seq.wrapping_add(1));
    }

    #[test]
    fn simultaneous_ack_and_fin_closes_the_connection_directly() {
        let now = Instant::now();
        let mut conn = established_at(500, now);
        let request = data(501, OUR_ISN.wrapping_add(1), REQUEST, 65535);
        let reply1 = conn.on_segment(&TcpSegment::parse(&request).unwrap(), b"hello", now).unwrap();
        let our_fin_ack = reply1.seq + reply1.payload.len() as u32 + 1;
        let peer_seq = 501 + REQUEST.len() as u32;

        // Peer's close arrives as one segment that both acks our FIN and
        // carries their own — a real, common ordering, not just an edge case.
        let combined = fin(peer_seq, our_fin_ack);
        let reply = conn
            .on_segment(&TcpSegment::parse(&combined).unwrap(), b"", now)
            .expect("should ack and close");

        assert_eq!(conn.state, State::Closed);
        assert_eq!(reply.flags, FLAG_ACK);
    }

    #[test]
    fn peer_fin_before_any_response_still_closes_cleanly() {
        let now = Instant::now();
        let mut conn = established_at(500, now);
        let fin_bytes = fin(501, OUR_ISN.wrapping_add(1));
        let reply = conn
            .on_segment(&TcpSegment::parse(&fin_bytes).unwrap(), b"", now)
            .expect("early FIN should get an ACK+FIN back");

        assert_eq!(reply.flags, FLAG_ACK | FLAG_FIN);
        assert_eq!(conn.state, State::LastAck);

        let final_ack = ack(502, reply.seq.wrapping_add(1), 65535);
        conn.on_segment(&TcpSegment::parse(&final_ack).unwrap(), b"", now);
        assert_eq!(conn.state, State::Closed);
    }

    #[test]
    fn small_peer_window_splits_the_response_across_multiple_segments() {
        let now = Instant::now();
        let mut conn = established_at(500, now);
        let response = b"0123456789ABCDEF"; // 16 bytes
        let window = 5u16; // forces multiple chunks

        let request = data(501, OUR_ISN.wrapping_add(1), REQUEST, window);
        let chunk1 = conn.on_segment(&TcpSegment::parse(&request).unwrap(), response, now).unwrap();
        assert_eq!(chunk1.payload, b"01234");
        assert_eq!(chunk1.flags & FLAG_FIN, 0, "first chunk shouldn't carry FIN yet");
        assert_eq!(conn.state, State::Established, "still sending — not FinWait1 yet");

        // Nothing more is sent until the first chunk is acked (stop-and-wait).
        assert!(matches!(conn.tick(now), Tick::Idle));

        let peer_seq = 501 + REQUEST.len() as u32;
        let ack1 = ack(peer_seq, chunk1.seq + chunk1.payload.len() as u32, window);
        let chunk2 = conn
            .on_segment(&TcpSegment::parse(&ack1).unwrap(), response, now)
            .expect("acking chunk 1 should release chunk 2");
        assert_eq!(chunk2.payload, b"56789");

        let ack2 = ack(peer_seq, chunk2.seq + chunk2.payload.len() as u32, window);
        let chunk3 = conn.on_segment(&TcpSegment::parse(&ack2).unwrap(), response, now).unwrap();
        assert_eq!(chunk3.payload, b"ABCDE");

        let ack3 = ack(peer_seq, chunk3.seq + chunk3.payload.len() as u32, window);
        let chunk4 = conn.on_segment(&TcpSegment::parse(&ack3).unwrap(), response, now).unwrap();
        assert_eq!(chunk4.payload, b"F");
        assert_eq!(chunk4.flags, FLAG_ACK | FLAG_PSH | FLAG_FIN, "last chunk should carry FIN");
        assert_eq!(conn.state, State::FinWait1);
    }

    #[test]
    fn large_response_is_capped_to_max_segment_payload() {
        let now = Instant::now();
        let mut conn = established_at(500, now);
        let response = vec![b'x'; MAX_SEGMENT_PAYLOAD + 500];

        let request = data(501, OUR_ISN.wrapping_add(1), REQUEST, 65535);
        let chunk = conn.on_segment(&TcpSegment::parse(&request).unwrap(), &response, now).unwrap();
        assert_eq!(chunk.payload.len(), MAX_SEGMENT_PAYLOAD);
        assert_eq!(chunk.flags & FLAG_FIN, 0, "shouldn't be the last chunk");
    }

    #[test]
    fn unacked_segment_is_resent_after_the_timeout() {
        let t0 = Instant::now();
        let (mut conn, syn_ack) = Connection::accept_syn(&TcpSegment::parse(&syn(500, 65535)).unwrap(), OUR_ISN, t0);

        assert!(matches!(conn.tick(t0), Tick::Idle), "shouldn't resend before the timeout");

        let t1 = t0 + RETRANSMIT_TIMEOUT + Duration::from_millis(1);
        match conn.tick(t1) {
            Tick::Resend(seg) => {
                assert_eq!(seg.flags, syn_ack.flags);
                assert_eq!(seg.seq, syn_ack.seq);
            }
            _ => panic!("expected a resend after the timeout"),
        }
    }

    #[test]
    fn gives_up_after_max_retries() {
        let t0 = Instant::now();
        let (mut conn, _syn_ack) = Connection::accept_syn(&TcpSegment::parse(&syn(500, 65535)).unwrap(), OUR_ISN, t0);

        let mut t = t0;
        for _ in 0..MAX_RETRIES {
            t += RETRANSMIT_TIMEOUT + Duration::from_millis(1);
            assert!(matches!(conn.tick(t), Tick::Resend(_)));
        }
        t += RETRANSMIT_TIMEOUT + Duration::from_millis(1);
        assert!(matches!(conn.tick(t), Tick::GiveUp));
    }
}
