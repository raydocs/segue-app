//! The guard DNS responder on `127.83.0.1:53`.
//!
//! While the AI lock is armed and the tunnel is down, Segue's NRPT rules send
//! armed names here. Every query gets an empty answer: NOERROR with no
//! records and the question echoed. It never asks another resolver, so it
//! cannot leak a name or return a real address. The reply still sets RA
//! (recursion available): Windows treats a recursive query answered with RA
//! clear as a server failure (`WSATRY_AGAIN`), not as "no records". With
//! the service dead nothing listens on the address, and Windows fails the
//! lookup fast instead of falling back to another server.
//!
//! It is UDP only. A TCP retry finds no listener and fails fast, which is
//! the same answer.

use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use segue_helper::nrpt::GUARD_DNS;

pub const DNS_PORT: u16 = 53;

const STOP_BACKSTOP: Duration = Duration::from_secs(30);

pub fn guard_addr() -> SocketAddr {
    SocketAddr::from((GUARD_DNS, DNS_PORT))
}

const FLAG_QR: u16 = 0x8000;
const FLAG_RD: u16 = 0x0100;
const FLAG_RA: u16 = 0x0080;
const RCODE_NOERROR: u16 = 0;
const RCODE_FORMERR: u16 = 1;
const RCODE_NOTIMP: u16 = 4;
const MAX_NAME: usize = 255;

/// The reply to one query datagram, or `None` to drop it (too short, or a
/// response rather than a query).
pub fn answer(query: &[u8]) -> Option<Vec<u8>> {
    if query.len() < 12 {
        return None;
    }
    let flags = u16::from_be_bytes([query[2], query[3]]);
    if flags & FLAG_QR != 0 {
        return None;
    }
    let opcode = (flags >> 11) & 0xf;
    let recursion_desired = flags & FLAG_RD;
    let qdcount = u16::from_be_bytes([query[4], query[5]]);
    let question = (qdcount == 1).then(|| question_end(query)).flatten();
    let rcode = match (opcode, question) {
        (0, Some(_)) => RCODE_NOERROR,
        (0, None) => RCODE_FORMERR,
        _ => RCODE_NOTIMP,
    };
    let mut reply = Vec::with_capacity(question.unwrap_or(12));
    reply.extend_from_slice(&query[..2]);
    let reply_flags = FLAG_QR | (opcode << 11) | recursion_desired | FLAG_RA | rcode;
    reply.extend_from_slice(&reply_flags.to_be_bytes());
    reply.extend_from_slice(&u16::from(question.is_some()).to_be_bytes());
    reply.extend_from_slice(&[0; 6]);
    if let Some(end) = question {
        reply.extend_from_slice(&query[12..end]);
    }
    Some(reply)
}

/// End of the single question (name, type, class). Compression pointers are
/// not valid in a question.
fn question_end(query: &[u8]) -> Option<usize> {
    let mut at = 12;
    loop {
        let len = usize::from(*query.get(at)?);
        if len == 0 {
            at += 1;
            break;
        }
        if len & 0xc0 != 0 {
            return None;
        }
        at += 1 + len;
        if at - 12 > MAX_NAME {
            return None;
        }
    }
    let end = at + 4;
    (end <= query.len()).then_some(end)
}

/// Something else holds the address: `guard_port_taken`.
pub fn is_port_taken(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::AddrInUse | io::ErrorKind::PermissionDenied
    )
}

pub struct GuardDns {
    socket: UdpSocket,
}

impl GuardDns {
    pub fn bind(addr: SocketAddr) -> io::Result<Self> {
        let socket = UdpSocket::bind(addr)?;
        // `GuardRunner` wakes a blocked receive with a datagram when it
        // stops the guard; the timeout only bounds a stop whose wake-up was
        // lost, so an idle guard does not wake the CPU.
        socket.set_read_timeout(Some(STOP_BACKSTOP))?;
        Ok(Self { socket })
    }

    pub fn local_addr(&self) -> io::Result<SocketAddr> {
        self.socket.local_addr()
    }

    /// Answers until `stop` is set. Datagrams from anything but loopback are
    /// dropped. Receive errors (a timeout, or Windows reporting an ICMP port
    /// unreachable for an earlier reply) are skipped.
    pub fn serve(&self, stop: &AtomicBool) {
        let mut buf = [0u8; 1500];
        while !stop.load(Ordering::Relaxed) {
            let Ok((len, peer)) = self.socket.recv_from(&mut buf) else {
                continue;
            };
            if !peer.ip().is_loopback() {
                continue;
            }
            if let Some(reply) = answer(&buf[..len]) {
                let _ = self.socket.send_to(&reply, peer);
            }
        }
    }
}

/// A guard on its own thread, for `Machine::set_guard`.
#[derive(Default)]
pub struct GuardRunner {
    running: Option<(
        std::sync::Arc<AtomicBool>,
        SocketAddr,
        std::thread::JoinHandle<()>,
    )>,
}

impl GuardRunner {
    pub fn set(&mut self, addr: SocketAddr, listen: bool) -> io::Result<()> {
        match (listen, self.running.is_some()) {
            (true, false) => {
                let guard = GuardDns::bind(addr)?;
                let bound = guard.local_addr()?;
                let stop = std::sync::Arc::new(AtomicBool::new(false));
                let flag = stop.clone();
                let thread = std::thread::spawn(move || guard.serve(&flag));
                self.running = Some((stop, bound, thread));
            }
            (false, true) => {
                if let Some((stop, bound, thread)) = self.running.take() {
                    stop.store(true, Ordering::Relaxed);
                    // An empty datagram from loopback ends the receive; the
                    // loop then sees `stop`.
                    let from: SocketAddr = if bound.is_ipv4() {
                        (std::net::Ipv4Addr::LOCALHOST, 0).into()
                    } else {
                        (std::net::Ipv6Addr::LOCALHOST, 0).into()
                    };
                    if let Ok(waker) = UdpSocket::bind(from) {
                        let _ = waker.send_to(&[], bound);
                    }
                    let _ = thread.join();
                }
            }
            _ => {}
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    /// A recursive A query for `api.anthropic.com` with an EDNS OPT record.
    fn query(id: u16) -> Vec<u8> {
        let mut q = Vec::new();
        q.extend_from_slice(&id.to_be_bytes());
        q.extend_from_slice(&0x0100u16.to_be_bytes());
        q.extend_from_slice(&[0, 1, 0, 0, 0, 0, 0, 1]);
        for label in ["api", "anthropic", "com"] {
            q.push(label.len() as u8);
            q.extend_from_slice(label.as_bytes());
        }
        q.extend_from_slice(&[0, 0, 1, 0, 1]);
        q.extend_from_slice(&[0, 0, 41, 4, 208, 0, 0, 0, 0, 0, 0]);
        q
    }

    #[test]
    fn answers_empty_noerror_with_the_question_and_recursion_available() {
        let q = query(0xbeef);
        let reply = answer(&q).unwrap();
        assert_eq!(&reply[..2], &[0xbe, 0xef]);
        // QR, RD echoed, RA set, NOERROR. With RA clear (0x8100) Windows
        // reports a DNS server failure instead of an empty answer.
        assert_eq!(&reply[2..4], &[0x81, 0x80]);
        assert_eq!(
            &reply[4..12],
            &[0, 1, 0, 0, 0, 0, 0, 0],
            "no answers, no OPT"
        );
        let question_len = q.len() - 12 - 11;
        assert_eq!(&reply[12..], &q[12..12 + question_len]);
    }

    #[test]
    fn drops_responses_and_rejects_bad_questions() {
        let mut response = query(1);
        response[2] |= 0x80;
        assert_eq!(answer(&response), None, "never answers a response");
        assert_eq!(answer(&[0; 11]), None);

        let mut pointer = query(2);
        pointer[12] = 0xc0;
        let reply = answer(&pointer).unwrap();
        assert_eq!(reply[3] & 0x0f, 1, "FORMERR");
        assert_eq!(&reply[4..6], &[0, 0]);

        let truncated = &query(3)[..20];
        assert_eq!(answer(truncated).unwrap()[3] & 0x0f, 1);

        let mut notify = query(4);
        notify[2] = (notify[2] & 0x87) | (4 << 3);
        assert_eq!(answer(&notify).unwrap()[3] & 0x0f, 4, "NOTIMP");
    }

    #[test]
    fn stopping_the_runner_wakes_the_blocked_receive() {
        let addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let probe = UdpSocket::bind(addr).unwrap();
        let free = probe.local_addr().unwrap();
        drop(probe);
        let mut runner = GuardRunner::default();
        runner.set(free, true).unwrap();
        std::thread::sleep(Duration::from_millis(100));
        let started = std::time::Instant::now();
        runner.set(free, false).unwrap();
        assert!(
            started.elapsed() < Duration::from_secs(2),
            "stop waited {:?} for the backstop timeout",
            started.elapsed()
        );
    }

    #[test]
    fn serves_over_udp_and_a_second_bind_is_port_taken() {
        let guard = GuardDns::bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = guard.local_addr().unwrap();
        let second = UdpSocket::bind(addr).unwrap_err();
        assert!(is_port_taken(&second), "{second:?}");

        let stop = Arc::new(AtomicBool::new(false));
        let thread = {
            let stop = stop.clone();
            std::thread::spawn(move || guard.serve(&stop))
        };
        let client = UdpSocket::bind("127.0.0.1:0").unwrap();
        client
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        client.send_to(&query(7), addr).unwrap();
        let mut buf = [0u8; 512];
        let (len, _) = client.recv_from(&mut buf).unwrap();
        assert_eq!(&buf[..2], &[0, 7]);
        assert_eq!(&buf[6..8], &[0, 0], "ANCOUNT 0");
        assert!(len > 12);
        stop.store(true, Ordering::Relaxed);
        // As `GuardRunner`: an empty datagram ends the blocked receive.
        client.send_to(&[], addr).unwrap();
        thread.join().unwrap();
    }
}
