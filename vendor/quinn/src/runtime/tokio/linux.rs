//! Nonblocking Linux sendmmsg for already paced UDP payloads.
use std::{io, mem, net::IpAddr, os::fd::AsRawFd, sync::atomic::Ordering::Relaxed};

use socket2::SockAddr;
use tokio::{io::Interest, net::UdpSocket};
use udp::Transmit;

use super::udp_offload;

pub(super) const LIMIT: usize = 20;

impl super::UdpSocket {
    /// Zero means nothing was queued. Let quinn-udp apply its normal error and
    /// GSO downgrade policy to the first outstanding datagram in that case.
    pub(super) fn send_mmsg(&self, send: impl FnOnce() -> io::Result<usize>) -> io::Result<usize> {
        match self.io.try_io(Interest::WRITABLE, send) {
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) =>
            {
                Err(e)
            }
            Err(e) => {
                if matches!(
                    e.raw_os_error(),
                    Some(libc::ENOSYS | libc::EPERM | libc::EACCES)
                ) {
                    self.batch_disabled.store(true, Relaxed);
                }
                Ok(0)
            }
            ok => ok,
        }
    }
}

// One ECN value, optional UDP_SEGMENT and at most one source address.
#[repr(C, align(8))]
struct Control([u8; 96]);

struct Target {
    addr: SockAddr,
    control: Control,
    used: usize,
}

impl Target {
    fn new(tx: &Transmit<'_>, gso: bool) -> Self {
        let mut target = Self {
            addr: tx.destination.into(),
            control: Control([0; 96]),
            used: 0,
        };
        let ecn = tx.ecn.map_or(0, |x| x as libc::c_int);
        if tx.destination.ip().to_canonical().is_ipv4() {
            target.push(libc::IPPROTO_IP, libc::IP_TOS, ecn);
        } else {
            target.push(libc::IPPROTO_IPV6, libc::IPV6_TCLASS, ecn);
        }
        if let Some(stride) = tx.segment_size.filter(|&s| gso && s < tx.contents.len()) {
            target.push(libc::SOL_UDP, libc::UDP_SEGMENT, stride as u16);
        }
        match tx.src_ip {
            Some(IpAddr::V4(ip)) => target.push(
                libc::IPPROTO_IP,
                libc::IP_PKTINFO,
                libc::in_pktinfo {
                    ipi_ifindex: 0,
                    ipi_spec_dst: libc::in_addr {
                        s_addr: u32::from_ne_bytes(ip.octets()),
                    },
                    ipi_addr: libc::in_addr { s_addr: 0 },
                },
            ),
            Some(IpAddr::V6(ip)) => target.push(
                libc::IPPROTO_IPV6,
                libc::IPV6_PKTINFO,
                libc::in6_pktinfo {
                    ipi6_ifindex: 0,
                    ipi6_addr: libc::in6_addr {
                        s6_addr: ip.octets(),
                    },
                },
            ),
            None => {}
        }
        target
    }

    fn push<T: Copy>(&mut self, level: i32, kind: i32, value: T) {
        let size = mem::size_of::<T>() as u32;
        // SAFETY: Control is cmsghdr-aligned, successive CMSG_SPACE offsets
        // remain aligned, and the checked space includes both header and data.
        unsafe {
            let space = libc::CMSG_SPACE(size) as usize;
            assert!(self.used + space <= self.control.0.len());
            let header = self
                .control
                .0
                .as_mut_ptr()
                .add(self.used)
                .cast::<libc::cmsghdr>();
            (*header).cmsg_level = level;
            (*header).cmsg_type = kind;
            (*header).cmsg_len = libc::CMSG_LEN(size) as _;
            libc::CMSG_DATA(header).cast::<T>().write_unaligned(value);
            self.used += space;
        }
    }
}

fn send<'a, const N: usize>(
    socket: &UdpSocket,
    packets: impl Iterator<Item = (&'a Target, &'a [u8])>,
) -> io::Result<usize> {
    // SAFETY: These C descriptor types contain only integers and raw pointers.
    let mut headers: [libc::mmsghdr; N] = unsafe { mem::zeroed() };
    let mut vectors: [libc::iovec; N] = unsafe { mem::zeroed() };
    let mut count = 0;
    for ((header, vector), (target, bytes)) in headers.iter_mut().zip(&mut vectors).zip(packets) {
        vector.iov_base = bytes.as_ptr().cast_mut().cast();
        vector.iov_len = bytes.len();
        let msg = &mut header.msg_hdr;
        msg.msg_name = target.addr.as_ptr().cast_mut().cast();
        msg.msg_namelen = target.addr.len();
        msg.msg_control = target.control.0.as_ptr().cast_mut().cast();
        msg.msg_controllen = target.used as _;
        msg.msg_iov = vector;
        msg.msg_iovlen = 1;
        count += 1;
    }
    // SAFETY: All initialized descriptors, addresses, control messages and
    // payloads live through the syscall. Only the mmsghdr results are written.
    let n = unsafe {
        libc::sendmmsg(
            socket.as_raw_fd(),
            headers.as_mut_ptr(),
            count,
            libc::MSG_DONTWAIT as _,
        )
    };
    if n < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(n as usize)
}

/// The driver keeps the unsent suffix, including any short final datagram.
pub(super) fn split(socket: &UdpSocket, tx: &Transmit<'_>, stride: usize) -> io::Result<usize> {
    let target = Target::new(tx, false);
    let n = send::<LIMIT>(
        socket,
        tx.contents.chunks(stride).map(|bytes| (&target, bytes)),
    )?;
    if n != 0 {
        udp_offload::sent_batch(|| n as u64);
    }
    Ok((n * stride).min(tx.contents.len()))
}

pub(super) fn pair(
    socket: &UdpSocket,
    first: &Transmit<'_>,
    second: &Transmit<'_>,
) -> io::Result<usize> {
    if [first, second].iter().any(|tx| {
        tx.segment_size
            .is_some_and(|s| s == 0 || s > u16::MAX as usize)
    }) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "invalid GSO stride",
        ));
    }
    let a = Target::new(first, true);
    let b = Target::new(second, true);
    let n = send::<2>(
        socket,
        [(&a, first.contents), (&b, second.contents)].into_iter(),
    )?;
    if n != 0 {
        udp_offload::sent_batch(|| {
            [first, second]
                .iter()
                .take(n)
                .map(|tx| tx.segment_size.map_or(1, |s| tx.contents.len().div_ceil(s)) as u64)
                .sum()
        });
    }
    Ok(n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn sendmmsg_loopback_preserves_v4_v6_source_ecn_and_tail() {
        for bind in ["127.0.0.1:0", "[::1]:0"] {
            let rx = UdpSocket::bind(bind).await.unwrap();
            let tx = UdpSocket::bind(bind).await.unwrap();
            let destination = rx.local_addr().unwrap();
            let source = tx.local_addr().unwrap();
            let bytes: Vec<u8> = (0..=LIMIT as u8)
                .flat_map(|i| [i; 128])
                .chain([99; 5])
                .collect();
            let mut packet = Transmit {
                destination,
                src_ip: Some(source.ip()),
                contents: &bytes,
                segment_size: Some(128),
                ecn: Some(udp::EcnCodepoint::Ect0),
            };
            let sent = split(&tx, &packet, 128).unwrap();
            assert_eq!(sent, LIMIT * 128);
            packet.contents = &bytes[sent..];
            assert_eq!(split(&tx, &packet, 128).unwrap(), bytes.len() - sent);

            let a = Transmit {
                segment_size: None,
                contents: b"first",
                ..packet.clone()
            };
            let b = Transmit {
                contents: b"second",
                ..a.clone()
            };
            assert_eq!(pair(&tx, &a, &b).unwrap(), 2);
            let mut buf = [0; 1500];
            for expected in bytes.chunks(128).chain([a.contents, b.contents]) {
                let (len, from) =
                    tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv_from(&mut buf))
                        .await
                        .unwrap()
                        .unwrap();
                assert_eq!(from, source);
                assert_eq!(&buf[..len], expected);
            }
        }
    }

    #[tokio::test]
    async fn sendmmsg_partial_return_counts_only_the_accepted_prefix() {
        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let first = Transmit {
            destination: rx.local_addr().unwrap(),
            src_ip: None,
            contents: b"accepted",
            segment_size: None,
            ecn: None,
        };
        // A zero destination port makes only the second message invalid.
        let second = Transmit {
            destination: "127.0.0.1:0".parse().unwrap(),
            contents: b"rejected",
            ..first.clone()
        };
        assert_eq!(pair(&tx, &first, &second).unwrap(), 1);
        let mut buf = [0; 64];
        let len = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv(&mut buf))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(&buf[..len], first.contents);
    }

    #[tokio::test]
    async fn sendmmsg_short_gso_trains_keep_distinct_strides() {
        let rx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let tx = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let a = Transmit {
            destination: rx.local_addr().unwrap(),
            src_ip: None,
            contents: &[1; 201],
            segment_size: Some(100),
            ecn: None,
        };
        let b = Transmit {
            contents: &[2; 150],
            segment_size: Some(90),
            ..a.clone()
        };
        assert_eq!(pair(&tx, &a, &b).unwrap(), 2);
        let mut buf = [0; 512];
        for expected in a.contents.chunks(100).chain(b.contents.chunks(90)) {
            let len = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv(&mut buf))
                .await
                .unwrap()
                .unwrap();
            assert_eq!(&buf[..len], expected);
        }
    }
}
