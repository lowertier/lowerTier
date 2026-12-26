use crate::platform::linux::checksum::{checksum, pseudo_header_checksum_no_fold};
use crate::platform::linux::offload::{
    GsoSplitResult, VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_GSO_TCPV4,
    VIRTIO_NET_HDR_GSO_TCPV6, VIRTIO_NET_HDR_GSO_UDP_L4, VIRTIO_NET_HDR_LEN, VirtioNetHdr,
    ethernet_ip_offset, gso_none_checksum, gso_split_bounded, gso_split_ethernet_bounded,
    handle_gro, handle_gro_ethernet,
};
use crate::platform::unix::device::{ctl, ctl_v6};
use crate::platform::{ExpandBuffer, GROTable};
use crate::{
    ToIpv4Address, ToIpv4Netmask, ToIpv6Address, ToIpv6Netmask,
    builder::{DeviceConfig, Layer},
    platform::linux::sys::*,
    platform::{
        ETHER_ADDR_LEN,
        unix::{Fd, Tun, ipaddr_to_sockaddr, sockaddr_union},
    },
};
use ipnet::IpNet;
use libc::{
    self, ARPHRD_ETHER, IFF_MULTI_QUEUE, IFF_NO_PI, IFF_RUNNING, IFF_TAP, IFF_TUN, IFF_UP,
    IFNAMSIZ, O_RDWR, c_char, c_short, ifreq, in6_ifreq,
};
use std::net::Ipv6Addr;
use std::sync::{
    Arc, RwLock,
    atomic::{AtomicBool, Ordering},
};
use std::{
    ffi::CString,
    io, mem,
    net::{IpAddr, Ipv4Addr},
    os::unix::io::{AsRawFd, RawFd},
    ptr,
};

const OVERWRITE_SIZE: usize = mem::size_of::<libc::__c_anonymous_ifr_ifru>();

fn linux_device_flags(
    layer: Layer,
    queues: usize,
    packet_information: bool,
    offload: bool,
) -> c_short {
    let device_type = match layer {
        Layer::L2 => IFF_TAP,
        Layer::L3 => IFF_TUN,
    } as c_short;
    device_type
        | if packet_information {
            0
        } else {
            IFF_NO_PI as c_short
        }
        | if queues > 1 {
            IFF_MULTI_QUEUE as c_short
        } else {
            0
        }
        | if offload {
            libc::IFF_VNET_HDR as c_short
        } else {
            0
        }
}

/// A TUN device using the TUN/TAP Linux driver.
pub struct DeviceImpl {
    pub(crate) tun: Tun,
    pub(crate) vnet_hdr: bool,
    pub(crate) udp_gso: bool,
    pub(crate) gro_enabled: AtomicBool,
    pub(crate) op_lock: Arc<RwLock<()>>,
    pub(crate) layer: Layer,
}

impl GROTable {
    /// Returns the buffer indices selected for transmission by the last GRO pass.
    pub fn write_indices(&self) -> &[usize] {
        &self.to_write
    }
}

const TCP_GRO_PROBE_FINGERPRINT: &[u8] = b"lowertier-probe-tun-gro";

fn is_ignorable_ethtool_error(err: &io::Error) -> bool {
    matches!(err.raw_os_error(), Some(libc::EPERM | libc::EOPNOTSUPP))
}

fn build_tcp_gro_probe_packets(layer: Layer) -> [Vec<u8>; 2] {
    const ETH_HDR_LEN: usize = 14;
    const IPV4_HDR_LEN: usize = 20;
    const TCP_HDR_LEN: usize = 20;
    const TCP_FLAG_ACK: u8 = 0x10;
    const PROBE_IP: [u8; 4] = [127, 0, 0, 1];

    let l2_len = match layer {
        Layer::L2 => ETH_HDR_LEN,
        Layer::L3 => 0,
    };
    let segment_len = TCP_GRO_PROBE_FINGERPRINT.len();
    let tcp_len = TCP_HDR_LEN + segment_len;
    let ip_total_len = IPV4_HDR_LEN + tcp_len;
    let frame_len = VIRTIO_NET_HDR_LEN + l2_len + ip_total_len;

    std::array::from_fn(|index| {
        let mut buf = Vec::with_capacity(frame_len + segment_len);
        buf.resize(frame_len, 0);

        if layer == Layer::L2 {
            let eth = &mut buf[VIRTIO_NET_HDR_LEN..VIRTIO_NET_HDR_LEN + ETH_HDR_LEN];
            eth[0..6].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
            eth[6..12].copy_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
            eth[12..14].copy_from_slice(&0x0800_u16.to_be_bytes());
        }

        let ip_start = VIRTIO_NET_HDR_LEN + l2_len;
        let ip = &mut buf[ip_start..ip_start + IPV4_HDR_LEN];
        ip[0] = 0x45;
        ip[2..4].copy_from_slice(&(ip_total_len as u16).to_be_bytes());
        // Keep TTL at 0 so the synthetic probe cannot be forwarded further.
        ip[8] = 0;
        ip[9] = libc::IPPROTO_TCP as u8;
        ip[12..16].copy_from_slice(&PROBE_IP);
        ip[16..20].copy_from_slice(&PROBE_IP);
        let ip_csum = !checksum(ip, 0);
        ip[10..12].copy_from_slice(&ip_csum.to_be_bytes());

        let tcp_start = ip_start + IPV4_HDR_LEN;
        let tcp = &mut buf[tcp_start..tcp_start + tcp_len];
        let seq = 1_u32 + (index as u32) * (segment_len as u32);
        tcp[4..8].copy_from_slice(&seq.to_be_bytes());
        tcp[8..12].copy_from_slice(&1_u32.to_be_bytes());
        tcp[12] = 5 << 4;
        tcp[13] = TCP_FLAG_ACK;
        tcp[14..16].copy_from_slice(&3000_u16.to_be_bytes());
        tcp[TCP_HDR_LEN..].copy_from_slice(TCP_GRO_PROBE_FINGERPRINT);

        let psum = pseudo_header_checksum_no_fold(
            libc::IPPROTO_TCP as u8,
            &PROBE_IP,
            &PROBE_IP,
            tcp_len as u16,
        );
        let tcp_csum = !checksum(tcp, psum);
        tcp[16..18].copy_from_slice(&tcp_csum.to_be_bytes());

        buf
    })
}

pub(crate) enum VirtioReadResult {
    Complete(usize),
    Partial {
        count: usize,
        header: VirtioNetHdr,
        next_segment: usize,
    },
}

impl DeviceImpl {
    /// Create a new `Device` for the given `Configuration`.
    pub(crate) fn new(config: DeviceConfig) -> std::io::Result<Self> {
        let dev_name = match config.dev_name.as_ref() {
            Some(tun_name) => {
                let tun_name = CString::new(tun_name.clone())?;

                if tun_name.as_bytes_with_nul().len() > IFNAMSIZ {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidInput,
                        "device name too long",
                    ));
                }

                Some(tun_name)
            }

            None => None,
        };

        // Create the device node if it is missing.
        // Silently ignore errors, let opening the device report an error.
        // This way, we don't fail if someone races us to create the device node.
        if let Ok(false) = std::fs::exists("/dev/net/tun") {
            std::fs::create_dir_all("/dev/net").ok();
            // SAFETY: `mknod` creates a character device node with well-known
            // major/minor (10, 200). Errors are intentionally ignored.
            unsafe {
                libc::mknod(
                    c"/dev/net/tun".as_ptr(),
                    0o666 | libc::S_IFCHR,
                    libc::makedev(10, 200),
                );
            }
        }

        // SAFETY: `ifreq` is POD (zeroed is valid); `dev_name` length was checked <= IFNAMSIZ;
        // `libc::open`/`tunsetiff`/`tunsetoffload` are called with valid pointers.
        // SAFETY: ctl() returns a valid fd; request() returns a properly initialised ifreq.
        unsafe {
            let mut req: ifreq = mem::zeroed();

            if let Some(dev_name) = dev_name.as_ref() {
                ptr::copy_nonoverlapping(
                    dev_name.as_ptr() as *const c_char,
                    req.ifr_name.as_mut_ptr(),
                    dev_name.as_bytes_with_nul().len(),
                );
            }
            let packet_information = config.packet_information.unwrap_or(false);
            let offload = config.offload.unwrap_or(false);
            req.ifr_ifru.ifru_flags =
                linux_device_flags(config.layer, config.queues, packet_information, offload);

            let fd = libc::open(
                c"/dev/net/tun".as_ptr() as *const _,
                O_RDWR | libc::O_CLOEXEC,
                0,
            );
            let tun_fd = Fd::new(fd)?;
            if let Err(err) = tunsetiff(tun_fd.inner, &mut req as *mut _ as *mut _) {
                return Err(io::Error::from(err));
            }
            let (vnet_hdr, udp_gso) = if offload && libc::IFF_VNET_HDR != 0 {
                // tunTCPOffloads were added in Linux v2.6. We require their support if IFF_VNET_HDR is set.
                let tun_tcp_offloads = libc::TUN_F_CSUM | libc::TUN_F_TSO4 | libc::TUN_F_TSO6;
                let tun_udp_offloads = libc::TUN_F_USO4 | libc::TUN_F_USO6;
                if let Err(err) = tunsetoffload(tun_fd.inner, tun_tcp_offloads as _) {
                    log::warn!("unsupported offload: {err:?}");
                    (false, false)
                } else {
                    // tunUDPOffloads were added in Linux v6.2. We do not return an
                    // error if they are unsupported at runtime.
                    let rs =
                        tunsetoffload(tun_fd.inner, (tun_tcp_offloads | tun_udp_offloads) as _);
                    (true, rs.is_ok())
                }
            } else {
                // The TUN_F_* offload mask is device-wide state, not
                // per-fd. When attaching to a persistent TUN that a
                // previous process configured with offload=true, the
                // mask remains set across detaches: the kernel will
                // still deliver GSO aggregates to this new fd even
                // though IFF_VNET_HDR is not set, and the offload-
                // unaware caller will read them as oversized single
                // packets (ping survives, TCP bulk transfer fails).
                // Explicitly reset the mask. No-op on a freshly
                // created device (mask is already zero). Failure is
                // logged but not propagated, mirroring the
                // best-effort treatment of UDP offload above.
                if let Err(err) = tunsetoffload(tun_fd.inner, 0 as _) {
                    log::warn!("failed to clear TUN offload mask: {err:?}");
                }
                (false, false)
            };

            let device = DeviceImpl {
                tun: Tun::new(tun_fd),
                vnet_hdr,
                udp_gso,
                gro_enabled: AtomicBool::new(vnet_hdr),
                op_lock: Arc::new(RwLock::new(())),
                layer: config.layer,
            };
            Ok(device)
        }
    }

    pub(crate) fn from_tun(tun: Tun) -> io::Result<Self> {
        Ok(Self {
            tun,
            vnet_hdr: false,
            udp_gso: false,
            gro_enabled: AtomicBool::new(false),
            op_lock: Arc::new(RwLock::new(())),
            layer: Layer::L3,
        })
    }

    /// Returns whether UDP Generic Segmentation Offload (GSO) is enabled.
    ///
    /// This is determined by the `udp_gso` flag in the device.
    pub fn udp_gso(&self) -> bool {
        self.udp_gso
    }

    /// Returns whether TCP Generic Segmentation Offload (GSO) is enabled.
    ///
    /// In this implementation, this is represented by the `vnet_hdr` flag.
    pub fn tcp_gso(&self) -> bool {
        self.vnet_hdr
    }

    /// Returns whether GRO coalescing is currently enabled for outbound TUN writes.
    pub fn gro_enabled(&self) -> bool {
        self.vnet_hdr && self.gro_enabled.load(Ordering::Acquire)
    }

    /// Disables GRO coalescing on outbound TUN writes while preserving
    /// `VIRTIO_NET_HDR` framing when offload headers are active.
    pub fn disable_gro(&self) {
        self.gro_enabled.store(false, Ordering::Release);
    }

    fn ethtool_get_flag(&self, cmd: u32) -> io::Result<bool> {
        // SAFETY: ctl() returns a valid socket fd; request() returns a properly
        // initialised ifreq; `value` outlives the `siocethtool` ioctl call.
        unsafe {
            let mut req = self.request()?;
            let mut value = EthtoolValue { cmd, data: 0 };
            req.ifr_ifru.ifru_data = (&mut value as *mut EthtoolValue).cast();
            siocethtool(ctl()?.as_raw_fd(), &mut req).map_err(io::Error::from)?;
            Ok(value.data != 0)
        }
    }

    fn ethtool_set_flag(&self, cmd: u32, enabled: bool) -> io::Result<()> {
        // SAFETY: ctl() returns a valid socket fd; request() returns a properly
        // initialised ifreq; `value` outlives the `siocethtool` ioctl call.
        unsafe {
            let mut req = self.request()?;
            let mut value = EthtoolValue {
                cmd,
                data: u32::from(enabled),
            };
            req.ifr_ifru.ifru_data = (&mut value as *mut EthtoolValue).cast();
            siocethtool(ctl()?.as_raw_fd(), &mut req).map_err(io::Error::from)?;
            Ok(())
        }
    }

    /// Best-effort enables RX and TX checksum offload via `SIOCETHTOOL`.
    ///
    /// Gracefully ignores `EPERM` and `EOPNOTSUPP`, matching `sing-tun`'s
    /// best-effort offload initialization.
    pub fn enable_checksum_offload(&self) -> io::Result<()> {
        let _guard = self.op_lock.write().unwrap();
        for (get_cmd, set_cmd) in [
            (ETHTOOL_GRXCSUM, ETHTOOL_SRXCSUM),
            (ETHTOOL_GTXCSUM, ETHTOOL_STXCSUM),
        ] {
            match self.ethtool_get_flag(get_cmd) {
                Ok(true) => {}
                Ok(false) => match self.ethtool_set_flag(set_cmd, true) {
                    Ok(()) => {}
                    Err(err) if is_ignorable_ethtool_error(&err) => {
                        log::debug!(
                            "ignoring ethtool checksum offload set error ({set_cmd:#x}): {err}"
                        );
                    }
                    Err(err) => return Err(err),
                },
                Err(err) if is_ignorable_ethtool_error(&err) => {
                    log::debug!(
                        "ignoring ethtool checksum offload query error ({get_cmd:#x}): {err}"
                    );
                }
                Err(err) => return Err(err),
            }
        }
        Ok(())
    }

    /// Probes whether the kernel TUN/TAP device accepts coalesced TCP GRO virtio writes.
    ///
    /// Must be called after the interface is brought UP (Linux `tun_get_user`
    /// rejects writes with `EIO` while the link is down). Sends two synthetic
    /// TTL=0 IPv4 TCP segments addressed to `127.0.0.1:0` through `send_multiple`
    /// so GRO coalesces them into a single `VIRTIO_NET_HDR_GSO_TCPV4` write.
    pub fn probe_tcp_gro(&self) -> io::Result<()> {
        if !self.gro_enabled() {
            return Ok(());
        }
        let mut bufs = build_tcp_gro_probe_packets(self.layer);
        let mut gro_table = GROTable::default();
        self.send_multiple(&mut gro_table, &mut bufs, VIRTIO_NET_HDR_LEN)?;
        Ok(())
    }

    /// Coalesces `bufs` in place using GRO when virtio offload and GRO are enabled,
    /// populating `gro_table.write_indices()` with the buffer indices to write.
    ///
    /// Returns the effective write slice offset (`offset - VIRTIO_NET_HDR_LEN`
    /// when `IFF_VNET_HDR` is active, otherwise `offset`).
    pub fn coalesce_gro_batch<B: ExpandBuffer>(
        &self,
        gro_table: &mut GROTable,
        bufs: &mut [B],
        offset: usize,
    ) -> io::Result<usize> {
        gro_table.reset();
        if bufs.is_empty() {
            return Ok(if self.vnet_hdr {
                offset.saturating_sub(VIRTIO_NET_HDR_LEN)
            } else {
                offset
            });
        }
        if bufs.len() > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "too many packet buffers",
            ));
        }
        if self.vnet_hdr {
            let write_offset = offset
                .checked_sub(VIRTIO_NET_HDR_LEN)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "invalid offset"))?;
            if self.gro_enabled.load(Ordering::Acquire) {
                if self.layer == Layer::L2 {
                    handle_gro_ethernet(
                        bufs,
                        offset,
                        &mut gro_table.tcp_gro_table,
                        &mut gro_table.udp_gro_table,
                        self.udp_gso,
                        &mut gro_table.to_write,
                    )?;
                } else {
                    handle_gro(
                        bufs,
                        offset,
                        &mut gro_table.tcp_gro_table,
                        &mut gro_table.udp_gro_table,
                        self.udp_gso,
                        &mut gro_table.to_write,
                    )?;
                }
            } else {
                let zero_hdr = VirtioNetHdr::default();
                for (index, buf) in bufs.iter_mut().enumerate() {
                    if offset >= buf.as_ref().len() {
                        return Err(io::Error::new(
                            io::ErrorKind::InvalidInput,
                            "invalid offset",
                        ));
                    }
                    zero_hdr.encode(&mut buf.as_mut()[write_offset..offset])?;
                    gro_table.to_write.push(index);
                }
            }
            Ok(write_offset)
        } else {
            for i in 0..bufs.len() {
                gro_table.to_write.push(i);
            }
            Ok(offset)
        }
    }

    /// Sets the transmit queue length for the network interface.
    ///
    /// This method constructs an interface request (`ifreq`) structure,
    /// assigns the desired transmit queue length to the `ifru_metric` field,
    /// and calls the `change_tx_queue_len` function using the control file descriptor.
    /// If the underlying operation fails, an I/O error is returned.
    pub fn set_tx_queue_len(&self, tx_queue_len: u32) -> io::Result<()> {
        let _guard = self.op_lock.write().unwrap();
        // SAFETY: ctl() returns a valid fd; request() returns a properly initialised ifreq.
        unsafe {
            let mut ifreq = self.request()?;
            ifreq.ifr_ifru.ifru_metric = tx_queue_len as _;
            if let Err(err) = change_tx_queue_len(ctl()?.as_raw_fd(), &ifreq) {
                return Err(io::Error::from(err));
            }
        }
        Ok(())
    }

    /// Retrieves the current transmit queue length for the network interface.
    ///
    /// This function constructs an interface request structure and calls `tx_queue_len`
    /// to populate it with the current transmit queue length. The value is then returned.
    pub fn tx_queue_len(&self) -> io::Result<u32> {
        let _guard = self.op_lock.read().unwrap();
        // SAFETY: ctl() returns a valid fd; request() returns a properly initialised ifreq.
        unsafe {
            let mut ifreq = self.request()?;
            if let Err(err) = tx_queue_len(ctl()?.as_raw_fd(), &mut ifreq) {
                return Err(io::Error::from(err));
            }
            Ok(ifreq.ifr_ifru.ifru_metric as _)
        }
    }

    /// Make the device persistent.
    ///
    /// By default, TUN/TAP devices are destroyed when the process exits.
    /// Calling this method makes the device persist after the program terminates,
    /// allowing it to be reused by other processes.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    /// # {
    /// use quincy_tun::DeviceBuilder;
    ///
    /// let dev = DeviceBuilder::new()
    ///     .name("persistent-tun")
    ///     .ipv4("10.0.0.1", 24, None)
    ///     .build_async()?;
    ///
    /// // Make the device persistent so it survives after program exit
    /// dev.persist()?;
    /// println!("Device will persist after program exits");
    /// # }
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn persist(&self) -> io::Result<()> {
        let _guard = self.op_lock.write().unwrap();
        // SAFETY: ctl() returns a valid fd; request() returns a properly initialised ifreq.
        unsafe {
            if let Err(err) = tunsetpersist(self.as_raw_fd(), &1) {
                Err(io::Error::from(err))
            } else {
                Ok(())
            }
        }
    }

    /// Set the owner (UID) of the device.
    ///
    /// This allows non-root users to access the TUN/TAP device.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    /// # {
    /// use quincy_tun::DeviceBuilder;
    ///
    /// let dev = DeviceBuilder::new()
    ///     .ipv4("10.0.0.1", 24, None)
    ///     .build_async()?;
    ///
    /// // Set ownership to UID 1000 (typical first user on Linux)
    /// dev.user(1000)?;
    /// println!("Device ownership set to UID 1000");
    /// # }
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn user(&self, value: i32) -> io::Result<()> {
        let _guard = self.op_lock.write().unwrap();
        // SAFETY: ctl() returns a valid fd; request() returns a properly initialised ifreq.
        unsafe {
            if let Err(err) = tunsetowner(self.as_raw_fd(), &value) {
                Err(io::Error::from(err))
            } else {
                Ok(())
            }
        }
    }

    /// Set the group (GID) of the device.
    ///
    /// This allows members of a specific group to access the TUN/TAP device.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    /// # {
    /// use quincy_tun::DeviceBuilder;
    ///
    /// let dev = DeviceBuilder::new()
    ///     .ipv4("10.0.0.1", 24, None)
    ///     .build_async()?;
    ///
    /// // Set group ownership to GID 1000
    /// dev.group(1000)?;
    /// println!("Device group ownership set to GID 1000");
    /// # }
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn group(&self, value: i32) -> io::Result<()> {
        let _guard = self.op_lock.write().unwrap();
        // SAFETY: ctl() returns a valid fd; request() returns a properly initialised ifreq.
        unsafe {
            if let Err(err) = tunsetgroup(self.as_raw_fd(), &value) {
                Err(io::Error::from(err))
            } else {
                Ok(())
            }
        }
    }

    /// Sends multiple packets in a batch with GRO (Generic Receive Offload) coalescing.
    ///
    /// This method allows efficient transmission of multiple packets by batching them together
    /// and applying GRO optimizations. When offload is enabled, packets may be coalesced
    /// to reduce system call overhead and improve throughput.
    ///
    /// # Arguments
    ///
    /// * `gro_table` - A mutable reference to a [`GROTable`] that manages packet coalescing state.
    ///   This table can be reused across multiple calls to amortize allocation overhead.
    /// * `bufs` - A mutable slice of buffers containing the packets to send. Each buffer must
    ///   implement the [`ExpandBuffer`] trait.
    /// * `offset` - The byte offset within each buffer where the packet data begins.
    ///   Must be >= `VIRTIO_NET_HDR_LEN` to accommodate the virtio network header when offload is enabled.
    ///
    /// # Returns
    ///
    /// Returns the total number of bytes successfully sent, or an I/O error.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    /// # async fn example() -> std::io::Result<()> {
    /// use quincy_tun::{DeviceBuilder, GROTable, VIRTIO_NET_HDR_LEN};
    ///
    /// let dev = DeviceBuilder::new()
    ///     .ipv4("10.0.0.1", 24, None)
    ///     .offload(true)
    ///     .build_async()?;
    ///
    /// let mut gro_table = GROTable::default();
    /// let offset = VIRTIO_NET_HDR_LEN;
    ///
    /// // Prepare packets to send
    /// let mut packet1 = vec![0u8; offset + 100]; // VIRTIO_NET_HDR + packet data
    /// let mut packet2 = vec![0u8; offset + 200];
    /// // Fill in packet data at offset...
    ///
    /// let mut bufs = vec![packet1, packet2];
    ///
    /// // Send all packets in one batch
    /// let bytes_sent = dev.send_multiple(&mut gro_table, &mut bufs, offset).await?;
    /// println!("Sent {} bytes across {} packets", bytes_sent, bufs.len());
    /// # Ok(()) }
    /// ```
    ///
    /// # Platform
    ///
    /// This method is only available on Linux.
    ///
    /// # Performance Notes
    ///
    /// - Use `IDEAL_BATCH_SIZE` for optimal batch size (typically 128 packets)
    /// - Reuse the same `GROTable` instance across calls to avoid allocations
    /// - Enable offload via `.offload(true)` in `DeviceBuilder` for best performance
    pub fn send_multiple<B: ExpandBuffer>(
        &self,
        gro_table: &mut GROTable,
        bufs: &mut [B],
        offset: usize,
    ) -> io::Result<usize> {
        self.send_multiple0(gro_table, bufs, offset, |tun, buf| tun.send(buf))
    }

    pub(crate) fn send_multiple0<B: ExpandBuffer, W: FnMut(&Tun, &[u8]) -> io::Result<usize>>(
        &self,
        gro_table: &mut GROTable,
        bufs: &mut [B],
        offset: usize,
        mut write_f: W,
    ) -> io::Result<usize> {
        if bufs.is_empty() {
            gro_table.reset();
            return Ok(0);
        }
        let write_offset = self.coalesce_gro_batch(gro_table, bufs, offset)?;

        let mut total = 0;
        let mut err = Ok(());
        for buf_idx in &gro_table.to_write {
            let Some(buf) = bufs[*buf_idx].as_ref().get(write_offset..) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid offset",
                ));
            };
            match write_f(&self.tun, buf) {
                Ok(n) => {
                    total += n;
                }
                Err(e) => {
                    if e.raw_os_error() == Some(libc::EBADFD) {
                        return Err(e);
                    }
                    err = Err(e)
                }
            }
        }
        err?;
        Ok(total)
    }

    /// Receives multiple packets in a batch with GSO (Generic Segmentation Offload) splitting.
    ///
    /// When offload is enabled, this method can receive large GSO packets from the TUN device
    /// and automatically split them into MTU-sized segments, significantly improving receive
    /// performance for high-bandwidth traffic.
    ///
    /// # Arguments
    ///
    /// * `original_buffer` - A mutable buffer to store the raw received data, including the
    ///   virtio network header and the potentially large GSO packet. Recommended size is
    ///   `VIRTIO_NET_HDR_LEN + 65535` bytes.
    /// * `bufs` - A mutable slice of buffers to store the segmented packets. Each buffer will
    ///   receive one MTU-sized packet after GSO splitting.
    /// * `sizes` - A mutable slice to store the actual size of each packet in `bufs`.
    ///   Must have the same length as `bufs`.
    /// * `offset` - The byte offset within each output buffer where packet data should be written.
    ///   This allows for pre-allocated header space.
    ///
    /// # Returns
    ///
    /// Returns the number of packets successfully received and split, or an I/O error.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    /// # async fn example() -> std::io::Result<()> {
    /// use quincy_tun::{DeviceBuilder, IDEAL_BATCH_SIZE, VIRTIO_NET_HDR_LEN};
    ///
    /// let dev = DeviceBuilder::new()
    ///     .ipv4("10.0.0.1", 24, None)
    ///     .offload(true)
    ///     .build_async()?;
    ///
    /// // Buffer for the raw received packet (with virtio header)
    /// let mut original_buffer = vec![0u8; VIRTIO_NET_HDR_LEN + 65535];
    ///
    /// // Output buffers for segmented packets
    /// let mut bufs = vec![vec![0u8; 1500]; IDEAL_BATCH_SIZE];
    /// let mut sizes = vec![0usize; IDEAL_BATCH_SIZE];
    /// let offset = 0;
    ///
    /// // Receive and segment packets
    /// let num_packets = dev.recv_multiple(&mut original_buffer, &mut bufs, &mut sizes, offset).await?;
    ///
    /// // Process each segmented packet
    /// for i in 0..num_packets {
    ///     let packet = &bufs[i][offset..offset + sizes[i]];
    ///     println!("Received packet {}: {} bytes", i, sizes[i]);
    ///     // Process packet...
    /// }
    /// # Ok(()) }
    /// ```
    ///
    /// # Platform
    ///
    /// This method is only available on Linux.
    ///
    /// # Performance Notes
    ///
    /// - Use `IDEAL_BATCH_SIZE` (128) for the number of output buffers
    /// - A single `recv_multiple` call may return multiple MTU-sized packets from one large GSO packet
    /// - The performance benefit is most noticeable with TCP traffic using large send/receive windows
    pub fn recv_multiple<B: AsRef<[u8]> + AsMut<[u8]>>(
        &self,
        original_buffer: &mut [u8],
        bufs: &mut [B],
        sizes: &mut [usize],
        offset: usize,
    ) -> io::Result<usize> {
        self.recv_multiple0(original_buffer, bufs, sizes, offset, |tun, buf| {
            tun.recv(buf)
        })
    }

    pub(crate) fn recv_multiple0<
        B: AsRef<[u8]> + AsMut<[u8]>,
        R: Fn(&Tun, &mut [u8]) -> io::Result<usize>,
    >(
        &self,
        original_buffer: &mut [u8],
        bufs: &mut [B],
        sizes: &mut [usize],
        offset: usize,
        read_f: R,
    ) -> io::Result<usize> {
        if bufs.is_empty() || bufs.len() != sizes.len() {
            return Err(io::Error::other("bufs error"));
        }
        if self.vnet_hdr {
            let len = read_f(&self.tun, original_buffer)?;
            if len <= VIRTIO_NET_HDR_LEN {
                Err(io::Error::other(format!(
                    "length of packet ({len}) <= VIRTIO_NET_HDR_LEN ({VIRTIO_NET_HDR_LEN})",
                )))?
            }
            let hdr = VirtioNetHdr::decode(&original_buffer[..VIRTIO_NET_HDR_LEN])?;
            self.handle_virtio_read(
                hdr,
                &mut original_buffer[VIRTIO_NET_HDR_LEN..len],
                bufs,
                sizes,
                offset,
            )
        } else {
            let Some(buf) = bufs[0].as_mut().get_mut(offset..) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid offset",
                ));
            };
            let len = read_f(&self.tun, buf)?;
            sizes[0] = len;
            Ok(1)
        }
    }

    /// https://github.com/WireGuard/wireguard-go/blob/12269c2761734b15625017d8565745096325392f/tun/tun_linux.go#L375
    /// handleVirtioRead splits in into bufs, leaving offset bytes at the front of
    /// each buffer. It mutates sizes to reflect the size of each element of bufs,
    /// and returns the number of packets read.
    pub(crate) fn handle_virtio_read<B: AsRef<[u8]> + AsMut<[u8]>>(
        &self,
        hdr: VirtioNetHdr,
        input: &mut [u8],
        bufs: &mut [B],
        sizes: &mut [usize],
        offset: usize,
    ) -> io::Result<usize> {
        match self.handle_virtio_read_bounded(hdr, input, bufs, sizes, offset)? {
            VirtioReadResult::Complete(count) => Ok(count),
            VirtioReadResult::Partial { .. } => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "too many GSO segments",
            )),
        }
    }

    pub(crate) fn handle_virtio_read_bounded<B: AsRef<[u8]> + AsMut<[u8]>>(
        &self,
        mut hdr: VirtioNetHdr,
        input: &mut [u8],
        bufs: &mut [B],
        sizes: &mut [usize],
        offset: usize,
    ) -> io::Result<VirtioReadResult> {
        if sizes.len() < bufs.len() {
            return Err(io::Error::other("sizes must be at least as long as bufs"));
        }
        if bufs.len() > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "too many packet buffers",
            ));
        }
        let len = input.len();
        if hdr.gso_type == VIRTIO_NET_HDR_GSO_NONE {
            if offset > bufs[0].as_ref().len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid offset",
                ));
            }
            if hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0 {
                // This means CHECKSUM_PARTIAL in skb context. We are responsible
                // for computing the checksum starting at hdr.csumStart and placing
                // at hdr.csumOffset.
                gso_none_checksum(input, hdr.csum_start, hdr.csum_offset)?;
            }
            if bufs[0].as_ref()[offset..].len() < len {
                Err(io::Error::other(format!(
                    "read len {len} overflows bufs element len {}",
                    bufs[0].as_ref().len()
                )))?
            }
            sizes[0] = len;
            bufs[0].as_mut()[offset..offset + len].copy_from_slice(input);
            return Ok(VirtioReadResult::Complete(1));
        }
        for buf in bufs.iter() {
            if offset > buf.as_ref().len() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid offset",
                ));
            }
        }
        if hdr.gso_size == 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "virtioNetHdr.gsoSize must be non-zero",
            ));
        }
        if hdr.gso_type != VIRTIO_NET_HDR_GSO_TCPV4
            && hdr.gso_type != VIRTIO_NET_HDR_GSO_TCPV6
            && hdr.gso_type != VIRTIO_NET_HDR_GSO_UDP_L4
        {
            Err(io::Error::other(format!(
                "unsupported virtio GSO type: {}",
                hdr.gso_type
            )))?
        }
        let ip_offset = if self.layer == Layer::L2 {
            ethernet_ip_offset(input)?.0
        } else {
            0
        };
        let ip_version = input[ip_offset] >> 4;
        match ip_version {
            4 => {
                if hdr.gso_type != VIRTIO_NET_HDR_GSO_TCPV4
                    && hdr.gso_type != VIRTIO_NET_HDR_GSO_UDP_L4
                {
                    Err(io::Error::other(format!(
                        "ip header version: 4, GSO type: {}",
                        hdr.gso_type
                    )))?
                }
            }
            6 => {
                if hdr.gso_type != VIRTIO_NET_HDR_GSO_TCPV6
                    && hdr.gso_type != VIRTIO_NET_HDR_GSO_UDP_L4
                {
                    Err(io::Error::other(format!(
                        "ip header version: 6, GSO type: {}",
                        hdr.gso_type
                    )))?
                }
            }
            ip_version => Err(io::Error::other(format!(
                "invalid ip header version: {ip_version}"
            )))?,
        }
        // Don't trust hdr.hdrLen from the kernel as it can be equal to the length
        // of the entire first packet when the kernel is handling it as part of a
        // FORWARD path. Instead, parse the transport header length and add it onto
        // csumStart, which is synonymous for IP header length.
        if hdr.gso_type == VIRTIO_NET_HDR_GSO_UDP_L4 {
            hdr.hdr_len = hdr.csum_start + 8
        } else {
            if len <= hdr.csum_start as usize + 12 {
                Err(io::Error::other("packet is too short"))?
            }

            let tcp_h_len = ((input[hdr.csum_start as usize + 12] as u16) >> 4) * 4;
            if !(20..=60).contains(&tcp_h_len) {
                // A TCP header must be between 20 and 60 bytes in length.
                Err(io::Error::other(format!(
                    "tcp header len is invalid: {tcp_h_len}"
                )))?
            }
            hdr.hdr_len = hdr.csum_start + tcp_h_len
        }
        if len < hdr.hdr_len as usize {
            Err(io::Error::other(format!(
                "length of packet ({len}) < virtioNetHdr.hdr_len ({})",
                hdr.hdr_len
            )))?
        }
        if hdr.hdr_len < hdr.csum_start {
            Err(io::Error::other(format!(
                "virtioNetHdr.hdrLen ({}) < virtioNetHdr.csumStart ({})",
                hdr.hdr_len, hdr.csum_start
            )))?
        }
        let c_sum_at = hdr.csum_start as usize + hdr.csum_offset as usize;
        if c_sum_at + 1 >= len {
            Err(io::Error::other(format!(
                "end of checksum offset ({}) exceeds packet length ({len})",
                c_sum_at + 1,
            )))?
        }
        let result = if self.layer == Layer::L2 {
            gso_split_ethernet_bounded(input, hdr, bufs, sizes, offset, 0)?
        } else {
            gso_split_bounded(input, hdr, bufs, sizes, offset, ip_version == 6, 0)?
        };
        Ok(Self::virtio_read_result(result, hdr))
    }

    pub(crate) fn continue_virtio_read<B: AsRef<[u8]> + AsMut<[u8]>>(
        &self,
        hdr: VirtioNetHdr,
        input: &mut [u8],
        bufs: &mut [B],
        sizes: &mut [usize],
        offset: usize,
        segment_start: usize,
    ) -> io::Result<VirtioReadResult> {
        let result = if self.layer == Layer::L2 {
            gso_split_ethernet_bounded(input, hdr, bufs, sizes, offset, segment_start)?
        } else {
            let ip_version = input
                .first()
                .map(|byte| byte >> 4)
                .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "empty GSO packet"))?;
            if !matches!(ip_version, 4 | 6) {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid GSO IP version",
                ));
            }
            gso_split_bounded(
                input,
                hdr,
                bufs,
                sizes,
                offset,
                ip_version == 6,
                segment_start,
            )?
        };
        Ok(Self::virtio_read_result(result, hdr))
    }

    fn virtio_read_result(result: GsoSplitResult, header: VirtioNetHdr) -> VirtioReadResult {
        match result.next_segment {
            Some(next_segment) => VirtioReadResult::Partial {
                count: result.count,
                header,
                next_segment,
            },
            None => VirtioReadResult::Complete(result.count),
        }
    }

    pub fn remove_address_v6_impl(&self, addr: Ipv6Addr, prefix: u8) -> io::Result<()> {
        // SAFETY: ctl() returns a valid fd; request() returns a properly initialised ifreq.
        unsafe {
            let if_index = self.if_index_impl()?;
            let ctl = ctl_v6()?;
            let mut ifrv6: in6_ifreq = mem::zeroed();
            ifrv6.ifr6_ifindex = if_index as i32;
            ifrv6.ifr6_prefixlen = prefix as _;
            ifrv6.ifr6_addr = sockaddr_union::from(std::net::SocketAddr::new(addr.into(), 0))
                .addr6
                .sin6_addr;
            if let Err(err) = siocdifaddr_in6(ctl.as_raw_fd(), &ifrv6) {
                return Err(io::Error::from(err));
            }
        }
        Ok(())
    }
}

impl DeviceImpl {
    /// Prepare a new request.
    ///
    /// # Safety
    ///
    /// The device must be open and its name must be queryable.
    unsafe fn request(&self) -> io::Result<ifreq> {
        unsafe {
            // SAFETY: delegates to the free-standing `request` with a valid device name.
            request(&self.name_impl()?)
        }
    }

    fn set_address_v4(&self, addr: Ipv4Addr) -> io::Result<()> {
        // SAFETY: ctl() returns a valid fd; request() returns a properly initialised ifreq.
        unsafe {
            let mut req = self.request()?;
            ipaddr_to_sockaddr(addr, 0, &mut req.ifr_ifru.ifru_addr, OVERWRITE_SIZE);
            if let Err(err) = siocsifaddr(ctl()?.as_raw_fd(), &req) {
                return Err(io::Error::from(err));
            }
        }
        Ok(())
    }

    fn set_netmask(&self, value: Ipv4Addr) -> io::Result<()> {
        // SAFETY: ctl() returns a valid fd; request() returns a properly initialised ifreq.
        unsafe {
            let mut req = self.request()?;
            ipaddr_to_sockaddr(value, 0, &mut req.ifr_ifru.ifru_netmask, OVERWRITE_SIZE);
            if let Err(err) = siocsifnetmask(ctl()?.as_raw_fd(), &req) {
                return Err(io::Error::from(err));
            }
            Ok(())
        }
    }

    fn set_destination(&self, value: Ipv4Addr) -> io::Result<()> {
        // SAFETY: ctl() returns a valid fd; request() returns a properly initialised ifreq.
        unsafe {
            let mut req = self.request()?;
            ipaddr_to_sockaddr(value, 0, &mut req.ifr_ifru.ifru_dstaddr, OVERWRITE_SIZE);
            if let Err(err) = siocsifdstaddr(ctl()?.as_raw_fd(), &req) {
                return Err(io::Error::from(err));
            }
            Ok(())
        }
    }

    /// Retrieves the name of the network interface.
    pub(crate) fn name_impl(&self) -> io::Result<String> {
        // SAFETY: ctl() returns a valid fd; request() returns a properly initialised ifreq.
        unsafe { name(self.as_raw_fd()) }
    }

    fn ifru_flags(&self) -> io::Result<i16> {
        // SAFETY: ctl() returns a valid fd; request() returns a properly initialised ifreq.
        unsafe {
            let ctl = ctl()?;
            let mut req = self.request()?;

            if let Err(err) = siocgifflags(ctl.as_raw_fd(), &mut req) {
                return Err(io::Error::from(err));
            }
            Ok(req.ifr_ifru.ifru_flags)
        }
    }

    fn remove_all_address_v4(&self) -> io::Result<()> {
        let interface = netconfig_rs::Interface::try_from_index(self.if_index_impl()?)
            .map_err(io::Error::from)?;
        let list = interface.addresses().map_err(io::Error::from)?;
        for x in list {
            if x.addr().is_ipv4() {
                interface.remove_address(x).map_err(io::Error::from)?;
            }
        }
        Ok(())
    }
}

impl DeviceImpl {
    /// Retrieves the name of the network interface.
    pub fn name(&self) -> io::Result<String> {
        let _guard = self.op_lock.read().unwrap();
        self.name_impl()
    }

    /// Removes an IPv6 address/prefix from the interface.
    pub fn remove_address_v6(&self, addr: Ipv6Addr, prefix: u8) -> io::Result<()> {
        let _guard = self.op_lock.write().unwrap();
        self.remove_address_v6_impl(addr, prefix)
    }

    /// Sets a new name for the network interface.
    ///
    /// This function converts the provided name into a C-compatible string,
    /// checks that its length does not exceed the maximum allowed (IFNAMSIZ),
    /// and then copies it into an interface request structure. It then uses a system call
    /// (via `siocsifname`) to apply the new name.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    /// # {
    /// use quincy_tun::DeviceBuilder;
    ///
    /// let dev = DeviceBuilder::new()
    ///     .name("tun0")
    ///     .ipv4("10.0.0.1", 24, None)
    ///     .build_async()?;
    ///
    /// // Rename the device
    /// dev.set_name("vpn-tun")?;
    /// println!("Device renamed to vpn-tun");
    /// # }
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn set_name(&self, value: &str) -> io::Result<()> {
        let _guard = self.op_lock.write().unwrap();
        // SAFETY: ctl() returns a valid fd; request() returns a properly initialised ifreq.
        unsafe {
            let tun_name = CString::new(value)?;

            if tun_name.as_bytes_with_nul().len() > IFNAMSIZ {
                return Err(io::Error::new(io::ErrorKind::InvalidInput, "name too long"));
            }

            let mut req = self.request()?;
            ptr::copy_nonoverlapping(
                tun_name.as_ptr() as *const c_char,
                req.ifr_ifru.ifru_newname.as_mut_ptr(),
                value.len(),
            );

            if let Err(err) = siocsifname(ctl()?.as_raw_fd(), &req) {
                return Err(io::Error::from(err));
            }

            Ok(())
        }
    }

    /// Checks whether the network interface is currently running.
    ///
    /// The interface is considered running if both the IFF_UP and IFF_RUNNING flags are set.
    pub fn is_running(&self) -> io::Result<bool> {
        let _guard = self.op_lock.read().unwrap();
        let flags = self.ifru_flags()?;
        Ok(flags & (IFF_UP | IFF_RUNNING) as c_short == (IFF_UP | IFF_RUNNING) as c_short)
    }

    /// Enables or disables the network interface.
    ///
    /// If `value` is true, the interface is enabled by setting the IFF_UP and IFF_RUNNING flags.
    /// If false, the IFF_UP flag is cleared. The change is applied using a system call.
    pub fn enabled(&self, value: bool) -> io::Result<()> {
        let _guard = self.op_lock.write().unwrap();
        // SAFETY: ctl() returns a valid fd; request() returns a properly initialised ifreq.
        unsafe {
            let ctl = ctl()?;
            let mut req = self.request()?;

            if let Err(err) = siocgifflags(ctl.as_raw_fd(), &mut req) {
                return Err(io::Error::from(err));
            }

            if value {
                req.ifr_ifru.ifru_flags |= (IFF_UP | IFF_RUNNING) as c_short;
            } else {
                req.ifr_ifru.ifru_flags &= !(IFF_UP as c_short);
            }

            if let Err(err) = siocsifflags(ctl.as_raw_fd(), &req) {
                return Err(io::Error::from(err));
            }

            Ok(())
        }
    }

    /// Retrieves the broadcast address of the network interface.
    ///
    /// This function populates an interface request with the broadcast address via a system call,
    /// converts it into a sockaddr structure, and then extracts the IP address.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    /// # {
    /// use quincy_tun::DeviceBuilder;
    ///
    /// let dev = DeviceBuilder::new()
    ///     .ipv4("10.0.0.1", 24, None)
    ///     .build_async()?;
    ///
    /// // Get the broadcast address
    /// let broadcast = dev.broadcast()?;
    /// println!("Broadcast address: {}", broadcast);
    /// # }
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn broadcast(&self) -> io::Result<IpAddr> {
        let _guard = self.op_lock.read().unwrap();
        // SAFETY: ctl() returns a valid fd; request() returns a properly initialised ifreq.
        unsafe {
            let mut req = self.request()?;
            if let Err(err) = siocgifbrdaddr(ctl()?.as_raw_fd(), &mut req) {
                return Err(io::Error::from(err));
            }
            let sa = sockaddr_union::from(req.ifr_ifru.ifru_broadaddr);
            Ok(std::net::SocketAddr::try_from(sa)?.ip())
        }
    }

    /// Sets the broadcast address of the network interface.
    ///
    /// This function converts the given IP address into a sockaddr structure (with a specified overwrite size)
    /// and then applies it to the interface via a system call.
    pub fn set_broadcast(&self, value: IpAddr) -> io::Result<()> {
        let _guard = self.op_lock.write().unwrap();
        // SAFETY: ctl() returns a valid fd; request() returns a properly initialised ifreq.
        unsafe {
            let mut req = self.request()?;
            ipaddr_to_sockaddr(value, 0, &mut req.ifr_ifru.ifru_broadaddr, OVERWRITE_SIZE);
            if let Err(err) = siocsifbrdaddr(ctl()?.as_raw_fd(), &req) {
                return Err(io::Error::from(err));
            }
            Ok(())
        }
    }

    /// Sets the IPv4 network address, netmask, and an optional destination address.
    /// Remove all previous set IPv4 addresses and set the specified address.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    /// # {
    /// use quincy_tun::DeviceBuilder;
    ///
    /// let dev = DeviceBuilder::new()
    ///     .ipv4("10.0.0.1", 24, None)
    ///     .build_async()?;
    ///
    /// // Change the primary IPv4 address
    /// dev.set_network_address("10.1.0.1", 24, None)?;
    /// println!("Updated device address to 10.1.0.1/24");
    /// # }
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn set_network_address<IPv4: ToIpv4Address, Netmask: ToIpv4Netmask>(
        &self,
        address: IPv4,
        netmask: Netmask,
        destination: Option<IPv4>,
    ) -> io::Result<()> {
        let _guard = self.op_lock.write().unwrap();
        self.remove_all_address_v4()?;
        self.set_address_v4(address.ipv4()?)?;
        self.set_netmask(netmask.netmask()?)?;
        if let Some(destination) = destination {
            self.set_destination(destination.ipv4()?)?;
        }
        Ok(())
    }

    /// Add IPv4 network address and netmask to the interface.
    ///
    /// This allows multiple IPv4 addresses on a single TUN/TAP device.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    /// # {
    /// use quincy_tun::DeviceBuilder;
    ///
    /// let dev = DeviceBuilder::new()
    ///     .ipv4("10.0.0.1", 24, None)
    ///     .build_async()?;
    ///
    /// // Add additional IPv4 addresses
    /// dev.add_address_v4("10.0.1.1", 24)?;
    /// dev.add_address_v4("10.0.2.1", 24)?;
    /// println!("Added multiple IPv4 addresses");
    /// # }
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn add_address_v4<IPv4: ToIpv4Address, Netmask: ToIpv4Netmask>(
        &self,
        address: IPv4,
        netmask: Netmask,
    ) -> io::Result<()> {
        let _guard = self.op_lock.write().unwrap();
        let interface = netconfig_rs::Interface::try_from_index(self.if_index_impl()?)
            .map_err(io::Error::from)?;
        interface
            .add_address(IpNet::new_assert(address.ipv4()?.into(), netmask.prefix()?))
            .map_err(io::Error::from)
    }

    /// Removes an IP address from the interface.
    ///
    /// For IPv4 addresses, it iterates over the current addresses and if a match is found,
    /// resets the address to `0.0.0.0` (unspecified).
    /// For IPv6 addresses, it retrieves the interface addresses by name and removes the matching address,
    /// taking into account its prefix length.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    /// # {
    /// use std::net::IpAddr;
    /// use quincy_tun::DeviceBuilder;
    ///
    /// let dev = DeviceBuilder::new()
    ///     .ipv4("10.0.0.1", 24, None)
    ///     .build_async()?;
    ///
    /// // Add an additional address
    /// dev.add_address_v4("10.0.1.1", 24)?;
    ///
    /// // Later, remove it
    /// dev.remove_address("10.0.1.1".parse::<IpAddr>().unwrap())?;
    /// println!("Removed address 10.0.1.1");
    /// # }
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn remove_address(&self, addr: IpAddr) -> io::Result<()> {
        let _guard = self.op_lock.write().unwrap();
        match addr {
            IpAddr::V4(_) => {
                let interface = netconfig_rs::Interface::try_from_index(self.if_index_impl()?)
                    .map_err(io::Error::from)?;
                let list = interface.addresses().map_err(io::Error::from)?;
                for x in list {
                    if x.addr() == addr {
                        interface.remove_address(x).map_err(io::Error::from)?;
                    }
                }
            }
            IpAddr::V6(addr_v6) => {
                let addrs = crate::platform::get_if_addrs_by_name(self.name_impl()?)?;
                for x in addrs {
                    if x.address.ip_addr() != Some(addr) {
                        continue;
                    }
                    let Some(netmask) = x.address.netmask() else {
                        continue;
                    };
                    let prefix = ipnet::ip_mask_to_prefix(netmask).unwrap_or(0);
                    self.remove_address_v6_impl(addr_v6, prefix)?
                }
            }
        }
        Ok(())
    }

    /// Adds an IPv6 address to the interface.
    ///
    /// This function creates an `in6_ifreq` structure, fills in the interface index,
    /// prefix length, and IPv6 address (converted into a sockaddr structure),
    /// and then applies it using a system call.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    /// # {
    /// use quincy_tun::DeviceBuilder;
    ///
    /// let dev = DeviceBuilder::new()
    ///     .ipv4("10.0.0.1", 24, None)
    ///     .build_async()?;
    ///
    /// // Add IPv6 addresses
    /// dev.add_address_v6("fd00::1", 64)?;
    /// dev.add_address_v6("fd00::2", 64)?;
    /// println!("Added IPv6 addresses");
    /// # }
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn add_address_v6<IPv6: ToIpv6Address, Netmask: ToIpv6Netmask>(
        &self,
        addr: IPv6,
        netmask: Netmask,
    ) -> io::Result<()> {
        let _guard = self.op_lock.write().unwrap();
        // SAFETY: ctl() returns a valid fd; request() returns a properly initialised ifreq.
        unsafe {
            let if_index = self.if_index_impl()?;
            let ctl = ctl_v6()?;
            let mut ifrv6: in6_ifreq = mem::zeroed();
            ifrv6.ifr6_ifindex = if_index as i32;
            ifrv6.ifr6_prefixlen = netmask.prefix()? as u32;
            ifrv6.ifr6_addr =
                sockaddr_union::from(std::net::SocketAddr::new(addr.ipv6()?.into(), 0))
                    .addr6
                    .sin6_addr;
            if let Err(err) = siocsifaddr_in6(ctl.as_raw_fd(), &ifrv6) {
                return Err(io::Error::from(err));
            }
        }
        Ok(())
    }

    /// Retrieves the current MTU (Maximum Transmission Unit) for the interface.
    ///
    /// This function constructs an interface request and uses a system call (via `siocgifmtu`)
    /// to obtain the MTU. The result is then converted to a u16.
    pub fn mtu(&self) -> io::Result<u16> {
        let _guard = self.op_lock.read().unwrap();
        // SAFETY: ctl() returns a valid fd; request() returns a properly initialised ifreq.
        unsafe {
            let mut req = self.request()?;

            if let Err(err) = siocgifmtu(ctl()?.as_raw_fd(), &mut req) {
                return Err(io::Error::from(err));
            }

            req.ifr_ifru
                .ifru_mtu
                .try_into()
                .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, format!("{e:?}")))
        }
    }

    /// Sets the MTU (Maximum Transmission Unit) for the interface.
    ///
    /// This function creates an interface request, sets the `ifru_mtu` field to the new value,
    /// and then applies it via a system call.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    /// # {
    /// use quincy_tun::DeviceBuilder;
    ///
    /// let dev = DeviceBuilder::new()
    ///     .ipv4("10.0.0.1", 24, None)
    ///     .mtu(1400)
    ///     .build_async()?;
    ///
    /// // Change MTU to accommodate larger packets
    /// dev.set_mtu(9000)?; // Jumbo frames
    /// println!("MTU set to 9000 bytes");
    /// # }
    /// # Ok::<(), std::io::Error>(())
    /// ```
    pub fn set_mtu(&self, value: u16) -> io::Result<()> {
        let _guard = self.op_lock.write().unwrap();
        // SAFETY: ctl() returns a valid fd; request() returns a properly initialised ifreq.
        unsafe {
            let mut req = self.request()?;
            req.ifr_ifru.ifru_mtu = value as i32;

            if let Err(err) = siocsifmtu(ctl()?.as_raw_fd(), &req) {
                return Err(io::Error::from(err));
            }
            Ok(())
        }
    }

    /// Sets the MAC (hardware) address for the interface.
    ///
    /// This function constructs an interface request and copies the provided MAC address
    /// into the hardware address field. It then applies the change via a system call.
    /// This operation is typically supported only for TAP devices.
    pub fn set_mac_address(&self, eth_addr: [u8; ETHER_ADDR_LEN as usize]) -> io::Result<()> {
        let _guard = self.op_lock.write().unwrap();
        // SAFETY: ctl() returns a valid fd; request() returns a properly initialised ifreq.
        unsafe {
            let mut req = self.request()?;
            req.ifr_ifru.ifru_hwaddr.sa_family = ARPHRD_ETHER;
            req.ifr_ifru.ifru_hwaddr.sa_data[0..ETHER_ADDR_LEN as usize]
                .copy_from_slice(eth_addr.map(|c| c as _).as_slice());
            if let Err(err) = siocsifhwaddr(ctl()?.as_raw_fd(), &req) {
                return Err(io::Error::from(err));
            }
            Ok(())
        }
    }

    /// Retrieves the MAC (hardware) address of the interface.
    ///
    /// This function queries the MAC address by the interface name using a helper function.
    /// An error is returned if the MAC address cannot be found.
    pub fn mac_address(&self) -> io::Result<[u8; ETHER_ADDR_LEN as usize]> {
        let _guard = self.op_lock.read().unwrap();
        // SAFETY: ctl() returns a valid fd; request() returns a properly initialised ifreq.
        unsafe {
            let mut req = self.request()?;

            siocgifhwaddr(ctl()?.as_raw_fd(), &mut req).map_err(io::Error::from)?;

            let hw = &req.ifr_ifru.ifru_hwaddr.sa_data;

            let mut mac = [0u8; ETHER_ADDR_LEN as usize];
            for (i, b) in hw.iter().take(6).enumerate() {
                mac[i] = *b as u8;
            }

            Ok(mac)
        }
    }
}

/// # Safety
///
/// `fd` must be a valid, open TUN file descriptor.
unsafe fn name(fd: RawFd) -> io::Result<String> {
    unsafe {
        // SAFETY: `ifreq` is POD (zeroed is valid); `fd` is valid per the safety contract;
        // `tungetiff` fills `req` with the kernel's data.
        let mut req: ifreq = mem::zeroed();
        if let Err(err) = tungetiff(fd, &mut req as *mut _ as *mut _) {
            return Err(io::Error::from(err));
        }
        let c_str = std::ffi::CStr::from_ptr(req.ifr_name.as_ptr() as *const c_char);
        let tun_name = c_str.to_string_lossy().into_owned();
        Ok(tun_name)
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use crate::Layer;
    use crate::platform::GROTable;
    use crate::platform::linux::offload::{
        VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_TCPV4, VIRTIO_NET_HDR_LEN, VirtioNetHdr,
        handle_gro, handle_gro_ethernet,
    };

    #[test]
    fn tap_multiqueue_flags_include_tap_queue_and_vnet_bits() {
        let flags = super::linux_device_flags(Layer::L2, 2, false, true);

        assert_ne!(flags & libc::IFF_TAP as i16, 0);
        assert_ne!(flags & libc::IFF_MULTI_QUEUE as i16, 0);
        assert_ne!(flags & libc::IFF_VNET_HDR as i16, 0);
        assert_ne!(flags & libc::IFF_NO_PI as i16, 0);
        assert_eq!(flags & libc::IFF_TUN as i16, 0);
    }

    #[test]
    fn tcp_gro_probe_packets_coalesce_for_l3_and_l2() {
        for (layer, l2_len) in [(Layer::L3, 0_usize), (Layer::L2, 14_usize)] {
            let mut bufs = super::build_tcp_gro_probe_packets(layer);
            assert_eq!(bufs[0][VIRTIO_NET_HDR_LEN + l2_len + 8], 0);
            let mut gro_table = GROTable::default();
            if layer == Layer::L2 {
                handle_gro_ethernet(
                    &mut bufs,
                    VIRTIO_NET_HDR_LEN,
                    &mut gro_table.tcp_gro_table,
                    &mut gro_table.udp_gro_table,
                    false,
                    &mut gro_table.to_write,
                )
                .unwrap();
            } else {
                handle_gro(
                    &mut bufs,
                    VIRTIO_NET_HDR_LEN,
                    &mut gro_table.tcp_gro_table,
                    &mut gro_table.udp_gro_table,
                    false,
                    &mut gro_table.to_write,
                )
                .unwrap();
            }
            assert_eq!(gro_table.write_indices(), &[0]);
            let hdr = VirtioNetHdr::decode(&bufs[0][..VIRTIO_NET_HDR_LEN]).unwrap();
            assert_eq!(hdr.flags, VIRTIO_NET_HDR_F_NEEDS_CSUM);
            assert_eq!(hdr.gso_type, VIRTIO_NET_HDR_GSO_TCPV4);
            assert_eq!(hdr.gso_size, super::TCP_GRO_PROBE_FINGERPRINT.len() as u16);
            assert_eq!(hdr.hdr_len, (l2_len + 40) as u16);
        }
    }

    #[test]
    fn ethtool_error_classifier_ignores_only_eperm_and_eopnotsupp() {
        assert!(super::is_ignorable_ethtool_error(
            &io::Error::from_raw_os_error(libc::EPERM)
        ));
        assert!(super::is_ignorable_ethtool_error(
            &io::Error::from_raw_os_error(libc::EOPNOTSUPP)
        ));
        assert!(!super::is_ignorable_ethtool_error(
            &io::Error::from_raw_os_error(libc::EBADF)
        ));
        assert!(!super::is_ignorable_ethtool_error(
            &io::Error::from_raw_os_error(libc::ENODEV)
        ));
    }
}

/// # Safety
///
/// `name` must be a valid interface name shorter than `IFNAMSIZ`.
unsafe fn request(name: &str) -> io::Result<ifreq> {
    unsafe {
        // SAFETY: `ifreq` is POD (zeroed is valid); `name.len()` < IFNAMSIZ (checked by callers);
        // the source and destination don't overlap.
        let mut req: ifreq = mem::zeroed();
        ptr::copy_nonoverlapping(
            name.as_ptr() as *const c_char,
            req.ifr_name.as_mut_ptr(),
            name.len(),
        );
        Ok(req)
    }
}
