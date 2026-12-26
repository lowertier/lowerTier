use crate::platform::DeviceImpl;
#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
use crate::platform::{GROTable, VirtioReadResult};
#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
use crate::platform::offload::{
    VIRTIO_NET_HDR_F_NEEDS_CSUM, VIRTIO_NET_HDR_GSO_NONE, VIRTIO_NET_HDR_LEN, VirtioNetHdr,
    gso_none_checksum,
};
use std::io;
use std::io::{IoSlice, IoSliceMut};
use std::ops::Deref;
use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, RawFd};

mod tokio;
pub use self::tokio::AsyncDevice;

#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
#[derive(Debug, Clone, Copy)]
pub struct GsoReadContinuation {
    header: VirtioNetHdr,
    packet_offset: usize,
    packet_len: usize,
    next_segment: usize,
}

#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
#[derive(Debug, Clone, Copy)]
pub enum RecvMultipleResult {
    Complete(usize),
    Partial {
        count: usize,
        continuation: GsoReadContinuation,
    },
}

#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
#[derive(Debug)]
pub enum TrySendMultiple {
    Complete {
        bytes: usize,
        writes: usize,
    },
    WouldBlock {
        write_offset: usize,
        next_index: usize,
        bytes: usize,
        writes: usize,
        error: Option<io::Error>,
    },
}

#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
fn recv_multiple_result(
    result: VirtioReadResult,
    packet_offset: usize,
    packet_len: usize,
) -> RecvMultipleResult {
    match result {
        VirtioReadResult::Complete(count) => RecvMultipleResult::Complete(count),
        VirtioReadResult::Partial {
            count,
            header,
            next_segment,
        } => RecvMultipleResult::Partial {
            count,
            continuation: GsoReadContinuation {
                header,
                packet_offset,
                packet_len,
                next_segment,
            },
        },
    }
}

impl FromRawFd for AsyncDevice {
    unsafe fn from_raw_fd(fd: RawFd) -> Self {
        unsafe {
            // SAFETY: caller guarantees `fd` is a valid, open TUN fd (FromRawFd contract).
            AsyncDevice::from_fd(fd).unwrap()
        }
    }
}

impl IntoRawFd for AsyncDevice {
    fn into_raw_fd(self) -> RawFd {
        self.into_fd().unwrap()
    }
}

impl AsRawFd for AsyncDevice {
    fn as_raw_fd(&self) -> RawFd {
        self.get_ref().as_raw_fd()
    }
}

impl Deref for AsyncDevice {
    type Target = DeviceImpl;

    fn deref(&self) -> &Self::Target {
        self.get_ref()
    }
}

impl AsyncDevice {
    /// Constructs an `AsyncDevice` from an existing raw file descriptor.
    ///
    /// # Safety
    ///
    /// `fd` must be a valid, open file descriptor for a TUN device.
    pub unsafe fn from_fd(fd: RawFd) -> io::Result<AsyncDevice> {
        unsafe {
            // SAFETY: caller guarantees `fd` is valid (per `/// # Safety`).
            AsyncDevice::new_dev(DeviceImpl::from_fd(fd)?)
        }
    }

    /// Consumes the async device and returns the underlying raw file descriptor.
    pub fn into_fd(self) -> io::Result<RawFd> {
        Ok(self.into_device()?.into_raw_fd())
    }

    /// Waits for the device to become readable.
    ///
    /// This function is usually paired with `try_recv()` for manual readiness-based I/O.
    ///
    /// The function may complete without the device being readable. This is a
    /// false-positive and attempting a `try_recv()` will return with
    /// `io::ErrorKind::WouldBlock`.
    ///
    /// # Cancel safety
    ///
    /// This method is cancel safe. Once a readiness event occurs, the method
    /// will continue to return immediately until the readiness event is
    /// consumed by an attempt to read that fails with `WouldBlock` or
    /// `Poll::Pending`.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # async fn example() -> std::io::Result<()> {
    /// use quincy_tun::DeviceBuilder;
    ///
    /// let dev = DeviceBuilder::new()
    ///     .ipv4("10.0.0.1", 24, None)
    ///     .build_async()?;
    ///
    /// // Wait for the device to be readable
    /// dev.readable().await?;
    ///
    /// // Try to read (may still return WouldBlock)
    /// let mut buf = vec![0u8; 1500];
    /// match dev.try_recv(&mut buf) {
    ///     Ok(n) => println!("Read {} bytes", n),
    ///     Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
    ///         println!("False positive readiness");
    ///     }
    ///     Err(e) => return Err(e),
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn readable(&self) -> io::Result<()> {
        self.0.readable().await.map(|_| ())
    }

    /// Waits for the device to become writable.
    ///
    /// This function is usually paired with `try_send()` for manual readiness-based I/O.
    ///
    /// The function may complete without the device being writable. This is a
    /// false-positive and attempting a `try_send()` will return with
    /// `io::ErrorKind::WouldBlock`.
    ///
    /// # Cancel safety
    ///
    /// This method is cancel safe. Once a readiness event occurs, the method
    /// will continue to return immediately until the readiness event is
    /// consumed by an attempt to write that fails with `WouldBlock` or
    /// `Poll::Pending`.
    ///
    /// # Example
    ///
    /// ```no_run
    /// # async fn example() -> std::io::Result<()> {
    /// use quincy_tun::DeviceBuilder;
    ///
    /// let dev = DeviceBuilder::new()
    ///     .ipv4("10.0.0.1", 24, None)
    ///     .build_async()?;
    ///
    /// // Prepare a packet
    /// let packet = b"Hello, TUN!";
    ///
    /// // Wait for the device to be writable
    /// dev.writable().await?;
    ///
    /// // Try to send (may still return WouldBlock)
    /// match dev.try_send(packet) {
    ///     Ok(n) => println!("Sent {} bytes", n),
    ///     Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
    ///         println!("False positive writability");
    ///     }
    ///     Err(e) => return Err(e),
    /// }
    /// # Ok(())
    /// # }
    /// ```
    pub async fn writable(&self) -> io::Result<()> {
        self.0.writable().await.map(|_| ())
    }

    /// Receives a single packet from the device.
    /// On success, returns the number of bytes read.
    ///
    /// The function must be called with valid byte array `buf` of sufficient
    /// size to hold the message bytes. If a message is too long to fit in the
    /// supplied buffer, excess bytes may be discarded.
    pub async fn recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.read_with(|device| device.recv(buf)).await
    }

    /// Tries to receive a single packet from the device.
    /// On success, returns the number of bytes read.
    ///
    /// This method must be called with valid byte array `buf` of sufficient size
    /// to hold the message bytes. If a message is too long to fit in the
    /// supplied buffer, excess bytes may be discarded.
    ///
    /// When there is no pending data, `Err(io::ErrorKind::WouldBlock)` is
    /// returned. This function is usually paired with `readable()`.
    pub fn try_recv(&self, buf: &mut [u8]) -> io::Result<usize> {
        self.try_read_io(|device| device.recv(buf))
    }

    /// Sends a packet to the device.
    ///
    /// # Return
    /// On success, the number of bytes sent is returned, otherwise, the encountered error is returned.
    pub async fn send(&self, buf: &[u8]) -> io::Result<usize> {
        self.write_with(|device| device.send(buf)).await
    }

    /// Tries to send a packet to the device.
    ///
    /// When the device buffer is full, `Err(io::ErrorKind::WouldBlock)` is
    /// returned. This function is usually paired with `writable()`.
    ///
    /// # Returns
    ///
    /// If successful, `Ok(n)` is returned, where `n` is the number of bytes
    /// sent. If the device is not ready to send data,
    /// `Err(ErrorKind::WouldBlock)` is returned.
    pub fn try_send(&self, buf: &[u8]) -> io::Result<usize> {
        self.try_write_io(|device| device.send(buf))
    }

    /// Receives a packet into multiple buffers (scatter read).
    /// **Processes single packet per call**.
    pub async fn recv_vectored(&self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        self.read_with(|device| device.recv_vectored(bufs)).await
    }

    /// Non-blocking version of `recv_vectored`.
    pub fn try_recv_vectored(&self, bufs: &mut [IoSliceMut<'_>]) -> io::Result<usize> {
        self.try_read_io(|device| device.recv_vectored(bufs))
    }

    /// Sends multiple buffers as a single packet (gather write).
    pub async fn send_vectored(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        self.write_with(|device| device.send_vectored(bufs)).await
    }

    /// Non-blocking version of `send_vectored`.
    pub fn try_send_vectored(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        self.try_write_io(|device| device.send_vectored(bufs))
    }
}

#[cfg(all(target_os = "linux", not(target_env = "ohos")))]
impl AsyncDevice {
    /// Receives one packet from the device and, when offload is enabled, splits
    /// it into separate segment buffers.
    ///
    /// `original_buffer` holds the raw data including the `VirtioNetHdr` and the
    /// unsplit IP packet. `bufs` and `sizes` receive the segmented IP packets and
    /// must have equal lengths. `offset` is the starting position within each
    /// segment buffer.
    #[cfg(target_os = "linux")]
    fn decode_direct_virtio_read<B: AsRef<[u8]> + AsMut<[u8]>>(
        tun: &DeviceImpl,
        header: &[u8; VIRTIO_NET_HDR_LEN],
        len: usize,
        direct_capacity: usize,
        original_buffer: &mut [u8],
        bufs: &mut [B],
        sizes: &mut [usize],
        offset: usize,
    ) -> io::Result<RecvMultipleResult> {
        if len <= VIRTIO_NET_HDR_LEN {
            return Err(io::Error::other(format!(
                "length of packet ({len}) <= VIRTIO_NET_HDR_LEN ({VIRTIO_NET_HDR_LEN})",
            )));
        }
        let hdr = VirtioNetHdr::decode(header)?;
        let packet_len = len - VIRTIO_NET_HDR_LEN;
        if hdr.gso_type == VIRTIO_NET_HDR_GSO_NONE {
            if packet_len > direct_capacity {
                return Err(io::Error::other(format!(
                    "non-GSO packet length {packet_len} exceeds direct buffer length {direct_capacity}",
                )));
            }
            let packet = &mut bufs[0].as_mut()[offset..offset + packet_len];
            if hdr.flags & VIRTIO_NET_HDR_F_NEEDS_CSUM != 0 {
                gso_none_checksum(packet, hdr.csum_start, hdr.csum_offset)?;
            }
            sizes[0] = packet_len;
            return Ok(RecvMultipleResult::Complete(1));
        }

        let direct_len = packet_len.min(direct_capacity);
        original_buffer[..direct_len]
            .copy_from_slice(&bufs[0].as_ref()[offset..offset + direct_len]);
        let result = tun.handle_virtio_read_bounded(
            hdr,
            &mut original_buffer[..packet_len],
            bufs,
            sizes,
            offset,
        )?;
        Ok(recv_multiple_result(result, 0, packet_len))
    }

    #[cfg(target_os = "linux")]
    pub async fn recv_multiple<B: AsRef<[u8]> + AsMut<[u8]>>(
        &self,
        original_buffer: &mut [u8],
        bufs: &mut [B],
        sizes: &mut [usize],
        offset: usize,
    ) -> io::Result<usize> {
        if bufs.is_empty() || bufs.len() != sizes.len() {
            return Err(io::Error::other("bufs error"));
        }

        if bufs.len() > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "too many packet buffers",
            ));
        }

        let tun = self.get_ref();

        if tun.vnet_hdr {
            let direct_capacity = bufs[0].as_ref().len().saturating_sub(offset);
            if direct_capacity != 0 && original_buffer.len() >= direct_capacity {
                let mut header = [0_u8; VIRTIO_NET_HDR_LEN];
                let len = {
                    let direct = &mut bufs[0].as_mut()[offset..];
                    let overflow = &mut original_buffer[direct_capacity..];
                    let mut vectors = [
                        IoSliceMut::new(&mut header),
                        IoSliceMut::new(direct),
                        IoSliceMut::new(overflow),
                    ];
                    self.recv_vectored(&mut vectors).await?
                };
                return match Self::decode_direct_virtio_read(
                    tun,
                    &header,
                    len,
                    direct_capacity,
                    original_buffer,
                    bufs,
                    sizes,
                    offset,
                )? {
                    RecvMultipleResult::Complete(count) => Ok(count),
                    RecvMultipleResult::Partial { .. } => Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        "too many GSO segments",
                    )),
                };
            }

            let len = self.recv(original_buffer).await?;
            if len <= VIRTIO_NET_HDR_LEN {
                Err(io::Error::other(format!(
                    "length of packet ({len}) <= VIRTIO_NET_HDR_LEN ({VIRTIO_NET_HDR_LEN})",
                )))?
            }
            let hdr = VirtioNetHdr::decode(&original_buffer[..VIRTIO_NET_HDR_LEN])?;
            tun.handle_virtio_read(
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

            let len = self.recv(buf).await?;
            sizes[0] = len;
            Ok(1)
        }
    }

    /// Receives one ready packet without waiting and splits a GSO packet.
    #[cfg(target_os = "linux")]
    pub fn try_recv_multiple<B: AsRef<[u8]> + AsMut<[u8]>>(
        &self,
        original_buffer: &mut [u8],
        bufs: &mut [B],
        sizes: &mut [usize],
        offset: usize,
    ) -> io::Result<usize> {
        match self.try_recv_multiple_bounded(original_buffer, bufs, sizes, offset)? {
            RecvMultipleResult::Complete(count) => Ok(count),
            RecvMultipleResult::Partial { .. } => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "too many GSO segments",
            )),
        }
    }

    #[cfg(target_os = "linux")]
    pub fn try_recv_multiple_bounded<B: AsRef<[u8]> + AsMut<[u8]>>(
        &self,
        original_buffer: &mut [u8],
        bufs: &mut [B],
        sizes: &mut [usize],
        offset: usize,
    ) -> io::Result<RecvMultipleResult> {
        if bufs.is_empty() || bufs.len() != sizes.len() {
            return Err(io::Error::other("bufs error"));
        }
        if bufs.len() > u16::MAX as usize {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "too many packet buffers",
            ));
        }

        let tun = self.get_ref();
        if tun.vnet_hdr {
            let direct_capacity = bufs[0].as_ref().len().saturating_sub(offset);
            if direct_capacity != 0 && original_buffer.len() >= direct_capacity {
                let mut header = [0_u8; VIRTIO_NET_HDR_LEN];
                let len = {
                    let direct = &mut bufs[0].as_mut()[offset..];
                    let overflow = &mut original_buffer[direct_capacity..];
                    let mut vectors = [
                        IoSliceMut::new(&mut header),
                        IoSliceMut::new(direct),
                        IoSliceMut::new(overflow),
                    ];
                    self.try_recv_vectored(&mut vectors)?
                };
                return Self::decode_direct_virtio_read(
                    tun,
                    &header,
                    len,
                    direct_capacity,
                    original_buffer,
                    bufs,
                    sizes,
                    offset,
                );
            }

            let len = self.try_recv(original_buffer)?;
            if len <= VIRTIO_NET_HDR_LEN {
                return Err(io::Error::other(format!(
                    "length of packet ({len}) <= VIRTIO_NET_HDR_LEN ({VIRTIO_NET_HDR_LEN})",
                )));
            }
            let hdr = VirtioNetHdr::decode(&original_buffer[..VIRTIO_NET_HDR_LEN])?;
            let result = tun.handle_virtio_read_bounded(
                hdr,
                &mut original_buffer[VIRTIO_NET_HDR_LEN..len],
                bufs,
                sizes,
                offset,
            )?;
            Ok(recv_multiple_result(
                result,
                VIRTIO_NET_HDR_LEN,
                len - VIRTIO_NET_HDR_LEN,
            ))
        } else {
            let Some(buf) = bufs[0].as_mut().get_mut(offset..) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid offset",
                ));
            };
            let len = self.try_recv(buf)?;
            sizes[0] = len;
            Ok(RecvMultipleResult::Complete(1))
        }
    }

    #[cfg(target_os = "linux")]
    pub fn continue_recv_multiple<B: AsRef<[u8]> + AsMut<[u8]>>(
        &self,
        original_buffer: &mut [u8],
        bufs: &mut [B],
        sizes: &mut [usize],
        offset: usize,
        continuation: GsoReadContinuation,
    ) -> io::Result<RecvMultipleResult> {
        let packet_end = continuation
            .packet_offset
            .checked_add(continuation.packet_len)
            .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "GSO packet overflow"))?;
        let input = original_buffer
            .get_mut(continuation.packet_offset..packet_end)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidInput, "GSO packet is truncated")
            })?;
        let result = self.get_ref().continue_virtio_read(
            continuation.header,
            input,
            bufs,
            sizes,
            offset,
            continuation.next_segment,
        )?;
        Ok(recv_multiple_result(
            result,
            continuation.packet_offset,
            continuation.packet_len,
        ))
    }

    /// Sends multiple fragmented data packets, optionally merging via GRO.
    ///
    /// `gro_table` may be reused across calls to assist coalescing. `offset`
    /// must be large enough to reserve `VIRTIO_NET_HDR_LEN` bytes when
    /// virtual network headers are enabled (i.e. `offset > 10`).
    #[cfg(target_os = "linux")]
    pub async fn send_multiple<B: crate::platform::ExpandBuffer>(
        &self,
        gro_table: &mut GROTable,
        bufs: &mut [B],
        offset: usize,
    ) -> io::Result<usize> {
        self.send_multiple_with_stats(gro_table, bufs, offset)
            .await
            .map(|(bytes, _writes)| bytes)
    }

    /// Coalesce a batch via GRO (if enabled) and send as many frames as possible
    /// without blocking. Returns [`TrySendMultiple::WouldBlock`] with the exact
    /// resume cursor if the kernel TUN queue fills mid-batch.
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    pub fn try_send_multiple_with_stats<B: crate::platform::ExpandBuffer>(
        &self,
        gro_table: &mut GROTable,
        bufs: &mut [B],
        offset: usize,
    ) -> io::Result<TrySendMultiple> {
        if bufs.is_empty() {
            return Ok(TrySendMultiple::Complete {
                bytes: 0,
                writes: 0,
            });
        }
        let write_offset = self
            .get_ref()
            .coalesce_gro_batch(gro_table, bufs, offset)?;
        self.try_send_coalesced_from(gro_table, bufs, write_offset, 0, 0, 0, None)
    }

    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    #[allow(clippy::too_many_arguments)]
    fn try_send_coalesced_from<B: crate::platform::ExpandBuffer>(
        &self,
        gro_table: &GROTable,
        bufs: &[B],
        write_offset: usize,
        mut next: usize,
        mut total: usize,
        mut writes: usize,
        mut error: Option<io::Error>,
    ) -> io::Result<TrySendMultiple> {
        let indices = gro_table.write_indices();
        while next < indices.len() {
            let buf_idx = indices[next];
            let Some(buf) = bufs[buf_idx].as_ref().get(write_offset..) else {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    "invalid offset",
                ));
            };
            writes += 1;
            match self.try_send(buf) {
                Ok(n) => {
                    total += n;
                    next += 1;
                }
                Err(current) if current.kind() == io::ErrorKind::WouldBlock => {
                    return Ok(TrySendMultiple::WouldBlock {
                        write_offset,
                        next_index: next,
                        bytes: total,
                        writes,
                        error,
                    });
                }
                Err(current) => {
                    if current.raw_os_error() == Some(libc::EBADFD) {
                        return Err(current);
                    }
                    error = Some(current);
                    next += 1;
                }
            }
        }
        if let Some(error) = error {
            return Err(error);
        }
        Ok(TrySendMultiple::Complete {
            bytes: total,
            writes,
        })
    }

    /// Finish a batch started by [`Self::try_send_multiple_with_stats`] after
    /// hitting `WouldBlock`, awaiting writability only when needed.
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    #[allow(clippy::too_many_arguments)]
    pub async fn finish_send_multiple_with_stats<B: crate::platform::ExpandBuffer>(
        &self,
        gro_table: &GROTable,
        bufs: &[B],
        write_offset: usize,
        mut next: usize,
        mut total: usize,
        mut writes: usize,
        mut error: Option<io::Error>,
    ) -> io::Result<(usize, usize)> {
        loop {
            self.writable().await?;
            match self.try_send_coalesced_from(
                gro_table,
                bufs,
                write_offset,
                next,
                total,
                writes,
                error.take(),
            )? {
                TrySendMultiple::Complete { bytes, writes } => return Ok((bytes, writes)),
                TrySendMultiple::WouldBlock {
                    next_index,
                    bytes,
                    writes: next_writes,
                    error: next_error,
                    ..
                } => {
                    next = next_index;
                    total = bytes;
                    writes = next_writes;
                    error = next_error;
                }
            }
        }
    }

    /// Sends independently framed packets and returns `(bytes, write_syscalls)`.
    /// The aggregate permits callers to update telemetry once per batch.
    #[cfg(all(target_os = "linux", not(target_env = "ohos")))]
    pub async fn send_multiple_with_stats<B: crate::platform::ExpandBuffer>(
        &self,
        gro_table: &mut GROTable,
        bufs: &mut [B],
        offset: usize,
    ) -> io::Result<(usize, usize)> {
        match self.try_send_multiple_with_stats(gro_table, bufs, offset)? {
            TrySendMultiple::Complete { bytes, writes } => Ok((bytes, writes)),
            TrySendMultiple::WouldBlock {
                write_offset,
                next_index,
                bytes,
                writes,
                error,
            } => {
                self.finish_send_multiple_with_stats(
                    gro_table,
                    bufs,
                    write_offset,
                    next_index,
                    bytes,
                    writes,
                    error,
                )
                .await
            }
        }
    }
}
