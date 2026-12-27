use std::{
    collections::BTreeSet,
    io,
    net::{Ipv4Addr, Ipv6Addr},
    pin::Pin,
    sync::{
        Arc, Weak,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Instant,
};

use crate::{
    common::{
        config::InterfaceAdapter,
        dataplane_telemetry::DataplaneStage,
        error::Error,
        global_ctx::{ArcGlobalCtx, GlobalCtxEvent},
        ifcfg::{IfConfiger, IfConfiguerTrait},
        log,
    },
    instance::proxy_cidrs_monitor::ProxyCidrsMonitor,
    peers::{
        direct_nic::DirectNicEndpoint,
        fabric::{FabricBatch, FabricPayloadKind},
        flow::classify_nic_packet_flow,
        peer_manager::PeerManager,
    },
    tunnel::{
        PacketBatchSink, PacketBatchStream, StreamItem, Tunnel, TunnelError,
        batch::PacketBatch,
        packet_def::{ZCPacket, ZCPacketType},
    },
};

#[cfg(any(
    test,
    not(any(target_os = "macos", target_os = "ios", target_os = "windows"))
))]
use crate::tunnel::common::ZCPacketToBytes;
#[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "windows")))]
use crate::tunnel::common::{FramedWriter, TunnelWrapper};

#[cfg(test)]
use crate::peers::fabric::FabricPacket;
#[cfg(test)]
use crate::tunnel::batch::MAX_PACKET_BATCH_SIZE;

#[cfg(any(
    test,
    not(any(target_os = "macos", target_os = "ios", target_os = "windows"))
))]
use byteorder::WriteBytesExt as _;
#[cfg(any(
    test,
    not(any(target_os = "macos", target_os = "ios", target_os = "windows"))
))]
use bytes::Buf;
use bytes::{BufMut, BytesMut};
use cidr::{Ipv4Inet, Ipv6Inet};
#[cfg(test)]
use futures::FutureExt;
use futures::{Sink, Stream, StreamExt, lock::BiLock, ready};
use network_interface::{NetworkInterface, NetworkInterfaceConfig};
use pin_project_lite::pin_project;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{Mutex, Notify},
    task::JoinSet,
};
#[cfg(any(
    test,
    not(any(target_os = "macos", target_os = "ios", target_os = "windows"))
))]
use tokio_util::bytes::Bytes;
use tokio_util::sync::CancellationToken;
#[cfg(target_os = "windows")]
use tokio_util::task::AbortOnDropHandle;
use tun::{AbstractDevice, AsyncDevice, Configuration, Layer};
#[cfg(any(
    test,
    not(any(target_os = "macos", target_os = "ios", target_os = "windows"))
))]
use zerocopy::{NativeEndian, NetworkEndian};

use super::tap_mac::TapMac;

fn persistent_nic_deliveries(
    mgr: &Arc<PeerManager>,
    adapter: InterfaceAdapter,
) -> super::nic_ingress_workers::NicIngressWorkers {
    super::nic_ingress_workers::NicIngressWorkers::new(|index, mut jobs, completed| {
        let mgr = Arc::clone(mgr);
        async move {
            while let Some((hash, batch)) = jobs.recv().await {
                {
                    let _stage = mgr
                        .get_global_ctx_ref()
                        .dataplane_telemetry()
                        .sample_stage_with_shape(DataplaneStage::NicIngress, || {
                            (batch.len(), batch.buffer_byte_len())
                        });
                    NicCtx::do_forward_nic_batch_to_peers(batch, mgr.as_ref(), adapter).await;
                }
                if completed.send((index, hash)).await.is_err() {
                    return;
                }
            }
        }
    })
}

fn parse_interface_mac(value: &str) -> Option<[u8; 6]> {
    let mut mac = [0_u8; 6];
    let mut parts = value.split(':');
    for byte in &mut mac {
        *byte = u8::from_str_radix(parts.next()?, 16).ok()?;
    }
    parts.next().is_none().then_some(mac)
}

fn interface_mac(ifname: &str) -> Result<[u8; 6], Error> {
    NetworkInterface::show()
        .map_err(|error| anyhow::anyhow!("cannot list network interfaces: {error}"))?
        .into_iter()
        .find(|interface| interface.name == ifname)
        .and_then(|interface| interface.mac_addr)
        .and_then(|address| parse_interface_mac(&address))
        .ok_or_else(|| anyhow::anyhow!("cannot find the MAC address for {ifname}").into())
}

async fn interface_mac_async(
    ifname: String,
    net_ns: crate::common::netns::NetNS,
) -> Result<[u8; 6], Error> {
    tokio::task::spawn_blocking(move || {
        let _guard = net_ns.guard();
        interface_mac(&ifname)
    })
    .await
    .map_err(|error| anyhow::anyhow!("MAC lookup task failed: {error}").into())
    .and_then(|res| res)
}

fn restore_compact_ip_for_tap(
    packet: &mut ZCPacket,
    local_mac: [u8; 6],
) -> Result<(), &'static str> {
    let Some(header) = packet.peer_manager_header() else {
        return Err("packet has no peer header");
    };
    if header.packet_type != crate::tunnel::packet_def::PacketType::Data as u8 {
        return Ok(());
    }
    let source_mac = crate::instance::l2_tun::encode_peer_mac(header.from_peer_id.get());
    let ether_type = match packet.payload().first().map(|byte| byte >> 4) {
        Some(4) => 0x0800_u16,
        Some(6) => 0x86dd_u16,
        _ => return Err("compact packet is not IPv4 or IPv6"),
    };
    let destination_mac = crate::instance::l2_tun::ip_destination_mac(packet.payload(), local_mac)
        .ok_or("compact packet has an invalid IP destination")?;
    let ethernet_header =
        crate::instance::l2_tun::encode_ethernet_header(destination_mac, source_mac, ether_type);
    packet.prepend_payload_preserving_flow_hash(&ethernet_header)
}

fn effective_nic_mtu(
    flags: &crate::common::config::Flags,
    adapter: InterfaceAdapter,
) -> Result<u32, Error> {
    if adapter.uses_native_ethernet() && flags.enable_bridge {
        // The parser supports four VLAN tags outside a 1500-byte LAN payload.
        return Ok(flags.mtu.max(1500 + 4 * 4));
    }
    flags
        .mtu
        .checked_sub(20)
        .filter(|mtu| *mtu != 0)
        .ok_or_else(|| anyhow::anyhow!("encrypted TUN MTU must exceed 20 bytes").into())
}

fn nic_sink(
    adapter: InterfaceAdapter,
    inner: Pin<Box<dyn PacketBatchSink>>,
    local_mac: Option<Arc<TapMac>>,
) -> Pin<Box<dyn PacketBatchSink>> {
    match adapter {
        InterfaceAdapter::Tun => inner,
        InterfaceAdapter::Tap => Box::pin(HybridTapSink {
            inner,
            local_mac: local_mac.expect("TAP setup supplies the interface MAC"),
        }),
    }
}

struct HybridTapSink {
    inner: Pin<Box<dyn PacketBatchSink>>,
    local_mac: Arc<TapMac>,
}

impl Sink<PacketBatch> for HybridTapSink {
    type Error = TunnelError;

    fn poll_ready(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.inner.as_mut().poll_ready(context)
    }

    fn start_send(mut self: Pin<&mut Self>, mut batch: PacketBatch) -> Result<(), Self::Error> {
        let local_mac = self.local_mac.load();
        for packet in batch.iter_mut() {
            restore_compact_ip_for_tap(packet, local_mac)
                .map_err(|error| TunnelError::InvalidPacket(error.to_string()))?;
        }
        self.inner.as_mut().start_send(batch)
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.inner.as_mut().poll_flush(context)
    }

    fn poll_close(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<Result<(), Self::Error>> {
        self.inner.as_mut().poll_close(context)
    }
}

#[cfg(target_os = "windows")]
use crate::common::ifcfg::RegistryManager;

#[cfg(target_os = "linux")]
fn linux_tun_offload_enabled() -> bool {
    linux_tun_offload_configured(
        std::env::var_os("LOWTIER_ENABLE_LINUX_TUN_OFFLOAD").is_some(),
        std::env::var_os("LOWTIER_DISABLE_LINUX_TUN_OFFLOAD").is_some(),
        linux_tun_offload_auto_supported_for(std::env::consts::ARCH),
    )
}

#[cfg(target_os = "linux")]
fn linux_tun_offload_auto_supported_for(arch: &str) -> bool {
    match arch {
        // Keep the existing well-covered x86_64 behavior.
        "x86_64" => true,
        // The vendored TUN backend uses NEON for checksum accumulation.
        // Enable the complete TSO and GRO path on AArch64.
        "aarch64" => true,
        _ => false,
    }
}

#[cfg(target_os = "linux")]
fn linux_tun_offload_configured(
    explicitly_enabled: bool,
    explicitly_disabled: bool,
    automatically_supported: bool,
) -> bool {
    !explicitly_disabled && (explicitly_enabled || automatically_supported)
}

/// Maximum Linux TUN/TAP queues. Each queue has a two-batch receive pool
/// and a 64 KiB GRO scratch. virtio GSO/GRO needs more than one queue for
/// reverse throughput; `LOWTIER_TUN_QUEUES` can still override.
#[cfg(target_os = "linux")]
const LINUX_VIRTUAL_NIC_MAX_QUEUES: usize = 4;

#[cfg(target_os = "linux")]
fn linux_virtual_nic_queue_count(
    _native_ethernet: bool,
    parallelism: usize,
    requested: Option<usize>,
) -> usize {
    let available = parallelism.max(1);
    let default = if available >= 2 {
        available.min(LINUX_VIRTUAL_NIC_MAX_QUEUES)
    } else {
        1
    };
    requested
        .unwrap_or(default)
        .clamp(1, LINUX_VIRTUAL_NIC_MAX_QUEUES)
        .min(available)
}

#[cfg(test)]
async fn read_ready_packet_batch<S>(
    stream: &mut S,
    max_packets: usize,
) -> Result<Option<PacketBatch>, TunnelError>
where
    S: Stream<Item = StreamItem> + Unpin,
{
    assert!(max_packets > 0);
    let Some(first) = stream.next().await else {
        return Ok(None);
    };
    // Most scalar TUN implementations wake us for one packet at a time. Do not
    // allocate a 64-entry backing vector until ready packets actually exist.
    let mut batch = PacketBatch::new();
    batch
        .try_push(first?)
        .expect("a new packet batch always accepts its first packet");

    let limit = max_packets.min(MAX_PACKET_BATCH_SIZE);
    while batch.len() < limit {
        match stream.next().now_or_never() {
            Some(Some(Ok(packet))) => batch
                .try_push(packet)
                .expect("the batch length is checked before pushing"),
            Some(Some(Err(error))) => return Err(error),
            Some(None) | None => break,
        }
    }

    Ok(Some(batch))
}

pin_project! {
    pub struct TunStream {
        #[pin]
        l: BiLock<AsyncDevice>,
        cur_buf: BytesMut,
        has_packet_info: bool,
        payload_offset: usize,
        payload_prefix_len: usize,
    }
}

impl TunStream {
    pub fn new(l: BiLock<AsyncDevice>, has_packet_info: bool, payload_prefix_len: usize) -> Self {
        let mut payload_offset = ZCPacketType::NIC.get_packet_offsets().payload_offset;
        if has_packet_info {
            payload_offset -= 4;
        }
        Self {
            l,
            cur_buf: BytesMut::new(),
            has_packet_info,
            payload_offset,
            payload_prefix_len,
        }
    }
}

const TUN_READ_SPARE_BYTES: usize = 2500;

fn prepare_tun_read_buffer(buf: &mut BytesMut, prefix_len: usize) {
    if buf.is_empty() {
        buf.resize(prefix_len, 0);
    }
    let spare = buf.capacity().saturating_sub(buf.len());
    if spare < TUN_READ_SPARE_BYTES {
        buf.reserve(TUN_READ_SPARE_BYTES);
    }
}

impl Stream for TunStream {
    type Item = StreamItem;

    fn poll_next(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Option<StreamItem>> {
        let self_mut = self.project();
        let mut g = ready!(self_mut.l.poll_lock(cx));
        prepare_tun_read_buffer(
            self_mut.cur_buf,
            *self_mut.payload_offset + *self_mut.payload_prefix_len,
        );
        let spare = self_mut.cur_buf.spare_capacity_mut();
        let mut buf = ReadBuf::uninit(spare);

        let ret = ready!(g.as_pin_mut().poll_read(cx, &mut buf));
        let len = buf.filled().len();
        if len == 0 {
            return Poll::Ready(None);
        }
        // ReadBuf confirms that the device initialized these bytes.
        unsafe { self_mut.cur_buf.advance_mut(len) };

        let ret_buf = self_mut.cur_buf.split();

        match ret {
            Ok(_) => Poll::Ready(Some(Ok(ZCPacket::new_from_buf(ret_buf, ZCPacketType::NIC)))),
            Err(err) => {
                log::error!("tun stream error: {:?}", err);
                Poll::Ready(None)
            }
        }
    }
}

#[cfg(any(
    test,
    not(any(target_os = "macos", target_os = "ios", target_os = "windows"))
))]
#[derive(Debug, Clone, Copy, Default)]
enum PacketProtocol {
    #[default]
    IPv4,
    IPv6,
    Other,
}

// Note: the protocol in the packet information header is platform dependent.
#[cfg(any(
    test,
    not(any(target_os = "macos", target_os = "ios", target_os = "windows"))
))]
impl PacketProtocol {
    #[cfg(target_os = "linux")]
    fn into_pi_field(self) -> Result<u16, io::Error> {
        use nix::libc;
        match self {
            PacketProtocol::IPv4 => Ok(libc::ETH_P_IP as u16),
            PacketProtocol::IPv6 => Ok(libc::ETH_P_IPV6 as u16),
            PacketProtocol::Other => Err(io::Error::other("neither an IPv4 nor IPv6 packet")),
        }
    }

    #[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
    fn into_pi_field(self) -> Result<u16, io::Error> {
        use nix::libc;
        match self {
            PacketProtocol::IPv4 => Ok(libc::PF_INET as u16),
            PacketProtocol::IPv6 => Ok(libc::PF_INET6 as u16),
            PacketProtocol::Other => Err(io::Error::other("neither an IPv4 nor IPv6 packet")),
        }
    }

    #[cfg(target_os = "windows")]
    fn into_pi_field(self) -> Result<u16, io::Error> {
        unimplemented!()
    }
}

/// Infer the protocol based on the first nibble in the packet buffer.
#[cfg(any(
    test,
    not(any(target_os = "macos", target_os = "ios", target_os = "windows"))
))]
fn infer_proto(buf: &[u8]) -> PacketProtocol {
    match buf[0] >> 4 {
        4 => PacketProtocol::IPv4,
        6 => PacketProtocol::IPv6,
        _ => PacketProtocol::Other,
    }
}

#[cfg(any(
    test,
    not(any(target_os = "macos", target_os = "ios", target_os = "windows"))
))]
struct TunZCPacketToBytes {
    has_packet_info: bool,
}

#[cfg(any(
    test,
    not(any(target_os = "macos", target_os = "ios", target_os = "windows"))
))]
impl TunZCPacketToBytes {
    pub fn new(has_packet_info: bool) -> Self {
        Self { has_packet_info }
    }

    pub fn fill_packet_info(
        &self,
        mut buf: &mut [u8],
        proto: PacketProtocol,
    ) -> Result<(), io::Error> {
        // flags is always 0
        buf.write_u16::<NativeEndian>(0)?;
        // write the protocol as network byte order
        buf.write_u16::<NetworkEndian>(proto.into_pi_field()?)?;
        Ok(())
    }
}

#[cfg(any(
    test,
    not(any(target_os = "macos", target_os = "ios", target_os = "windows"))
))]
impl ZCPacketToBytes for TunZCPacketToBytes {
    fn zcpacket_into_bytes(&self, zc_packet: ZCPacket) -> Result<Bytes, TunnelError> {
        let payload_offset = zc_packet.payload_offset();
        let mut inner = zc_packet.inner();
        // we have peer manager header, so payload offset must larger than 4
        assert!(payload_offset >= 4);

        let ret = if self.has_packet_info {
            inner.advance(payload_offset - 4);
            let proto = infer_proto(&inner[4..]);
            self.fill_packet_info(&mut inner[0..4], proto)?;
            inner
        } else {
            inner.advance(payload_offset);
            inner
        };

        tracing::trace!(?ret, ?payload_offset, "convert zc packet to tun packet");

        Ok(ret.into())
    }
}

pin_project! {
    pub struct TunAsyncWrite {
        #[pin]
        l: BiLock<AsyncDevice>,
    }
}

impl AsyncWrite for TunAsyncWrite {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, io::Error>> {
        let self_mut = self.project();
        let mut g = ready!(self_mut.l.poll_lock(cx));
        g.as_pin_mut().poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        let self_mut = self.project();
        let mut g = ready!(self_mut.l.poll_lock(cx));
        g.as_pin_mut().poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), io::Error>> {
        let self_mut = self.project();
        let mut g = ready!(self_mut.l.poll_lock(cx));
        g.as_pin_mut().poll_shutdown(cx)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<Result<usize, io::Error>> {
        let self_mut = self.project();
        let mut g = ready!(self_mut.l.poll_lock(cx));
        g.as_pin_mut().poll_write_vectored(cx, bufs)
    }

    fn is_write_vectored(&self) -> bool {
        true
    }
}

pub struct VirtualNic {
    global_ctx: ArcGlobalCtx,

    ifname: Option<String>,
    ifcfg: Box<dyn IfConfiguerTrait + Send + Sync + 'static>,
    source_rule_address: crossbeam::atomic::AtomicCell<Option<Ipv4Addr>>,
}

impl Drop for VirtualNic {
    fn drop(&mut self) {
        if let Some(address) = self.source_rule_address.take() {
            let _namespace = self.global_ctx.net_ns.guard();
            if let Err(error) = self.ifcfg.remove_ipv4_source_rule(address) {
                log::warn!(%error, %address, "Cannot remove the overlay source routing rule");
            }
        }
        #[cfg(target_os = "windows")]
        {
            if let Some(ref ifname) = self.ifname {
                // Try to clean up firewall rules, but don't panic in destructor
                if let Err(error) = crate::arch::windows::remove_interface_firewall_rules(ifname) {
                    log::warn!(
                        %error,
                        "failed to remove firewall rules for interface {}",
                        ifname
                    );
                }
            }
        }
    }
}

impl VirtualNic {
    fn needs_tap_edge_adapter(adapter: InterfaceAdapter) -> bool {
        adapter.uses_native_ethernet()
    }

    fn wrap_tun_device(
        dev: tun::platform::Device,
        has_packet_info: bool,
        mtu: usize,
    ) -> Result<Box<dyn Tunnel>, Error> {
        let payload_prefix_len = 0;

        #[cfg(any(target_os = "macos", target_os = "ios"))]
        {
            Ok(crate::instance::darwin_tun::wrap_device(
                dev,
                has_packet_info,
                payload_prefix_len,
                mtu,
            )?)
        }

        #[cfg(target_os = "windows")]
        {
            let _ = has_packet_info;
            Ok(crate::instance::windows_tun::wrap_device(
                dev,
                payload_prefix_len,
                mtu,
            )?)
        }

        #[cfg(not(any(target_os = "macos", target_os = "ios", target_os = "windows")))]
        {
            let _ = mtu;
            let dev = AsyncDevice::new(dev)?;
            let (reader, writer) = BiLock::new(dev);
            let tunnel = TunnelWrapper::new(
                TunStream::new(reader, has_packet_info, payload_prefix_len),
                FramedWriter::new_with_converter_and_max_buffer_count(
                    TunAsyncWrite { l: writer },
                    TunZCPacketToBytes::new(has_packet_info),
                    1,
                ),
                None,
            );
            Ok(Box::new(tunnel))
        }
    }

    pub fn new(global_ctx: ArcGlobalCtx) -> Self {
        Self {
            global_ctx,
            ifname: None,
            ifcfg: Box::new(IfConfiger {}),
            source_rule_address: crossbeam::atomic::AtomicCell::new(None),
        }
    }

    /// Check and create TUN device node if necessary on Linux systems
    #[cfg(target_os = "linux")]
    async fn ensure_tun_device_node() {
        const TUN_DEV_PATH: &str = "/dev/net/tun";
        const TUN_DIR_PATH: &str = "/dev/net";

        // Check if /dev/net/tun already exists
        if tokio::fs::metadata(TUN_DEV_PATH).await.is_ok() {
            tracing::debug!("TUN device node {} already exists", TUN_DEV_PATH);
            return;
        }

        tracing::info!(
            "TUN device node {} not found, attempting to create",
            TUN_DEV_PATH
        );

        // Check if TUN kernel module is available
        let tun_module_available = tokio::fs::metadata("/proc/net/dev").await.is_ok()
            && (tokio::fs::read_to_string("/proc/modules").await)
                .map(|content| content.contains("tun"))
                .unwrap_or(false);

        if !tun_module_available {
            log::warn!("TUN kernel module may not be available.");
            log::warn!("\tYou may need to load it with: sudo modprobe tun.");
        }

        // Try to create /dev/net directory if it doesn't exist
        if tokio::fs::metadata(TUN_DIR_PATH).await.is_err() {
            if let Err(error) = tokio::fs::create_dir_all(TUN_DIR_PATH).await {
                log::warn!(
                    ?error,
                    "Failed to create directory {}. TUN device creation may fail. Continuing anyway.",
                    TUN_DIR_PATH
                );
                log::warn!(
                    "\tYou may need to run with root privileges or manually create the TUN device."
                );
                Self::print_troubleshooting_info();
                return;
            }
            tracing::info!("Created directory {}", TUN_DIR_PATH);
        }

        // Try to create the TUN device node
        // Major number 10, minor number 200 for /dev/net/tun
        let dev_node = nix::sys::stat::makedev(10, 200);

        match nix::sys::stat::mknod(
            TUN_DEV_PATH,
            nix::sys::stat::SFlag::S_IFCHR,
            nix::sys::stat::Mode::from_bits(0o600).unwrap(),
            dev_node,
        ) {
            Ok(_) => {
                log::info!("Successfully created TUN device node {}", TUN_DEV_PATH);
            }
            Err(error) => {
                tracing::warn!(
                    %error,
                    "Failed to create TUN device node {}. Continuing anyway.",
                    TUN_DEV_PATH,
                );
                Self::print_troubleshooting_info();
            }
        }
    }

    /// Print troubleshooting information for TUN device issues
    #[cfg(target_os = "linux")]
    fn print_troubleshooting_info() {
        log::info!(
            "Possible solutions:\
            \n\t1. Run with root privileges: sudo lowertier run -c FILE\
            \n\t2. Manually create TUN device: sudo mkdir -p /dev/net && sudo mknod /dev/net/tun c 10 200\
            \n\t3. Load TUN kernel module: sudo modprobe tun\
            \n\t4. Set tun.mode = \"userspace\" or \"none\" if a kernel device is not needed\
            \n\t5. Check if your system/container supports TUN devices\
            \nNote: TUN functionality may still work if the kernel supports dynamic device creation."
        );
    }

    /// FreeBSD specific: Rename a TUN interface
    #[cfg(target_os = "freebsd")]
    async fn rename_tun_interface(old_name: &str, new_name: &str) -> Result<(), Error> {
        let output = tokio::process::Command::new("ifconfig")
            .arg(old_name)
            .arg("name")
            .arg(new_name)
            .output()
            .await?;

        if output.status.success() {
            tracing::info!(
                "Successfully renamed interface {} to {}",
                old_name,
                new_name
            );
            Ok(())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            tracing::warn!(
                "Failed to rename interface {} to {}: {}",
                old_name,
                new_name,
                stderr
            );
            // Return Ok even if rename fails, as it's not critical
            Ok(())
        }
    }

    /// FreeBSD specific: List all TUN interface names
    #[cfg(target_os = "freebsd")]
    async fn list_tun_names() -> Result<Vec<String>, Error> {
        let output = tokio::process::Command::new("ifconfig")
            .arg("-g")
            .arg("tun")
            .output()
            .await?;

        if output.status.success() {
            let stdout = String::from_utf8_lossy(&output.stdout);
            let tun_names: Vec<String> = stdout
                .trim()
                .split_whitespace()
                .map(|s| s.to_string())
                .collect();
            tracing::debug!("Found TUN interfaces: {:?}", tun_names);
            Ok(tun_names)
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            tracing::warn!("Failed to list TUN interfaces: {}", stderr);
            Ok(Vec::new())
        }
    }

    /// FreeBSD specific: Get interface information
    #[cfg(target_os = "freebsd")]
    async fn get_interface_info(ifname: &str) -> Result<String, Error> {
        let output = tokio::process::Command::new("ifconfig")
            .arg("-v")
            .arg(ifname)
            .output()
            .await?;

        if output.status.success() {
            Ok(String::from_utf8_lossy(&output.stdout).to_string())
        } else {
            let stderr = String::from_utf8_lossy(&output.stderr);
            Err(
                anyhow::anyhow!("Failed to get interface details for {}: {}", ifname, stderr)
                    .into(),
            )
        }
    }

    /// FreeBSD specific: Extract original name from interface information
    #[cfg(target_os = "freebsd")]
    fn extract_original_name(ifinfo: &str) -> Option<String> {
        ifinfo
            .lines()
            .find(|line| line.trim().starts_with("drivername:"))
            .and_then(|line| line.trim().split_whitespace().nth(1))
            .map(|name| name.to_string())
    }

    /// FreeBSD specific: Check if interface is used by any process
    #[cfg(target_os = "freebsd")]
    fn is_interface_used(ifinfo: &str) -> bool {
        ifinfo.contains("Opened by PID")
    }

    /// FreeBSD specific: Restore TUN interface name to its original value
    #[cfg(target_os = "freebsd")]
    async fn restore_tun_name(dev_name: &str) -> Result<(), Error> {
        let tun_names = Self::list_tun_names().await?;

        // Check if desired dev_name is in use
        if tun_names.iter().any(|name| name == dev_name) {
            tracing::debug!(
                "Desired dev_name {} is in TUN interfaces list, checking if it can be renamed",
                dev_name
            );

            let ifinfo = Self::get_interface_info(dev_name).await?;

            // Check if interface is not occupied
            if !Self::is_interface_used(&ifinfo) {
                // Extract original name
                if let Some(orig_name) = Self::extract_original_name(&ifinfo) {
                    if orig_name != dev_name {
                        tracing::info!(
                            "Restoring dev_name {} to original name {}",
                            dev_name,
                            orig_name
                        );
                        // Rename interface
                        Self::rename_tun_interface(dev_name, &orig_name).await?;
                    }
                }
            } else {
                tracing::debug!(
                    "Interface {} is opened by a process, skipping rename",
                    dev_name
                );
            }
        }

        Ok(())
    }

    async fn create_tun(&self) -> Result<tun::platform::Device, Error> {
        let mut config = Configuration::default();
        let adapter = self.global_ctx.interface_adapter;
        if adapter.uses_native_ethernet() {
            #[cfg(any(target_os = "linux", target_os = "freebsd"))]
            {
                config.layer(Layer::L2);
                let mtu = effective_nic_mtu(&self.global_ctx.get_flags(), adapter)?;
                config.mtu(
                    u16::try_from(mtu)
                        .map_err(|_| anyhow::anyhow!("TAP MTU exceeds u16 limits"))?,
                );
            }

            #[cfg(not(any(target_os = "linux", target_os = "freebsd")))]
            return Err(anyhow::anyhow!(
                "the automatic Ethernet adapter is supported only on Linux and FreeBSD"
            )
            .into());
        } else {
            config.layer(Layer::L3);
        }

        // FreeBSD specific: Check and restore TUN interfaces before creating new one
        #[cfg(target_os = "freebsd")]
        {
            let dev_name = self.global_ctx.get_flags().dev_name;

            if !dev_name.is_empty() {
                // Restore TUN interface name if needed, ignoring errors as it's not critical
                let _ = Self::restore_tun_name(&dev_name).await;
            }
        }

        #[cfg(target_os = "linux")]
        {
            // Check and create TUN device node if necessary (Linux only)
            Self::ensure_tun_device_node().await;

            let dev_name = self.global_ctx.get_flags().dev_name;
            if !dev_name.is_empty() {
                config.tun_name(&dev_name);
            }
        }

        #[cfg(all(target_os = "macos", not(feature = "macos-ne")))]
        config.platform_config(|config| {
            // disable packet information so we can process the header by ourselves, see tun2 impl for more details
            config.packet_information(false);
        });

        #[cfg(target_os = "windows")]
        {
            let dev_name = self.global_ctx.get_flags().dev_name;

            match crate::arch::windows::add_self_to_firewall_allowlist() {
                Ok(_) => tracing::info!("add_self_to_firewall_allowlist successful!"),
                Err(error) => {
                    log::warn!(%error, "Failed to add LowTier to firewall allowlist, Subnet proxy may not work properly.");
                    log::warn!(
                        "You can add firewall rules manually, or use --use-smoltcp to run with user-space TCP/IP stack."
                    );
                }
            }

            match RegistryManager::reg_delete_obsoleted_items(&dev_name) {
                Ok(_) => tracing::trace!("delete successful!"),
                Err(e) => tracing::error!("An error occurred: {}", e),
            }

            if !dev_name.is_empty() {
                config.tun_name(&dev_name);
            } else {
                use rand::distributions::Distribution as _;
                let c = crate::arch::windows::interface_count()?;
                let mut rng = rand::thread_rng();
                let s: String = rand::distributions::Alphanumeric
                    .sample_iter(&mut rng)
                    .take(4)
                    .map(char::from)
                    .collect::<String>()
                    .to_lowercase();

                let random_dev_name = format!("lt_{}_{}", c, s);
                config.tun_name(random_dev_name.clone());

                let mut flags = self.global_ctx.get_flags();
                flags.dev_name = random_dev_name.clone();
                self.global_ctx.set_flags(flags);
            }

            config.platform_config(|config| {
                config.skip_config(true);
                config.ring_cap(Some(std::cmp::min(
                    config.min_ring_cap() * 32,
                    config.max_ring_cap(),
                )));
            });
        }

        config.up();

        let _g = self.global_ctx.net_ns.guard();
        Ok(tun::create(&config)?)
    }

    #[cfg(mobile)]
    pub async fn create_dev_for_mobile(
        &mut self,
        tun_fd: std::os::fd::RawFd,
    ) -> Result<Box<dyn Tunnel>, Error> {
        let flags = self.global_ctx.get_flags();
        let adapter = self.global_ctx.interface_adapter;
        if adapter.uses_native_ethernet() {
            return Err(anyhow::anyhow!(
                "the automatic Ethernet adapter is not supported by mobile virtual NICs"
            )
            .into());
        }
        log::debug!(%tun_fd);
        let mut config = Configuration::default();
        config.layer(Layer::L3);

        #[cfg(any(target_os = "ios", all(target_os = "macos", feature = "macos-ne")))]
        config.platform_config(|config| {
            // disable packet information so we can process the header by ourselves, see tun2 impl for more details
            config.packet_information(false);
        });

        config.raw_fd(tun_fd);
        config.close_fd_on_drop(false);
        config.up();

        let has_packet_info = cfg!(any(
            target_os = "ios",
            all(target_os = "macos", feature = "macos-ne")
        ));
        let dev = tun::create(&config)?;
        let mtu = flags.mtu as usize;
        let ft = Self::wrap_tun_device(dev, has_packet_info, mtu)?;

        self.ifname = Some(format!("tunfd_{}", tun_fd));

        Ok(ft)
    }

    #[cfg(target_os = "linux")]
    async fn create_linux_dev(&mut self, offload: bool) -> Result<Box<dyn Tunnel>, Error> {
        Self::ensure_tun_device_node().await;
        let flags = self.global_ctx.config.get_flags();
        let effective_mtu = effective_nic_mtu(&flags, self.global_ctx.interface_adapter)?;
        let kernel_mtu = u16::try_from(effective_mtu)
            .map_err(|_| anyhow::anyhow!("TUN MTU {effective_mtu} exceeds Linux u16 limits"))?;

        let native_ethernet = self.global_ctx.interface_adapter.uses_native_ethernet();
        let parallelism = std::thread::available_parallelism()
            .map(std::num::NonZeroUsize::get)
            .unwrap_or(1);
        let requested_queue_count = std::env::var("LOWTIER_TUN_QUEUES")
            .or_else(|_| std::env::var("LOWTIER_TAP_QUEUES"))
            .ok()
            .and_then(|value| value.parse::<usize>().ok());
        let queue_count =
            linux_virtual_nic_queue_count(native_ethernet, parallelism, requested_queue_count);
        if queue_count > 1 {
            tracing::info!(
                queue_count,
                native_ethernet,
                offload,
                "Linux virtual NIC uses multiqueue"
            );
        }
        let mut builder = quincy_tun::DeviceBuilder::new()
            .mtu(kernel_mtu)
            .packet_information(false)
            .offload(offload)
            .layer(if native_ethernet {
                quincy_tun::Layer::L2
            } else {
                quincy_tun::Layer::L3
            })
            .queues(queue_count);
        if !flags.dev_name.is_empty() {
            builder = builder.name(flags.dev_name.clone());
        }
        let devices = {
            let _guard = self.global_ctx.net_ns.guard();
            builder.build_async_queues()?
        };
        if offload && devices.iter().any(|device| !device.tcp_gso()) {
            return Err(anyhow::anyhow!(
                "Linux TUN virtio offload was requested but the kernel rejected TSO/GRO"
            )
            .into());
        }

        let ifname = devices
            .first()
            .ok_or_else(|| anyhow::anyhow!("Linux virtual NIC has no queues"))?
            .name()?;
        self.ifcfg.wait_interface_show(ifname.as_str()).await?;
        {
            let _guard = self.global_ctx.net_ns.guard();
            self.ifcfg.set_mtu(ifname.as_str(), effective_mtu).await?;
        }
        let tunnel = crate::instance::linux_tun::wrap_devices(
            devices,
            effective_mtu as usize,
            self.global_ctx.dataplane_telemetry().clone(),
            offload,
        );
        self.ifname = Some(ifname);
        Ok(tunnel)
    }

    pub async fn create_dev(&mut self) -> Result<Box<dyn Tunnel>, Error> {
        #[cfg(target_os = "linux")]
        {
            let offload = linux_tun_offload_enabled();
            match self.create_linux_dev(offload).await {
                Ok(tunnel) => return Ok(tunnel),
                Err(error) if offload => {
                    tracing::warn!(
                        ?error,
                        "Linux TUN offload is unavailable; retrying portable multiqueue"
                    );
                }
                Err(error) => {
                    tracing::warn!(
                        ?error,
                        "portable Linux TUN multiqueue is unavailable; falling back to rust-tun"
                    );
                }
            }
            if offload {
                match self.create_linux_dev(false).await {
                    Ok(tunnel) => return Ok(tunnel),
                    Err(error) => {
                        tracing::warn!(
                            ?error,
                            "portable Linux TUN multiqueue is unavailable; falling back to rust-tun"
                        );
                    }
                }
            }
        }

        let dev = self.create_tun().await?;

        #[cfg(not(target_os = "freebsd"))]
        let ifname = dev.tun_name()?;

        #[cfg(target_os = "freebsd")]
        let mut ifname = dev.tun_name()?;
        self.ifcfg.wait_interface_show(ifname.as_str()).await?;

        // FreeBSD TUN interface rename functionality
        #[cfg(target_os = "freebsd")]
        {
            let dev_name = self.global_ctx.get_flags().dev_name;

            if !dev_name.is_empty() && dev_name != ifname {
                // Use ifconfig to rename the TUN interface
                if Self::rename_tun_interface(&ifname, &dev_name).await.is_ok() {
                    ifname = dev_name;
                }
            }
        }

        #[cfg(target_os = "windows")]
        {
            if let Ok(guid) = RegistryManager::find_interface_guid(&ifname) {
                if let Err(e) = RegistryManager::disable_dynamic_updates(&guid) {
                    tracing::error!(
                        "Failed to disable dhcp for interface {} {}: {}",
                        ifname,
                        guid,
                        e
                    );
                }

                // Disable NetBIOS over TCP/IP
                if let Err(e) = RegistryManager::disable_netbios(&guid) {
                    tracing::error!(
                        "Failed to disable netbios for interface {} {}: {}",
                        ifname,
                        guid,
                        e
                    );
                }
            }
        }

        let flags = self.global_ctx.config.get_flags();
        let mtu_in_config = effective_nic_mtu(&flags, self.global_ctx.interface_adapter)?;
        {
            // set mtu by ourselves, rust-tun does not handle it correctly on windows
            let _g = self.global_ctx.net_ns.guard();
            self.ifcfg.set_mtu(ifname.as_str(), mtu_in_config).await?;
        }

        let has_packet_info = cfg!(all(target_os = "macos", not(feature = "macos-ne")));
        let ft = Self::wrap_tun_device(dev, has_packet_info, mtu_in_config as usize)?;

        self.ifname = Some(ifname.to_owned());

        #[cfg(target_os = "windows")]
        {
            // Add firewall rules for virtual NIC interface to allow all traffic
            match crate::arch::windows::add_interface_to_firewall_allowlist(&ifname) {
                Ok(_) => {
                    tracing::info!(
                        "Successfully configured Windows Firewall for interface: {}",
                        ifname
                    );
                    tracing::info!(
                        "All protocols (TCP/UDP/ICMP) are now allowed on interface: {}",
                        ifname
                    );
                }
                Err(error) => {
                    log::warn!(%error, "Failed to configure Windows Firewall for interface {}\
                    \n\tThis may cause connectivity issues with ping and other network functions.\
                    \n\tPlease run as Administrator or manually configure Windows Firewall.\
                    \n\tAlternatively, you can disable Windows Firewall for testing purposes.", ifname);
                }
            }
        }

        Ok(ft)
    }

    pub fn ifname(&self) -> &str {
        self.ifname.as_ref().unwrap().as_str()
    }

    pub async fn link_up(&self) -> Result<(), Error> {
        let _g = self.global_ctx.net_ns.guard();
        self.ifcfg.set_link_status(self.ifname(), true).await?;
        Ok(())
    }

    pub async fn add_route(&self, address: Ipv4Addr, cidr: u8) -> Result<(), Error> {
        let _g = self.global_ctx.net_ns.guard();
        self.ifcfg
            .add_ipv4_route(self.ifname(), address, cidr, None)
            .await?;
        Ok(())
    }

    pub async fn add_ipv4_route_with_cost(
        &self,
        address: Ipv4Addr,
        cidr: u8,
        cost: Option<i32>,
    ) -> Result<(), Error> {
        let _g = self.global_ctx.net_ns.guard();
        self.ifcfg
            .add_ipv4_route(self.ifname(), address, cidr, cost)
            .await?;
        Ok(())
    }

    pub async fn remove_ipv4_route(&self, address: Ipv4Addr, cidr: u8) -> Result<(), Error> {
        let _g = self.global_ctx.net_ns.guard();
        self.ifcfg
            .remove_ipv4_route(self.ifname(), address, cidr)
            .await?;
        Ok(())
    }

    pub async fn add_ipv6_route(&self, address: Ipv6Addr, cidr: u8) -> Result<(), Error> {
        self.add_ipv6_route_with_cost(address, cidr, None).await
    }

    pub async fn add_ipv6_route_with_cost(
        &self,
        address: Ipv6Addr,
        cidr: u8,
        cost: Option<i32>,
    ) -> Result<(), Error> {
        let _g = self.global_ctx.net_ns.guard();
        self.ifcfg
            .add_ipv6_route(self.ifname(), address, cidr, cost)
            .await?;
        Ok(())
    }

    pub async fn remove_ipv6_route(&self, address: Ipv6Addr, cidr: u8) -> Result<(), Error> {
        let _g = self.global_ctx.net_ns.guard();
        self.ifcfg
            .remove_ipv6_route(self.ifname(), address, cidr)
            .await?;
        Ok(())
    }

    pub async fn remove_ip(&self, ip: Option<Ipv4Inet>) -> Result<(), Error> {
        let _g = self.global_ctx.net_ns.guard();
        self.ifcfg.remove_ip(self.ifname(), ip).await?;
        self.source_rule_address.take();
        Ok(())
    }

    pub async fn remove_ipv6(&self, ip: Option<Ipv6Inet>) -> Result<(), Error> {
        let _g = self.global_ctx.net_ns.guard();
        self.ifcfg.remove_ipv6(self.ifname(), ip).await?;
        Ok(())
    }

    pub async fn add_ip(&self, ip: Ipv4Addr, cidr: i32) -> Result<(), Error> {
        let _g = self.global_ctx.net_ns.guard();
        self.ifcfg
            .add_ipv4_ip(self.ifname(), ip, cidr as u8)
            .await?;
        self.source_rule_address.store(Some(ip));
        Ok(())
    }

    pub async fn add_ipv6(&self, ip: Ipv6Addr, cidr: i32) -> Result<(), Error> {
        let _g = self.global_ctx.net_ns.guard();
        self.ifcfg
            .add_ipv6_ip(self.ifname(), ip, cidr as u8)
            .await?;
        Ok(())
    }

    pub fn get_ifcfg(&self) -> impl IfConfiguerTrait + use<> {
        IfConfiger {}
    }
}

pub struct NicCtx {
    global_ctx: ArcGlobalCtx,
    peer_mgr: Weak<PeerManager>,

    close_notifier: Arc<Notify>,

    nic: Arc<Mutex<VirtualNic>>,
    tasks: JoinSet<()>,
    multicast_expiry_task_started: bool,
    direct_nic_endpoint: Option<Arc<DirectNicEndpoint>>,
    #[cfg(feature = "packet-tunnel")]
    packet_flow_attached: bool,

    #[cfg(target_os = "windows")]
    windows_udp_broadcast_relay: Option<AbortOnDropHandle<()>>,
}

impl NicCtx {
    pub fn new(
        global_ctx: ArcGlobalCtx,
        peer_manager: &Arc<PeerManager>,
        close_notifier: Arc<Notify>,
    ) -> Self {
        NicCtx {
            global_ctx: global_ctx.clone(),
            peer_mgr: Arc::downgrade(peer_manager),

            close_notifier,

            nic: Arc::new(Mutex::new(VirtualNic::new(global_ctx))),
            tasks: JoinSet::new(),
            multicast_expiry_task_started: false,
            direct_nic_endpoint: None,
            #[cfg(feature = "packet-tunnel")]
            packet_flow_attached: false,

            #[cfg(target_os = "windows")]
            windows_udp_broadcast_relay: None,
        }
    }

    fn start_multicast_membership_expiry_task(&mut self) {
        if self.multicast_expiry_task_started {
            return;
        }
        self.multicast_expiry_task_started = true;
        let global_ctx = self.global_ctx.clone();
        self.tasks.spawn(async move {
            loop {
                let notify = global_ctx.multicast_membership_notify();
                let notified = notify.notified();
                let deadline = global_ctx.multicast_membership_next_expiry();
                tokio::select! {
                    biased;
                    _ = notified => {},
                    _ = async {
                        let Some(deadline) = deadline else {
                            std::future::pending::<()>().await;
                            return;
                        };
                        tokio::time::sleep_until(tokio::time::Instant::from_std(deadline)).await;
                        global_ctx.expire_multicast_memberships(Instant::now());
                    } => {},
                }
            }
        });
    }

    pub async fn ifname(&self) -> Option<String> {
        let nic = self.nic.lock().await;
        nic.ifname.as_ref().map(|s| s.to_owned())
    }

    pub async fn assign_ipv4_to_tun_device(&self, ipv4_addr: cidr::Ipv4Inet) -> Result<(), Error> {
        let nic = self.nic.lock().await;
        nic.link_up().await?;
        nic.remove_ip(None).await?;
        nic.add_ip(ipv4_addr.address(), ipv4_addr.network_length() as i32)
            .await?;
        #[cfg(any(
            all(target_os = "macos", not(feature = "macos-ne")),
            target_os = "freebsd"
        ))]
        {
            nic.add_route(ipv4_addr.first_address(), ipv4_addr.network_length())
                .await?;
        }
        Ok(())
    }

    pub async fn assign_ipv6_to_tun_device(&self, ipv6_addr: cidr::Ipv6Inet) -> Result<(), Error> {
        let nic = self.nic.lock().await;
        nic.link_up().await?;
        nic.remove_ipv6(None).await?;
        nic.add_ipv6(ipv6_addr.address(), ipv6_addr.network_length() as i32)
            .await?;
        #[cfg(any(
            all(target_os = "macos", not(feature = "macos-ne")),
            target_os = "freebsd"
        ))]
        {
            nic.add_ipv6_route(ipv6_addr.first_address(), ipv6_addr.network_length())
                .await?;
        }
        Ok(())
    }

    #[cfg(test)]
    pub(crate) async fn do_forward_nic_to_peers(
        ret: ZCPacket,
        mgr: &PeerManager,
        adapter: InterfaceAdapter,
    ) {
        let payload_kind = if adapter.uses_native_ethernet() {
            FabricPayloadKind::Ethernet
        } else {
            Self::learn_hybrid_ip_multicast_membership(ret.payload(), mgr);
            FabricPayloadKind::Ip
        };
        if let Err(error) = mgr
            .send_fabric_packet(FabricPacket::new(payload_kind, ret))
            .await
        {
            tracing::trace!(?error, "[USER_PACKET] send fabric packet failed");
        }
    }

    pub(crate) async fn do_forward_nic_batch_to_peers(
        batch: PacketBatch,
        mgr: &PeerManager,
        adapter: InterfaceAdapter,
    ) {
        let (payload_kind, batch) = if adapter.uses_native_ethernet() {
            (FabricPayloadKind::Ethernet, batch)
        } else {
            for packet in &batch {
                Self::learn_hybrid_ip_multicast_membership(packet.payload(), mgr);
            }
            (FabricPayloadKind::Ip, batch)
        };
        if let Err(error) = mgr
            .send_fabric_batch(FabricBatch::new(payload_kind, batch))
            .await
        {
            tracing::trace!(?error, "[USER_PACKET] send fabric batch failed");
        }
    }

    #[inline]
    fn hybrid_neighbor_reply_peer(
        my_peer_id: crate::common::PeerId,
        owner: Option<crate::common::PeerId>,
    ) -> Option<crate::common::PeerId> {
        owner.filter(|&peer_id| peer_id != my_peer_id)
    }

    pub(crate) async fn handle_hybrid_control_frame(packet: &ZCPacket, mgr: &PeerManager) -> bool {
        let frame = packet.payload();
        // The fabric admits the source before control frames change local state.
        Self::learn_hybrid_multicast_membership(frame, mgr);
        let Some(request) = crate::instance::l2_tun::validated_neighbor_request(frame) else {
            return false;
        };
        let owner = match request.target() {
            crate::instance::l2_tun::NeighborTarget::Ipv4(target) => {
                mgr.get_route().get_peer_id_by_ipv4(&target).await
            }
            crate::instance::l2_tun::NeighborTarget::Ipv6(target) => {
                mgr.get_route().get_peer_id_by_ipv6(&target).await
            }
        };
        // Never proxy-reply to our own kernel's ARP/NDP DAD probes: replying
        // with our synthetic peer MAC makes Linux mark our own IPv6 address
        // `dadfailed tentative`.
        let Some(peer_id) = Self::hybrid_neighbor_reply_peer(mgr.my_peer_id(), owner) else {
            return false;
        };
        let reply = request.reply(peer_id);
        let mut reply = ZCPacket::new_with_payload(&reply);
        reply.fill_peer_manager_hdr(
            mgr.my_peer_id(),
            mgr.my_peer_id(),
            crate::tunnel::packet_def::PacketType::Ethernet as u8,
        );
        match mgr.inject_packet_to_nic(reply).await {
            Ok(()) => true,
            Err(error) => {
                tracing::debug!(?error, "local hybrid neighbor reply failed");
                false
            }
        }
    }

    fn learn_hybrid_multicast_membership(frame: &[u8], mgr: &PeerManager) {
        let updates = crate::instance::l2_tun::multicast_membership_updates_with_reporter(frame);
        Self::apply_hybrid_multicast_membership_updates(updates, mgr);
    }

    fn learn_hybrid_ip_multicast_membership(packet: &[u8], mgr: &PeerManager) {
        let updates =
            crate::instance::l2_tun::multicast_membership_updates_from_ip_with_reporter(packet);
        Self::apply_hybrid_multicast_membership_updates(updates, mgr);
    }

    fn apply_hybrid_multicast_membership_updates(
        updates: Vec<(
            crate::common::global_ctx::MulticastReporterKey,
            std::net::IpAddr,
            bool,
        )>,
        mgr: &PeerManager,
    ) {
        if updates.is_empty() {
            return;
        }
        let global_ctx = mgr.get_global_ctx_ref();
        let now = Instant::now();
        let changed = global_ctx.update_multicast_memberships(&updates, now);
        if changed {
            global_ctx.issue_event(GlobalCtxEvent::MulticastGroupsUpdated);
        }
    }

    fn report_nic_ingress_failure(
        mgr: &PeerManager,
        close_notifier: &Notify,
        cancellation: &CancellationToken,
        reported: &AtomicBool,
        error: Option<&TunnelError>,
    ) {
        if !Self::claim_nic_ingress_failure(reported) {
            cancellation.cancel();
            return;
        }
        if let Some(error) = error {
            mgr.get_global_ctx()
                .set_tun_device_error(format!("TUN read failed: {error}"));
            tracing::error!(?error, "read from nic failed");
        } else {
            mgr.get_global_ctx()
                .set_tun_device_error("TUN input stream closed".to_owned());
            tracing::error!("nic closed when receiving from it");
        }
        cancellation.cancel();
        close_notifier.notify_one();
    }

    fn claim_nic_ingress_failure(reported: &AtomicBool) -> bool {
        !reported.swap(true, Ordering::AcqRel)
    }

    async fn run_fair_nic_ingress(
        streams: Vec<Pin<Box<dyn PacketBatchStream>>>,
        mgr: Arc<PeerManager>,
        adapter: InterfaceAdapter,
        close_notifier: Arc<Notify>,
        cancellation: CancellationToken,
        reported: Arc<AtomicBool>,
    ) {
        let mut stream = futures::stream::select_all(streams);
        let mut queues = super::nic_ingress::NicIngressQueue::new(
            mgr.get_global_ctx_ref().stats_manager(),
            adapter.uses_native_ethernet(),
        );
        let mut deliveries = persistent_nic_deliveries(&mgr, adapter);
        let native_ethernet = adapter.uses_native_ethernet();
        let mut open = true;
        let mut read_bytes = 0;
        let report_stats = std::env::var_os("LOWTIER_INGRESS_STATS").is_some();
        let mut last_report = Instant::now();
        while open || !deliveries.is_empty() || !queues.is_empty() {
            while let Some((hash, batch)) = queues.pop() {
                if let Err(error) = deliveries.submit(hash, batch) {
                    tracing::error!(%error, "NIC flow delivery dispatch failed");
                    Self::report_nic_ingress_failure(
                        mgr.as_ref(),
                        close_notifier.as_ref(),
                        &cancellation,
                        reported.as_ref(),
                        None,
                    );
                    return;
                }
            }
            tokio::select! {
                biased;
                _ = cancellation.cancelled() => return,
                result = deliveries.next(), if !deliveries.is_empty() => {
                    match result {
                        Ok(hash) => queues.complete(hash),
                        Err(error) => {
                            tracing::error!(%error, "NIC flow delivery task failed");
                            Self::report_nic_ingress_failure(mgr.as_ref(), close_notifier.as_ref(),
                                &cancellation, reported.as_ref(), None);
                            return;
                        }
                    }
                }
                result = stream.next(), if open => {
                    match result {
                        Some(Ok(batch)) => {
                            let enqueued = std::time::Instant::now();
                            for mut packet in batch {
                                read_bytes += packet.buf_len();
                                let flow = classify_nic_packet_flow(&packet, native_ethernet);
                                packet.set_flow_hash(flow.hash);
                                queues.push_at(flow.hash, packet, enqueued);
                            }
                            if read_bytes >= 256 * 1024 {
                                read_bytes = 0;
                                tokio::task::yield_now().await;
                            }
                        }
                        Some(Err(error)) => {
                            Self::report_nic_ingress_failure(mgr.as_ref(), close_notifier.as_ref(),
                                &cancellation, reported.as_ref(), Some(&error));
                            return;
                        }
                        None => open = false,
                    }
                }
                else => break,
            }
            if report_stats && last_report.elapsed().as_secs() >= 1 {
                queues.report();
                last_report = Instant::now();
            }
        }
        if report_stats {
            queues.report();
        }
        if !cancellation.is_cancelled() {
            Self::report_nic_ingress_failure(
                mgr.as_ref(),
                close_notifier.as_ref(),
                &cancellation,
                reported.as_ref(),
                None,
            );
        }
    }

    fn do_forward_nic_to_peers_task(
        &mut self,
        streams: Vec<Pin<Box<dyn PacketBatchStream>>>,
    ) -> Result<(), Error> {
        let Some(mgr) = self.peer_mgr.upgrade() else {
            return Err(anyhow::anyhow!("peer manager not available").into());
        };
        if streams.is_empty() {
            return Err(anyhow::anyhow!("virtual NIC has no ingress queues").into());
        }

        let adapter = self.global_ctx.interface_adapter;
        let cancellation = CancellationToken::new();
        let reported = Arc::new(AtomicBool::new(false));
        let close_notifier = self.close_notifier.clone();
        self.tasks.spawn(Self::run_fair_nic_ingress(
            streams,
            mgr,
            adapter,
            close_notifier,
            cancellation,
            reported,
        ));
        Ok(())
    }

    #[cfg(target_os = "windows")]
    fn start_windows_udp_broadcast_relay(&mut self, virtual_ipv4: Ipv4Inet) {
        if !self.global_ctx.get_flags().enable_udp_broadcast_relay {
            return;
        }

        let Some(peer_manager) = self.peer_mgr.upgrade() else {
            tracing::warn!("peer manager is dropped, skip Windows UDP broadcast relay");
            return;
        };

        match super::windows_udp_broadcast::start(peer_manager, virtual_ipv4) {
            Ok(handle) => {
                self.windows_udp_broadcast_relay = Some(handle);
                tracing::info!("Windows UDP broadcast relay started");
            }
            Err(err) => {
                tracing::warn!(
                    ?err,
                    "failed to start Windows UDP broadcast relay; administrator privileges are required"
                );
            }
        }
    }

    async fn apply_cidr_route_changes(
        ifcfg: &impl IfConfiguerTrait,
        ifname: &str,
        net_ns: &crate::common::netns::NetNS,
        cur_routes: &mut BTreeSet<cidr::IpCidr>,
        added: Vec<cidr::IpCidr>,
        removed: Vec<cidr::IpCidr>,
        kind: &'static str,
        insert_on_error: bool,
    ) {
        tracing::debug!(kind, ?added, ?removed, "applying CIDR route changes");

        for cidr in removed {
            if !cur_routes.contains(&cidr) {
                continue;
            }
            let _g = net_ns.guard();
            let ret = match cidr {
                cidr::IpCidr::V4(v4) => {
                    ifcfg
                        .remove_ipv4_route(ifname, v4.first_address(), v4.network_length())
                        .await
                }
                cidr::IpCidr::V6(v6) => {
                    ifcfg
                        .remove_ipv6_route(ifname, v6.first_address(), v6.network_length())
                        .await
                }
            };
            if ret.is_err() {
                tracing::trace!(kind, ?cidr, err = ?ret, "remove route failed");
            }
            cur_routes.remove(&cidr);
        }

        for cidr in added {
            if cur_routes.contains(&cidr) {
                continue;
            }
            let _g = net_ns.guard();
            let ret = match cidr {
                cidr::IpCidr::V4(v4) => {
                    ifcfg
                        .add_ipv4_route(ifname, v4.first_address(), v4.network_length(), None)
                        .await
                }
                cidr::IpCidr::V6(v6) => {
                    ifcfg
                        .add_ipv6_route(ifname, v6.first_address(), v6.network_length(), None)
                        .await
                }
            };
            if ret.is_err() {
                tracing::trace!(kind, ?cidr, err = ?ret, "add route failed");
                if insert_on_error {
                    cur_routes.insert(cidr);
                }
            } else {
                cur_routes.insert(cidr);
            }
        }
    }

    async fn run_proxy_cidrs_route_updater(&mut self) -> Result<(), Error> {
        let Some(peer_mgr) = self.peer_mgr.upgrade() else {
            return Err(anyhow::anyhow!("peer manager not available").into());
        };
        let global_ctx = self.global_ctx.clone();
        let net_ns = self.global_ctx.net_ns.clone();
        let nic = self.nic.lock().await;
        let ifcfg = nic.get_ifcfg();
        let ifname = nic.ifname().to_owned();
        let mut event_receiver = global_ctx.subscribe();

        self.tasks.spawn(async move {
            let mut cur_proxy_cidrs = BTreeSet::<cidr::IpCidr>::new();

            // Initial sync: get current proxy_cidrs state and apply routes
            let (_, added, removed) = ProxyCidrsMonitor::diff_proxy_cidrs(
                peer_mgr.as_ref(),
                &global_ctx,
                &cur_proxy_cidrs,
            )
            .await;
            Self::apply_cidr_route_changes(
                &ifcfg,
                &ifname,
                &net_ns,
                &mut cur_proxy_cidrs,
                added,
                removed,
                "proxy_cidrs",
                true,
            )
            .await;

            loop {
                let event = match event_receiver.recv().await {
                    Ok(event) => event,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => {
                        tracing::debug!("event bus closed, stopping proxy_cidrs route updater");
                        break;
                    }
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        tracing::warn!(
                            "event bus lagged in proxy_cidrs route updater, doing full sync"
                        );
                        event_receiver = event_receiver.resubscribe();
                        let (_, added, removed) = ProxyCidrsMonitor::diff_proxy_cidrs(
                            peer_mgr.as_ref(),
                            &global_ctx,
                            &cur_proxy_cidrs,
                        )
                        .await;
                        GlobalCtxEvent::ProxyCidrsUpdated(added, removed)
                    }
                };

                let (added, removed) = match event {
                    GlobalCtxEvent::ProxyCidrsUpdated(added, removed) => (added, removed),
                    _ => continue,
                };

                Self::apply_cidr_route_changes(
                    &ifcfg,
                    &ifname,
                    &net_ns,
                    &mut cur_proxy_cidrs,
                    added,
                    removed,
                    "proxy_cidrs",
                    true,
                )
                .await;
            }
        });

        Ok(())
    }

    async fn run_delegated_route_updater(&mut self) -> Result<(), Error> {
        let Some(peer_mgr) = self.peer_mgr.upgrade() else {
            return Err(anyhow::anyhow!("peer manager not available").into());
        };
        let global_ctx = self.global_ctx.clone();
        let net_ns = self.global_ctx.net_ns.clone();
        let nic = self.nic.lock().await;
        let ifcfg = nic.get_ifcfg();
        let ifname = nic.ifname().to_owned();
        let mut event_receiver = global_ctx.subscribe();

        self.tasks.spawn(async move {
            let mut cur_routes = BTreeSet::<cidr::IpCidr>::new();
            let initial_routes = peer_mgr.list_delegated_routes().await;
            let initial_added = initial_routes.iter().copied().collect::<Vec<_>>();
            Self::apply_cidr_route_changes(
                &ifcfg,
                &ifname,
                &net_ns,
                &mut cur_routes,
                initial_added,
                Vec::new(),
                "delegated",
                false,
            )
            .await;

            loop {
                let event = match event_receiver.recv().await {
                    Ok(event) => event,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        event_receiver = event_receiver.resubscribe();
                        let latest = peer_mgr.list_delegated_routes().await;
                        let added = latest.difference(&cur_routes).copied().collect::<Vec<_>>();
                        let removed = cur_routes.difference(&latest).copied().collect::<Vec<_>>();
                        GlobalCtxEvent::DelegatedRoutesUpdated(added, removed)
                    }
                };

                let (added, removed) = match event {
                    GlobalCtxEvent::DelegatedRoutesUpdated(added, removed) => (added, removed),
                    _ => continue,
                };

                Self::apply_cidr_route_changes(
                    &ifcfg,
                    &ifname,
                    &net_ns,
                    &mut cur_routes,
                    added,
                    removed,
                    "delegated",
                    false,
                )
                .await;
            }
        });

        Ok(())
    }

    async fn run_delegated_addr_updater(&mut self) -> Result<(), Error> {
        let Some(peer_mgr) = self.peer_mgr.upgrade() else {
            return Err(anyhow::anyhow!("peer manager not available").into());
        };
        let global_ctx = self.global_ctx.clone();
        let nic = self.nic.clone();
        let mut event_receiver = global_ctx.subscribe();

        self.tasks.spawn(async move {
            let mut current: BTreeSet<crate::common::global_ctx::DelegatedTunAddr> = BTreeSet::new();
            let initial = peer_mgr.get_my_delegated_addrs().await;
            if !initial.is_empty() {
                let nic = nic.lock().await;
                let _ = nic.link_up().await;
                for entry in initial {
                    match entry.tun_inet() {
                        cidr::IpInet::V4(v4) => {
                            if let Err(err) =
                                nic.add_ip(v4.address(), v4.network_length() as i32).await
                            {
                                tracing::warn!(addr = ?v4, ?err, "failed to add delegated ipv4 address");
                            }
                            if entry.default_route {
                                let _ = nic
                                    .add_ipv4_route_with_cost(Ipv4Addr::UNSPECIFIED, 0, Some(5))
                                    .await;
                            }
                        }
                        cidr::IpInet::V6(v6) => {
                            if let Err(err) =
                                nic.add_ipv6(v6.address(), v6.network_length() as i32).await
                            {
                                tracing::warn!(addr = ?v6, ?err, "failed to add delegated ipv6 address");
                            }
                            if entry.default_route {
                                let _ = nic
                                    .add_ipv6_route_with_cost(Ipv6Addr::UNSPECIFIED, 0, Some(5))
                                    .await;
                            }
                        }
                    }
                    current.insert(entry);
                }
            }

            loop {
                let event = match event_receiver.recv().await {
                    Ok(event) => event,
                    Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                    Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                        event_receiver = event_receiver.resubscribe();
                        let latest: BTreeSet<_> =
                            peer_mgr.get_my_delegated_addrs().await.into_iter().collect();
                        let added = latest.difference(&current).cloned().collect();
                        let removed = current.difference(&latest).cloned().collect();
                        GlobalCtxEvent::DelegatedAddrsChanged(added, removed)
                    }
                };

                let (added, removed) = match event {
                    GlobalCtxEvent::DelegatedAddrsChanged(added, removed) => (added, removed),
                    _ => continue,
                };

                let nic = nic.lock().await;
                let _ = nic.link_up().await;
                for old in removed {
                    match old.tun_inet() {
                        cidr::IpInet::V4(v4) => {
                            if old.default_route {
                                let _ = nic.remove_ipv4_route(Ipv4Addr::UNSPECIFIED, 0).await;
                            }
                            let _ = nic.remove_ip(Some(v4)).await;
                        }
                        cidr::IpInet::V6(v6) => {
                            if old.default_route {
                                let _ = nic.remove_ipv6_route(Ipv6Addr::UNSPECIFIED, 0).await;
                            }
                            let _ = nic.remove_ipv6(Some(v6)).await;
                        }
                    }
                    current.remove(&old);
                }
                for new_entry in added {
                    match new_entry.tun_inet() {
                        cidr::IpInet::V4(v4) => {
                            if let Err(err) =
                                nic.add_ip(v4.address(), v4.network_length() as i32).await
                            {
                                tracing::warn!(addr = ?v4, ?err, "failed to add delegated ipv4 address");
                            }
                            if new_entry.default_route {
                                let _ = nic
                                    .add_ipv4_route_with_cost(Ipv4Addr::UNSPECIFIED, 0, Some(5))
                                    .await;
                            }
                        }
                        cidr::IpInet::V6(v6) => {
                            if let Err(err) =
                                nic.add_ipv6(v6.address(), v6.network_length() as i32).await
                            {
                                tracing::warn!(addr = ?v6, ?err, "failed to add delegated ipv6 address");
                            }
                            if new_entry.default_route {
                                let _ = nic
                                    .add_ipv6_route_with_cost(Ipv6Addr::UNSPECIFIED, 0, Some(5))
                                    .await;
                            }
                        }
                    }
                    current.insert(new_entry);
                }
            }
        });

        Ok(())
    }

    pub async fn run(
        &mut self,
        ipv4_addr: Option<cidr::Ipv4Inet>,
        ipv6_addr: Option<cidr::Ipv6Inet>,
    ) -> Result<(), Error> {
        let tunnel = {
            let mut nic = self.nic.lock().await;
            match nic.create_dev().await {
                Ok(ret) => {
                    #[cfg(target_os = "windows")]
                    {
                        let dev_name = self.global_ctx.get_flags().dev_name;
                        let _ = RegistryManager::reg_change_catrgory_in_profile(&dev_name);
                    }

                    #[cfg(any(
                        all(target_os = "macos", not(feature = "macos-ne")),
                        target_os = "freebsd"
                    ))]
                    {
                        // remove the 10.0.0.0/24 route (which is added by rust-tun by default)
                        let _ = nic
                            .ifcfg
                            .remove_ipv4_route(nic.ifname(), "10.0.0.0".parse().unwrap(), 24)
                            .await;
                    }

                    self.global_ctx
                        .set_tun_device_ready(nic.ifname().to_string());
                    ret
                }
                Err(err) => {
                    self.global_ctx.set_tun_device_error(err.to_string());
                    return Err(err);
                }
            }
        };

        let adapter = self.global_ctx.interface_adapter;
        let hybrid_tap_mac = if VirtualNic::needs_tap_edge_adapter(adapter) {
            let ifname = self
                .ifname()
                .await
                .ok_or_else(|| anyhow::anyhow!("virtual NIC has no interface name"))?;
            // Subscribe before the snapshot. Systemd can change the MAC after TAP creation.
            #[cfg(target_os = "linux")]
            let monitor = {
                let _guard = self.global_ctx.net_ns.guard();
                super::tap_mac::linux::LinkMonitor::new(&ifname)?
            };
            let local_mac = Arc::new(TapMac::new(
                interface_mac_async(ifname.clone(), self.global_ctx.net_ns.clone()).await?,
            ));
            #[cfg(target_os = "linux")]
            {
                let local_mac = local_mac.clone();
                let global_ctx = self.global_ctx.clone();
                self.tasks.spawn(async move {
                    let mut monitor = monitor;
                    loop {
                        if let Err(error) = monitor.changed().await {
                            tracing::warn!(?error, %ifname, "restarting TAP MAC monitor");
                            loop {
                                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                                let replacement = {
                                    let _guard = global_ctx.net_ns.guard();
                                    super::tap_mac::linux::LinkMonitor::new(&ifname)
                                };
                                match replacement {
                                    Ok(replacement) => {
                                        monitor = replacement;
                                        break;
                                    }
                                    Err(error) => {
                                        tracing::warn!(?error, %ifname, "cannot restart TAP MAC monitor");
                                    }
                                }
                            }
                        }
                        loop {
                            let current_mac =
                                interface_mac_async(ifname.clone(), global_ctx.net_ns.clone())
                                    .await;
                            match current_mac {
                                Ok(mac) => {
                                    local_mac.store(mac);
                                    break;
                                }
                                Err(error) => {
                                    tracing::warn!(?error, %ifname, "cannot refresh TAP MAC address");
                                    tokio::time::sleep(std::time::Duration::from_secs(1)).await;
                                }
                            }
                        }
                    }
                });
            }
            Some(local_mac)
        } else {
            None
        };
        let (streams, sink) = tunnel.split_ingress_queues();

        let peer_mgr = self
            .peer_mgr
            .upgrade()
            .ok_or_else(|| anyhow::anyhow!("peer manager not available"))?;
        let sink = nic_sink(adapter, sink, hybrid_tap_mac);
        self.direct_nic_endpoint = Some(peer_mgr.install_direct_nic_sink(sink));
        self.do_forward_nic_to_peers_task(streams)?;

        // Assign IPv4 address if provided
        if let Some(ipv4_addr) = ipv4_addr {
            self.assign_ipv4_to_tun_device(ipv4_addr).await?;
            #[cfg(target_os = "windows")]
            self.start_windows_udp_broadcast_relay(ipv4_addr);
        }
        // Assign IPv6 address if provided. Explicit static IPv6 errors fail startup; automatic
        // intra-mesh ULA degrades cleanly if the host kernel has IPv6 disabled.
        if let Some(ipv6_addr) = ipv6_addr {
            if let Err(err) = self.assign_ipv6_to_tun_device(ipv6_addr).await {
                if self.global_ctx.has_explicit_ipv6() {
                    return Err(err);
                }
                tracing::warn!(
                    ?ipv6_addr,
                    ?err,
                    "automatic intra-mesh IPv6 setup failed on host interface; continuing with IPv4 only"
                );
                self.global_ctx.set_auto_ipv6(None);
            }
        }

        self.run_proxy_cidrs_route_updater().await?;
        self.run_delegated_route_updater().await?;
        self.run_delegated_addr_updater().await?;
        self.start_multicast_membership_expiry_task();

        Ok(())
    }

    #[cfg(mobile)]
    pub async fn run_for_mobile(&mut self, tun_fd: std::os::fd::RawFd) -> Result<(), Error> {
        let tunnel = {
            let mut nic = self.nic.lock().await;
            match nic.create_dev_for_mobile(tun_fd).await {
                Ok(ret) => {
                    self.global_ctx
                        .set_tun_device_ready(nic.ifname().to_string());
                    ret
                }
                Err(err) => {
                    self.global_ctx.set_tun_device_error(err.to_string());
                    return Err(err);
                }
            }
        };

        self.attach_packet_tunnel(tunnel)
    }

    #[cfg(feature = "packet-tunnel")]
    pub fn run_for_packet_flow(&mut self, tunnel: Box<dyn Tunnel>) -> Result<(), Error> {
        if !self.global_ctx.claim_packet_flow() {
            return Err(anyhow::anyhow!("The instance already has a packet interface.").into());
        }
        self.packet_flow_attached = true;
        self.attach_packet_tunnel(tunnel)?;
        self.global_ctx.set_tun_device_ready("packet-flow".into());
        Ok(())
    }

    #[cfg(any(mobile, feature = "packet-tunnel"))]
    fn attach_packet_tunnel(&mut self, tunnel: Box<dyn Tunnel>) -> Result<(), Error> {
        let (streams, sink) = tunnel.split_ingress_queues();
        self.do_forward_nic_to_peers_task(streams)?;
        let peer_mgr = self
            .peer_mgr
            .upgrade()
            .ok_or_else(|| anyhow::anyhow!("peer manager not available"))?;
        self.direct_nic_endpoint = Some(peer_mgr.install_direct_nic_sink(sink));
        self.start_multicast_membership_expiry_task();

        Ok(())
    }
}

#[cfg(feature = "packet-tunnel")]
impl Drop for NicCtx {
    fn drop(&mut self) {
        self.tasks.abort_all();
        self.direct_nic_endpoint.take();
        if self.packet_flow_attached {
            self.global_ctx.release_packet_flow();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use crate::instance::l2_tun::{ETHERNET_HEADER_LEN, prepare_ip_frame};
    use crate::tunnel::{
        TunnelError,
        common::ZCPacketToBytes,
        packet_def::{PacketType, ZCPacket},
    };
    use futures::{StreamExt as _, stream};

    use super::{
        TunZCPacketToBytes, VirtualNic, read_ready_packet_batch, restore_compact_ip_for_tap,
    };

    #[test]
    fn restores_compact_ip_for_a_tap_edge() {
        let local_mac = [0x02, 0xaa, 0xbb, 0xcc, 0xdd, 0xee];
        let mut packet = ZCPacket::new_with_payload(&[0x45; 20]);
        packet.fill_peer_manager_hdr(9, 7, PacketType::Data as u8);

        restore_compact_ip_for_tap(&mut packet, local_mac).unwrap();

        assert_eq!(&packet.payload()[..6], &local_mac);
        assert_eq!(
            &packet.payload()[6..12],
            &crate::instance::l2_tun::encode_peer_mac(9)
        );
        assert_eq!(&packet.payload()[12..14], &0x0800_u16.to_be_bytes());
        assert_eq!(&packet.payload()[14..], &[0x45; 20]);
    }

    #[tokio::test]
    async fn tun_sink_delivers_compact_ip_without_ethernet_restoration() {
        use crate::tunnel::batch::PacketBatch;
        use futures::SinkExt;

        let (sender, mut receiver) = futures::channel::mpsc::unbounded::<PacketBatch>();
        let inner = sender.sink_map_err(|error| TunnelError::InvalidPacket(error.to_string()));
        let mut sink = super::nic_sink(super::InterfaceAdapter::Tun, Box::pin(inner), None);
        for ip in [&[0x45; 20][..], &[0x60; 40][..]] {
            let mut packet = ZCPacket::new_with_payload(ip);
            packet.fill_peer_manager_hdr(9, 7, PacketType::Data as u8);
            let ptr = packet.payload().as_ptr();
            sink.send(PacketBatch::singleton(packet)).await.unwrap();
            let batch = receiver.next().await.unwrap();
            assert_eq!(batch[0].payload(), ip);
            assert_eq!(batch[0].payload().as_ptr(), ptr);
        }
    }

    #[tokio::test]
    async fn tap_sink_uses_the_current_mac_after_a_link_change() {
        use futures::SinkExt;

        use crate::tunnel::batch::PacketBatch;

        let original_mac = [0x02, 1, 2, 3, 4, 5];
        let updated_mac = [0x02, 6, 7, 8, 9, 10];
        let mac = Arc::new(super::TapMac::new(original_mac));
        let (sender, mut receiver) = futures::channel::mpsc::unbounded::<PacketBatch>();
        let inner = sender.sink_map_err(|error| TunnelError::InvalidPacket(error.to_string()));
        let mut sink = super::nic_sink(
            super::InterfaceAdapter::Tap,
            Box::pin(inner),
            Some(mac.clone()),
        );
        for expected in [original_mac, updated_mac] {
            mac.store(expected);
            let mut packet = ZCPacket::new_with_payload(&[0x45; 20]);
            packet.fill_peer_manager_hdr(9, 7, PacketType::Data as u8);
            let mut batch = PacketBatch::new();
            batch.try_push(packet).unwrap();
            sink.send(batch).await.unwrap();
            let received = receiver.next().await.unwrap();
            let frame = received.iter().next().unwrap().payload();
            assert_eq!(&frame[..6], &expected);
            assert_eq!(&frame[14..], &[0x45; 20]);
        }
    }

    #[test]
    fn keeps_complete_ethernet_for_a_tap_edge() {
        let frame = [0x5a; 42];
        let mut packet = ZCPacket::new_with_payload(&frame);
        packet.fill_peer_manager_hdr(9, 7, PacketType::Ethernet as u8);

        restore_compact_ip_for_tap(&mut packet, [0x02; 6]).unwrap();

        assert_eq!(packet.payload(), frame);
    }

    #[tokio::test]
    async fn peer_packet_vector_reaches_the_nic_boundary_intact() {
        let (sender, mut receiver) = crate::peers::create_packet_recv_chan();
        let mut sent = crate::tunnel::batch::PacketBatch::new();
        for value in 1..=4_u8 {
            sent.try_push(ZCPacket::new_with_payload(&[value])).unwrap();
        }
        sender.send_batch(sent).await.unwrap();

        let batch = receiver.recv_batch().await.unwrap();

        assert_eq!(
            batch
                .iter()
                .map(|packet| packet.payload()[0])
                .collect::<Vec<_>>(),
            vec![1, 2, 3, 4]
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn linux_virtual_nic_caps_default_queues_at_four() {
        assert_eq!(super::linux_virtual_nic_queue_count(false, 8, None), 4);
        assert_eq!(super::linux_virtual_nic_queue_count(false, 1, None), 1);
        assert_eq!(super::linux_virtual_nic_queue_count(false, 8, Some(3)), 3);
        assert_eq!(super::linux_virtual_nic_queue_count(false, 1, Some(4)), 1);
    }

    #[tokio::test]
    async fn nic_ingress_batch_does_not_wait_for_a_pending_packet() {
        let mut stream =
            stream::iter([Ok(ZCPacket::new_with_payload(b"ready"))]).chain(stream::pending());

        let batch = tokio::time::timeout(
            tokio::time::Duration::from_millis(50),
            read_ready_packet_batch(&mut stream, 64),
        )
        .await
        .expect("batch reader waited for a fill timer")
        .unwrap()
        .unwrap();

        assert_eq!(batch.len(), 1);
        assert_eq!(batch[0].payload(), b"ready");
    }

    #[tokio::test]
    async fn nic_ingress_batch_drains_ready_packets_and_preserves_tail() {
        let mut stream =
            stream::iter((1..=4_u8).map(|value| Ok(ZCPacket::new_with_payload(&[value]))));

        let batch = read_ready_packet_batch(&mut stream, 3)
            .await
            .unwrap()
            .unwrap();

        assert_eq!(
            batch
                .iter()
                .map(|packet| packet.payload()[0])
                .collect::<Vec<_>>(),
            vec![1, 2, 3]
        );
        assert_eq!(stream.next().await.unwrap().unwrap().payload(), &[4]);
    }

    #[tokio::test]
    async fn nic_ingress_batch_surfaces_a_ready_read_error() {
        let mut stream = stream::iter([
            Ok(ZCPacket::new_with_payload(b"first")),
            Err(TunnelError::InvalidPacket("bad vector entry".to_owned())),
        ]);

        let error = read_ready_packet_batch(&mut stream, 64).await.unwrap_err();

        assert!(
            matches!(error, TunnelError::InvalidPacket(message) if message == "bad vector entry")
        );
    }

    #[test]
    fn automatic_adapter_and_bridge_mtu_preserve_lan_frames() {
        let adapter = super::InterfaceAdapter::automatic();
        let native_ethernet = cfg!(any(target_os = "linux", target_os = "freebsd"));

        assert_eq!(adapter.uses_native_ethernet(), native_ethernet);
        assert_eq!(VirtualNic::needs_tap_edge_adapter(adapter), native_ethernet);
        {
            use crate::common::config::InterfaceAdapter;
            let mut flags = crate::common::config::gen_default_flags();
            assert_eq!(
                super::effective_nic_mtu(&flags, InterfaceAdapter::Tap).unwrap(),
                1360
            );
            flags.enable_bridge = true;
            assert_eq!(
                super::effective_nic_mtu(&flags, InterfaceAdapter::Tap).unwrap(),
                1516
            );
            flags.mtu = 9000;
            assert_eq!(
                super::effective_nic_mtu(&flags, InterfaceAdapter::Tap).unwrap(),
                9000
            );
            assert_eq!(
                super::effective_nic_mtu(&flags, InterfaceAdapter::Tun).unwrap(),
                8980
            );
        }
    }

    #[test]
    fn hybrid_neighbor_reply_skips_local_peer_to_prevent_dad_failure() {
        assert_eq!(
            super::NicCtx::hybrid_neighbor_reply_peer(42, Some(42)),
            None
        );
        assert_eq!(
            super::NicCtx::hybrid_neighbor_reply_peer(42, Some(99)),
            Some(99)
        );
        assert_eq!(super::NicCtx::hybrid_neighbor_reply_peer(42, None), None);
    }

    #[test]
    fn tap_writer_keeps_the_complete_ethernet_frame() {
        let mut frame = vec![0; ETHERNET_HEADER_LEN + 20];
        frame[ETHERNET_HEADER_LEN] = 0x45;
        prepare_ip_frame(&mut frame, 1, Some(2)).unwrap();
        let packet = ZCPacket::new_with_payload(&frame);

        let bytes = TunZCPacketToBytes::new(false)
            .zcpacket_into_bytes(packet)
            .unwrap();

        assert_eq!(bytes.as_ref(), frame.as_slice());
    }
}
