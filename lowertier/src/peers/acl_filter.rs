use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::atomic::Ordering;
use std::{
    net::IpAddr,
    sync::{Arc, LazyLock, atomic::AtomicBool},
};

use arc_swap::ArcSwap;
use dashmap::DashMap;
use parking_lot::Mutex;
use pnet::packet::ipv6::Ipv6Packet;
use pnet::packet::{
    Packet as _,
    ip::{IpNextHeaderProtocol, IpNextHeaderProtocols},
    ipv4::Ipv4Packet,
    tcp::{TcpFlags, TcpPacket},
    udp::UdpPacket,
};
use quanta::Instant;

use super::flow::ipv6_upper_layer;
use crate::proto::acl::{AclStats, Protocol};
use crate::tunnel::{
    batch::PacketBatch,
    packet_def::{PacketType, ethernet_network_metadata},
};
use crate::{
    common::acl_processor::{AclProcessor, AclResult, PacketInfo},
    proto::acl::{Acl, Action, ChainType},
    tunnel::packet_def::ZCPacket,
};
use tokio_util::task::AbortOnDropHandle;

static EMPTY_GROUPS: LazyLock<Arc<Vec<String>>> = LazyLock::new(|| Arc::new(Vec::new()));

fn packet_type(packet: &ZCPacket) -> Option<u8> {
    packet
        .parsed_metadata()
        .map(|metadata| metadata.packet_type)
        .or_else(|| {
            packet
                .peer_manager_header()
                .map(|header| header.packet_type)
        })
}

fn ethernet_ip_payload(packet: &ZCPacket) -> Option<&[u8]> {
    let network = packet
        .parsed_metadata()
        .and_then(|metadata| metadata.ethernet_network)
        .or_else(|| ethernet_network_metadata(packet.payload()))?;
    if !matches!(network.ether_type, 0x0800 | 0x86dd) {
        return None;
    }
    packet.payload().get(network.payload_offset..)
}

fn packet_ip_payload(packet: &ZCPacket) -> Option<&[u8]> {
    match packet_type(packet) {
        Some(packet_type) if packet_type == PacketType::Data as u8 => Some(packet.payload()),
        Some(packet_type) if packet_type == PacketType::Ethernet as u8 => {
            ethernet_ip_payload(packet)
        }
        _ => None,
    }
}

#[derive(Debug, Eq, PartialEq, Hash)]
struct OutboundAllowRecord {
    src_ip: IpAddr,
    dst_ip: IpAddr,
    src_port: Option<u16>,
    dst_port: Option<u16>,
    protocol: Protocol,
}

impl OutboundAllowRecord {
    fn new_from_inbound_packet(p: &PacketInfo) -> Self {
        Self {
            src_ip: p.src_ip,
            dst_ip: p.dst_ip,
            src_port: p.src_port,
            dst_port: p.dst_port,
            protocol: p.protocol,
        }
    }

    fn new_from_outbound_packet(p: &PacketInfo) -> Self {
        Self {
            src_ip: p.dst_ip,
            dst_ip: p.src_ip,
            src_port: p.dst_port,
            dst_port: p.src_port,
            protocol: p.protocol,
        }
    }
}

/// ACL filter that can be inserted into the packet processing pipeline
/// Optimized with lock-free hot reloading via atomic processor replacement
pub struct AclFilter {
    // Use ArcSwap for lock-free atomic replacement during hot reload
    acl_processor: ArcSwap<AclProcessor>,
    acl_enabled: AtomicBool,

    // Track allowed outbound packets and automatically allow their corresponding inbound response
    // packets, even if they would normally be dropped by ACL rules
    outbound_allow_records: Arc<DashMap<OutboundAllowRecord, Instant>>,
    clean_task: Mutex<Option<AbortOnDropHandle<()>>>,
}

impl Default for AclFilter {
    fn default() -> Self {
        Self::new()
    }
}

impl AclFilter {
    pub fn new() -> Self {
        let outbound_allow_records = Arc::new(DashMap::new());
        Self {
            acl_processor: ArcSwap::from(Arc::new(AclProcessor::new_disabled())),
            acl_enabled: AtomicBool::new(false),
            outbound_allow_records,
            clean_task: Mutex::new(None),
        }
    }

    fn start_allow_record_cleanup(&self) {
        let mut clean_task = self.clean_task.lock();
        if clean_task.is_some() {
            return;
        }

        let records = self.outbound_allow_records.clone();
        *clean_task = Some(AbortOnDropHandle::new(tokio::spawn(async move {
            let max_life = std::time::Duration::from_secs(30);
            loop {
                records.retain(|_, timestamp| timestamp.elapsed() < max_life);
                tokio::time::sleep(max_life).await;
            }
        })));
    }

    /// Hot reload ACL rules by creating a new processor instance
    /// Preserves connection tracking and rate limiting state across reloads
    /// Now lock-free and doesn't require &mut self!
    pub fn reload_rules(&self, acl_config: Option<&Acl>) {
        self.outbound_allow_records.clear();

        let Some(acl_config) = acl_config else {
            self.acl_enabled.store(false, Ordering::Relaxed);
            self.clean_task.lock().take();
            self.acl_processor
                .store(Arc::new(AclProcessor::new_disabled()));
            return;
        };

        // Get current processor to extract shared state
        let current_processor = self.acl_processor.load();
        let (conn_track, rate_limiters, stats) = current_processor.get_shared_state();

        // Create new processor with preserved state
        let new_processor = AclProcessor::new_with_shared_state(
            acl_config.clone(),
            Some(conn_track),
            Some(rate_limiters),
            Some(stats),
        );

        // Atomic replacement - this is completely lock-free!
        self.acl_processor.store(Arc::new(new_processor));
        self.start_allow_record_cleanup();
        self.acl_enabled.store(true, Ordering::Relaxed);

        tracing::info!("ACL rules hot reloaded with preserved state (lock-free)");
    }

    pub(crate) fn is_enabled(&self) -> bool {
        self.acl_enabled.load(Ordering::Relaxed)
    }

    /// Get current processor for processing packets
    pub fn get_processor(&self) -> Arc<AclProcessor> {
        self.acl_processor.load_full()
    }

    pub fn get_stats(&self) -> AclStats {
        let processor = self.get_processor();
        let global_stats = processor.get_stats();
        let (conn_track, _, _) = processor.get_shared_state();
        let rules_stats = processor.get_rules_stats();

        AclStats {
            global: global_stats.into_iter().collect(),
            conn_track: conn_track.iter().map(|x| *x.value()).collect(),
            rules: rules_stats,
        }
    }

    /// Extract packet information for ACL processing
    fn extract_packet_info(
        &self,
        packet: &ZCPacket,
        payload: &[u8],
        route: &(dyn super::route_trait::Route + Send + Sync + 'static),
        needs_src_groups: bool,
        needs_dst_groups: bool,
    ) -> Option<(PacketInfo, bool)> {
        let src_ip;
        let dst_ip;
        let src_port;
        let dst_port;
        let protocol;
        let tcp_is_initial_syn;

        match payload.first().map(|byte| byte >> 4) {
            Some(4) => {
                let ipv4_packet = Ipv4Packet::new(payload)?;
                src_ip = IpAddr::V4(ipv4_packet.get_source());
                dst_ip = IpAddr::V4(ipv4_packet.get_destination());
                protocol = ipv4_packet.get_next_level_protocol();

                (src_port, dst_port) = match protocol {
                    IpNextHeaderProtocols::Tcp => {
                        let tcp_packet = TcpPacket::new(ipv4_packet.payload())?;
                        let flags = tcp_packet.get_flags();
                        tcp_is_initial_syn =
                            flags & TcpFlags::SYN != 0 && flags & TcpFlags::ACK == 0;
                        (
                            Some(tcp_packet.get_source()),
                            Some(tcp_packet.get_destination()),
                        )
                    }
                    IpNextHeaderProtocols::Udp => {
                        let udp_packet = UdpPacket::new(ipv4_packet.payload())?;
                        tcp_is_initial_syn = false;
                        (
                            Some(udp_packet.get_source()),
                            Some(udp_packet.get_destination()),
                        )
                    }
                    _ => {
                        tcp_is_initial_syn = false;
                        (None, None)
                    }
                };
            }
            Some(6) => {
                let ipv6_packet = Ipv6Packet::new(payload)?;
                src_ip = IpAddr::V6(ipv6_packet.get_source());
                dst_ip = IpAddr::V6(ipv6_packet.get_destination());

                if let Some(upper) = ipv6_upper_layer(payload) {
                    protocol = IpNextHeaderProtocol(upper.next_header);
                    if upper.non_initial_fragment {
                        // Non-initial fragments lack an L4 header; do not treat them as
                        // verified non-SYN TCP replies.
                        tcp_is_initial_syn = protocol == IpNextHeaderProtocols::Tcp;
                        (src_port, dst_port) = (None, None);
                    } else {
                        (src_port, dst_port) = match protocol {
                            IpNextHeaderProtocols::Tcp => {
                                let tcp_packet = TcpPacket::new(upper.payload)?;
                                let flags = tcp_packet.get_flags();
                                tcp_is_initial_syn =
                                    flags & TcpFlags::SYN != 0 && flags & TcpFlags::ACK == 0;
                                (
                                    Some(tcp_packet.get_source()),
                                    Some(tcp_packet.get_destination()),
                                )
                            }
                            IpNextHeaderProtocols::Udp => {
                                let udp_packet = UdpPacket::new(upper.payload)?;
                                tcp_is_initial_syn = false;
                                (
                                    Some(udp_packet.get_source()),
                                    Some(udp_packet.get_destination()),
                                )
                            }
                            _ => {
                                tcp_is_initial_syn = false;
                                (None, None)
                            }
                        };
                    }
                } else {
                    // Malformed or overly deep extension-header chains still evaluate IP rules
                    // instead of failing open.
                    protocol = ipv6_packet.get_next_header();
                    tcp_is_initial_syn = false;
                    (src_port, dst_port) = (None, None);
                }
            }
            _ => return None,
        }

        let acl_protocol = match protocol {
            IpNextHeaderProtocols::Tcp => Protocol::Tcp,
            IpNextHeaderProtocols::Udp => Protocol::Udp,
            IpNextHeaderProtocols::Icmp => Protocol::Icmp,
            IpNextHeaderProtocols::Icmpv6 => Protocol::IcmPv6,
            _ => Protocol::Unspecified,
        };

        let src_groups = if needs_src_groups {
            packet
                .get_src_peer_id()
                .map(|peer_id| route.get_peer_groups(peer_id))
                .unwrap_or_else(|| EMPTY_GROUPS.clone())
        } else {
            EMPTY_GROUPS.clone()
        };
        let dst_groups = if needs_dst_groups {
            packet
                .get_dst_peer_id()
                .map(|peer_id| route.get_peer_groups(peer_id))
                .unwrap_or_else(|| EMPTY_GROUPS.clone())
        } else {
            EMPTY_GROUPS.clone()
        };

        Some((
            PacketInfo {
                src_ip,
                dst_ip,
                src_port,
                dst_port,
                protocol: acl_protocol,
                packet_size: payload.len(),
                src_groups,
                dst_groups,
            },
            tcp_is_initial_syn,
        ))
    }

    /// Process ACL result and log if needed
    pub fn handle_acl_result(
        &self,
        result: &AclResult,
        packet_info: &PacketInfo,
        chain_type: ChainType,
        processor: &AclProcessor,
    ) {
        if result.should_log
            && let Some(ref log_context) = result.log_context
        {
            let log_message = log_context.to_message();
            tracing::info!(
                src_ip = %packet_info.src_ip,
                dst_ip = %packet_info.dst_ip,
                src_port = packet_info.src_port,
                dst_port = packet_info.dst_port,
                src_group = packet_info.src_groups.join(","),
                dst_group = packet_info.dst_groups.join(","),
                protocol = ?packet_info.protocol,
                action = ?result.action,
                rule = result.matched_rule_string().as_deref().unwrap_or("unknown"),
                chain_type = ?chain_type,
                "ACL: {}", log_message
            );
        }

        processor.record_decision(chain_type, result.action);
        match result.action {
            Action::Allow => {
                tracing::trace!("ACL: Packet allowed");
            }
            Action::Drop => {
                tracing::debug!("ACL: Packet dropped");
            }
            Action::Noop => {
                tracing::trace!("ACL: No operation");
            }
        }
    }

    fn classify_chain_type(
        is_in: bool,
        packet_info: &PacketInfo,
        my_ipv4: Option<Ipv4Addr>,
        is_local_ipv6: impl Fn(Ipv6Addr) -> bool,
    ) -> ChainType {
        if !is_in {
            return ChainType::Outbound;
        }

        let is_local_dst = packet_info.dst_ip == my_ipv4.unwrap_or(Ipv4Addr::UNSPECIFIED)
            || matches!(packet_info.dst_ip, IpAddr::V6(dst) if is_local_ipv6(dst));

        if is_local_dst {
            ChainType::Inbound
        } else {
            ChainType::Forward
        }
    }

    fn needs_response_record(protocol: Protocol) -> bool {
        protocol != Protocol::Tcp
    }

    fn allow_untracked_tcp_reply(
        chain_type: ChainType,
        protocol: Protocol,
        tcp_is_initial_syn: bool,
    ) -> bool {
        chain_type == ChainType::Inbound && protocol == Protocol::Tcp && !tcp_is_initial_syn
    }

    /// Common ACL processing logic
    pub fn process_packet_with_acl(
        &self,
        packet: &ZCPacket,
        is_in: bool,
        my_ipv4: Option<Ipv4Addr>,
        is_local_ipv6: impl Fn(Ipv6Addr) -> bool,
        route: &(dyn super::route_trait::Route + Send + Sync + 'static),
    ) -> bool {
        if !self.acl_enabled.load(Ordering::Relaxed) {
            return true;
        }

        let Some(payload) = packet_ip_payload(packet) else {
            return true;
        };

        let processor = self.acl_processor.load();
        self.process_packet_with_processor(
            packet,
            payload,
            is_in,
            my_ipv4,
            is_local_ipv6,
            route,
            &processor,
        )
    }

    pub fn process_packet_batch_with_acl(
        &self,
        mut batch: PacketBatch,
        is_in: bool,
        my_ipv4: Option<Ipv4Addr>,
        is_local_ipv6: impl Fn(Ipv6Addr) -> bool + Copy,
        route: &(dyn super::route_trait::Route + Send + Sync + 'static),
    ) -> PacketBatch {
        if batch.is_empty() || !self.acl_enabled.load(Ordering::Relaxed) {
            return batch;
        }

        let mut processor = None;
        batch.retain_mut(|packet| {
            let Some(payload) = packet_ip_payload(packet) else {
                return true;
            };
            let processor = processor.get_or_insert_with(|| self.acl_processor.load());
            self.process_packet_with_processor(
                packet,
                payload,
                is_in,
                my_ipv4,
                is_local_ipv6,
                route,
                processor,
            )
        });
        batch
    }

    #[allow(clippy::too_many_arguments)]
    fn process_packet_with_processor(
        &self,
        packet: &ZCPacket,
        payload: &[u8],
        is_in: bool,
        my_ipv4: Option<Ipv4Addr>,
        is_local_ipv6: impl Fn(Ipv6Addr) -> bool,
        route: &(dyn super::route_trait::Route + Send + Sync + 'static),
        processor: &AclProcessor,
    ) -> bool {
        let (packet_info, tcp_is_initial_syn) = match self.extract_packet_info(
            packet,
            payload,
            route,
            processor.needs_src_groups(),
            processor.needs_dst_groups(),
        ) {
            Some(info) => info,
            None => {
                tracing::warn!(
                    "Failed to extract packet info from {:?} packet, header: {:?}",
                    if is_in { "inbound" } else { "outbound" },
                    packet.peer_manager_header()
                );
                // allow all unknown packets
                return true;
            }
        };

        let chain_type = Self::classify_chain_type(is_in, &packet_info, my_ipv4, is_local_ipv6);

        let acl_result = processor.process_packet(&packet_info, chain_type);

        self.handle_acl_result(&acl_result, &packet_info, chain_type, processor);

        // Check if packet should be allowed
        match acl_result.action {
            Action::Allow | Action::Noop => {
                if matches!(chain_type, ChainType::Outbound)
                    && Self::needs_response_record(packet_info.protocol)
                {
                    self.outbound_allow_records.insert(
                        OutboundAllowRecord::new_from_outbound_packet(&packet_info),
                        Instant::now(),
                    );
                }
                true
            }
            Action::Drop => {
                if Self::allow_untracked_tcp_reply(
                    chain_type,
                    packet_info.protocol,
                    tcp_is_initial_syn,
                ) {
                    return true;
                }

                if is_in {
                    let record = OutboundAllowRecord::new_from_inbound_packet(&packet_info);
                    let entry = self.outbound_allow_records.entry(record);
                    if let dashmap::Entry::Occupied(mut entry) = entry {
                        entry.insert(Instant::now());
                        tracing::trace!(
                            "ACL: Allowing {:?} packet from {} to {} because of existing allow record, chain_type: {:?}",
                            packet_info.protocol,
                            packet_info.src_ip,
                            packet_info.dst_ip,
                            chain_type,
                        );
                        return true;
                    }
                }

                tracing::trace!(
                    "ACL: Dropping {:?} packet from {} to {}, chain_type: {:?}",
                    packet_info.protocol,
                    packet_info.src_ip,
                    packet_info.dst_ip,
                    chain_type,
                );

                false
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        peers::route_trait::MockRoute,
        proto::acl::{AclV1, Chain},
    };

    #[tokio::test]
    async fn batch_keeps_control_and_permitted_packets_in_order() {
        let filter = AclFilter::new();
        filter.reload_rules(Some(&Acl {
            acl_v1: Some(AclV1 {
                chains: [
                    (ChainType::Inbound, Action::Drop),
                    (ChainType::Forward, Action::Allow),
                ]
                .map(|(chain, action)| Chain {
                    enabled: true,
                    chain_type: chain as i32,
                    default_action: action as i32,
                    ..Default::default()
                })
                .into(),
                ..Default::default()
            }),
        }));
        let mut batch = PacketBatch::new();
        for (index, (kind, destination)) in [
            (PacketType::Data, 1),
            (PacketType::Ping, 1),
            (PacketType::Data, 2),
            (PacketType::Data, 1),
            (PacketType::Data, 2),
        ]
        .into_iter()
        .enumerate()
        {
            let mut payload = [0_u8; 24];
            payload[0] = 0x45;
            payload[2..4].copy_from_slice(&24_u16.to_be_bytes());
            payload[8] = 64;
            payload[9] = 1;
            payload[16..20].copy_from_slice(&[10, 0, 0, destination]);
            payload[20] = index as u8;
            let mut packet = ZCPacket::new_with_payload(&payload);
            packet.fill_peer_manager_hdr(1, 2, kind as u8);
            batch.try_push(packet).unwrap();
        }
        let kept = filter.process_packet_batch_with_acl(
            batch,
            true,
            Some(Ipv4Addr::new(10, 0, 0, 1)),
            |_| false,
            &MockRoute {},
        );
        assert_eq!(
            kept.iter()
                .map(|packet| packet.payload()[20])
                .collect::<Vec<_>>(),
            [1, 2, 4]
        );
        let stats = filter.get_processor().get_stats();
        assert_eq!(stats["PacketsTotal"], 4);
        assert_eq!(stats["InboundPacketsDropped"], 2);
        assert_eq!(stats["ForwardPacketsAllowed"], 2);

        // IPv6 extension headers (Hop-by-Hop + Destination Options) must not bypass L4 port rules,
        // and non-initial TCP fragments must not bypass inbound Drop via untracked TCP reply logic.
        let ipv6_dst = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 1);
        let ipv6_src = Ipv6Addr::new(0xfd00, 0, 0, 0, 0, 0, 0, 2);
        let port_filter = AclFilter::new();
        port_filter.reload_rules(Some(&Acl {
            acl_v1: Some(AclV1 {
                chains: vec![Chain {
                    enabled: true,
                    chain_type: ChainType::Inbound as i32,
                    default_action: Action::Allow as i32,
                    rules: vec![
                        crate::proto::acl::Rule {
                            name: "drop-tcp-22".to_owned(),
                            enabled: true,
                            protocol: Protocol::Tcp as i32,
                            ports: vec!["22".to_owned()],
                            action: Action::Drop as i32,
                            priority: 10,
                            ..Default::default()
                        },
                        crate::proto::acl::Rule {
                            name: "drop-udp-53".to_owned(),
                            enabled: true,
                            protocol: Protocol::Udp as i32,
                            ports: vec!["53".to_owned()],
                            action: Action::Drop as i32,
                            priority: 11,
                            ..Default::default()
                        },
                    ],
                    ..Default::default()
                }],
                ..Default::default()
            }),
        }));

        let build_ipv6_with_exts = |l4_proto: u8, l4: &[u8]| {
            let mut buf = vec![0_u8; 40 + 8 + 8 + l4.len()];
            buf[0] = 0x60;
            buf[4..6].copy_from_slice(&((16 + l4.len()) as u16).to_be_bytes());
            buf[6] = 0; // Hop-by-Hop
            buf[7] = 64;
            buf[8..24].copy_from_slice(&ipv6_src.octets());
            buf[24..40].copy_from_slice(&ipv6_dst.octets());
            buf[40] = 60; // Destination Options
            buf[41] = 0; // 8 bytes
            buf[48] = l4_proto;
            buf[49] = 0; // 8 bytes
            buf[56..].copy_from_slice(l4);
            let mut pkt = ZCPacket::new_with_payload(&buf);
            pkt.fill_peer_manager_hdr(2, 1, PacketType::Data as u8);
            pkt
        };

        let mut tcp_syn_22 = [0_u8; 20];
        tcp_syn_22[0..2].copy_from_slice(&40_000_u16.to_be_bytes());
        tcp_syn_22[2..4].copy_from_slice(&22_u16.to_be_bytes());
        tcp_syn_22[12] = 0x50;
        tcp_syn_22[13] = TcpFlags::SYN;
        let mut tcp_syn_443 = tcp_syn_22;
        tcp_syn_443[2..4].copy_from_slice(&443_u16.to_be_bytes());

        let mut udp_53 = [0_u8; 8];
        udp_53[0..2].copy_from_slice(&50_000_u16.to_be_bytes());
        udp_53[2..4].copy_from_slice(&53_u16.to_be_bytes());
        udp_53[4..6].copy_from_slice(&8_u16.to_be_bytes());
        let mut udp_5353 = udp_53;
        udp_5353[2..4].copy_from_slice(&5353_u16.to_be_bytes());

        let mut v6_batch = PacketBatch::new();
        v6_batch
            .try_push(build_ipv6_with_exts(6, &tcp_syn_22))
            .unwrap();
        v6_batch
            .try_push(build_ipv6_with_exts(6, &tcp_syn_443))
            .unwrap();
        v6_batch
            .try_push(build_ipv6_with_exts(17, &udp_53))
            .unwrap();
        v6_batch
            .try_push(build_ipv6_with_exts(17, &udp_5353))
            .unwrap();

        let kept_v6 = port_filter.process_packet_batch_with_acl(
            v6_batch,
            true,
            None,
            |ip| ip == ipv6_dst,
            &MockRoute {},
        );
        assert_eq!(kept_v6.len(), 2);
        assert_eq!(
            u16::from_be_bytes([kept_v6[0].payload()[58], kept_v6[0].payload()[59]]),
            443
        );
        assert_eq!(
            u16::from_be_bytes([kept_v6[1].payload()[58], kept_v6[1].payload()[59]]),
            5353
        );

        // Non-initial IPv6 TCP fragment must be dropped by default-drop inbound chain.
        let mut non_initial_frag = vec![0_u8; 40 + 8 + 20];
        non_initial_frag[0] = 0x60;
        non_initial_frag[4..6].copy_from_slice(&28_u16.to_be_bytes());
        non_initial_frag[6] = 44; // Fragment
        non_initial_frag[7] = 64;
        non_initial_frag[8..24].copy_from_slice(&ipv6_src.octets());
        non_initial_frag[24..40].copy_from_slice(&ipv6_dst.octets());
        non_initial_frag[40] = 6; // TCP
        non_initial_frag[42..44].copy_from_slice(&(8_u16).to_be_bytes()); // offset != 0
        let mut frag_pkt = ZCPacket::new_with_payload(&non_initial_frag);
        frag_pkt.fill_peer_manager_hdr(2, 1, PacketType::Data as u8);
        assert!(!filter.process_packet_with_acl(
            &frag_pkt,
            true,
            None,
            |ip| ip == ipv6_dst,
            &MockRoute {},
        ));
    }
}
