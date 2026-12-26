// single-instance server in one machine, every lowertier instance that has ip address and tun device will try to create a server instance.

// magic dns client will connect to this server to update the dns records.
// magic dns server will add the dns server ip address to the tun device, and forward the dns request to the dns server

// magic dns client will establish a long live tcp connection to the magic dns server, and when the server stops or crashes,
// all the clients will exit and let the lowertier instance to launch a new server instance.

use super::{
    MAGIC_DNS_INSTANCE_ADDR,
    config::{GeneralConfigBuilder, RunConfigBuilder},
    server::Server,
    system_config::{OSConfig, SystemConfig},
};
use crate::{
    common::{
        PeerId,
        ifcfg::{IfConfiger, IfConfiguerTrait},
    },
    instance::dns_server::{
        config::{Record, RecordBuilder, RecordType},
        server::build_authority,
    },
    peers::{NicPacketFilter, peer_manager::PeerManager},
    proto::{
        api::instance::Route,
        common::{TunnelInfo, Void},
        magic_dns::{
            DnsRecord, DnsRecordA, DnsRecordList, GetDnsRecordResponse, HandshakeRequest,
            HandshakeResponse, MagicDnsServerRpc, MagicDnsServerRpcServer, UpdateDnsRecordRequest,
            dns_record::{self},
        },
        rpc_impl::standalone::{RpcServerHook, StandAloneServer},
        rpc_types::controller::{BaseController, Controller},
    },
    tunnel::{packet_def::ZCPacket, tcp::TcpTunnelListener},
};
use anyhow::Context;
use cidr::Ipv4Inet;
use dashmap::DashMap;
use hickory_proto::rr::LowerName;
use hickory_proto::serialize::binary::{BinDecodable, BinEncoder};
use hickory_server::authority::{MessageRequest, MessageResponse};
use hickory_server::server::{Request, RequestHandler, ResponseHandler, ResponseInfo};
use multimap::MultiMap;
use pnet::packet::icmp::{IcmpTypes, MutableIcmpPacket};
use pnet::packet::ipv4::Ipv4Packet;
use pnet::packet::udp::UdpPacket;
use pnet::packet::{
    MutablePacket, Packet, icmp,
    ip::IpNextHeaderProtocols,
    ipv4::{self, MutableIpv4Packet},
    udp::{self, MutableUdpPacket},
};
use std::net::{SocketAddr, SocketAddrV4};
use std::sync::Mutex;
use std::{collections::BTreeMap, io, net::Ipv4Addr, str::FromStr, sync::Arc, time::Duration};

static NIC_PIPELINE_NAME: &str = "magic_dns_server";
const MAGIC_DNS_RECORD_TTL_SECS: u64 = 5;
const MAGIC_DNS_RECORD_TTL: Duration = Duration::from_secs(MAGIC_DNS_RECORD_TTL_SECS);

type ZoneRecordFingerprint = Vec<(RecordType, String, String)>;

pub(super) struct MagicDnsServerInstanceData {
    dns_server: Server,
    tun_dev: Option<String>,
    fake_ip: Ipv4Addr,
    my_peer_id: PeerId,

    // zone -> (tunnel remote addr -> route)
    route_infos: DashMap<String, MultiMap<url::Url, Route>>,
    last_zone_records: DashMap<String, ZoneRecordFingerprint>,
    zone_update_lock: tokio::sync::Mutex<()>,
    #[cfg(test)]
    zone_rebuild_counts: DashMap<String, usize>,

    system_config: Option<Box<dyn SystemConfig>>,
}

impl MagicDnsServerInstanceData {
    async fn update_dns_records_locked<'a, T: Iterator<Item = &'a Route>>(
        &self,
        routes: T,
        zone: &str,
    ) -> Result<(), anyhow::Error> {
        let mut fingerprint: ZoneRecordFingerprint = Vec::new();
        for route in routes {
            if route.hostname.is_empty() {
                continue;
            }
            let fqdn = format!("{}.{}", route.hostname, zone);
            if hickory_proto::rr::Name::from_str(&fqdn).is_err() {
                continue;
            }

            if let Some(ipv4_addr) = route.ipv4_addr.unwrap_or_default().address {
                fingerprint.push((RecordType::A, fqdn.clone(), ipv4_addr.to_string()));
            }

            if let Some(ipv6_addr) = route.ipv6_addr.unwrap_or_default().address {
                let addr: std::net::Ipv6Addr = ipv6_addr.into();
                fingerprint.push((RecordType::AAAA, fqdn.clone(), addr.to_string()));
            }

            for lease in &route.delegated_leases {
                if let Ok(cidr) = lease.cidr.parse::<cidr::IpCidr>() {
                    let (rr_type, value) = match cidr {
                        cidr::IpCidr::V4(v4) if v4.network_length() == 32 => {
                            (RecordType::A, v4.first_address().to_string())
                        }
                        cidr::IpCidr::V6(v6) if v6.network_length() == 128 => {
                            (RecordType::AAAA, v6.first_address().to_string())
                        }
                        _ => continue,
                    };
                    fingerprint.push((rr_type, fqdn.clone(), value));
                }
            }
        }

        fingerprint.push((
            RecordType::SOA,
            zone.to_string(),
            format!(
                "ns.{} hostmaster.{} 2023101001 7200 3600 1209600 86400",
                zone, zone
            ),
        ));
        fingerprint.sort();
        fingerprint.dedup();

        if let Some(prev) = self.last_zone_records.get(zone)
            && *prev == fingerprint
        {
            tracing::trace!("Skipping unchanged DNS authority rebuild for zone {}", zone);
            return Ok(());
        }

        let mut records: Vec<Record> = Vec::with_capacity(fingerprint.len());
        for (rr_type, name, value) in &fingerprint {
            let ttl = if *rr_type == RecordType::SOA {
                Duration::from_secs(60)
            } else {
                MAGIC_DNS_RECORD_TTL
            };
            let record = RecordBuilder::default()
                .rr_type(*rr_type)
                .name(name.clone())
                .value(value.clone())
                .ttl(ttl)
                .build()?;
            records.push(record);
        }

        let authority = build_authority(zone, &records)?;
        let zone_name = LowerName::from_str(zone)
            .with_context(|| "Invalid zone name, expect format like \"lt.net.\"")?;

        self.dns_server.upsert(zone_name, Arc::new(authority)).await;
        self.last_zone_records.insert(zone.to_string(), fingerprint);
        #[cfg(test)]
        {
            self.zone_rebuild_counts
                .entry(zone.to_string())
                .and_modify(|count| *count += 1)
                .or_insert(1);
        }

        tracing::debug!("Updated DNS records for zone {}: {:?}", zone, records);

        Ok(())
    }

    pub async fn update_dns_records<'a, T: Iterator<Item = &'a Route>>(
        &self,
        routes: T,
        zone: &str,
    ) -> Result<(), anyhow::Error> {
        let _guard = self.zone_update_lock.lock().await;
        self.update_dns_records_locked(routes, zone).await
    }

    async fn update_zone(&self, zone: &str) {
        let _guard = self.zone_update_lock.lock().await;
        let routes: Vec<Route> = self
            .route_infos
            .get(zone)
            .map(|entry| entry.value().flat_iter().map(|(_, r)| r.clone()).collect())
            .unwrap_or_default();
        if let Err(e) = self.update_dns_records_locked(routes.iter(), zone).await {
            tracing::error!("Failed to update DNS records for zone {}: {:?}", zone, e);
        }
    }

    async fn keep_zone_authoritative(&self, zone: &str) {
        if let Err(e) = self
            .update_dns_records(std::iter::empty::<&Route>(), zone)
            .await
        {
            tracing::error!(
                "Failed to keep DNS zone {} authoritative after route prune: {:?}",
                zone,
                e
            );
        }
    }

    fn do_system_config(&self, zone: &str) -> Result<(), anyhow::Error> {
        if let Some(c) = &self.system_config {
            c.set_dns(&OSConfig {
                nameservers: vec![self.fake_ip.to_string()],
                search_domains: vec![zone.to_string()],
                match_domains: vec![zone.to_string()],
            })?;
        }
        Ok(())
    }
}

#[async_trait::async_trait]
impl MagicDnsServerRpc for MagicDnsServerInstanceData {
    type Controller = BaseController;
    async fn handshake(
        &self,
        _ctrl: Self::Controller,
        _input: HandshakeRequest,
    ) -> crate::proto::rpc_types::error::Result<HandshakeResponse> {
        Ok(Default::default())
    }

    async fn heartbeat(
        &self,
        _ctrl: Self::Controller,
        _input: Void,
    ) -> crate::proto::rpc_types::error::Result<Void> {
        Ok(Default::default())
    }

    async fn update_dns_record(
        &self,
        ctrl: Self::Controller,
        input: UpdateDnsRecordRequest,
    ) -> crate::proto::rpc_types::error::Result<Void> {
        let Some(tunnel_info) = ctrl.get_tunnel_info() else {
            return Err(anyhow::anyhow!("No tunnel info").into());
        };
        let Some(remote_addr) = &tunnel_info.remote_addr else {
            return Err(anyhow::anyhow!("No remote addr").into());
        };
        let zone = input.zone.clone();
        let remote_addr: url::Url = remote_addr.clone().into();
        let mut zone_removed = false;

        if let Some(mut routes_by_addr) = self.route_infos.get_mut(&zone) {
            routes_by_addr.remove(&remote_addr);
            if !input.routes.is_empty() {
                routes_by_addr.insert_many(remote_addr, input.routes);
            }
            zone_removed = routes_by_addr.is_empty();
        } else if !input.routes.is_empty() {
            let mut routes_by_addr = MultiMap::new();
            routes_by_addr.insert_many(remote_addr, input.routes);
            self.route_infos.insert(zone.clone(), routes_by_addr);
        }

        if zone_removed {
            if self
                .route_infos
                .remove_if(&zone, |_, routes| routes.is_empty())
                .is_some()
            {
                self.keep_zone_authoritative(&zone).await;
            } else {
                self.update_zone(&zone).await;
            }
        } else if self.route_infos.contains_key(&zone) {
            self.update_zone(&zone).await;
        }
        Ok(Default::default())
    }

    async fn get_dns_record(
        &self,
        _ctrl: Self::Controller,
        _input: Void,
    ) -> crate::proto::rpc_types::error::Result<GetDnsRecordResponse> {
        let mut ret = BTreeMap::new();
        for item in self.route_infos.iter() {
            let zone = item.key();
            let routes = item.value();
            let mut dns_records = DnsRecordList::default();
            for route in routes.iter().map(|x| x.1) {
                dns_records.records.push(DnsRecord {
                    record: Some(dns_record::Record::A(DnsRecordA {
                        name: format!("{}.{}", route.hostname, zone),
                        value: route.ipv4_addr.unwrap_or_default().address,
                        ttl: MAGIC_DNS_RECORD_TTL_SECS as i32,
                    })),
                });
            }
            ret.insert(zone.clone(), dns_records);
        }
        Ok(GetDnsRecordResponse { records: ret })
    }
}

// This should only be used for UDP response.
// For other protocols, the variable `max_size` in `send_response` should be u16::MAX.
#[derive(Clone)]
struct ResponseWrapper {
    response: Arc<Mutex<Vec<u8>>>,
}

trait RecordIter<'a>: Iterator<Item = &'a hickory_proto::rr::Record> + Send + 'a {}
impl<'a, T> RecordIter<'a> for T where T: Iterator<Item = &'a hickory_proto::rr::Record> + Send + 'a {}

#[async_trait::async_trait]
impl ResponseHandler for ResponseWrapper {
    async fn send_response<'a>(
        &mut self,
        response: MessageResponse<
            '_,
            'a,
            impl RecordIter<'a>,
            impl RecordIter<'a>,
            impl RecordIter<'a>,
            impl RecordIter<'a>,
        >,
    ) -> io::Result<ResponseInfo> {
        let mut buffer = self
            .response
            .lock()
            .map_err(|_| io::Error::other("lock poisoned"))?;

        let mut encoder = BinEncoder::new(&mut buffer);

        // `max_size` should be u16::MAX for protocol other than UDP.
        let max_size = if let Some(edns) = response.get_edns() {
            edns.max_payload()
        } else {
            hickory_proto::udp::MAX_RECEIVE_BUFFER_SIZE as u16
        };

        encoder.set_max_size(max_size);
        response
            .destructive_emit(&mut encoder)
            .map_err(io::Error::other)
    }
}

impl MagicDnsServerInstanceData {
    /// Replace content of incoming UDP DNS request and ICMP echo request packet with reply data,
    /// and swap source and destination IP addresses to send it back.
    async fn handle_ip_packet(&self, zc_packet: &mut ZCPacket) -> Option<()> {
        let (ip_header_length, ip_protocol, src_ip, dst_ip) = {
            let ip_packet = Ipv4Packet::new(zc_packet.payload())?;

            if ip_packet.get_version() != 4 {
                return None;
            }

            (
                ip_packet.get_header_length() as usize * 4,
                ip_packet.get_next_level_protocol(),
                ip_packet.get_source(),
                ip_packet.get_destination(),
            )
        };

        if dst_ip != self.fake_ip {
            return None;
        }

        match ip_protocol {
            IpNextHeaderProtocols::Udp => {
                self.handle_udp_packet(zc_packet, ip_header_length, src_ip, dst_ip)
                    .await?;
            }
            IpNextHeaderProtocols::Icmp => {
                self.handle_icmp_packet(zc_packet, ip_header_length)?;
            }
            _ => {
                return None;
            }
        }

        let mut ip_packet = MutableIpv4Packet::new(zc_packet.mut_payload())?;
        ip_packet.set_source(dst_ip);
        ip_packet.set_destination(src_ip);

        ip_packet.set_checksum(ipv4::checksum(&ip_packet.to_immutable()));

        zc_packet.mut_peer_manager_header().unwrap().to_peer_id = self.my_peer_id.into();

        Some(())
    }

    /// Extract the DNS request message and send it to the hickory-dns server instance.
    /// Replace the content of the UDP packet with the response message.
    async fn handle_udp_packet(
        &self,
        zc_packet: &mut ZCPacket,
        ip_header_length: usize,
        src_ip: Ipv4Addr,
        dst_ip: Ipv4Addr,
    ) -> Option<()> {
        let (src_port, dst_port, request, request_length) = {
            let udp_packet = UdpPacket::new(&zc_packet.payload()[ip_header_length..])?;

            let src_port = udp_packet.get_source();
            let dst_port = udp_packet.get_destination();

            // Remove this to support any UDP port
            if dst_port != 53 {
                return None;
            }

            let request_payload = udp_packet.payload();

            (
                src_port,
                dst_port,
                Request::new(
                    MessageRequest::from_bytes(request_payload).ok()?,
                    SocketAddr::from(SocketAddrV4::new(src_ip, src_port)),
                    hickory_proto::xfer::Protocol::Udp,
                ),
                request_payload.len(),
            )
        };

        let response_payload = {
            let response_payload_arc = Arc::new(Mutex::new(Vec::with_capacity(512)));

            self.dns_server
                .read_catalog()
                .await
                .handle_request(
                    &request,
                    ResponseWrapper {
                        response: response_payload_arc.clone(),
                    },
                )
                .await;

            Arc::into_inner(response_payload_arc)?.into_inner().ok()?
        };

        let response_length = response_payload.len();
        let delta_length = response_length as isize - request_length as isize;

        let inner_length = (zc_packet.buf_len() as isize + delta_length) as usize;
        if zc_packet.mut_inner().capacity() < inner_length {
            let header_length = inner_length - response_length;
            zc_packet.mut_inner().truncate(header_length);
        }
        zc_packet.mut_inner().resize(inner_length, 0);

        let mut ip_packet = MutableIpv4Packet::new(zc_packet.mut_payload())?;

        let ip_length = (ip_packet.get_total_length() as isize + delta_length) as u16;
        ip_packet.set_total_length(ip_length);

        let mut udp_packet = MutableUdpPacket::new(ip_packet.payload_mut())?;

        let udp_length = (udp_packet.get_length() as isize + delta_length) as u16;
        udp_packet.set_length(udp_length);

        udp_packet.set_source(dst_port);
        udp_packet.set_destination(src_port);

        udp_packet.payload_mut().copy_from_slice(&response_payload);

        udp_packet.set_checksum(udp::ipv4_checksum(
            &udp_packet.to_immutable(),
            &dst_ip,
            &src_ip,
        ));

        Some(())
    }

    fn handle_icmp_packet(&self, zc_packet: &mut ZCPacket, ip_header_length: usize) -> Option<()> {
        let mut icmp_packet =
            MutableIcmpPacket::new(&mut zc_packet.mut_payload()[ip_header_length..])?;

        if icmp_packet.get_icmp_type() != IcmpTypes::EchoRequest {
            return None;
        }

        icmp_packet.set_icmp_type(IcmpTypes::EchoReply);
        icmp_packet.set_checksum(icmp::checksum(&icmp_packet.to_immutable()));

        Some(())
    }
}

#[async_trait::async_trait]
impl NicPacketFilter for MagicDnsServerInstanceData {
    async fn try_process_packet_from_nic(&self, zc_packet: &mut ZCPacket) -> bool {
        self.handle_ip_packet(zc_packet).await.is_some()
    }

    fn id(&self) -> String {
        NIC_PIPELINE_NAME.to_string()
    }
}

#[async_trait::async_trait]
impl RpcServerHook for MagicDnsServerInstanceData {
    async fn on_new_client(
        &self,
        tunnel_info: Option<TunnelInfo>,
    ) -> Result<Option<TunnelInfo>, anyhow::Error> {
        tracing::info!(?tunnel_info, "New client connected");
        Ok(tunnel_info)
    }

    async fn on_client_disconnected(&self, tunnel_info: Option<TunnelInfo>) {
        tracing::info!(?tunnel_info, "Client disconnected");
        let Some(tunnel_info) = tunnel_info else {
            return;
        };
        let Some(remote_addr) = tunnel_info.remote_addr else {
            return;
        };
        let remote_addr: url::Url = remote_addr.into();
        let mut removed_zones = vec![];
        let mut modified_zones = vec![];
        for mut item in self.route_infos.iter_mut() {
            if item.value_mut().remove(&remote_addr).is_some() {
                if item.value().is_empty() {
                    removed_zones.push(item.key().clone());
                } else {
                    modified_zones.push(item.key().clone());
                }
            }
        }
        for zone in removed_zones {
            if self
                .route_infos
                .remove_if(&zone, |_, routes| routes.is_empty())
                .is_some()
            {
                self.keep_zone_authoritative(&zone).await;
            } else {
                modified_zones.push(zone);
            }
        }
        for zone in modified_zones {
            self.update_zone(&zone).await;
        }
    }
}

pub struct MagicDnsServerInstance {
    _rpc_server: StandAloneServer<TcpTunnelListener>,
    pub(super) data: Arc<MagicDnsServerInstanceData>,
    peer_mgr: Arc<PeerManager>,
    tun_inet: Ipv4Inet,
}

fn get_system_config(
    _tun_name: Option<&str>,
) -> Result<Option<Box<dyn SystemConfig>>, anyhow::Error> {
    #[cfg(target_os = "windows")]
    {
        use super::system_config::windows::WindowsDNSManager;
        let tun_name = _tun_name.ok_or_else(|| anyhow::anyhow!("No tun name"))?;
        return Ok(Some(Box::new(WindowsDNSManager::new(tun_name)?)));
    }

    #[cfg(all(target_os = "macos", not(feature = "macos-ne")))]
    {
        use super::system_config::darwin::DarwinConfigurator;
        return Ok(Some(Box::new(DarwinConfigurator::new())));
    }

    #[allow(unreachable_code)]
    Ok(None)
}

impl MagicDnsServerInstance {
    pub async fn new(
        peer_mgr: Arc<PeerManager>,
        tun_dev: Option<String>,
        tun_inet: Ipv4Inet,
        fake_ip: Ipv4Addr,
    ) -> Result<Self, anyhow::Error> {
        let tcp_listener = TcpTunnelListener::new_local_service(MAGIC_DNS_INSTANCE_ADDR.parse()?)?;
        let mut rpc_server = StandAloneServer::new(tcp_listener);
        rpc_server.serve().await?;

        let dns_config = RunConfigBuilder::default()
            .general(GeneralConfigBuilder::default().build()?)
            .excluded_forward_nameservers(vec![fake_ip.into()])
            .build()?;
        let mut dns_server = Server::new(dns_config);
        dns_server.run().await?;

        if !tun_inet.contains(&fake_ip)
            && let Some(tun_dev_name) = &tun_dev
        {
            let cost = if cfg!(target_os = "windows") {
                Some(4)
            } else {
                None
            };
            let ifcfg = IfConfiger {};
            ifcfg
                .add_ipv4_route(tun_dev_name, fake_ip, 32, cost)
                .await?;
        }

        let data = Arc::new(MagicDnsServerInstanceData {
            dns_server,
            tun_dev: tun_dev.clone(),
            fake_ip,
            my_peer_id: peer_mgr.my_peer_id(),
            route_infos: DashMap::new(),
            last_zone_records: DashMap::new(),
            zone_update_lock: tokio::sync::Mutex::new(()),
            #[cfg(test)]
            zone_rebuild_counts: DashMap::new(),
            system_config: get_system_config(tun_dev.as_deref())?,
        });

        rpc_server
            .registry()
            .register(MagicDnsServerRpcServer::new_arc(data.clone()), "");
        rpc_server.set_hook(data.clone());

        peer_mgr
            .add_nic_packet_process_pipeline(Box::new(data.clone()))
            .await;
        // Use configured tld_dns_zone or fall back to DEFAULT_DNS_ZONE if empty
        let flags = peer_mgr.get_global_ctx().config.get_flags();
        let tld_dns_zone_clone = flags.tld_dns_zone.clone();

        data.update_dns_records(std::iter::empty(), &tld_dns_zone_clone)
            .await
            .context("Failed to initialize DNS zone")?;

        let data_clone = data.clone();
        tokio::task::spawn_blocking(move || data_clone.do_system_config(&tld_dns_zone_clone))
            .await
            .context("Failed to configure system")??;

        Ok(Self {
            _rpc_server: rpc_server,
            data,
            peer_mgr,
            tun_inet,
        })
    }

    pub async fn clean_env(&self) {
        if self.data.system_config.is_some() {
            let data_clone = self.data.clone();
            let close_ret = tokio::task::spawn_blocking(move || {
                data_clone
                    .system_config
                    .as_ref()
                    .map(|configer| configer.close())
            })
            .await;
            match close_ret {
                Ok(Some(Err(e))) => tracing::error!("Failed to close system config: {:?}", e),
                Err(e) => tracing::error!("Failed to join system config close task: {:?}", e),
                _ => {}
            }
            if !self.tun_inet.contains(&self.data.fake_ip)
                && let Some(tun_dev_name) = &self.data.tun_dev
            {
                let ifcfg = IfConfiger {};
                let _ = ifcfg
                    .remove_ipv4_route(tun_dev_name, self.data.fake_ip, 32)
                    .await;
            }
        }

        let _ = self
            .peer_mgr
            .remove_nic_packet_process_pipeline(NIC_PIPELINE_NAME.to_string())
            .await;
    }
}

impl Drop for MagicDnsServerInstance {
    fn drop(&mut self) {
        println!("MagicDnsServerInstance dropped");
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_proto::op::{Message, Query};
    use hickory_proto::rr::{Name, RData};

    fn new_test_server_data() -> MagicDnsServerInstanceData {
        let fake_ip = Ipv4Addr::new(100, 100, 100, 101);
        let dns_config = RunConfigBuilder::default()
            .general(GeneralConfigBuilder::default().build().unwrap())
            .excluded_forward_nameservers(vec![fake_ip.into()])
            .build()
            .unwrap();
        let dns_server = Server::new(dns_config);
        MagicDnsServerInstanceData {
            dns_server,
            tun_dev: None,
            fake_ip,
            my_peer_id: 1,
            route_infos: DashMap::new(),
            last_zone_records: DashMap::new(),
            zone_update_lock: tokio::sync::Mutex::new(()),
            zone_rebuild_counts: DashMap::new(),
            system_config: None,
        }
    }

    fn client_controller(remote: &str) -> BaseController {
        let mut ctrl = BaseController::default();
        let url: url::Url = remote.parse().unwrap();
        ctrl.set_tunnel_info(Some(TunnelInfo {
            remote_addr: Some(url.into()),
            ..Default::default()
        }));
        ctrl
    }

    fn make_route(hostname: &str, ipv4: &str) -> Route {
        Route {
            hostname: hostname.to_string(),
            ipv4_addr: Some(ipv4.parse::<Ipv4Inet>().unwrap().into()),
            ..Default::default()
        }
    }

    fn rebuild_count(data: &MagicDnsServerInstanceData, zone: &str) -> usize {
        data.zone_rebuild_counts
            .get(zone)
            .map(|c| *c.value())
            .unwrap_or(0)
    }

    async fn query_a_records(
        data: &MagicDnsServerInstanceData,
        fqdn: &str,
    ) -> Vec<(Ipv4Addr, u32)> {
        let mut query_msg = Message::new();
        query_msg.set_id(1);
        query_msg.add_query(Query::query(Name::from_str(fqdn).unwrap(), RecordType::A));
        let query_bytes = query_msg.to_vec().unwrap();

        let request = Request::new(
            MessageRequest::from_bytes(&query_bytes).unwrap(),
            SocketAddr::from(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 53000)),
            hickory_proto::xfer::Protocol::Udp,
        );
        let response_payload = Arc::new(Mutex::new(Vec::with_capacity(512)));
        data.dns_server
            .read_catalog()
            .await
            .handle_request(
                &request,
                ResponseWrapper {
                    response: response_payload.clone(),
                },
            )
            .await;

        let raw = Arc::into_inner(response_payload)
            .unwrap()
            .into_inner()
            .unwrap();
        let response = Message::from_bytes(&raw).unwrap();
        response
            .answers()
            .iter()
            .filter_map(|rr| match rr.data() {
                RData::A(a) => Some((a.0, rr.ttl())),
                _ => None,
            })
            .collect()
    }

    #[tokio::test]
    async fn unchanged_zone_skips_authority_rebuild_and_uses_5s_ttl() {
        let data = new_test_server_data();
        let client = client_controller("tcp://127.0.0.1:40001");
        let route_a = make_route("alpha", "10.10.0.1/24");
        let route_b = make_route("beta", "10.10.0.2/24");

        data.update_dns_record(
            client.clone(),
            UpdateDnsRecordRequest {
                zone: "lt.net.".into(),
                routes: vec![route_a.clone(), route_b.clone()],
            },
        )
        .await
        .unwrap();
        assert_eq!(rebuild_count(&data, "lt.net."), 1);

        // Identical update (even with routes in reversed order) skips rebuild completely.
        data.update_dns_record(
            client.clone(),
            UpdateDnsRecordRequest {
                zone: "lt.net.".into(),
                routes: vec![route_b.clone(), route_a.clone()],
            },
        )
        .await
        .unwrap();
        assert_eq!(rebuild_count(&data, "lt.net."), 1);

        let answers = query_a_records(&data, "alpha.lt.net.").await;
        assert_eq!(answers, vec![(Ipv4Addr::new(10, 10, 0, 1), 5)]);

        // Actual IP change triggers a rebuild and updates the catalog.
        let route_a_v2 = make_route("alpha", "10.10.0.11/24");
        data.update_dns_record(
            client,
            UpdateDnsRecordRequest {
                zone: "lt.net.".into(),
                routes: vec![route_a_v2, route_b],
            },
        )
        .await
        .unwrap();
        assert_eq!(rebuild_count(&data, "lt.net."), 2);
        let answers = query_a_records(&data, "alpha.lt.net.").await;
        assert_eq!(answers, vec![(Ipv4Addr::new(10, 10, 0, 11), 5)]);
    }

    #[tokio::test]
    async fn updating_zone_a_does_not_rebuild_zone_b_and_removal_rebuilds_once() {
        let data = new_test_server_data();
        let client_a = client_controller("tcp://127.0.0.1:41001");
        let client_b = client_controller("tcp://127.0.0.1:41002");

        data.update_dns_record(
            client_a.clone(),
            UpdateDnsRecordRequest {
                zone: "zone-a.test.".into(),
                routes: vec![make_route("node1", "10.1.0.1/24")],
            },
        )
        .await
        .unwrap();
        data.update_dns_record(
            client_b.clone(),
            UpdateDnsRecordRequest {
                zone: "zone-b.test.".into(),
                routes: vec![make_route("node2", "10.2.0.1/24")],
            },
        )
        .await
        .unwrap();
        assert_eq!(rebuild_count(&data, "zone-a.test."), 1);
        assert_eq!(rebuild_count(&data, "zone-b.test."), 1);

        // Updating zone A must not touch zone B.
        data.update_dns_record(
            client_a.clone(),
            UpdateDnsRecordRequest {
                zone: "zone-a.test.".into(),
                routes: vec![make_route("node1", "10.1.0.9/24")],
            },
        )
        .await
        .unwrap();
        assert_eq!(rebuild_count(&data, "zone-a.test."), 2);
        assert_eq!(rebuild_count(&data, "zone-b.test."), 1);

        // Removing the last client's routes in zone A calls keep_zone_authoritative once (not twice)
        // and does not touch zone B.
        data.update_dns_record(
            client_a,
            UpdateDnsRecordRequest {
                zone: "zone-a.test.".into(),
                routes: vec![],
            },
        )
        .await
        .unwrap();
        assert_eq!(rebuild_count(&data, "zone-a.test."), 3);
        assert_eq!(rebuild_count(&data, "zone-b.test."), 1);
        assert!(
            query_a_records(&data, "node1.zone-a.test.")
                .await
                .is_empty()
        );
        assert_eq!(
            query_a_records(&data, "node2.zone-b.test.").await,
            vec![(Ipv4Addr::new(10, 2, 0, 1), 5)]
        );
    }

    #[tokio::test]
    async fn client_disconnect_only_rebuilds_affected_zones() {
        let data = new_test_server_data();
        let client_1 = client_controller("tcp://127.0.0.1:42001");
        let client_2 = client_controller("tcp://127.0.0.1:42002");
        let client_3 = client_controller("tcp://127.0.0.1:42003");

        data.update_dns_record(
            client_1.clone(),
            UpdateDnsRecordRequest {
                zone: "zone-a.test.".into(),
                routes: vec![make_route("c1", "10.10.1.1/24")],
            },
        )
        .await
        .unwrap();
        data.update_dns_record(
            client_2.clone(),
            UpdateDnsRecordRequest {
                zone: "zone-a.test.".into(),
                routes: vec![make_route("c2", "10.10.1.2/24")],
            },
        )
        .await
        .unwrap();
        data.update_dns_record(
            client_2.clone(),
            UpdateDnsRecordRequest {
                zone: "zone-b.test.".into(),
                routes: vec![make_route("b2", "10.10.2.2/24")],
            },
        )
        .await
        .unwrap();
        data.update_dns_record(
            client_3.clone(),
            UpdateDnsRecordRequest {
                zone: "zone-c.test.".into(),
                routes: vec![make_route("c3", "10.10.3.3/24")],
            },
        )
        .await
        .unwrap();

        assert_eq!(rebuild_count(&data, "zone-a.test."), 2);
        assert_eq!(rebuild_count(&data, "zone-b.test."), 1);
        assert_eq!(rebuild_count(&data, "zone-c.test."), 1);

        // Disconnecting client_1 should only rebuild zone-a.test.
        data.on_client_disconnected(client_1.get_tunnel_info().cloned())
            .await;
        assert_eq!(rebuild_count(&data, "zone-a.test."), 3);
        assert_eq!(rebuild_count(&data, "zone-b.test."), 1);
        assert_eq!(rebuild_count(&data, "zone-c.test."), 1);
        assert!(query_a_records(&data, "c1.zone-a.test.").await.is_empty());
        assert_eq!(
            query_a_records(&data, "c2.zone-a.test.").await,
            vec![(Ipv4Addr::new(10, 10, 1, 2), 5)]
        );

        // Disconnecting client_3 empties zone-c.test. and keeps it authoritative without rebuilding A/B.
        data.on_client_disconnected(client_3.get_tunnel_info().cloned())
            .await;
        assert_eq!(rebuild_count(&data, "zone-a.test."), 3);
        assert_eq!(rebuild_count(&data, "zone-b.test."), 1);
        assert_eq!(rebuild_count(&data, "zone-c.test."), 2);
        assert!(query_a_records(&data, "c3.zone-c.test.").await.is_empty());
    }
}
