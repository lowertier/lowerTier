use std::sync::Arc;

use crossbeam::atomic::AtomicCell;
use dashmap::{DashMap, DashSet};
use parking_lot::RwLock;

use tokio::{select, sync::mpsc};

use tracing::Instrument;

use super::{
    PacketRecvChan,
    flow::{FlowPathCache, classify_packet_flow, stamp_critical_l2_control, stamp_packet_flow},
    multipath::{DirectConnCandidate, DirectMultipathScheduler},
    peer_conn::{PeerConn, PeerConnId},
    route_trait::NextHopPolicy,
};
use crate::{common::shrink_dashmap, proto::api::instance::PeerConnInfo};
use crate::{
    common::{
        PeerId,
        error::Error,
        global_ctx::{ArcGlobalCtx, GlobalCtxEvent},
    },
    proto::peer_rpc::{PeerIdentityType, SecureAuthLevel},
    tunnel::{
        batch::PacketBatch,
        packet_def::{PacketType, ZCPacket},
    },
};
use smallvec::SmallVec;
use tokio_util::task::AbortOnDropHandle;

#[cfg(test)]
#[test]
fn rpc_requests_and_replies_select_control_connections() {
    use crate::tunnel::packet_def::PacketType;
    for kind in [PacketType::RpcReq, PacketType::RpcResp] {
        let mut packet = ZCPacket::new_with_payload(&[]);
        packet.fill_peer_manager_hdr(1, 2, kind as u8);
        assert_eq!(
            Peer::packet_connection_policy(&packet),
            NextHopPolicy::ControlHop
        );
    }
}

pub(crate) type ArcPeerConn = Arc<PeerConn>;
type ConnMap = Arc<DashMap<PeerConnId, ArcPeerConn>>;

pub(crate) type OriginAuthUpdate =
    Arc<dyn Fn(PeerId, Option<(PeerIdentityType, Vec<u8>, SecureAuthLevel)>) + Send + Sync>;

pub struct Peer {
    pub peer_node_id: PeerId,
    conns: ConnMap,
    global_ctx: ArcGlobalCtx,

    packet_recv_chan: PacketRecvChan,

    close_event_sender: mpsc::Sender<PeerConnId>,
    _close_event_listener: AbortOnDropHandle<()>,

    shutdown_notifier: Arc<tokio::sync::Notify>,
    conn_change_notifier: Arc<tokio::sync::Notify>,

    default_conn_id: Arc<AtomicCell<PeerConnId>>,
    connection_flow_paths: Arc<FlowPathCache<PeerConnId>>,
    direct_multipath: Arc<DirectMultipathScheduler>,
    peer_identity_type: Arc<AtomicCell<Option<PeerIdentityType>>>,
    peer_public_key: Arc<RwLock<Option<Vec<u8>>>>,
    origin_auth_update: Arc<RwLock<OriginAuthUpdate>>,
    _default_conn_refresh_task: AbortOnDropHandle<()>,
}

impl Peer {
    pub fn new(
        peer_node_id: PeerId,
        packet_recv_chan: PacketRecvChan,
        global_ctx: ArcGlobalCtx,
    ) -> Self {
        Self::new_with_flow_cache(
            peer_node_id,
            packet_recv_chan,
            global_ctx,
            Arc::new(FlowPathCache::new(
                4096,
                std::time::Duration::from_secs(120),
            )),
        )
    }

    pub(crate) fn new_with_flow_cache(
        peer_node_id: PeerId,
        packet_recv_chan: PacketRecvChan,
        global_ctx: ArcGlobalCtx,
        connection_flow_paths: Arc<FlowPathCache<PeerConnId>>,
    ) -> Self {
        let conns: ConnMap = Arc::new(DashMap::with_shard_amount(4));
        let direct_multipath = Arc::new(DirectMultipathScheduler::new());
        let direct_multipath_for_close = direct_multipath.clone();
        let (close_event_sender, mut close_event_receiver) = mpsc::channel(10);
        let shutdown_notifier = Arc::new(tokio::sync::Notify::new());
        let conn_change_notifier = Arc::new(tokio::sync::Notify::new());
        let conn_change_notifier_for_close = conn_change_notifier.clone();
        let peer_identity_type = Arc::new(AtomicCell::new(None));
        let peer_identity_type_copy = peer_identity_type.clone();
        let peer_public_key = Arc::new(RwLock::new(None));
        let peer_public_key_copy = peer_public_key.clone();
        let origin_auth_update = Arc::new(RwLock::new(Arc::new(|_, _| {}) as OriginAuthUpdate));
        let origin_auth_update_copy = origin_auth_update.clone();
        let conns_copy = conns.clone();
        let shutdown_notifier_copy = shutdown_notifier.clone();
        let global_ctx_copy = global_ctx.clone();
        let connection_flow_paths_copy = connection_flow_paths.clone();
        let close_event_listener = AbortOnDropHandle::new(tokio::spawn(
            async move {
                loop {
                    select! {
                        ret = close_event_receiver.recv() => {
                            if ret.is_none() {
                                break;
                            }
                            let ret = ret.unwrap();
                            tracing::warn!(
                                ?peer_node_id,
                                ?ret,
                                "notified that peer conn is closed",
                            );

                            if let Some((_, conn)) = conns_copy.remove(&ret) {
                                connection_flow_paths_copy.invalidate_path(ret);
                                direct_multipath_for_close.remove_conn(&ret);
                                conn_change_notifier_for_close.notify_one();
                                global_ctx_copy.issue_event(GlobalCtxEvent::PeerConnRemoved(
                                    conn.get_conn_info(),
                                ));
                                let evidence = Peer::authenticated_origin_evidence_from_map(&conns_copy);
                                (origin_auth_update_copy.read())(peer_node_id, evidence);
                                shrink_dashmap(&conns_copy, Some(4));
                                if conns_copy.is_empty() {
                                    peer_identity_type_copy.store(None);
                                    *peer_public_key_copy.write() = None;
                                }
                            }
                        }

                        _ = shutdown_notifier_copy.notified() => {
                            close_event_receiver.close();
                            tracing::warn!(?peer_node_id, "peer close event listener notified");
                        }
                    }
                }
                tracing::info!("peer {} close event listener exit", peer_node_id);
            }
            .instrument(tracing::info_span!(
                "peer_close_event_listener",
                ?peer_node_id,
            )),
        ));

        let default_conn_id = Arc::new(AtomicCell::new(PeerConnId::default()));

        let conns_copy = conns.clone();
        let default_conn_id_copy = default_conn_id.clone();
        let selection_ctx = global_ctx.clone();
        let conn_change_notifier_copy = conn_change_notifier.clone();
        let default_conn_refresh_task = AbortOnDropHandle::new(tokio::spawn(async move {
            loop {
                let notified = conn_change_notifier_copy.notified();
                tokio::pin!(notified);
                notified.as_mut().enable();

                if conns_copy.len() <= 1 {
                    notified.await;
                } else {
                    select! {
                        _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
                        _ = notified => {}
                    }
                }

                let default_conn_id = default_conn_id_copy.load();
                let preferred_protocol = selection_ctx.flags_arc();
                let preferred_protocol = preferred_protocol.default_protocol.as_str();
                let current = conns_copy.get(&default_conn_id);
                let current_is_live = current
                    .as_ref()
                    .is_some_and(|entry| !entry.value().is_closed());
                let current_is_preferred = current.as_ref().is_some_and(|entry| {
                    !entry.value().is_closed()
                        && entry.value().tunnel_type() == Some(preferred_protocol)
                });
                drop(current);
                let has_preferred = conns_copy.iter().any(|entry| {
                    !entry.value().is_closed()
                        && entry.value().tunnel_type() == Some(preferred_protocol)
                });
                if !current_is_live || (has_preferred && !current_is_preferred) {
                    default_conn_id_copy.store(PeerConnId::default());
                }
            }
        }));

        Peer {
            peer_node_id,
            conns,
            packet_recv_chan,
            global_ctx,

            close_event_sender,
            _close_event_listener: close_event_listener,

            shutdown_notifier,
            conn_change_notifier,
            default_conn_id,
            connection_flow_paths,
            direct_multipath,
            peer_identity_type,
            peer_public_key,
            origin_auth_update,
            _default_conn_refresh_task: default_conn_refresh_task,
        }
    }

    pub async fn add_peer_conn(&self, mut conn: PeerConn) -> Result<(), Error> {
        let conn_identity_type = conn.get_peer_identity_type();
        let peer_identity_type = self.peer_identity_type.load();
        if let Some(peer_identity_type) = peer_identity_type {
            if peer_identity_type != conn_identity_type {
                return Err(Error::SecretKeyError(format!(
                    "peer identity type mismatch. peer: {:?}, conn: {:?}",
                    peer_identity_type, conn_identity_type
                )));
            }
        } else {
            self.peer_identity_type.store(Some(conn_identity_type));
        }

        let close_notifier = conn.get_close_notifier();
        let conn_info = conn.get_conn_info();
        let conn_pubkey = conn_info.noise_remote_static_pubkey.clone();
        {
            let mut peer_pubkey = self.peer_public_key.write();
            if let Some(existing_pubkey) = peer_pubkey.as_ref() {
                if existing_pubkey != &conn_pubkey {
                    return Err(Error::SecretKeyError(format!(
                        "peer public key mismatch. peer_id: {}, existing_len: {}, new_len: {}",
                        self.peer_node_id,
                        existing_pubkey.len(),
                        conn_pubkey.len()
                    )));
                }
            } else {
                *peer_pubkey = Some(conn_pubkey);
            }
        }

        conn.start_recv_loop(self.packet_recv_chan.clone()).await;
        conn.start_pingpong();
        self.conns.insert(conn.get_conn_id(), Arc::new(conn));
        self.conn_change_notifier.notify_one();

        let close_event_sender = self.close_event_sender.clone();
        tokio::spawn(async move {
            let conn_id = close_notifier.get_conn_id();
            if let Some(mut waiter) = close_notifier.get_waiter().await {
                let _ = waiter.recv().await;
            }
            if let Err(e) = close_event_sender.send(conn_id).await {
                tracing::warn!(?conn_id, "failed to send close event: {}", e);
            }
        });

        self.global_ctx
            .issue_event(GlobalCtxEvent::PeerConnAdded(conn_info));
        Ok(())
    }

    pub(crate) fn set_origin_auth_update(&self, update: OriginAuthUpdate) {
        *self.origin_auth_update.write() = update;
    }

    fn source_rank_for_conn(
        conn: &PeerConn,
        primary_v4: Option<std::net::Ipv4Addr>,
        primary_v6: Option<std::net::Ipv6Addr>,
    ) -> u8 {
        match conn.local_ip() {
            Some(std::net::IpAddr::V4(ip)) if !ip.is_unspecified() => {
                if primary_v4.is_none_or(|primary| primary == ip) {
                    0
                } else {
                    1
                }
            }
            Some(std::net::IpAddr::V6(ip)) if !ip.is_unspecified() => {
                if primary_v6.is_none_or(|primary| primary == ip) {
                    0
                } else {
                    1
                }
            }
            _ => 0,
        }
    }

    fn preferred_rank_for_conn(conn: &PeerConn, preferred_protocol: &str) -> u8 {
        match conn.tunnel_type() {
            Some(proto) if proto == preferred_protocol => 0,
            Some("quic") => 1,
            Some("h2") => 2,
            Some("wss") => 3,
            _ => 4,
        }
    }

    fn best_connection(&self, policy: NextHopPolicy) -> Option<ArcPeerConn> {
        use crate::peers::multipath::{
            DIRECT_DEGRADED_LOSS_PPM, DIRECT_LATENCY_BUCKET_US, DirectPrimaryKey,
            direct_primary_rtt_ceiling_us, now_mono_us, recent_data_rx_rank,
        };
        let now = std::time::Instant::now();
        let now_us = now_mono_us();
        let flags = self.global_ctx.flags_arc();
        let preferred_protocol = flags.default_protocol.as_str();
        let current_conn_id = self.default_conn_id.load();
        let (primary_v4, primary_v6) = self.global_ctx.get_ip_collector().primary_local_ips();
        let use_speed = matches!(policy, NextHopPolicy::MaxGoodput | NextHopPolicy::LeastHop);
        let min_healthy_lat = self
            .conns
            .iter()
            .filter(|entry| {
                !entry.value().is_closed()
                    && entry.value().routing_loss_ppm() < DIRECT_DEGRADED_LOSS_PPM
            })
            .map(|entry| entry.value().effective_latency_us())
            .filter(|&lat| lat > 0)
            .min()
            .unwrap_or(0);
        let rtt_ceiling = direct_primary_rtt_ceiling_us(u64::from(min_healthy_lat));

        self.conns
            .iter()
            .filter(|entry| !entry.value().is_closed())
            .min_by_key(|entry| {
                let conn = entry.value();
                let loss_ppm = conn.routing_loss_ppm();
                let is_degraded = loss_ppm >= DIRECT_DEGRADED_LOSS_PPM;
                let latency_us = conn.effective_latency_us();
                let is_much_slower_rtt = latency_us > 0 && u64::from(latency_us) > rtt_ceiling;
                let source_rank = Self::source_rank_for_conn(conn, primary_v4, primary_v6);
                let preferred_rank = Self::preferred_rank_for_conn(conn, preferred_protocol);
                let recent_rx_rank = recent_data_rx_rank(conn.last_data_rx_us(), now_us);
                let speed = use_speed
                    .then(|| {
                        conn.fresh_speed_sample(now)
                            .filter(|sample| sample.delivery_bps > 0)
                    })
                    .flatten();
                let conn_id = conn.get_conn_id();
                DirectPrimaryKey {
                    is_degraded,
                    is_much_slower_rtt,
                    source_rank,
                    preferred_rank,
                    missing_speed: use_speed && speed.is_none(),
                    reverse_speed_bps: std::cmp::Reverse(
                        speed.map_or(0, |sample| sample.delivery_bps),
                    ),
                    missing_latency: latency_us == 0,
                    loss_bucket: if use_speed { loss_ppm / 50_000 } else { 0 },
                    recent_rx_rank,
                    not_current_primary: conn_id != current_conn_id,
                    is_saturated: false,
                    lat_bucket: latency_us / DIRECT_LATENCY_BUCKET_US,
                    lat_exact: latency_us,
                    conn_id,
                }
            })
            .map(|entry| entry.value().clone())
    }

    pub(crate) fn select_conn_for_flow(
        &self,
        policy: NextHopPolicy,
        flow_hash: u64,
    ) -> Option<ArcPeerConn> {
        if let Some(conn) = self.only_direct_conn() {
            self.default_conn_id.store(conn.get_conn_id());
            return Some(conn);
        }
        let parallel_mode = self.global_ctx.flags_arc().direct_parallel_mode();
        if parallel_mode != crate::common::config::DirectParallelMode::Off
            && matches!(policy, NextHopPolicy::MaxGoodput | NextHopPolicy::LeastHop)
            && self.conns.len() > 1
        {
            let (conns, candidates) = self.collect_live_direct_candidates();
            if conns.len() > 1 {
                let (idx, primary_idx) = self.direct_multipath.assign_flow_with_primary(
                    &candidates,
                    flow_hash,
                    parallel_mode,
                );
                let selected = conns[idx].clone();
                self.default_conn_id.store(conns[primary_idx].get_conn_id());
                return Some(selected);
            }
        }
        self.select_conn_via_flow_paths(policy, flow_hash)
    }

    fn select_conn_via_flow_paths(
        &self,
        policy: NextHopPolicy,
        flow_hash: u64,
    ) -> Option<ArcPeerConn> {
        let policy_flow = match policy {
            NextHopPolicy::ControlHop => flow_hash ^ (1_u64 << 61),
            NextHopPolicy::LeastHop => flow_hash,
            NextHopPolicy::LeastCost => flow_hash ^ (1_u64 << 63),
            NextHopPolicy::MaxGoodput => flow_hash ^ (1_u64 << 62),
        };
        let selected_id = self.connection_flow_paths.select_with_candidate(
            self.peer_node_id,
            policy_flow,
            0,
            None,
            || self.best_connection(policy).map(|conn| conn.get_conn_id()),
            |conn_id| {
                self.conns
                    .get(&conn_id)
                    .is_some_and(|conn| !conn.is_closed())
            },
        )?;
        let selected = self.conns.get(&selected_id)?.clone();
        self.default_conn_id.store(selected.get_conn_id());
        Some(selected)
    }

    pub(crate) fn only_direct_conn(&self) -> Option<ArcPeerConn> {
        if self.conns.len() != 1 {
            return None;
        }
        self.conns
            .iter()
            .find(|entry| !entry.value().is_closed())
            .map(|entry| entry.value().clone())
    }

    fn packet_connection_policy(packet: &ZCPacket) -> NextHopPolicy {
        let Some(header) = packet.peer_manager_header() else {
            return NextHopPolicy::LeastHop;
        };
        if header.is_critical_l2_control() {
            NextHopPolicy::LeastCost
        } else {
            super::peer_manager::PeerManager::get_next_hop_policy(header)
        }
    }

    fn packet_is_direct_multipath_data(&self, packet: &ZCPacket, policy: &NextHopPolicy) -> bool {
        if !matches!(policy, NextHopPolicy::MaxGoodput | NextHopPolicy::LeastHop) {
            return false;
        }
        let Some(header) = packet.peer_manager_header() else {
            return false;
        };
        header.to_peer_id.get() == self.peer_node_id
            && header.from_peer_id.get() != self.peer_node_id
            && header.forward_counter == 1
            && !header.is_encrypted()
            && !header.is_critical_l2_control()
            && (header.packet_type == PacketType::Data as u8
                || header.packet_type == PacketType::Ethernet as u8)
    }

    fn collect_live_direct_candidates(
        &self,
    ) -> (
        SmallVec<[ArcPeerConn; 8]>,
        SmallVec<[DirectConnCandidate; 8]>,
    ) {
        let now = std::time::Instant::now();
        let now_us = super::multipath::now_mono_us();
        let current_conn_id = self.default_conn_id.load();
        let flags = self.global_ctx.flags_arc();
        let preferred_protocol = flags.default_protocol.as_str();
        let (primary_v4, primary_v6) = self.global_ctx.get_ip_collector().primary_local_ips();
        let mut entries = SmallVec::<[(ArcPeerConn, DirectConnCandidate); 8]>::new();
        for entry in self.conns.iter() {
            let conn = entry.value();
            if conn.is_closed() {
                continue;
            }
            let (snap, latency_us) = conn.queue_and_latency_snapshot();
            let speed_bps = conn
                .fresh_speed_sample(now)
                .map_or(0, |sample| sample.delivery_bps);
            let preferred_rank = Self::preferred_rank_for_conn(conn, preferred_protocol);
            let loss_ppm = conn.routing_loss_ppm();
            let source_rank = Self::source_rank_for_conn(conn, primary_v4, primary_v6);
            let conn_id = conn.get_conn_id();
            let recent_rx_rank =
                super::multipath::recent_data_rx_rank(conn.last_data_rx_us(), now_us);
            let candidate = DirectConnCandidate {
                conn_id,
                queued_bytes: snap.queued_bytes,
                drain_rate_bps: snap.drain_rate_bps,
                saturated: snap.saturated,
                latency_us,
                speed_bps,
                preferred_rank,
                loss_ppm,
                source_rank,
                recent_rx_rank,
                is_current_primary: conn_id == current_conn_id,
            };
            entries.push((conn.clone(), candidate));
        }
        // Stable deterministic ordering by conn_id in place (single Arc clone per conn).
        entries.sort_unstable_by_key(|(_, candidate)| candidate.conn_id);
        let mut conns = SmallVec::with_capacity(entries.len());
        let mut candidates = SmallVec::with_capacity(entries.len());
        for (conn, candidate) in entries {
            conns.push(conn);
            candidates.push(candidate);
        }
        (conns, candidates)
    }

    pub async fn send_msg(&self, mut msg: ZCPacket) -> Result<(), Error> {
        stamp_critical_l2_control(&mut msg);
        stamp_packet_flow(&mut msg);
        let policy = Self::packet_connection_policy(&msg);
        let flow_hash = msg
            .flow_hash()
            .unwrap_or_else(|| classify_packet_flow(&msg).hash);
        let parallel_mode = self.global_ctx.flags_arc().direct_parallel_mode();
        if parallel_mode != crate::common::config::DirectParallelMode::Off
            && self.conns.len() > 1
            && self.packet_is_direct_multipath_data(&msg, &policy)
        {
            let (conns, candidates) = self.collect_live_direct_candidates();
            if conns.len() > 1 {
                let (idx, primary_idx) = self.direct_multipath.assign_flow_with_primary(
                    &candidates,
                    flow_hash,
                    parallel_mode,
                );
                self.default_conn_id.store(conns[primary_idx].get_conn_id());
                conns[idx].send_msg(msg).await?;
                return Ok(());
            }
        }
        let Some(conn) = self.select_conn_via_flow_paths(policy, flow_hash) else {
            return Err(Error::PeerNoConnectionError(self.peer_node_id));
        };
        conn.send_msg(msg).await?;

        Ok(())
    }

    pub async fn send_msg_batch(&self, batch: PacketBatch) -> Result<(), Error> {
        let mut batch = match batch.pop_singleton() {
            Ok(packet) => return self.send_msg(packet).await,
            Err(batch) => batch,
        };
        for packet in batch.iter_mut() {
            stamp_critical_l2_control(packet);
            stamp_packet_flow(packet);
        }
        let parallel_mode = self.global_ctx.flags_arc().direct_parallel_mode();
        if parallel_mode != crate::common::config::DirectParallelMode::Off && self.conns.len() > 1 {
            let (conns, candidates) = self.collect_live_direct_candidates();
            if conns.len() > 1 {
                let mut grouped: SmallVec<[(ArcPeerConn, PacketBatch); 4]> = SmallVec::new();
                let mut last_choice: Option<(bool, NextHopPolicy, u64, PeerConnId)> = None;
                let mut multipath_primary: Option<PeerConnId> = None;
                for packet in batch {
                    let policy = Self::packet_connection_policy(&packet);
                    let flow_hash = packet
                        .flow_hash()
                        .unwrap_or_else(|| classify_packet_flow(&packet).hash);
                    let is_multipath = self.packet_is_direct_multipath_data(&packet, &policy);
                    if let Some((prev_mp, ref prev_policy, prev_hash, prev_conn_id)) = last_choice
                        && prev_mp == is_multipath
                        && *prev_policy == policy
                        && prev_hash == flow_hash
                        && let Some((_, target_batch)) = grouped
                            .iter_mut()
                            .find(|(c, _)| c.get_conn_id() == prev_conn_id)
                    {
                        let _ = target_batch.try_push(packet);
                        continue;
                    }
                    let chosen_conn = if is_multipath {
                        let (idx, primary_idx) = self.direct_multipath.assign_flow_with_primary(
                            &candidates,
                            flow_hash,
                            parallel_mode,
                        );
                        multipath_primary = Some(conns[primary_idx].get_conn_id());
                        conns[idx].clone()
                    } else {
                        let Some(conn) =
                            self.select_conn_via_flow_paths(policy.clone(), flow_hash)
                        else {
                            return Err(Error::PeerNoConnectionError(self.peer_node_id));
                        };
                        conn
                    };
                    let conn_id = chosen_conn.get_conn_id();
                    last_choice = Some((is_multipath, policy, flow_hash, conn_id));
                    if let Some((_, target_batch)) =
                        grouped.iter_mut().find(|(c, _)| c.get_conn_id() == conn_id)
                    {
                        let _ = target_batch.try_push(packet);
                    } else {
                        grouped.push((chosen_conn, PacketBatch::singleton(packet)));
                    }
                }
                if let Some(primary_conn_id) = multipath_primary {
                    self.default_conn_id.store(primary_conn_id);
                }
                if grouped.len() == 1 {
                    let (conn, sub_batch) = grouped.pop().unwrap();
                    return self.send_msg_batch_to_conn(conn, sub_batch).await;
                }
                futures::future::try_join_all(
                    grouped
                        .into_iter()
                        .map(|(conn, sub_batch)| self.send_msg_batch_to_conn(conn, sub_batch)),
                )
                .await?;
                return Ok(());
            }
        }
        let first = batch.first().expect("a non-singleton batch is not empty");
        let policy = Self::packet_connection_policy(first);
        let flow_hash = first
            .flow_hash()
            .unwrap_or_else(|| classify_packet_flow(first).hash);
        let Some(conn) = self.select_conn_for_flow(policy, flow_hash) else {
            return Err(Error::PeerNoConnectionError(self.peer_node_id));
        };
        self.send_msg_batch_to_conn(conn, batch).await
    }

    async fn send_msg_batch_to_conn(
        &self,
        conn: ArcPeerConn,
        batch: PacketBatch,
    ) -> Result<(), Error> {
        conn.send_msg_batch(batch).await?;

        Ok(())
    }

    /// Sends a batch whose control and flow metadata was already stamped by
    /// `PeerManager::prepare_packet_batch`.
    pub(crate) async fn send_prepared_msg_batch_on_conn(
        &self,
        conn: &ArcPeerConn,
        batch: PacketBatch,
    ) -> Result<(), Error> {
        debug_assert!(batch.iter().all(|packet| packet.flow_hash().is_some()));
        self.send_msg_batch_to_conn(conn.clone(), batch).await
    }

    pub async fn close_peer_conn(&self, conn_id: &PeerConnId) -> Result<(), Error> {
        let conn = self
            .conns
            .get(conn_id)
            .map(|entry| entry.value().clone())
            .ok_or(Error::NotFound)?;
        conn.close().await;
        self.conn_change_notifier.notify_one();
        self.close_event_sender.send(*conn_id).await.unwrap();
        Ok(())
    }

    pub(crate) async fn close(&self) {
        let conns: Vec<_> = self
            .conns
            .iter()
            .map(|entry| entry.value().clone())
            .collect();
        futures::future::join_all(conns.iter().map(|conn| conn.close())).await;
        self.conn_change_notifier.notify_one();
    }

    pub async fn list_peer_conns(&self) -> Vec<PeerConnInfo> {
        let mut conns = vec![];
        for conn in self.conns.iter() {
            // do not lock here, otherwise it will cause dashmap deadlock
            conns.push(conn.clone());
        }

        let mut ret = Vec::new();
        for conn in conns {
            let info = conn.get_conn_info();
            if !info.is_closed {
                ret.push(info);
            } else {
                let conn_id = info.conn_id.parse().unwrap();
                let _ = self.close_peer_conn(&conn_id).await;
            }
        }
        ret
    }

    pub(crate) fn speed_probe_connections(&self) -> Vec<ArcPeerConn> {
        self.conns
            .iter()
            .filter(|entry| !entry.value().is_closed() && entry.value().supports_speed_routing())
            .map(|entry| entry.value().clone())
            .collect()
    }

    pub(crate) fn live_conn_info(&self) -> Option<PeerConnInfo> {
        let connection = self.get_live_conn(self.get_default_conn_id()).or_else(|| {
            self.conns
                .iter()
                .find(|entry| !entry.value().is_closed())
                .map(|entry| entry.value().clone())
        });
        connection.map(|connection| connection.get_conn_info())
    }

    pub fn has_live_conns(&self) -> bool {
        self.conns.iter().any(|entry| !entry.value().is_closed())
    }

    pub(crate) fn has_live_conn_for_protocol(&self, protocol: &str) -> bool {
        self.conns.iter().any(|entry| {
            !entry.value().is_closed() && entry.value().tunnel_type() == Some(protocol)
        })
    }

    pub(crate) fn has_live_conn_for_protocol_and_family(
        &self,
        protocol: &str,
        is_ipv6: bool,
    ) -> bool {
        self.conns.iter().any(|entry| {
            let conn = entry.value();
            !conn.is_closed()
                && conn.tunnel_type() == Some(protocol)
                && conn.remote_is_ipv6() == is_ipv6
        })
    }

    pub fn has_directly_connected_conn(&self) -> bool {
        self.conns
            .iter()
            .any(|entry| !entry.value().is_closed() && !entry.value().is_hole_punched())
    }

    pub fn get_directly_connections(&self) -> DashSet<uuid::Uuid> {
        self.conns
            .iter()
            .filter(|entry| !(entry.value()).is_hole_punched())
            .map(|entry| (entry.value()).get_conn_id())
            .collect()
    }

    /// Return one live connection only when the caller names its exact session.
    pub(crate) fn get_live_conn(&self, conn_id: PeerConnId) -> Option<ArcPeerConn> {
        self.conns
            .get(&conn_id)
            .filter(|entry| !entry.value().is_closed())
            .map(|entry| entry.value().clone())
    }

    pub fn get_default_conn_id(&self) -> PeerConnId {
        self.default_conn_id.load()
    }

    pub fn get_peer_identity_type(&self) -> Option<PeerIdentityType> {
        if let Some(identity_type) = self.peer_identity_type.load() {
            return Some(identity_type);
        }

        let identity_type = self
            .conns
            .iter()
            .next()
            .map(|connection| connection.get_peer_identity_type());
        if let Some(identity_type) = identity_type {
            self.peer_identity_type.store(Some(identity_type));
        }
        identity_type
    }

    pub fn get_peer_public_key(&self) -> Option<Vec<u8>> {
        self.peer_public_key.read().clone()
    }

    /// Return the strongest authenticated level from a live direct session.
    pub fn get_peer_secure_auth_level(&self) -> Option<SecureAuthLevel> {
        self.conns
            .iter()
            .filter(|entry| !entry.value().is_closed())
            .filter_map(|entry| entry.value().secure_auth_level())
            .max_by_key(|level| *level as i32)
    }

    /// Return one direct authentication tuple only when every live connection
    /// agrees on the same peer key, role, and authentication level.
    pub(crate) fn authenticated_origin_evidence(
        &self,
    ) -> Option<(PeerIdentityType, Vec<u8>, SecureAuthLevel)> {
        Self::authenticated_origin_evidence_from_map(&self.conns)
    }

    fn authenticated_origin_evidence_from_map(
        conns: &ConnMap,
    ) -> Option<(PeerIdentityType, Vec<u8>, SecureAuthLevel)> {
        let mut evidence = None;
        for connection in conns.iter().filter(|entry| !entry.value().is_closed()) {
            let candidate = connection.value().origin_auth_tuple()?;
            if candidate.1.len() != 32
                || !crate::peers::route_trait::AuthenticatedRoutePeerEvidence::
                    is_allowed_role_auth_pair(candidate.0, candidate.2)
            {
                return None;
            }
            if evidence
                .as_ref()
                .is_some_and(|current| current != &candidate)
            {
                return None;
            }
            evidence = Some(candidate);
        }
        evidence
    }
}

// pritn on drop
impl Drop for Peer {
    fn drop(&mut self) {
        self.conns.retain(|_, conn| {
            self.global_ctx
                .issue_event(GlobalCtxEvent::PeerConnRemoved(conn.get_conn_info()));
            false
        });
        self.shutdown_notifier.notify_one();
        tracing::info!("peer {} drop", self.peer_node_id);
    }
}
