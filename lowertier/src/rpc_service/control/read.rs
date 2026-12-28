use std::collections::{BTreeMap, hash_map::DefaultHasher};
use std::hash::{Hash, Hasher};

use crate::{
    common::config::ConfigLoader,
    proto::{
        api::{control::v1::*, instance},
        rpc_types::controller::{BaseController, Controller},
    },
};

use super::{ControlInstance, ControlPlaneService, failure, logs};

pub(super) const METHODS: &[&str] = &[
    "GetCapabilities",
    "ListInstances",
    "GetNode",
    "ListPeers",
    "ListRoutes",
    "ListPaths",
    "GetSubnets",
    "GetL2",
    "GetDiscovery",
    "ListListeners",
    "GetStats",
    "GetPrometheus",
    "ReadLogs",
    "GetLogConfig",
    "SetLogConfig",
    "ClearLogs",
    "GetAcl",
    "GetAclStats",
    "ListCredentials",
    "IssueCredential",
    "RevokeCredential",
    "CreateJoinCode",
    "ForgetMachine",
    "ListOfflineMachines",
    "ListPortForwards",
    "WatchChanges",
    "GetConfig",
    "ValidateConfig",
    "PatchConfig",
    "GetRelay",
    "GetCamouflage",
    "CreateInstance",
    "StartInstance",
    "StopInstance",
    "DeleteInstance",
    "SetAcl",
    "PutPortForward",
    "DeletePortForward",
];

pub(super) fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |elapsed| {
            elapsed.as_millis().min(i64::MAX as u128) as i64
        })
}

pub(super) fn apply_log_level(value: &str) -> anyhow::Result<()> {
    if !matches!(value, "off" | "error" | "warn" | "info" | "debug" | "trace") {
        return Err(failure(
            "INVALID_ARGUMENT",
            "The log level is invalid.",
            "log.console",
        ));
    }
    if let Some(sender) = crate::rpc_service::logger::LOGGER_LEVEL_SENDER.get() {
        sender
            .lock()
            .map_err(|_| {
                failure(
                    "UNAVAILABLE",
                    "The log reloader is not available.",
                    "log.console",
                )
            })?
            .send(value.to_owned())
            .map_err(|_| {
                failure(
                    "UNAVAILABLE",
                    "The log reloader is not available.",
                    "log.console",
                )
            })?;
    }
    logs::set_level(value.parse()?);
    *crate::rpc_service::logger::CURRENT_LOG_LEVEL
        .get_or_init(|| std::sync::Mutex::new("info".into()))
        .lock()
        .map_err(|_| {
            failure(
                "UNAVAILABLE",
                "The log configuration is not available.",
                "log.console",
            )
        })? = value.to_owned();
    Ok(())
}

fn page<T>(rows: Vec<T>, request: Option<Page>, stamp: &str) -> anyhow::Result<(Vec<T>, String)> {
    let request = request.unwrap_or_default();
    let limit = if request.limit == 0 {
        100
    } else {
        request.limit.min(256)
    } as usize;
    let offset = if request.page_token.is_empty() {
        0
    } else {
        let (token_stamp, offset) = request.page_token.rsplit_once(':').ok_or_else(|| {
            failure(
                "INVALID_ARGUMENT",
                "The page token is invalid.",
                "page.page_token",
            )
        })?;
        if token_stamp != stamp {
            return Err(failure(
                "CONFLICT",
                "The snapshot changed. Start pagination again.",
                "page.page_token",
            ));
        }
        offset.parse::<usize>().map_err(|_| {
            failure(
                "INVALID_ARGUMENT",
                "The page offset is invalid.",
                "page.page_token",
            )
        })?
    };
    if offset > rows.len() {
        return Err(failure(
            "INVALID_ARGUMENT",
            "The page offset exceeds the snapshot.",
            "page.page_token",
        ));
    }
    let end = offset.saturating_add(limit).min(rows.len());
    let next = if end < rows.len() {
        format!("{stamp}:{end}")
    } else {
        String::new()
    };
    Ok((rows.into_iter().skip(offset).take(limit).collect(), next))
}

fn stamp(resource: &str, id: uuid::Uuid, generation: u64, keys: impl Hash) -> String {
    let mut digest = DefaultHasher::new();
    keys.hash(&mut digest);
    format!("{resource}:{id}:{generation}:{}", digest.finish())
}

impl ControlPlaneService {
    pub(super) fn resolve(
        &self,
        meta: Option<&RequestMeta>,
    ) -> anyhow::Result<(uuid::Uuid, ControlInstance)> {
        let id = self.select_instance(meta)?;
        let instance = self.manager.get_instance_service(&id).ok_or_else(|| {
            failure(
                "NOT_FOUND",
                "The instance is not running.",
                "meta.instance_id",
            )
        })?;
        Ok((id, (*instance).clone()))
    }

    pub(super) fn select_instance(&self, meta: Option<&RequestMeta>) -> anyhow::Result<uuid::Uuid> {
        if let Some(id) = meta
            .map(|meta| meta.instance_id.as_str())
            .filter(|id| !id.is_empty())
        {
            let id = id.parse().map_err(|_| {
                failure(
                    "INVALID_ARGUMENT",
                    "The instance ID is invalid.",
                    "meta.instance_id",
                )
            })?;
            if self.manager.get_instance_config(&id).is_none() {
                return Err(failure(
                    "NOT_FOUND",
                    "The instance does not exist.",
                    "meta.instance_id",
                ));
            }
            return Ok(id);
        }
        let ids = self.manager.list_network_instance_ids();
        match ids.as_slice() {
            [id] => Ok(*id),
            [] => Err(failure(
                "NOT_FOUND",
                "No instance exists.",
                "meta.instance_id",
            )),
            _ => Err(failure(
                "AMBIGUOUS",
                "Specify one instance ID.",
                "meta.instance_id",
            )),
        }
    }

    pub(super) async fn snapshot(
        &self,
        instance: &ControlInstance,
    ) -> anyhow::Result<SnapshotMeta> {
        Ok(SnapshotMeta {
            revision: self.manager.config_revision(instance.context()?.get_id()),
            topology_generation: instance
                .peers()?
                .get_peer_map()
                .forwarding_generation()
                .await,
            sampled_at_unix_ms: now_ms(),
        })
    }

    pub(super) async fn list_instances_inner(
        &self,
        _: BaseController,
        _: ListInstancesRequest,
    ) -> anyhow::Result<ListInstancesResponse> {
        let mut instances = self
            .manager
            .iter()
            .map(|entry| InstanceSnapshot {
                instance_id: entry.key().to_string(),
                name: entry.get_inst_name(),
                network_name: entry.get_network_name(),
                running: entry.is_lowertier_running(),
                last_error: entry.get_latest_error_msg().unwrap_or_default(),
            })
            .collect::<Vec<_>>();
        instances.sort_unstable_by(|left, right| left.instance_id.cmp(&right.instance_id));
        Ok(ListInstancesResponse {
            instances,
            ..Default::default()
        })
    }

    pub(super) async fn get_node_inner(
        &self,
        _: BaseController,
        request: GetNodeRequest,
    ) -> anyhow::Result<GetNodeResponse> {
        let (_, instance) = self.resolve(request.meta.as_ref())?;
        let node = instance.peers()?.get_my_info().await;
        let network_interfaces = match instance.context() {
            Ok(ctx) => ctx.get_ip_collector().collect_interface_inventory().await,
            Err(_) => Vec::new(),
        };
        let flags = instance.context()?.flags_arc();
        let selection = crate::peers::path_policy::internet_selection(&flags);
        let selected = selection.and_then(Result::ok).unwrap_or_default();
        let active = instance
            .peers()?
            .active_exit()
            .filter(|key| key == selected);
        Ok(GetNodeResponse {
            selected_exit: selected.into(),
            custom_exit: matches!(selection, Some(Err(_))),
            exit_status: match selection {
                None => "off",
                Some(Err(_)) => "custom",
                _ if active.is_some() => "active",
                _ => "unavailable",
            }
            .into(),
            active_exit: active.unwrap_or_default(),
            node: Some(node),
            snapshot: Some(self.snapshot(&instance).await?),
            network_interfaces,
            ..Default::default()
        })
    }

    pub(super) async fn list_peers_inner(
        &self,
        _: BaseController,
        request: ListPeersRequest,
    ) -> anyhow::Result<ListPeersResponse> {
        let (id, instance) = self.resolve(request.meta.as_ref())?;
        let peers = instance.peers()?;
        let snapshot = self.snapshot(&instance).await?;
        let routes = peers
            .list_routes()
            .await
            .into_iter()
            .map(|route| (route.peer_id, route))
            .collect::<BTreeMap<_, _>>();
        let mut peer_infos = ControlInstance::list_peers(&peers)
            .await
            .into_iter()
            .map(|peer| (peer.peer_id, peer))
            .collect::<BTreeMap<_, _>>();
        for &peer_id in routes.keys() {
            if peer_id != peers.my_peer_id() {
                peer_infos
                    .entry(peer_id)
                    .or_insert_with(|| instance::PeerInfo {
                        peer_id,
                        ..Default::default()
                    });
            }
        }
        let identities = peers.get_peer_map().origin_auth_snapshot();
        let sessions = peers.get_peer_session_store();
        let network_name = instance.context()?.get_network_name();
        let mut rows = peer_infos
            .into_values()
            .map(|peer| {
                let selected = peer
                    .conns
                    .iter()
                    .find(|conn| {
                        peer.default_conn_id
                            .is_some_and(|id| id.to_string() == conn.conn_id)
                    })
                    .or_else(|| peer.conns.first());
                let route = routes.get(&peer.peer_id).cloned();
                let nat = route.as_ref().and_then(|route| route.stun_info.as_ref());
                let peer_key = selected
                    .map(|conn| conn.noise_remote_static_pubkey.clone())
                    .or_else(|| {
                        identities
                            .lookup(peer.peer_id)
                            .map(|identity| identity.noise_static_pubkey.to_vec())
                    })
                    .unwrap_or_default();
                PeerSnapshot {
                    can_serve_exit: route
                        .as_ref()
                        .and_then(|r| r.feature_flag.as_ref())
                        .is_some_and(|f| f.exit_node),
                    advertised_listeners: peers
                        .get_global_ctx()
                        .peer_listeners
                        .lock()
                        .unwrap()
                        .get(&peer_key)
                        .cloned()
                        .unwrap_or_default(),
                    peer_key,
                    peer_id: peer.peer_id,
                    rtt_us: selected
                        .and_then(|conn| conn.stats.as_ref())
                        .map(|stats| stats.latency_us)
                        .filter(|rtt| *rtt > 0),
                    loss_ppm: selected.and_then(|conn| conn.tx_loss_ppm),
                    delivery_bps: selected.and_then(|conn| conn.tx_delivery_bps),
                    sample_age_ms: selected.and_then(|conn| conn.speed_sample_age_ms),
                    sample_expiry_ms: selected.and_then(|conn| {
                        conn.speed_sample_ttl_ms
                            .zip(conn.speed_sample_age_ms)
                            .map(|(ttl, age)| ttl.saturating_sub(age))
                    }),
                    udp_nat: nat.map_or(0, |nat| nat.udp_nat_type),
                    tcp_nat: nat.map_or(0, |nat| nat.tcp_nat_type),
                    metric_scope: if selected.is_some() {
                        "direct_connection".into()
                    } else {
                        "unavailable".into()
                    },
                    direct_link_auth: peer
                        .conns
                        .iter()
                        .filter(|conn| !conn.is_closed)
                        .map(|conn| conn.secure_auth_level)
                        .max(),
                    end_to_end_session_ready: sessions
                        .peek(&crate::peers::peer_session::SessionKey::new(
                            network_name.clone(),
                            peer.peer_id,
                        ))
                        .map(|session| session.peer_static_pubkey().is_some()),
                    routing_authority_auth: route.as_ref().map(|route| route.secure_auth_level),
                    conns: peer.conns,
                    route,
                    ..Default::default()
                }
            })
            .collect::<Vec<_>>();
        rows.sort_unstable_by_key(|peer| peer.peer_id);
        let stamp = stamp(
            "peers",
            id,
            snapshot.topology_generation,
            rows.iter().map(|peer| peer.peer_id).collect::<Vec<_>>(),
        );
        let (mut peers, next_page_token) = page(rows, request.page, &stamp)?;
        let requested = peers.iter().map(|peer| peer.peer_id).collect::<Vec<_>>();
        let (generation, _, paths) = instance.peers()?.control_routes(&requested).await;
        if generation != snapshot.topology_generation {
            return Err(failure(
                "CONFLICT",
                "The peer topology changed. Retry the request.",
                "page.page_token",
            ));
        }
        let mut paths = paths
            .into_iter()
            .map(|row| (row.route.as_ref().unwrap().peer_id, row.path_peer_ids))
            .collect::<BTreeMap<_, _>>();
        let descriptor = instance.peers()?.get_peer_map().dataplane_descriptor();
        for peer in &mut peers {
            let permitted = descriptor
                .forwarding_snapshot
                .as_ref()
                .is_some_and(|snapshot| {
                    snapshot
                        .next_hop(
                            peer.peer_id,
                            crate::peers::route_trait::NextHopPolicy::LeastHop,
                        )
                        .is_some()
                });
            if permitted && peer.direct_link_auth.is_some() && peer.route.is_some() {
                // Use the direct connection captured in this same response,
                // even if its graph publication (or closure) races the read.
                peer.path_peer_ids = vec![instance.peers()?.my_peer_id(), peer.peer_id];
                if let Some(route) = peer.route.as_mut() {
                    crate::peers::peer_manager::PeerManager::apply_direct_route_info(
                        route,
                        peer.rtt_us,
                        peer.delivery_bps,
                    );
                }
            } else {
                peer.path_peer_ids = paths.remove(&peer.peer_id).unwrap_or_default();
            }
        }
        Ok(ListPeersResponse {
            peers,
            next_page_token,
            snapshot: Some(snapshot),
            ..Default::default()
        })
    }

    pub(super) async fn list_routes_inner(
        &self,
        _: BaseController,
        request: ListRoutesRequest,
    ) -> anyhow::Result<ListRoutesResponse> {
        let (id, instance) = self.resolve(request.meta.as_ref())?;
        let mut snapshot = self.snapshot(&instance).await?;
        let route = instance.peers()?;
        let (generation, _, mut rows) = route.control_routes(&[]).await;
        snapshot.topology_generation = generation;
        rows.sort_unstable_by_key(|route| route.route.as_ref().unwrap().peer_id);
        let stamp = stamp(
            "routes",
            id,
            snapshot.topology_generation,
            rows.iter()
                .map(|route| route.destination.as_str())
                .collect::<Vec<_>>(),
        );
        let (mut routes, next_page_token) = page(rows, request.page, &stamp)?;
        if request.include_paths {
            let requested = routes
                .iter()
                .map(|row| row.route.as_ref().unwrap().peer_id)
                .collect::<Vec<_>>();
            let (current, _, paths) = route.control_routes(&requested).await;
            if current != generation {
                return Err(failure(
                    "CONFLICT",
                    "The route graph changed. Retry the request.",
                    "page.page_token",
                ));
            }
            let mut paths = paths
                .into_iter()
                .map(|row| (row.route.as_ref().unwrap().peer_id, row))
                .collect::<BTreeMap<_, _>>();
            for row in &mut routes {
                *row = paths.remove(&row.route.as_ref().unwrap().peer_id).unwrap();
            }
        }
        let peers = instance.peers()?;
        for row in &mut routes {
            if let Some(route) = &row.route {
                row.path_index = peers.path_for_peer(route.peer_id).map(u32::from);
            }
        }
        Ok(ListRoutesResponse {
            routes,
            next_page_token,
            snapshot: Some(snapshot),
            ..Default::default()
        })
    }

    pub(super) async fn list_paths_inner(
        &self,
        _: BaseController,
        request: ListPathsRequest,
    ) -> anyhow::Result<ListPathsResponse> {
        let (_, instance) = self.resolve(request.meta.as_ref())?;
        let snapshot = self.snapshot(&instance).await?;
        Ok(ListPathsResponse {
            paths: instance.peers()?.path_status().await,
            snapshot: Some(snapshot),
            ..Default::default()
        })
    }

    pub(super) async fn get_subnets_inner(
        &self,
        _: BaseController,
        request: GetSubnetsRequest,
    ) -> anyhow::Result<GetSubnetsResponse> {
        let (_, instance) = self.resolve(request.meta.as_ref())?;
        let context = instance.context()?;
        let peers = instance.peers()?;
        let snapshot = self.snapshot(&instance).await?;
        let my_peer_id = peers.my_peer_id();
        let my_hostname = context.get_hostname();
        let my_key = context
            .config
            .get_secure_mode()
            .and_then(|cfg| cfg.public_key().ok())
            .map(|pk| pk.as_bytes().to_vec())
            .unwrap_or_default();

        let routes = peers.list_routes().await;
        let peer_infos = ControlInstance::list_peers(&peers).await;
        let direct_peers: std::collections::HashSet<u32> = peer_infos
            .iter()
            .filter(|peer| peer.conns.iter().any(|conn| !conn.is_closed))
            .map(|peer| peer.peer_id)
            .collect();
        let identities = peers.get_peer_map().origin_auth_snapshot();
        let route_by_peer: BTreeMap<u32, instance::Route> =
            routes.iter().map(|r| (r.peer_id, r.clone())).collect();
        let indirect_export_owners: Vec<u32> = routes
            .iter()
            .filter(|r| {
                r.peer_id != my_peer_id
                    && !direct_peers.contains(&r.peer_id)
                    && (!r.proxy_cidrs.is_empty() || !r.delegated_pools.is_empty())
            })
            .map(|r| r.peer_id)
            .collect();
        let path_by_peer: BTreeMap<u32, Vec<u32>> = if indirect_export_owners.is_empty() {
            BTreeMap::new()
        } else {
            let (_, _, control_routes) = peers.control_routes(&indirect_export_owners).await;
            control_routes
                .into_iter()
                .filter_map(|row| Some((row.route.as_ref()?.peer_id, row.path_peer_ids)))
                .collect()
        };

        let peer_key_for = |peer_id: u32| -> Vec<u8> {
            if peer_id == my_peer_id {
                return my_key.clone();
            }
            identities
                .lookup(peer_id)
                .map(|id| id.noise_static_pubkey.to_vec())
                .unwrap_or_default()
        };
        let hostname_for = |peer_id: u32| -> String {
            if peer_id == my_peer_id {
                return my_hostname.clone();
            }
            route_by_peer
                .get(&peer_id)
                .map(|r| r.hostname.clone())
                .filter(|h| !h.is_empty())
                .unwrap_or_else(|| format!("peer {peer_id}"))
        };

        // 1. Exported subnets (local + remote discovered) with IPv4/IPv6 family and overlap conflict detection.
        let mut exports: Vec<ExportedSubnetInfo> = Vec::new();
        let mut parsed_exports: Vec<(usize, cidr::IpCidr, String, u32)> = Vec::new();
        for local in context.config.get_proxy_cidrs() {
            let effective = local.mapped_cidr.unwrap_or(local.cidr);
            let idx = exports.len();
            exports.push(ExportedSubnetInfo {
                cidr: crate::common::config::format_cidr(local.cidr),
                mapped_cidr: local
                    .mapped_cidr
                    .map(crate::common::config::format_cidr)
                    .unwrap_or_default(),
                allow: local.allow.unwrap_or_default(),
                family: if effective.is_ipv4() { "ipv4" } else { "ipv6" }.into(),
                local: true,
                owner_peer_id: my_peer_id,
                owner_hostname: my_hostname.clone(),
                owner_peer_key: my_key.clone(),
                direct: true,
                path_peer_ids: vec![my_peer_id],
                path_index: None,
                conflicts: Vec::new(),
            });
            parsed_exports.push((idx, effective, my_hostname.clone(), my_peer_id));
        }

        let configured_paths = context.get_flags().path_policy.unwrap_or_default().path;
        for route in &routes {
            if route.peer_id == my_peer_id {
                continue;
            }
            let direct = direct_peers.contains(&route.peer_id);
            let hops = if direct {
                vec![my_peer_id, route.peer_id]
            } else {
                path_by_peer
                    .get(&route.peer_id)
                    .cloned()
                    .unwrap_or_default()
            };
            let owner_key = peer_key_for(route.peer_id);
            let owner_name = hostname_for(route.peer_id);
            for cidr_str in &route.proxy_cidrs {
                let Ok(parsed) = cidr_str.parse::<cidr::IpCidr>() else {
                    continue;
                };
                let path_index = configured_paths
                    .iter()
                    .position(|rule| rule.to.trim() == cidr_str.trim())
                    .map(|idx| idx as u32);
                let idx = exports.len();
                exports.push(ExportedSubnetInfo {
                    cidr: cidr_str.clone(),
                    mapped_cidr: String::new(),
                    allow: Vec::new(),
                    family: if parsed.is_ipv4() { "ipv4" } else { "ipv6" }.into(),
                    local: false,
                    owner_peer_id: route.peer_id,
                    owner_hostname: owner_name.clone(),
                    owner_peer_key: owner_key.clone(),
                    direct,
                    path_peer_ids: hops.clone(),
                    path_index,
                    conflicts: Vec::new(),
                });
                parsed_exports.push((idx, parsed, owner_name.clone(), route.peer_id));
            }
        }
        // Detect CIDR overlaps between different owners.
        for i in 0..parsed_exports.len() {
            for j in (i + 1)..parsed_exports.len() {
                let (idx_a, cidr_a, ref host_a, peer_a) = parsed_exports[i];
                let (idx_b, cidr_b, ref host_b, peer_b) = parsed_exports[j];
                if peer_a != peer_b
                    && crate::peers::subnet_delegation::cidrs_overlap(cidr_a, cidr_b)
                {
                    exports[idx_a]
                        .conflicts
                        .push(format!("overlaps {cidr_b} on {host_b}"));
                    exports[idx_b]
                        .conflicts
                        .push(format!("overlaps {cidr_a} on {host_a}"));
                }
            }
        }

        // 2. Delegation pools (local + remote advertised) and active/static leases.
        let mut pools: Vec<DelegationPoolStatus> = Vec::new();
        let mut mesh_leases: Vec<DelegatedLeaseRecord> = Vec::new();
        let local_pools = peers.get_local_delegation_pools().await;

        for local_pool in local_pools {
            let resolved_cidr = local_pool.pool.cidr;
            let family = match resolved_cidr {
                Some(cidr::IpCidr::V4(_)) => "ipv4",
                Some(cidr::IpCidr::V6(_)) => "ipv6",
                None => "ipv6",
            };
            let mut lease_records: Vec<DelegatedLeaseRecord> = Vec::new();
            let mut matched_static_cidrs = std::collections::HashSet::new();
            let mut static_slots = 0u64;
            let mut dynamic_slots = 0u64;

            for lease in &local_pool.leases {
                if lease.is_static {
                    static_slots += 1;
                    matched_static_cidrs.insert(lease.cidr);
                } else {
                    dynamic_slots += 1;
                }
                let assignee_ref = local_pool
                    .pool
                    .assignments
                    .iter()
                    .find(|(_, c)| *c == lease.cidr)
                    .map(|(r, _)| r.clone())
                    .unwrap_or_default();
                let record = DelegatedLeaseRecord {
                    pool_name: local_pool.pool.name.clone(),
                    pool_cidr: crate::common::config::format_cidr(lease.pool_cidr),
                    cidr: crate::common::config::format_cidr(lease.cidr),
                    family: if lease.cidr.is_ipv4() { "ipv4" } else { "ipv6" }.into(),
                    provider_peer_id: my_peer_id,
                    provider_hostname: my_hostname.clone(),
                    assignee_peer_id: lease.peer_id,
                    assignee_hostname: hostname_for(lease.peer_id),
                    assignee_peer_key: if lease.peer_key.is_empty() {
                        peer_key_for(lease.peer_id)
                    } else {
                        lease.peer_key.clone()
                    },
                    assignee_ref,
                    is_static: lease.is_static,
                    active: true,
                    default_route: lease.default_route,
                    valid_until_unix_ms: lease
                        .valid_until
                        .duration_since(std::time::UNIX_EPOCH)
                        .map_or(0, |d| d.as_millis().min(i64::MAX as u128) as i64),
                };
                lease_records.push(record);
            }
            // Include static pins whose assignee is currently offline/unleased so UI displays all pins.
            for (peer_ref, assigned_cidr) in &local_pool.pool.assignments {
                if matched_static_cidrs.contains(assigned_cidr) {
                    continue;
                }
                static_slots += 1;
                lease_records.push(DelegatedLeaseRecord {
                    pool_name: local_pool.pool.name.clone(),
                    pool_cidr: resolved_cidr
                        .map(crate::common::config::format_cidr)
                        .unwrap_or_default(),
                    cidr: crate::common::config::format_cidr(*assigned_cidr),
                    family: if assigned_cidr.is_ipv4() {
                        "ipv4"
                    } else {
                        "ipv6"
                    }
                    .into(),
                    provider_peer_id: my_peer_id,
                    provider_hostname: my_hostname.clone(),
                    assignee_peer_id: 0,
                    assignee_hostname: String::new(),
                    assignee_peer_key: Vec::new(),
                    assignee_ref: peer_ref.clone(),
                    is_static: true,
                    active: false,
                    default_route: local_pool.pool.config.default_route,
                    valid_until_unix_ms: 0,
                });
            }

            pools.push(DelegationPoolStatus {
                name: local_pool.pool.name.clone(),
                cidr: local_pool.pool.config.cidr.clone(),
                resolved_cidr: resolved_cidr
                    .map(crate::common::config::format_cidr)
                    .unwrap_or_default(),
                family: family.into(),
                prefix_len: u32::from(local_pool.pool.unit_prefix_len),
                exclude: local_pool.pool.config.exclude.clone(),
                auto: local_pool.pool.config.auto,
                default_route: local_pool.pool.config.default_route,
                proxy_ndp: local_pool.pool.config.proxy_ndp.unwrap_or(family == "ipv6"),
                proxy_arp: local_pool.pool.config.proxy_arp,
                local: true,
                provider_peer_id: my_peer_id,
                provider_hostname: my_hostname.clone(),
                state: local_pool.state,
                status_detail: local_pool.status_detail,
                total_slots: local_pool.pool.total_slots().to_string(),
                used_slots: static_slots.saturating_add(dynamic_slots),
                static_slots,
                dynamic_slots,
                leases: lease_records,
            });
        }

        // Collect all mesh-wide delegated leases from peer routes and index them by
        // (provider_peer_id, pool_name) so remote advertised pools resolve in O(1).
        let mut leases_by_pool: std::collections::HashMap<(u32, &str), Vec<DelegatedLeaseRecord>> =
            std::collections::HashMap::new();
        for route in &routes {
            if route.delegated_leases.is_empty() {
                continue;
            }
            let assignee_name = hostname_for(route.peer_id);
            let assignee_key = peer_key_for(route.peer_id);
            for lease in &route.delegated_leases {
                let family = lease
                    .cidr
                    .parse::<cidr::IpCidr>()
                    .map(|c| if c.is_ipv4() { "ipv4" } else { "ipv6" })
                    .unwrap_or("ipv6");
                let record = DelegatedLeaseRecord {
                    pool_name: lease.pool_name.clone(),
                    pool_cidr: lease.pool_cidr.clone(),
                    cidr: lease.cidr.clone(),
                    family: family.into(),
                    provider_peer_id: lease.provider_peer_id,
                    provider_hostname: hostname_for(lease.provider_peer_id),
                    assignee_peer_id: route.peer_id,
                    assignee_hostname: assignee_name.clone(),
                    assignee_peer_key: assignee_key.clone(),
                    assignee_ref: String::new(),
                    is_static: lease.is_static,
                    active: true,
                    default_route: lease.default_route,
                    valid_until_unix_ms: 0,
                };
                if route.peer_id != my_peer_id {
                    mesh_leases.push(record.clone());
                }
                leases_by_pool
                    .entry((lease.provider_peer_id, lease.pool_name.as_str()))
                    .or_default()
                    .push(record);
            }
        }

        // Collect all remote advertised pools and attach their indexed leases.
        for route in &routes {
            if route.peer_id == my_peer_id || route.delegated_pools.is_empty() {
                continue;
            }
            let owner_name = hostname_for(route.peer_id);
            for adv in &route.delegated_pools {
                let parsed = adv.cidr.parse::<cidr::IpCidr>().ok();
                let family = parsed
                    .map(|c| if c.is_ipv4() { "ipv4" } else { "ipv6" })
                    .unwrap_or("ipv6");
                let total_slots = parsed
                    .map(|c| {
                        let shift = adv.prefix_len.saturating_sub(u32::from(c.network_length()));
                        let raw = if shift >= 128 {
                            u128::MAX
                        } else {
                            1u128 << shift
                        };
                        match c {
                            cidr::IpCidr::V4(v4)
                                if adv.prefix_len == 32 && v4.network_length() < 31 =>
                            {
                                raw.saturating_sub(2)
                            }
                            cidr::IpCidr::V6(v6)
                                if adv.prefix_len == 128 && v6.network_length() < 127 =>
                            {
                                raw.saturating_sub(1)
                            }
                            _ => raw,
                        }
                    })
                    .unwrap_or(0);
                let mut matching_leases = leases_by_pool
                    .get(&(route.peer_id, adv.pool_name.as_str()))
                    .cloned()
                    .unwrap_or_default();
                for lease in &mut matching_leases {
                    lease.family = family.into();
                }
                let static_slots = matching_leases.iter().filter(|l| l.is_static).count() as u64;
                let dynamic_slots = matching_leases.iter().filter(|l| !l.is_static).count() as u64;
                pools.push(DelegationPoolStatus {
                    name: adv.pool_name.clone(),
                    cidr: adv.cidr.clone(),
                    resolved_cidr: adv.cidr.clone(),
                    family: family.into(),
                    prefix_len: adv.prefix_len,
                    exclude: Vec::new(),
                    auto: adv.auto,
                    default_route: adv.default_route,
                    proxy_ndp: false,
                    proxy_arp: false,
                    local: false,
                    provider_peer_id: route.peer_id,
                    provider_hostname: owner_name.clone(),
                    state: "active".into(),
                    status_detail: String::new(),
                    total_slots: total_slots.to_string(),
                    used_slots: static_slots + dynamic_slots,
                    static_slots,
                    dynamic_slots,
                    leases: matching_leases,
                });
            }
        }

        // 3. Local node's own client leases.
        let my_leases: Vec<DelegatedLeaseRecord> = peers
            .get_my_delegated_leases()
            .await
            .into_iter()
            .map(|lease| DelegatedLeaseRecord {
                pool_name: lease.pool_name,
                pool_cidr: crate::common::config::format_cidr(lease.pool_cidr),
                cidr: crate::common::config::format_cidr(lease.cidr),
                family: if lease.cidr.is_ipv4() { "ipv4" } else { "ipv6" }.into(),
                provider_peer_id: lease.provider_peer_id,
                provider_hostname: hostname_for(lease.provider_peer_id),
                assignee_peer_id: my_peer_id,
                assignee_hostname: my_hostname.clone(),
                assignee_peer_key: my_key.clone(),
                assignee_ref: String::new(),
                is_static: lease.is_static,
                active: true,
                default_route: lease.default_route,
                valid_until_unix_ms: lease
                    .valid_until
                    .duration_since(std::time::UNIX_EPOCH)
                    .map_or(0, |d| d.as_millis().min(i64::MAX as u128) as i64),
            })
            .collect();
        mesh_leases.extend(my_leases.iter().cloned());

        let manual_routes = context
            .config
            .get_routes()
            .unwrap_or_default()
            .into_iter()
            .map(crate::common::config::format_cidr)
            .collect();

        Ok(GetSubnetsResponse {
            snapshot: Some(snapshot),
            accept_delegated: context.config.get_accept_delegated(),
            manual_routes,
            exports,
            pools,
            my_leases,
            mesh_leases,
            ..Default::default()
        })
    }

    pub(super) async fn get_l2_inner(
        &self,
        _: BaseController,
        request: GetL2Request,
    ) -> anyhow::Result<GetL2Response> {
        let (id, instance) = self.resolve(request.meta.as_ref())?;
        let snapshot = self.snapshot(&instance).await?;
        let l2 = instance.peers()?.l2_snapshot();
        let mut rows = l2
            .entries
            .into_iter()
            .map(|entry| FdbEntry {
                vlans: entry.vlans.into_iter().map(u32::from).collect(),
                mac: entry.mac.to_vec(),
                owner_peer: entry.peer_id,
                age_ms: entry.idle.as_millis().min(u64::MAX as u128) as u64,
            })
            .collect::<Vec<_>>();
        rows.sort_unstable_by(|left, right| {
            (&left.vlans, &left.mac, left.owner_peer).cmp(&(
                &right.vlans,
                &right.mac,
                right.owner_peer,
            ))
        });
        let stamp = stamp(
            "fdb",
            id,
            0,
            rows.iter()
                .map(|entry| (&entry.vlans, &entry.mac, entry.owner_peer))
                .collect::<Vec<_>>(),
        );
        let (fdb, next_page_token) = page(rows, request.page, &stamp)?;
        Ok(GetL2Response {
            fdb,
            next_page_token,
            snapshot: Some(snapshot),
            counters: Some(L2Counters {
                flood_drops: l2.counters.flood_drops,
                ingress_flood_drops: l2.counters.ingress_flood_drops,
                loop_drops: l2.counters.loop_drops,
                policy_drops: l2.counters.policy_drops,
            }),
            ..Default::default()
        })
    }

    pub(super) async fn get_discovery_inner(
        &self,
        _: BaseController,
        request: GetDiscoveryRequest,
    ) -> anyhow::Result<GetDiscoveryResponse> {
        let (_, instance) = self.resolve(request.meta.as_ref())?;
        let context = instance.context()?;
        let peers = instance.peers()?;
        let mut trackers = BTreeMap::<String, TrackerSnapshot>::new();
        let mut candidate_count = 0u32;
        let mut active_paths = Vec::new();
        for (socket, source) in context.discovery_sources() {
            let (statuses, count, active) = source.control_snapshot(&peers);
            candidate_count = candidate_count.saturating_add(count as u32);
            if active {
                active_paths.push(format!("{}://{socket}", source.protocol()));
            }
            for status in statuses {
                let entry = trackers
                    .entry(status.uri.clone())
                    .or_insert_with(|| TrackerSnapshot {
                        uri: status.uri,
                        ..Default::default()
                    });
                if let Some(count) = status.candidate_count {
                    entry.successful_paths += 1;
                    entry.candidate_count =
                        Some(entry.candidate_count.unwrap_or(0).saturating_add(count));
                    entry.last_error.clear();
                } else if !status.last_error.is_empty() {
                    entry.failed_paths += 1;
                    if entry.successful_paths == 0 {
                        entry.last_error = status.last_error;
                    }
                }
            }
        }
        if let Some(config) = context.config.get_tracker_discovery() {
            for uri in config.trackers {
                let uri = crate::connector::tracker_discovery::observer_uri(&uri);
                trackers
                    .entry(uri.clone())
                    .or_insert_with(|| TrackerSnapshot {
                        uri,
                        ..Default::default()
                    });
            }
        }
        let sampled_at = now_ms();
        let observations = context
            .discovery_observations()
            .into_iter()
            .map(|observation| {
                let age_ms = observation
                    .sampled_at
                    .elapsed()
                    .as_millis()
                    .min(i64::MAX as u128) as i64;
                Observation {
                    protocol: observation.protocol,
                    socket: observation.socket.to_string(),
                    observer: observation.observer,
                    endpoint: observation.endpoint.to_string(),
                    age_ms: age_ms as u64,
                    expires_at_unix_ms: observation.lifetime.map(|lifetime| {
                        sampled_at
                            .saturating_sub(age_ms)
                            .saturating_add(lifetime.as_millis().min(i64::MAX as u128) as i64)
                    }),
                    provisional: observation.provisional,
                }
            })
            .collect();
        active_paths.sort_unstable();
        let last_error = trackers
            .values()
            .find(|tracker| !tracker.last_error.is_empty())
            .map(|tracker| tracker.last_error.clone())
            .unwrap_or_default();
        Ok(GetDiscoveryResponse {
            snapshot: Some(self.snapshot(&instance).await?),
            trackers: trackers.into_values().collect(),
            observations,
            candidate_count: Some(candidate_count),
            active_paths,
            last_error,
            ..Default::default()
        })
    }

    pub(super) async fn list_listeners_inner(
        &self,
        _: BaseController,
        request: ListListenersRequest,
    ) -> anyhow::Result<ListListenersResponse> {
        let (_, instance) = self.resolve(request.meta.as_ref())?;
        let snapshot = self.snapshot(&instance).await?;
        let node = instance.peers()?.get_my_info().await;
        let listeners = node
            .listeners
            .into_iter()
            .enumerate()
            .map(|(index, uri)| {
                let parsed = url::Url::parse(&uri).ok();
                ListenerSnapshot {
                    id: format!("listener-{index}"),
                    transport: parsed
                        .as_ref()
                        .map(|uri| uri.scheme().to_owned())
                        .unwrap_or_default(),
                    lanes: parsed
                        .as_ref()
                        .and_then(|uri| uri.query_pairs().find(|(key, _)| key == "lanes"))
                        .and_then(|(_, value)| value.parse().ok())
                        .unwrap_or(1),
                    uri,
                    auth_state: "noise_exporter".into(),
                    binding_kind: "transport".into(),
                    config_revision: snapshot.revision,
                    configured_path: parsed
                        .as_ref()
                        .map_or_else(String::new, |uri| uri.path().into()),
                }
            })
            .collect();
        Ok(ListListenersResponse {
            listeners,
            snapshot: Some(snapshot),
            ..Default::default()
        })
    }

    pub(super) async fn get_stats_inner(
        &self,
        _: BaseController,
        request: GetStatsRequest,
    ) -> anyhow::Result<GetStatsResponse> {
        let (id, instance) = self.resolve(request.meta.as_ref())?;
        let context = instance.context()?;
        let peer_id = instance.peers()?.my_peer_id();
        let (_, sampled_at, metrics) = {
            let mut cache = self.stats.lock().unwrap();
            cache.retain(|id, _| self.manager.get_instance_name(id).is_some());
            let current = now_ms();
            let cached = cache.entry(id).or_insert_with(|| (0, 0, Vec::new()));
            if cached.0 != peer_id || current.saturating_sub(cached.1) >= 1000 {
                cached.0 = peer_id;
                cached.1 = current;
                cached.2 = context
                    .stats_manager()
                    .get_all_metrics()
                    .into_iter()
                    .map(|metric| instance::MetricSnapshot {
                        name: metric.name_str(),
                        value: metric.value,
                        labels: metric
                            .labels
                            .labels()
                            .iter()
                            .map(|label| (label.key.clone(), label.value.clone()))
                            .collect(),
                    })
                    .collect();
            }
            cached.clone()
        };
        let mut snapshot = self.snapshot(&instance).await?;
        snapshot.sampled_at_unix_ms = sampled_at;
        Ok(GetStatsResponse {
            metrics,
            snapshot: Some(snapshot),
            ..Default::default()
        })
    }

    pub(super) async fn get_prometheus_inner(
        &self,
        _: BaseController,
        request: GetPrometheusRequest,
    ) -> anyhow::Result<GetPrometheusResponse> {
        let (_, instance) = self.resolve(request.meta.as_ref())?;
        let context = instance.context()?;
        let mut text = context.stats_manager().export_prometheus();
        text.push_str(&context.dataplane_telemetry().export_prometheus());
        Ok(GetPrometheusResponse {
            text,
            snapshot: Some(self.snapshot(&instance).await?),
            ..Default::default()
        })
    }

    pub(super) async fn read_logs_inner(
        &self,
        _: BaseController,
        request: ReadLogsRequest,
    ) -> anyhow::Result<ReadLogsResponse> {
        logs::read(request.page)
    }

    pub(super) async fn get_log_config_inner(
        &self,
        _: BaseController,
        _: GetLogConfigRequest,
    ) -> anyhow::Result<GetLogConfigResponse> {
        let level = crate::rpc_service::logger::CURRENT_LOG_LEVEL
            .get()
            .and_then(|level| level.lock().ok().map(|level| level.clone()))
            .unwrap_or_else(|| "info".into());
        Ok(GetLogConfigResponse {
            level,
            ..Default::default()
        })
    }

    pub(super) async fn set_log_config_inner(
        &self,
        _: BaseController,
        request: SetLogConfigRequest,
    ) -> anyhow::Result<SetLogConfigResponse> {
        if !matches!(
            request.level.as_str(),
            "off" | "error" | "warn" | "info" | "debug" | "trace"
        ) {
            return Err(failure(
                "INVALID_ARGUMENT",
                "The log level is invalid.",
                "level",
            ));
        }
        let _guard = self.mutation_guard().await?;
        let mut transaction = self.clone();
        transaction.externally_locked = true;
        let ids = self.manager.list_network_instance_ids();
        if ids.is_empty() {
            return Err(failure(
                "NOT_FOUND",
                "The process has no persistent node configuration.",
                "meta.instance_id",
            ));
        }
        for (index, id) in ids.into_iter().enumerate() {
            let result = transaction
                .transact(
                    Some(&RequestMeta {
                        instance_id: id.to_string(),
                        ..Default::default()
                    }),
                    ConfigPatch {
                        expected_revision: self.manager.config_revision(id),
                        field_mask: vec!["log.console".into()],
                        values: Some(super::config::node_config(
                            &serde_json::json!({"log": {"console": request.level}}),
                        )?),
                        persist: true,
                        stage: true,
                        ..Default::default()
                    },
                )
                .await;
            if let Err(error) = result {
                if index > 0 {
                    return Err(failure(
                        "PARTIAL_FAILURE",
                        "The log level was saved for only part of this process. Correct the remaining configuration files.",
                        "log.console",
                    ));
                }
                return Err(error);
            }
        }
        apply_log_level(&request.level)?;
        Ok(SetLogConfigResponse::default())
    }

    pub(super) async fn clear_logs_inner(
        &self,
        _: BaseController,
        _: ClearLogsRequest,
    ) -> anyhow::Result<ClearLogsResponse> {
        tokio::task::spawn_blocking(logs::clear)
            .await
            .map_err(|error| failure("INTERNAL", &format!("Clear logs task failed: {error}"), ""))??;
        Ok(ClearLogsResponse::default())
    }

    pub(super) async fn get_acl_inner(
        &self,
        _: BaseController,
        request: GetAclRequest,
    ) -> anyhow::Result<GetAclResponse> {
        let (_, instance) = self.resolve(request.meta.as_ref())?;
        let context = instance.context()?;
        let mut acl = context.config.get_acl();
        if let Some(group) = acl
            .as_mut()
            .and_then(|acl| acl.acl_v1.as_mut())
            .and_then(|acl| acl.group.as_mut())
        {
            for declaration in &mut group.declares {
                declaration.group_secret = "[REDACTED]".into();
            }
        }
        Ok(GetAclResponse {
            acl,
            tcp_whitelist: context.config.get_tcp_whitelist(),
            udp_whitelist: context.config.get_udp_whitelist(),
            snapshot: Some(self.snapshot(&instance).await?),
            ..Default::default()
        })
    }

    pub(super) async fn get_acl_stats_inner(
        &self,
        _: BaseController,
        request: GetAclStatsRequest,
    ) -> anyhow::Result<GetAclStatsResponse> {
        let (_, instance) = self.resolve(request.meta.as_ref())?;
        Ok(GetAclStatsResponse {
            stats: Some(instance.context()?.get_acl_filter().get_stats()),
            snapshot: Some(self.snapshot(&instance).await?),
            ..Default::default()
        })
    }

    /// The caller is on this host: a loopback socket or an in-process ring channel.
    fn loopback(controller: &BaseController) -> bool {
        let Some(url) = controller
            .get_tunnel_info()
            .and_then(|info| info.remote_addr.as_ref())
            .and_then(|address| url::Url::parse(&address.url).ok())
        else {
            return false;
        };
        url.scheme() == "ring"
            || match url.host() {
                Some(url::Host::Ipv4(address)) => address.is_loopback(),
                Some(url::Host::Ipv6(address)) => address.is_loopback(),
                Some(url::Host::Domain(address)) => address
                    .parse::<std::net::IpAddr>()
                    .is_ok_and(|address| address.is_loopback()),
                None => false,
            }
    }

    /// Portal callers must be on loopback. In-process and policy-checked remote callers have no
    /// portal token.
    fn local_caller(&self, controller: &BaseController) -> anyhow::Result<()> {
        if self.token.is_some() && !Self::loopback(controller) {
            return Err(failure(
                "PERMISSION_DENIED",
                "This operation requires a loopback control channel.",
                "meta.control_token",
            ));
        }
        Ok(())
    }

    fn authorize_admin(
        &self,
        controller: &BaseController,
        instance: &ControlInstance,
        meta: Option<&RequestMeta>,
    ) -> anyhow::Result<()> {
        let context = instance.context()?;
        let remote_is_loopback = Self::loopback(controller);
        let expected = context
            .get_network_identity()
            .network_secret
            .unwrap_or_default();
        let valid = meta.is_some_and(|meta| {
            crate::common::verify_slices_are_equal(meta.admin_token.as_bytes(), expected.as_bytes())
                .is_ok()
        });
        // A loopback caller with the control token can already replace the network secret, so
        // the token grants credential administration too.
        let token_holder = remote_is_loopback && self.token.is_some();
        if (!remote_is_loopback && self.token.is_some())
            || expected.is_empty()
            || !(valid || token_holder)
        {
            return Err(failure(
                "PERMISSION_DENIED",
                "Credential administration requires a loopback channel and a valid administrator token.",
                "meta.admin_token",
            ));
        }
        Ok(())
    }

    pub(super) async fn list_credentials_inner(
        &self,
        controller: BaseController,
        request: ListCredentialsRequest,
    ) -> anyhow::Result<ListCredentialsResponse> {
        let (id, instance) = self.resolve(request.meta.as_ref())?;
        self.authorize_admin(&controller, &instance, request.meta.as_ref())?;
        let mut rows = instance
            .context()?
            .get_credential_manager()
            .list_credentials();
        rows.sort_unstable_by(|left, right| left.credential_id.cmp(&right.credential_id));
        let stamp = stamp(
            "credentials",
            id,
            0,
            rows.iter()
                .map(|credential| {
                    (
                        &credential.credential_id,
                        &credential.certificate_id,
                        credential.expiry_unix,
                    )
                })
                .collect::<Vec<_>>(),
        );
        let (credentials, next_page_token) = page(rows, request.page, &stamp)?;
        Ok(ListCredentialsResponse {
            credentials,
            next_page_token,
            snapshot: Some(self.snapshot(&instance).await?),
            ..Default::default()
        })
    }

    pub(super) async fn issue_credential_inner(
        &self,
        controller: BaseController,
        request: IssueCredentialRequest,
    ) -> anyhow::Result<IssueCredentialResponse> {
        let (_, instance) = self.resolve(request.meta.as_ref())?;
        self.authorize_admin(&controller, &instance, request.meta.as_ref())?;
        if request.ttl_seconds <= 0 {
            return Err(failure(
                "INVALID_ARGUMENT",
                "The credential lifetime must be positive.",
                "ttl_seconds",
            ));
        }
        let context = instance.context()?;
        if context.config.get_credential_file().is_none() {
            return Err(failure(
                "INVALID_ARGUMENT",
                "Set network.credential_file before issuing credentials.",
                "network.credential_file",
            ));
        }
        let (credential_id, credential_secret) = context
            .get_credential_manager()
            .generate_credential_bundle(
                request.groups,
                request.allow_relay,
                request.allowed_proxy_cidrs,
                std::time::Duration::from_secs(request.ttl_seconds as u64),
                request.credential_id,
                request.reusable.unwrap_or(true),
            )?;
        context.issue_event(crate::common::global_ctx::GlobalCtxEvent::CredentialChanged);
        Ok(IssueCredentialResponse {
            credential_id,
            credential_secret,
            ..Default::default()
        })
    }

    pub(super) async fn revoke_credential_inner(
        &self,
        controller: BaseController,
        request: RevokeCredentialRequest,
    ) -> anyhow::Result<RevokeCredentialResponse> {
        let (_, instance) = self.resolve(request.meta.as_ref())?;
        self.authorize_admin(&controller, &instance, request.meta.as_ref())?;
        let context = instance.context()?;
        if context.config.get_credential_file().is_none() {
            return Err(failure(
                "INVALID_ARGUMENT",
                "Set network.credential_file before revoking credentials.",
                "network.credential_file",
            ));
        }
        let revoked = context
            .get_credential_manager()
            .try_revoke_credential(&request.credential_id)?;
        if revoked {
            context.issue_event(crate::common::global_ctx::GlobalCtxEvent::CredentialChanged);
        }
        Ok(RevokeCredentialResponse {
            revoked,
            ..Default::default()
        })
    }

    pub(super) async fn create_join_code_inner(
        &self,
        controller: BaseController,
        request: CreateJoinCodeRequest,
    ) -> anyhow::Result<CreateJoinCodeResponse> {
        let (_, instance) = self.resolve(request.meta.as_ref())?;
        self.local_caller(&controller)?;
        if request.use_credential {
            self.authorize_admin(&controller, &instance, request.meta.as_ref())?;
        }
        let context = instance.context()?;
        let identity = context.get_network_identity();
        let offline_retention = request
            .offline_retention
            .unwrap_or(crate::common::config::DEFAULT_OFFLINE_RETENTION);
        crate::common::config::validate_offline_retention(offline_retention).map_err(|error| {
            failure("INVALID_ARGUMENT", &error.to_string(), "offline_retention")
        })?;
        let admission = context
            .get_flags()
            .camouflage_config()
            .admission_secret
            .clone();
        let trackers =
            if !request.use_credential && request.trackers.is_empty() && request.peers.is_empty() {
                let configured: Vec<String> = context
                    .config
                    .get_tracker_discovery()
                    .map(|cfg| {
                        cfg.trackers
                            .into_iter()
                            .chain(cfg.private_trackers)
                            .map(|url| url.to_string())
                            .collect()
                    })
                    .unwrap_or_default();
                if configured.is_empty() {
                    crate::common::join_code::DEFAULT_TRACKERS
                        .iter()
                        .map(|url| (*url).to_owned())
                        .collect()
                } else {
                    configured
                }
            } else {
                request.trackers
            };
        let mut join = crate::common::join_code::JoinCode {
            network: identity.network_name.clone(),
            secret: None,
            credential: None,
            admission: (!admission.is_empty()).then_some(admission),
            peers: request.peers,
            trackers,
            offline_retention,
        };
        let mut response = CreateJoinCodeResponse {
            network_name: identity.network_name,
            offline_retention,
            ..Default::default()
        };
        if request.use_credential {
            if join.admission.is_none() {
                return Err(failure(
                    "INVALID_ARGUMENT",
                    "Set camouflage.admission_secret on this issuer first. Credential machines hold no network secret, so transport admission needs a separate secret.",
                    "camouflage.admission_secret",
                ));
            }
            if request.ttl_seconds <= 0 {
                return Err(failure(
                    "INVALID_ARGUMENT",
                    "The credential lifetime must be positive.",
                    "ttl_seconds",
                ));
            }
            if context.config.get_credential_file().is_none() {
                return Err(failure(
                    "INVALID_ARGUMENT",
                    "Set network.credential_file before issuing credentials.",
                    "network.credential_file",
                ));
            }
            let (credential_id, bundle) = context
                .get_credential_manager()
                .generate_credential_bundle(
                    request.groups,
                    false,
                    Vec::new(),
                    std::time::Duration::from_secs(request.ttl_seconds as u64),
                    None,
                    request.reusable,
                )
                .map_err(|error| {
                    failure("INVALID_ARGUMENT", &error.to_string(), "use_credential")
                })?;
            context.issue_event(crate::common::global_ctx::GlobalCtxEvent::CredentialChanged);
            response.credential_id = credential_id;
            response.expires_unix = chrono::Utc::now()
                .timestamp()
                .saturating_add(request.ttl_seconds);
            join.credential = Some(bundle);
        } else {
            let Some(secret) = identity.network_secret.filter(|secret| !secret.is_empty()) else {
                return Err(failure(
                    "INVALID_ARGUMENT",
                    "This node holds no network secret. Create a credential join code on the credential issuer.",
                    "use_credential",
                ));
            };
            join.secret = Some(secret);
        }
        response.code = join
            .encode()
            .map_err(|error| failure("INVALID_ARGUMENT", &format!("{error:#}"), "peers"))?;
        Ok(response)
    }

    pub(super) async fn list_port_forwards_inner(
        &self,
        _: BaseController,
        request: ListPortForwardsRequest,
    ) -> anyhow::Result<ListPortForwardsResponse> {
        let (_, instance) = self.resolve(request.meta.as_ref())?;
        let port_forwards = instance
            .context()?
            .config
            .get_port_forwards()
            .into_iter()
            .map(Into::into)
            .collect();
        Ok(ListPortForwardsResponse {
            port_forwards,
            snapshot: Some(self.snapshot(&instance).await?),
            ..Default::default()
        })
    }
}
