use std::collections::BTreeSet;
use std::sync::{Arc, Weak};

use crate::common::global_ctx::{ArcGlobalCtx, GlobalCtxEvent};
use crate::peers::peer_manager::PeerManager;
use quanta::Instant;
use tokio_util::task::AbortOnDropHandle;

/// ProxyCidrsMonitor monitors changes in IPv4 and IPv6 proxy CIDRs from peer routes
/// and manual route overrides, emitting GlobalCtxEvent::ProxyCidrsUpdated with added/removed diffs.
pub struct ProxyCidrsMonitor {
    peer_mgr: Weak<PeerManager>,
    global_ctx: ArcGlobalCtx,
}

impl ProxyCidrsMonitor {
    pub fn new(peer_mgr: Arc<PeerManager>, global_ctx: ArcGlobalCtx) -> Self {
        Self {
            peer_mgr: Arc::downgrade(&peer_mgr),
            global_ctx,
        }
    }

    /// Collects current IPv4 + IPv6 proxy_cidrs from peer routes and manual routes.
    /// Static helper used for initial sync or recovery after Lagged errors.
    pub async fn diff_proxy_cidrs(
        peer_mgr: &PeerManager,
        global_ctx: &ArcGlobalCtx,
        cur_proxy_cidrs: &BTreeSet<cidr::IpCidr>,
    ) -> (
        BTreeSet<cidr::IpCidr>,
        Vec<cidr::IpCidr>,
        Vec<cidr::IpCidr>,
    ) {
        let enable_ipv6 = global_ctx.get_flags().enable_ipv6;
        let proxy_cidrs: BTreeSet<cidr::IpCidr> =
            if let Some(routes) = global_ctx.config.get_routes() {
                routes
                    .into_iter()
                    .filter(|cidr| enable_ipv6 || cidr.is_ipv4())
                    .collect()
            } else {
                let mut set: BTreeSet<cidr::IpCidr> = peer_mgr
                    .list_proxy_cidrs()
                    .await
                    .into_iter()
                    .map(cidr::IpCidr::V4)
                    .collect();
                if enable_ipv6 {
                    set.extend(
                        peer_mgr
                            .list_proxy_cidrs_v6()
                            .await
                            .into_iter()
                            .map(cidr::IpCidr::V6),
                    );
                }
                set
            };

        if cur_proxy_cidrs == &proxy_cidrs {
            return (proxy_cidrs, Vec::new(), Vec::new());
        }
        let added = proxy_cidrs.difference(cur_proxy_cidrs).copied().collect();
        let removed = cur_proxy_cidrs.difference(&proxy_cidrs).copied().collect();

        (proxy_cidrs, added, removed)
    }

    /// Starts monitoring proxy_cidrs changes and emits events with diffs.
    /// Wakes immediately on local config changes or event bus notifications instead of 1s idle polling.
    pub fn start(self) -> AbortOnDropHandle<()> {
        AbortOnDropHandle::new(tokio::spawn(async move {
            let mut cur_proxy_cidrs = BTreeSet::new();
            let mut last_update = None::<Instant>;
            let mut config_rx = self.global_ctx.config.config_watch();
            let mut events = self.global_ctx.subscribe();

            loop {
                let mut force_check = false;
                tokio::select! {
                    changed = config_rx.changed() => {
                        if changed.is_err() {
                            break;
                        }
                        force_check = true;
                    }
                    event = events.recv() => {
                        match event {
                            Ok(GlobalCtxEvent::ConfigPatched | GlobalCtxEvent::PeerAdded(_) | GlobalCtxEvent::PeerRemoved(_)) => {
                                force_check = true;
                            }
                            Ok(_) => continue,
                            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                                events = events.resubscribe();
                                force_check = true;
                            }
                            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
                        }
                    }
                    _ = tokio::time::sleep(std::time::Duration::from_secs(5)) => {}
                }

                let Some(peer_mgr) = self.peer_mgr.upgrade() else {
                    tracing::warn!("peer manager dropped, stopping ProxyCidrsMonitor");
                    break;
                };

                let last_update_time = peer_mgr.get_route_peer_info_last_update_time().await;
                if !force_check && last_update == Some(last_update_time) {
                    continue;
                }
                last_update = Some(last_update_time);

                let (new_proxy_cidrs, added, removed) =
                    Self::diff_proxy_cidrs(peer_mgr.as_ref(), &self.global_ctx, &cur_proxy_cidrs)
                        .await;

                cur_proxy_cidrs = new_proxy_cidrs;

                if added.is_empty() && removed.is_empty() {
                    continue;
                }
                self.global_ctx
                    .issue_event(GlobalCtxEvent::ProxyCidrsUpdated(added, removed));
            }
        }))
    }
}
