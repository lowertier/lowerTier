use std::sync::Arc;

use crate::{
    instance_manager::NetworkInstanceManager,
    proto::{
        api::control::v1::*,
        rpc_types::{controller::BaseController, error::Result},
    },
};

pub(crate) type StatsCache = Arc<
    std::sync::Mutex<
        std::collections::BTreeMap<
            uuid::Uuid,
            (u32, i64, Vec<crate::proto::api::instance::MetricSnapshot>),
        >,
    >,
>;

pub(crate) mod config;
mod instance;
pub(crate) mod logs;
pub(crate) mod machines;
pub(crate) mod maintenance;
pub mod policy;
mod read;
pub(crate) mod remote;
#[cfg(unix)]
mod ssh;
pub(crate) mod token;
mod watch;
pub use instance::ControlInstance;
pub use token::ControlToken;

#[derive(Clone)]
pub struct ControlPlaneService {
    manager: Arc<NetworkInstanceManager>,
    token: Option<Arc<ControlToken>>,
    epoch: uuid::Uuid,
    externally_locked: bool,
    from_file: bool,
    stats: StatsCache,
}

#[derive(Debug, thiserror::Error)]
#[error("{0:?}")]
struct Failure(ApiError);

fn failure(code: &str, message: &str, field_path: &str) -> anyhow::Error {
    Failure(ApiError {
        code: code.to_ascii_lowercase(),
        message: message.into(),
        field_path: field_path.into(),
        retryable: matches!(code, "UNAVAILABLE" | "DEADLINE_EXCEEDED"),
    })
    .into()
}

fn api_error(error: anyhow::Error) -> ApiError {
    match error.downcast::<Failure>() {
        Ok(failure) => failure.0,
        Err(_) => ApiError {
            code: "internal".into(),
            message: "The control operation failed.".into(),
            ..Default::default()
        },
    }
}

impl ControlPlaneService {
    /// Create a token-protected service for daemon requests.
    pub fn new(manager: Arc<NetworkInstanceManager>, token: ControlToken) -> Self {
        Self {
            stats: manager.control_stats.clone(),
            manager,
            token: Some(Arc::new(token)),
            epoch: *std::sync::LazyLock::force(&watch::PROCESS_EPOCH),
            externally_locked: false,
            from_file: false,
        }
    }

    /// Create a service for trusted callers that own this manager.
    ///
    /// The caller must authenticate requests received from external clients.
    pub fn for_owned_instances(manager: Arc<NetworkInstanceManager>) -> Self {
        Self {
            stats: manager.control_stats.clone(),
            manager,
            token: None,
            epoch: *std::sync::LazyLock::force(&watch::PROCESS_EPOCH),
            externally_locked: false,
            from_file: false,
        }
    }

    /// Accept trusted owned calls, or require the token configured for this service.
    fn authorize(&self, meta: Option<&RequestMeta>) -> std::result::Result<(), ApiError> {
        if self
            .token
            .as_ref()
            .is_none_or(|token| meta.is_some_and(|meta| token.matches(&meta.control_token)))
        {
            return Ok(());
        }
        Err(ApiError {
            code: "permission_denied".into(),
            message: "A valid control token is required.".into(),
            field_path: "meta.control_token".into(),
            retryable: false,
        })
    }

    /// Acquire the manager lock unless owned dispatch already holds it.
    ///
    /// Returning no guard prevents nested acquisition of the same mutex.
    async fn mutation_guard(&self) -> anyhow::Result<Option<tokio::sync::OwnedMutexGuard<()>>> {
        let guard = if self.externally_locked {
            None
        } else {
            Some(self.manager.remote_mutation_lock().lock_owned().await)
        };
        if self.manager.is_shutting_down() {
            return Err(failure("UNAVAILABLE", "The process is shutting down.", ""));
        }
        Ok(guard)
    }
}

/// Dispatch an owned control request and release its mutation guard on completion.
pub async fn call_owned_json(
    manager: &Arc<NetworkInstanceManager>,
    service_name: &str,
    method_name: &str,
    domain_name: Option<&str>,
    payload: serde_json::Value,
) -> Result<serde_json::Value> {
    Ok(
        call_owned_json_locked(manager, service_name, method_name, domain_name, payload)
            .await?
            .0,
    )
}

/// Dispatch an owned control request and return its mutation guard.
///
/// Reject a nonempty domain or an unknown service or method before locking.
/// `WatchChanges` waits without the lock, so writers can publish changes during the wait.
/// Other methods retain the guard until the owned adapter completes lifecycle cleanup.
pub async fn call_owned_json_locked(
    manager: &Arc<NetworkInstanceManager>,
    service_name: &str,
    method_name: &str,
    domain_name: Option<&str>,
    payload: serde_json::Value,
) -> Result<(serde_json::Value, Option<tokio::sync::OwnedMutexGuard<()>>)> {
    let error = if service_name != "api.control.v1.ControlPlaneV1Rpc" {
        Some(failure(
            "INVALID_ARGUMENT",
            "The control service name is invalid.",
            "service_name",
        ))
    } else if !read::METHODS.contains(&method_name) {
        Some(failure(
            "INVALID_ARGUMENT",
            "The control method name is invalid.",
            "method_name",
        ))
    } else if domain_name.is_some_and(|domain| !domain.is_empty()) {
        Some(failure(
            "INVALID_ARGUMENT",
            "The control service has no domain.",
            "domain_name",
        ))
    } else {
        None
    };
    if let Some(error) = error {
        return Ok((serde_json::json!({"error": api_error(error)}), None));
    }
    let guard = if method_name == "WatchChanges" {
        None
    } else {
        Some(manager.remote_mutation_lock().lock_owned().await)
    };
    let mut service = ControlPlaneService::for_owned_instances(manager.clone());
    service.externally_locked = guard.is_some();
    let response = match service
        .json_call_method(BaseController::default(), method_name, payload)
        .await
    {
        Ok(response) => response,
        Err(error) => serde_json::json!({"error": ApiError::from(error)}),
    };
    Ok((response, guard))
}

macro_rules! control_service {
    ($($method:ident, $request:ident, $response:ident, $inner:ident;)*) => {
        #[async_trait::async_trait]
        impl ControlPlaneV1Rpc for ControlPlaneService {
            type Controller = BaseController;
            $(
                async fn $method(&self, controller: BaseController, request: $request) -> Result<$response> {
                    if let Err(error) = self.authorize(request.meta.as_ref()) {
                        return Ok($response { error: Some(error), ..Default::default() });
                    }
                    match self.$inner(controller, request).await {
                        Ok(response) => Ok(response),
                        Err(error) => Ok($response { error: Some(api_error(error)), ..Default::default() }),
                    }
                }
            )*
            async fn get_capabilities(&self, _: BaseController, request: GetCapabilitiesRequest) -> Result<GetCapabilitiesResponse> {
                if let Err(error) = self.authorize(request.meta.as_ref()) {
                    return Ok(GetCapabilitiesResponse { error: Some(error), ..Default::default() });
                }
                Ok(GetCapabilitiesResponse {
                    api_version: "1".into(),
                    methods: read::METHODS.iter().map(|method| (*method).into()).collect(),
                    max_page_size: 256,
                    max_watch_wait_ms: 20_000,
                    apply_classes: vec!["live".into(), "new_connection".into(), "restart".into()],
                    resources: watch::RESOURCES.iter().map(|resource| (*resource).into()).collect(),
                    ..Default::default()
                })
            }
        }
    };
}

control_service! {
    call_remote, CallRemoteRequest, CallRemoteResponse, call_remote_inner;
    list_instances, ListInstancesRequest, ListInstancesResponse, list_instances_inner;
    get_node, GetNodeRequest, GetNodeResponse, get_node_inner;
    list_peers, ListPeersRequest, ListPeersResponse, list_peers_inner;
    list_routes, ListRoutesRequest, ListRoutesResponse, list_routes_inner;
    list_paths, ListPathsRequest, ListPathsResponse, list_paths_inner;
    get_subnets, GetSubnetsRequest, GetSubnetsResponse, get_subnets_inner;
    get_l2, GetL2Request, GetL2Response, get_l2_inner;
    get_discovery, GetDiscoveryRequest, GetDiscoveryResponse, get_discovery_inner;
    list_listeners, ListListenersRequest, ListListenersResponse, list_listeners_inner;
    get_stats, GetStatsRequest, GetStatsResponse, get_stats_inner;
    get_prometheus, GetPrometheusRequest, GetPrometheusResponse, get_prometheus_inner;
    read_logs, ReadLogsRequest, ReadLogsResponse, read_logs_inner;
    get_log_config, GetLogConfigRequest, GetLogConfigResponse, get_log_config_inner;
    set_log_config, SetLogConfigRequest, SetLogConfigResponse, set_log_config_inner;
    clear_logs, ClearLogsRequest, ClearLogsResponse, clear_logs_inner;
    get_acl, GetAclRequest, GetAclResponse, get_acl_inner;
    get_acl_stats, GetAclStatsRequest, GetAclStatsResponse, get_acl_stats_inner;
    list_credentials, ListCredentialsRequest, ListCredentialsResponse, list_credentials_inner;
    issue_credential, IssueCredentialRequest, IssueCredentialResponse, issue_credential_inner;
    revoke_credential, RevokeCredentialRequest, RevokeCredentialResponse, revoke_credential_inner;
    create_join_code, CreateJoinCodeRequest, CreateJoinCodeResponse, create_join_code_inner;
    forget_machine, ForgetMachineRequest, ForgetMachineResponse, forget_machine_inner;
    list_offline_machines, ListOfflineMachinesRequest, ListOfflineMachinesResponse, list_offline_machines_inner;
    list_port_forwards, ListPortForwardsRequest, ListPortForwardsResponse, list_port_forwards_inner;
    watch_changes, WatchChangesRequest, WatchChangesResponse, watch_changes_inner;
    get_config, GetConfigRequest, GetConfigResponse, get_config_inner;
    validate_config, ValidateConfigRequest, ValidateConfigResponse, validate_config_inner;
    patch_config, PatchConfigRequest, PatchConfigResponse, patch_config_inner;
    get_relay, GetRelayRequest, GetRelayResponse, get_relay_inner;
    get_camouflage, GetCamouflageRequest, GetCamouflageResponse, get_camouflage_inner;
    create_instance, CreateInstanceRequest, CreateInstanceResponse, create_instance_inner;
    start_instance, StartInstanceRequest, StartInstanceResponse, start_instance_inner;
    stop_instance, StopInstanceRequest, StopInstanceResponse, stop_instance_inner;
    delete_instance, DeleteInstanceRequest, DeleteInstanceResponse, delete_instance_inner;
    set_acl, SetAclRequest, SetAclResponse, set_acl_inner;
    put_port_forward, PutPortForwardRequest, PutPortForwardResponse, put_port_forward_inner;
    delete_port_forward, DeletePortForwardRequest, DeletePortForwardResponse, delete_port_forward_inner;
}

#[cfg(test)]
mod tests {
    use super::*;

    fn values(text: &str) -> Option<NodeConfig> {
        Some(NodeConfig { toml: text.into() })
    }

    fn table(config: Option<NodeConfig>) -> toml::Table {
        config.unwrap().toml.parse().unwrap()
    }

    fn lookup<'a>(table: &'a toml::Table, path: &str) -> Option<&'a toml::Value> {
        let (parent, key) = match path.rsplit_once('.') {
            Some((parent, key)) => (lookup(table, parent)?.as_table()?, key),
            None => (table, path),
        };
        parent.get(key)
    }

    #[tokio::test]
    async fn invalid_json_input_stays_distinct_from_rpc_packet_errors() {
        use crate::{cli::error::CliError, proto::rpc_types::error::Error as RpcError};

        let service =
            ControlPlaneService::for_owned_instances(Arc::new(NetworkInstanceManager::new()));
        let error = service
            .json_call_method(
                BaseController::default(),
                "GetNode",
                serde_json::json!({"meta": []}),
            )
            .await
            .unwrap_err();
        assert!(matches!(&error, RpcError::InvalidJsonRequest(_)));
        let input = CliError::from(error);
        assert_eq!(input.0.code, "invalid_argument");
        assert_eq!(input.0.field_path, "body");
        let packet = CliError::from(RpcError::MalformatRpcPacket("invalid daemon reply".into()));
        assert_eq!(packet.0.code, "internal");
        assert!(packet.0.field_path.is_empty());
        let unavailable = CliError::from(RpcError::Shutdown);
        assert_eq!(unavailable.0.code, "unavailable");
        assert!(unavailable.0.retryable);
        let owned = call_owned_json(
            &service.manager,
            "api.control.v1.ControlPlaneV1Rpc",
            "GetNode",
            None,
            serde_json::json!({"meta": []}),
        )
        .await
        .unwrap();
        assert_eq!(owned["error"]["code"], "invalid_argument");
        assert_eq!(owned["error"]["field_path"], "body");
    }

    fn runtime_test_config() -> crate::common::config::TomlConfigLoader {
        crate::common::config::TomlConfigLoader::new_from_str(
            r#"
[node]
threads = 1
[transport]
listen = []
prefer = "h2"
protocols = ["h2"]
[tun]
mode = "none"
ipv6 = false
[nat]
p2p = "off"
stun = []
stun_v6 = []
stun_tcp = []
[gui]
enabled = false
"#,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn configuration_reply_publishes_connectors_before_returning() {
        use crate::common::config::{ConfigFileControl, ConfigLoader as _};

        let config = runtime_test_config();
        let id = config.get_id();
        let manager = Arc::new(NetworkInstanceManager::new());
        manager
            .run_network_instance(config, false, ConfigFileControl::STATIC_CONFIG)
            .unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            while manager.get_instance_service(&id).is_none() {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let mut service = ControlPlaneService::for_owned_instances(manager.clone());
        service.from_file = true;
        let connectors = manager
            .get_instance_service(&id)
            .unwrap()
            .connectors()
            .unwrap();
        for (revision, port) in [(1, 9), (2, 10)] {
            let uri = format!("h2://127.0.0.1:{port}");
            let response = service
                .patch_config(
                    BaseController::default(),
                    PatchConfigRequest {
                        meta: Some(RequestMeta {
                            instance_id: id.to_string(),
                            ..Default::default()
                        }),
                        patch: Some(ConfigPatch {
                            expected_revision: revision,
                            field_mask: vec!["peer".into()],
                            values: values(&format!("[[peer]]\nuri = \"{uri}\"\n")),
                            ..Default::default()
                        }),
                    },
                )
                .await
                .unwrap();
            assert!(response.error.is_none(), "{:?}", response.error);
            assert_eq!(response.result.unwrap().revision, revision + 1);
            assert!(
                connectors.list_connectors().await.iter().any(|connector| {
                    connector
                        .url
                        .as_ref()
                        .is_some_and(|url| url::Url::from(url.clone()).as_str() == uri)
                }),
                "Revision {} returned before connector {uri} was registered",
                revision + 1,
            );
        }
        drop(connectors);
        manager.delete_network_instance(vec![id]).unwrap();
    }

    #[tokio::test]
    async fn log_failure_preserves_committed_revision_and_connectors() {
        use crate::common::config::{ConfigFileControl, ConfigLoader as _};
        use std::time::Duration;

        // The subprocess isolates the failed global logger from other tests.
        const CHILD: &str = "LOWERTIER_LOG_FAILURE_TEST_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let output = tokio::time::timeout(
                Duration::from_secs(30),
                tokio::process::Command::new(std::env::current_exe().unwrap())
                    .args([
                        "--exact",
                        "rpc_service::control::tests::log_failure_preserves_committed_revision_and_connectors",
                        "--nocapture",
                    ])
                    .env(CHILD, "1")
                    .kill_on_drop(true)
                    .output(),
            )
            .await
            .unwrap()
            .unwrap();
            assert!(
                output.status.success(),
                "{}\n{}",
                String::from_utf8_lossy(&output.stdout),
                String::from_utf8_lossy(&output.stderr),
            );
            return;
        }

        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("node.toml");
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let uri = format!("h2://{}", listener.local_addr().unwrap());
        let config = runtime_test_config();
        let id = config.get_id();
        let manager = Arc::new(NetworkInstanceManager::new());
        manager
            .run_network_instance(
                config,
                false,
                ConfigFileControl::new(Some(path.clone()), 0u8.into()),
            )
            .unwrap();
        maintenance::wait_ready(&manager, id).await.unwrap();
        let (sender, receiver) = std::sync::mpsc::channel();
        drop(receiver);
        crate::rpc_service::logger::LOGGER_LEVEL_SENDER
            .set(std::sync::Mutex::new(sender))
            .unwrap();
        let service = ControlPlaneService::for_owned_instances(manager.clone());
        let response = service
            .patch_config(
                BaseController::default(),
                PatchConfigRequest {
                    meta: Some(RequestMeta {
                        instance_id: id.to_string(),
                        ..Default::default()
                    }),
                    patch: Some(ConfigPatch {
                        expected_revision: 1,
                        field_mask: vec!["peer".into(), "log.console".into()],
                        values: values(&format!(
                            "[[peer]]\nuri = \"{uri}\"\n[log]\nconsole = \"debug\"\n"
                        )),
                        ..Default::default()
                    }),
                },
            )
            .await
            .unwrap();
        let error = response.error.unwrap();
        assert_eq!(error.code, "unavailable");
        assert_eq!(error.field_path, "log.console");
        let state = manager.control_configs.lock().unwrap()[&id].clone();
        assert_eq!(state.revision, 2);
        assert!(manager.reload_errors.lock().unwrap().contains_key(&id));
        assert!(std::fs::read_to_string(path).unwrap().contains(&uri));
        assert_eq!(
            manager
                .get_instance_config(&id)
                .unwrap()
                .get_log_config()
                .console
                .as_deref(),
            Some("debug"),
        );
        let connectors = manager
            .get_instance_service(&id)
            .unwrap()
            .connectors()
            .unwrap();
        assert!(connectors.list_connectors().await.iter().any(|connector| {
            connector
                .url
                .as_ref()
                .is_some_and(|url| url::Url::from(url.clone()).as_str() == uri)
        }));
        drop(connectors);
        manager.delete_network_instance(vec![id]).unwrap();
        tokio::time::timeout(Duration::from_secs(5), manager.wait())
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn portal_requires_token_and_lists_two_node_resources() {
        use crate::{
            common::config::{ConfigFileControl, ConfigLoader, TomlConfigLoader},
            instance::instance::InstanceRpcServerHook,
            peers::tests::{connect_peer_manager, wait_route_appear},
            proto::rpc_impl::standalone::{StandAloneClient, StandAloneServer},
            tunnel::tcp::{TcpTunnelConnector, TcpTunnelListener},
        };

        let dir = tempfile::tempdir().unwrap();
        let token_path = dir.path().join("control.token");
        let token = ControlToken::load_or_create(&token_path, None).unwrap();
        let control_token = std::fs::read_to_string(&token_path)
            .unwrap()
            .trim()
            .to_owned();
        let manager = Arc::new(NetworkInstanceManager::new());
        let mut ids = Vec::new();
        for name in ["rpc-a", "rpc-b"] {
            let config = TomlConfigLoader::new_from_str(
                r#"
[node]
threads = 1
[network]
name = "rpc-test"
secret = "rpc-test-secret"
[transport]
listen = []
[tun]
mode = "none"
ipv6 = false
[nat]
p2p = "off"
udp_punch = false
tcp_punch = false
stun = []
stun_v6 = []
stun_tcp = []
[acl.acl_v1.group]
declares = [{ group_name = "admin", group_secret = "rpc-group-secret" }]
"#,
            )
            .unwrap();
            config.set_id(uuid::Uuid::new_v4());
            config.set_inst_name(name.into());
            ids.push(
                manager
                    .run_network_instance(config, false, ConfigFileControl::STATIC_CONFIG)
                    .unwrap(),
            );
        }
        tokio::time::timeout(std::time::Duration::from_secs(15), async {
            while ids
                .iter()
                .any(|id| manager.get_instance_service(id).is_none())
            {
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        })
        .await
        .unwrap();
        let a = manager
            .get_instance_service(&ids[0])
            .unwrap()
            .peers()
            .unwrap();
        let b = manager
            .get_instance_service(&ids[1])
            .unwrap()
            .peers()
            .unwrap();
        connect_peer_manager(a.clone(), b.clone()).await;
        wait_route_appear(a.clone(), b.clone()).await.unwrap();

        let socket = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = socket.local_addr().unwrap();
        drop(socket);
        let uri: url::Url = format!("h2://{address}").parse().unwrap();
        assert!(
            TcpTunnelListener::new_local_service("h2://192.0.2.1:15888".parse().unwrap()).is_err()
        );
        let mut server =
            StandAloneServer::new(TcpTunnelListener::new_local_service(uri.clone()).unwrap());
        server.set_hook(Arc::new(InstanceRpcServerHook::new(None)));
        crate::rpc_service::api::register_api_rpc_service(&manager, server.registry(), token);
        server.serve().await.unwrap();
        for _ in 0..3 {
            let mut probe = StandAloneClient::new(TcpTunnelConnector::new(uri.clone()));
            let rpc = probe
                .scoped_client::<ControlPlaneV1RpcClientFactory<BaseController>>(String::new())
                .await
                .unwrap();
            let reply = rpc
                .get_capabilities(BaseController::default(), GetCapabilitiesRequest::default())
                .await
                .unwrap();
            assert_eq!(reply.error.unwrap().code, "permission_denied");
        }
        let mut client = StandAloneClient::new(TcpTunnelConnector::new(uri));
        let service = client
            .scoped_client::<ControlPlaneV1RpcClientFactory<BaseController>>(String::new())
            .await
            .unwrap();
        let response = service
            .get_capabilities(BaseController::default(), GetCapabilitiesRequest::default())
            .await
            .unwrap();
        assert_eq!(response.error.unwrap().code, "permission_denied");
        let meta = Some(RequestMeta {
            instance_id: ids[0].to_string(),
            control_token,
            ..Default::default()
        });
        let peers = service
            .list_peers(
                BaseController::default(),
                ListPeersRequest {
                    meta: meta.clone(),
                    page: None,
                },
            )
            .await
            .unwrap();
        assert!(peers.error.is_none(), "{:?}", peers.error);
        let peer = peers
            .peers
            .iter()
            .find(|peer| peer.peer_id == b.my_peer_id())
            .unwrap();
        assert!(peer.direct_link_auth.is_some());
        assert_eq!(peer.end_to_end_session_ready, Some(true));
        let routing_auth = peer.route.as_ref().unwrap().secure_auth_level;
        assert_eq!(peer.routing_authority_auth, Some(routing_auth));

        // A data-plane session must not elevate the independent routing proof.
        // Invalidating that session must immediately withdraw its ready status.
        use crate::peers::peer_session::{PeerSession, SessionKey};
        let session = Arc::new(PeerSession::new(
            b.my_peer_id(),
            PeerSession::new_root_key(),
            1,
            0,
            "chacha20-poly1305".into(),
            "chacha20-poly1305".into(),
            Some(peer.peer_key.clone().try_into().unwrap()),
        ));
        a.get_peer_session_store().insert_session(
            SessionKey::new(a.get_global_ctx().get_network_name(), b.my_peer_id()),
            session.clone(),
        );
        for ready in [Some(true), None] {
            if ready.is_none() {
                session.invalidate();
            }
            let response = service
                .list_peers(
                    BaseController::default(),
                    ListPeersRequest {
                        meta: meta.clone(),
                        page: None,
                    },
                )
                .await
                .unwrap();
            assert!(response.error.is_none(), "{:?}", response.error);
            let peer = response
                .peers
                .iter()
                .find(|peer| peer.peer_id == b.my_peer_id())
                .unwrap();
            assert_eq!(peer.end_to_end_session_ready, ready);
            assert_eq!(peer.routing_authority_auth, Some(routing_auth));
            assert!(peer.direct_link_auth.is_some());
        }
        let routes = service
            .list_routes(
                BaseController::default(),
                ListRoutesRequest {
                    meta: meta.clone(),
                    page: None,
                    include_paths: true,
                },
            )
            .await
            .unwrap();
        assert!(routes.error.is_none(), "{:?}", routes.error);
        assert!(routes.routes.iter().any(|route| {
            route
                .route
                .as_ref()
                .is_some_and(|route| route.peer_id == b.my_peer_id())
        }));
        let selected = routes
            .routes
            .iter()
            .find(|route| route.route.as_ref().unwrap().peer_id == b.my_peer_id())
            .unwrap();
        assert_eq!(selected.path_peer_ids, vec![a.my_peer_id(), b.my_peer_id()]);
        let config = service
            .get_config(
                BaseController::default(),
                GetConfigRequest { meta: meta.clone() },
            )
            .await
            .unwrap();
        assert!(config.error.is_none(), "{:?}", config.error);
        assert_eq!(config.snapshot.unwrap().revision, 1);
        let active = table(config.active);
        assert_eq!(
            lookup(&active, "network.secret").and_then(toml::Value::as_str),
            Some("[REDACTED]")
        );
        assert_eq!(
            lookup(&active, "acl.acl_v1.group.declares").unwrap()[0]["group_secret"].as_str(),
            Some("[REDACTED]")
        );
        let patch = ConfigPatch {
            expected_revision: 1,
            field_mask: vec!["relay.use_relays".into()],
            values: values("[relay]\nuse_relays = false\n"),
            ..Default::default()
        };
        let applied = service
            .patch_config(
                BaseController::default(),
                PatchConfigRequest {
                    meta: meta.clone(),
                    patch: Some(patch.clone()),
                },
            )
            .await
            .unwrap();
        assert!(applied.error.is_none(), "{:?}", applied.error);
        assert_eq!(applied.result.unwrap().revision, 2);
        let stale = service
            .patch_config(
                BaseController::default(),
                PatchConfigRequest {
                    meta: meta.clone(),
                    patch: Some(patch),
                },
            )
            .await
            .unwrap();
        assert_eq!(stale.error.unwrap().code, "conflict");
        let editable = manager.get_instance_config_control(&ids[0]).unwrap();
        let mut read_only = editable.clone();
        read_only.set_read_only(true);
        manager
            .set_instance_file_control(ids[0], read_only)
            .unwrap();
        let patch = ConfigPatch {
            expected_revision: 2,
            field_mask: vec!["node.hostname".into()],
            values: values("[node]\nhostname = \"unpublished\"\n"),
            persist: true,
            ..Default::default()
        };
        let failed = service
            .patch_config(
                BaseController::default(),
                PatchConfigRequest {
                    meta: meta.clone(),
                    patch: Some(patch),
                },
            )
            .await
            .unwrap();
        assert!(failed.error.is_some());
        manager.set_instance_file_control(ids[0], editable).unwrap();
        let patch = ConfigPatch {
            expected_revision: 2,
            field_mask: vec!["transport.listen".into()],
            values: values("[transport]\nlisten = [\"quic://127.0.0.1:0\"]\n"),
            ..Default::default()
        };
        let rejected = service
            .validate_config(
                BaseController::default(),
                ValidateConfigRequest {
                    meta: meta.clone(),
                    patch: Some(patch.clone()),
                },
            )
            .await
            .unwrap();
        assert!(rejected.error.is_none());
        assert_eq!(
            rejected.result.unwrap().restart_fields,
            vec!["transport.listen"]
        );
        let staged = service
            .patch_config(
                BaseController::default(),
                PatchConfigRequest {
                    meta: meta.clone(),
                    patch: Some(ConfigPatch {
                        stage: true,
                        ..patch
                    }),
                },
            )
            .await
            .unwrap();
        assert!(staged.error.is_none(), "{:?}", staged.error);
        assert_eq!(
            staged.result.unwrap().restart_fields,
            vec!["transport.listen"]
        );
        let config = service
            .get_config(
                BaseController::default(),
                GetConfigRequest { meta: meta.clone() },
            )
            .await
            .unwrap();
        assert!(config.error.is_none(), "{:?}", config.error);
        assert_eq!(config.snapshot.unwrap().revision, 3);
        let active = table(config.active);
        assert!(
            lookup(&active, "transport.listen")
                .is_none_or(|listen| listen.as_array().unwrap().is_empty())
        );
        assert!(lookup(&active, "node.hostname").is_none());
        assert_eq!(
            lookup(&table(config.desired), "transport.listen")
                .unwrap()
                .as_array()
                .unwrap()
                .len(),
            1
        );
        let validation = service
            .validate_config(
                BaseController::default(),
                ValidateConfigRequest {
                    meta: meta.clone(),
                    patch: Some(ConfigPatch {
                        expected_revision: 3,
                        field_mask: vec!["node.hostname".into()],
                        values: values("[node]\nhostname = \"rpc-host\"\n"),
                        ..Default::default()
                    }),
                },
            )
            .await
            .unwrap();
        assert!(validation.error.is_none(), "{:?}", validation.error);
        assert_eq!(
            validation.result.unwrap().restart_fields,
            vec!["transport.listen"]
        );
        let camouflage = service
            .patch_config(
                BaseController::default(),
                PatchConfigRequest {
                    meta: meta.clone(),
                    patch: Some(ConfigPatch {
                        expected_revision: 3,
                        field_mask: vec!["camouflage.http_host".into()],
                        values: values("[camouflage]\nhttp_host = \"example.test\"\n"),
                        stage: true,
                        ..Default::default()
                    }),
                },
            )
            .await
            .unwrap();
        assert!(camouflage.error.is_none(), "{:?}", camouflage.error);
        assert_eq!(
            camouflage.result.unwrap().new_connection_fields,
            vec!["camouflage.http_host"]
        );
        let camouflage = service
            .get_camouflage(
                BaseController::default(),
                GetCamouflageRequest { meta: meta.clone() },
            )
            .await
            .unwrap();
        assert!(camouflage.error.is_none(), "{:?}", camouflage.error);
        let camo_cfg = camouflage.config.unwrap();
        assert_eq!(camo_cfg.http_host, "example.test");
        assert_eq!(camo_cfg.server_names, vec!["challenges.cloudflare.com"]);
        assert_eq!(camo_cfg.wss_path, "/lowertier-transport");
        assert_eq!(camo_cfg.tcp_decoy(), "challenges.cloudflare.com:443");
        assert_eq!(camo_cfg.udp_decoy(), "challenges.cloudflare.com:443");
        let invalid = service
            .validate_config(
                BaseController::default(),
                ValidateConfigRequest {
                    meta: meta.clone(),
                    patch: Some(ConfigPatch {
                        expected_revision: 4,
                        field_mask: vec![
                            "camouflage.tls_cert".into(),
                            "camouflage.tls_key".into(),
                            "camouflage.server_names".into(),
                            "camouflage.website_root".into(),
                        ],
                        values: values(&format!(
                            "[camouflage]\ntls_cert = {:?}\ntls_key = {:?}\nserver_names = [\"example.test\"]\nwebsite_root = {:?}\n",
                            dir.path().join("missing.crt").display().to_string(),
                            dir.path().join("missing.key").display().to_string(),
                            dir.path().display().to_string(),
                        )),
                        stage: true,
                        ..Default::default()
                    }),
                },
            )
            .await
            .unwrap();
        assert_eq!(invalid.error.unwrap().code, "invalid_argument");
        use crate::proto::{common::TunnelInfo, rpc_impl::standalone::RpcServerHook};
        let hook = InstanceRpcServerHook::new(None);
        let ipv6_channel = TunnelInfo {
            remote_addr: Some("h2://[::1]:15888".parse::<url::Url>().unwrap().into()),
            ..Default::default()
        };
        assert!(hook.on_new_client(Some(ipv6_channel.clone())).await.is_ok());
        let mut admin_meta = meta.unwrap();
        let admin_service = ControlPlaneService::new(
            manager.clone(),
            ControlToken::load_or_create(&token_path, None).unwrap(),
        );
        let controller = BaseController {
            tunnel_info: Some(ipv6_channel),
            ..Default::default()
        };
        // A remote portal caller is refused even with the administrator token.
        let remote = BaseController {
            tunnel_info: Some(TunnelInfo {
                remote_addr: Some("h2://192.0.2.1:15888".parse::<url::Url>().unwrap().into()),
                ..Default::default()
            }),
            ..Default::default()
        };
        admin_meta.admin_token = "rpc-test-secret".into();
        let rejected = admin_service
            .list_credentials(
                remote,
                ListCredentialsRequest {
                    meta: Some(admin_meta.clone()),
                    page: None,
                },
            )
            .await
            .unwrap();
        assert_eq!(rejected.error.unwrap().code, "permission_denied");
        let accepted = admin_service
            .list_credentials(
                controller.clone(),
                ListCredentialsRequest {
                    meta: Some(admin_meta.clone()),
                    page: None,
                },
            )
            .await
            .unwrap();
        assert!(accepted.error.is_none(), "{:?}", accepted.error);
        // The control token alone authorizes a loopback caller: it can replace the secret anyway.
        admin_meta.admin_token.clear();
        let token_only = admin_service
            .list_credentials(
                controller.clone(),
                ListCredentialsRequest {
                    meta: Some(admin_meta.clone()),
                    page: None,
                },
            )
            .await
            .unwrap();
        assert!(token_only.error.is_none(), "{:?}", token_only.error);
        let join = admin_service
            .create_join_code(
                controller,
                CreateJoinCodeRequest {
                    meta: Some(admin_meta.clone()),
                    peers: vec!["quic://198.51.100.4:11012".into()],
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert!(join.error.is_none(), "{:?}", join.error);
        let decoded = crate::common::join_code::JoinCode::decode(&join.code).unwrap();
        assert_eq!(decoded.secret.as_deref(), Some("rpc-test-secret"));

        // Live-patch IPv4/IPv6 [[export]], [[delegate]] pools, and address.accept_delegated, then inspect GetSubnets.
        let subnets_patch = service
            .patch_config(
                BaseController::default(),
                PatchConfigRequest {
                    meta: Some(admin_meta.clone()),
                    patch: Some(ConfigPatch {
                        expected_revision: 4,
                        field_mask: vec![
                            "export".into(),
                            "delegate".into(),
                            "address.accept_delegated".into(),
                        ],
                        values: values(
                            r#"
[address]
accept_delegated = true

[[export]]
cidr = "198.51.100.0/24"

[[export]]
cidr = "fd00:40::/64"

[[delegate]]
name = "dmz-v4"
cidr = "203.0.113.0/29"
prefix_len = 32
assignments = ["peer-pin-ref=203.0.113.4/32"]

[[delegate]]
name = "site-v6"
cidr = "2001:db8:ab00::/56"
prefix_len = 64
auto = true
"#,
                        ),
                        stage: true,
                        ..Default::default()
                    }),
                },
            )
            .await
            .unwrap();
        assert!(subnets_patch.error.is_none(), "{:?}", subnets_patch.error);
        let subnets = service
            .get_subnets(
                BaseController::default(),
                GetSubnetsRequest {
                    meta: Some(admin_meta),
                },
            )
            .await
            .unwrap();
        assert!(subnets.error.is_none(), "{:?}", subnets.error);
        assert!(subnets.accept_delegated);
        assert!(
            subnets
                .exports
                .iter()
                .any(|e| e.local && e.cidr == "198.51.100.0/24" && e.family == "ipv4")
        );
        assert!(
            subnets
                .exports
                .iter()
                .any(|e| e.local && e.cidr == "fd00:40::/64" && e.family == "ipv6")
        );
        let dmz = subnets
            .pools
            .iter()
            .find(|p| p.local && p.name == "dmz-v4")
            .expect("dmz-v4 pool");
        assert_eq!(dmz.family, "ipv4");
        assert_eq!(dmz.total_slots, "6");
        assert_eq!(dmz.static_slots, 1);
        assert!(
            dmz.leases
                .iter()
                .any(|l| l.is_static && l.cidr == "203.0.113.4/32")
        );
        let v6_pool = subnets
            .pools
            .iter()
            .find(|p| p.local && p.name == "site-v6")
            .expect("site-v6 pool");
        assert_eq!(v6_pool.family, "ipv6");
        assert_eq!(v6_pool.prefix_len, 64);
        assert_eq!(v6_pool.total_slots, "256");
        assert!(v6_pool.auto);
        let stored = TomlConfigLoader::default();
        let stored_id = stored.get_id();
        let stored_path = dir.path().join("stored.toml");
        manager
            .create_network_instance(
                stored,
                ConfigFileControl::new(Some(stored_path.clone()), 0u8.into()),
            )
            .unwrap();
        let stored_meta = Some(RequestMeta {
            instance_id: stored_id.to_string(),
            ..Default::default()
        });
        let owned = ControlPlaneService::for_owned_instances(manager.clone());
        let patch = ConfigPatch {
            expected_revision: 1,
            field_mask: vec!["node.hostname".into()],
            values: values("[node]\nhostname = \"persisted-host\"\n"),
            persist: true,
            ..Default::default()
        };
        let persisted = owned
            .patch_config(
                BaseController::default(),
                PatchConfigRequest {
                    meta: stored_meta.clone(),
                    patch: Some(patch.clone()),
                },
            )
            .await
            .unwrap();
        assert!(persisted.error.is_none(), "{:?}", persisted.error);
        assert_eq!(
            TomlConfigLoader::new(&stored_path).unwrap().get_hostname(),
            "persisted-host"
        );
        std::fs::remove_file(&stored_path).unwrap();
        std::fs::create_dir(&stored_path).unwrap();
        std::fs::write(stored_path.join("entry"), "occupied").unwrap();
        let failed = owned
            .patch_config(
                BaseController::default(),
                PatchConfigRequest {
                    meta: stored_meta.clone(),
                    patch: Some(ConfigPatch {
                        expected_revision: 2,
                        values: values("[node]\nhostname = \"failed-host\"\n"),
                        ..patch
                    }),
                },
            )
            .await
            .unwrap();
        assert_eq!(failed.error.unwrap().code, "unavailable");
        let unchanged = owned
            .get_config(
                BaseController::default(),
                GetConfigRequest { meta: stored_meta },
            )
            .await
            .unwrap();
        assert_eq!(unchanged.snapshot.unwrap().revision, 2);
        assert_eq!(
            lookup(&table(unchanged.active), "node.hostname").and_then(toml::Value::as_str),
            Some("persisted-host")
        );
        for id in ids {
            manager.stop_network_instance(id).await.unwrap();
        }
    }
}
