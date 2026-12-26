//! `lowertier gui`: a browser interface served on loopback by the CLI process.
//!
//! HTTP messages use generated protobuf JSON. Configuration documents retain public TOML syntax.
//! The server supplies the selected daemon's control token. The browser never receives that token.
//! Untrusted sources need the per-run GUI key. Trusted source CIDRs can omit that key.
//! Foreign Host and Origin headers are rejected before API dispatch.

pub mod overlay;

use std::{
    collections::HashMap,
    convert::Infallible,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use bytes::Bytes;
use http_body_util::{BodyExt as _, Full, Limited};
use hyper::{Method, Request, Response, StatusCode, body::Incoming, header};
use hyper_util::rt::TokioIo;
use serde_json::{Value, json};
use tokio::sync::Mutex;

use crate::{
    cli::{
        args::{ApplyArgs, Arguments, GuiArgs},
        client::{self, Client, Response as CliResponse, Target},
        commands::{config, status},
        error::{CliError, Result},
    },
    common::{config_schema, runtime_registry},
    proto::{
        api::control::v1::{
            ControlPlaneV1Rpc as _, GetSubnetsRequest, ListOfflineMachinesRequest,
            ListPathsRequest, ListRoutesRequest, OfflineMachine, Page,
        },
        rpc_types::controller::BaseController,
    },
};

const INDEX: &[u8] = include_bytes!("../../gui/dist/index.html");
const SCRIPT: &[u8] = include_bytes!("../../gui/dist/app.js");
const STYLE: &[u8] = include_bytes!("../../gui/dist/app.css");

const KEY_HEADER: &str = "x-lowertier-key";
const REMOTE_SECRET_HEADER: &str = "x-lowertier-remote-secret";
const MAX_BODY: usize = 1 << 20;
const JSON: &str = "application/json; charset=utf-8";
/// Both ends close a portal connection after 60 s without traffic. Dial again before that.
const REUSE_IDLE: Duration = Duration::from_secs(20);
const SNAPSHOT_DEADLINE: Duration = Duration::from_secs(5);
const REMOTE_SNAPSHOT_DEADLINE: Duration = Duration::from_secs(10);

/// Credentials and the daemon chosen on the command line.
struct Defaults {
    target: Option<Target>,
    target_error: Option<CliError>,
    token: Option<String>,
    admin_token: Option<String>,
    instance: Option<String>,
}

struct Server {
    key: String,
    hosts: Vec<String>,
    /// Serve only the configured daemon. Set for network-facing servers, whose clients must not
    /// reach the other daemons of the machine through their token files.
    pinned: bool,
    defaults: Defaults,
    /// Open connections by `(portal, via_instance, remote, instance, remote_secret)`, with their last use.
    clients: Mutex<HashMap<(String, String, String, String, String), (Arc<Client>, Instant)>>,
    /// Serialize portal cache misses so parallel browser loads reuse one connection.
    dial_lock: Mutex<()>,
}

type Reply = Response<Full<Bytes>>;

fn reply(status: StatusCode, kind: &str, body: impl Into<Bytes>) -> Reply {
    let mut response = Response::new(Full::new(body.into()));
    *response.status_mut() = status;
    let headers = response.headers_mut();
    headers.insert(header::CONTENT_TYPE, kind.parse().unwrap());
    headers.insert(header::CACHE_CONTROL, "no-store".parse().unwrap());
    headers.insert("x-content-type-options", "nosniff".parse().unwrap());
    headers.insert("referrer-policy", "no-referrer".parse().unwrap());
    headers.insert(
        "content-security-policy",
        "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; \
         form-action 'none'"
            .parse()
            .unwrap(),
    );
    response
}

/// Encode the HTTP envelope without changing protobuf integer strings or optional fields.
fn json_reply(value: Value) -> Reply {
    reply(StatusCode::OK, JSON, value.to_string())
}

fn error_reply(error: &CliError) -> Reply {
    let status = match error.0.code.as_str() {
        "invalid_argument" | "validation" => StatusCode::BAD_REQUEST,
        "permission_denied" | "unauthenticated" => StatusCode::FORBIDDEN,
        "not_found" => StatusCode::NOT_FOUND,
        "ambiguous" | "conflict" | "restart_required" => StatusCode::CONFLICT,
        "unavailable" | "deadline_exceeded" => StatusCode::BAD_GATEWAY,
        _ => StatusCode::INTERNAL_SERVER_ERROR,
    };
    let error = json!({ "error": {
        "code": error.0.code,
        "message": error.0.message,
        "field_path": error.0.field_path,
        "retryable": error.0.retryable,
    }});
    reply(status, JSON, error.to_string())
}

fn query(request: &Request<Incoming>) -> HashMap<String, String> {
    request
        .uri()
        .query()
        .map(|query| {
            url::form_urlencoded::parse(query.as_bytes())
                .into_owned()
                .collect()
        })
        .unwrap_or_default()
}

/// Resolve configuration updates by registry path.
///
/// A registered leaf stays intact, including opaque tables.
/// Section objects recurse until a leaf is found. Unknown leaves fail with their public path.
/// Quoted dotted keys name one leaf and do not replace its parent section.
fn assignments(prefix: &str, table: &toml::Table, out: &mut Vec<String>) -> Result<()> {
    for (key, value) in table {
        let path = if prefix.is_empty() {
            key.clone()
        } else {
            format!("{prefix}.{key}")
        };
        if config_schema::lookup(&path).is_some() {
            let text = match value {
                toml::Value::String(text) => text.clone(),
                other => other.to_string(),
            };
            out.push(format!("{path}={text}"));
        } else if let toml::Value::Table(inner) = value {
            assignments(&path, inner, out)?;
        } else {
            let message = config_schema::retired_message(&path)
                .unwrap_or_else(|| format!("unknown option \"{path}\""));
            return Err(CliError::new("invalid_argument", message, &path));
        }
    }
    Ok(())
}

/// JSON configuration update in the public option layout.
///
/// Missing fields use empty updates. Unknown fields and invalid field types are rejected.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ConfigUpdate {
    #[serde(default)]
    set: toml::Table,
    #[serde(default)]
    clear: Vec<String>,
    #[serde(default)]
    stage: bool,
}

impl Server {
    /// Require an allowed Host to prevent DNS rebinding.
    ///
    /// Non-browser clients can omit Origin.
    /// A supplied Origin must use HTTP and an allowed Host, including its port.
    fn same_origin(&self, request: &Request<Incoming>) -> bool {
        let host = request
            .headers()
            .get(header::HOST)
            .and_then(|host| host.to_str().ok());
        if !host.is_some_and(|host| self.hosts.iter().any(|allowed| allowed == host)) {
            return false;
        }
        match request.headers().get(header::ORIGIN) {
            None => true,
            Some(origin) => origin.to_str().ok().is_some_and(|origin| {
                self.hosts
                    .iter()
                    .any(|allowed| origin == format!("http://{allowed}"))
            }),
        }
    }

    /// Admit trusted source CIDRs without a key.
    ///
    /// Other sources must supply the per-run key. Compare key bytes in constant time.
    fn authorized(&self, request: &Request<Incoming>, trusted: bool) -> bool {
        use subtle::ConstantTimeEq as _;
        trusted
            || request
                .headers()
                .get(KEY_HEADER)
                .is_some_and(|key| key.as_bytes().ct_eq(self.key.as_bytes()).into())
    }

    /// Select the configured daemon or a live registry entry.
    ///
    /// Network-facing servers ignore the node parameter.
    /// Standalone servers accept a registered name or portal address.
    /// Without a selected target, return the saved selection error or not_found.
    async fn target(&self, node: Option<&str>) -> Result<Target> {
        let node = node.filter(|node| !node.is_empty() && !self.pinned);
        let Some(node) = node else {
            return match (&self.defaults.target, &self.defaults.target_error) {
                (Some(target), _) => Ok(Target {
                    portal: target.portal.clone(),
                    token_file: target.token_file.clone(),
                    name: target.name.clone(),
                }),
                (None, Some(error)) => Err(CliError(error.0.clone())),
                (None, None) => Err(CliError::new("not_found", "No daemon is selected.", "node")),
            };
        };
        let records = tokio::task::spawn_blocking(runtime_registry::live_records)
            .await
            .map_err(|error| CliError::new("internal", error.to_string(), "node"))?;
        records
            .into_iter()
            .find(|record| record.portal == node || record.name == node)
            .map(|record| Target {
                portal: record.portal,
                token_file: record.token_file,
                name: Some(record.name),
            })
            .ok_or_else(|| {
                CliError::new(
                    "not_found",
                    format!("No daemon {node:?} is running."),
                    "node",
                )
            })
    }

    async fn client(
        &self,
        params: &HashMap<String, String>,
        remote_secret: &str,
    ) -> Result<Arc<Client>> {
        let target = self.target(params.get("node").map(String::as_str)).await?;
        let remote = params
            .get("remote")
            .map(String::as_str)
            .map(str::trim)
            .filter(|remote| !remote.is_empty())
            .map(str::to_owned);
        let requested_instance = params
            .get("instance")
            .filter(|instance| !instance.is_empty())
            .cloned();
        let (via_instance, instance) = if remote.is_some() {
            let via = params
                .get("via_instance")
                .filter(|instance| !instance.is_empty())
                .cloned()
                .or_else(|| self.defaults.instance.clone());
            (via, requested_instance)
        } else {
            (
                None,
                requested_instance.or_else(|| self.defaults.instance.clone()),
            )
        };
        let key = (
            target.portal.clone(),
            via_instance.clone().unwrap_or_default(),
            remote.clone().unwrap_or_default(),
            instance.clone().unwrap_or_default(),
            if remote.is_some() {
                remote_secret.to_owned()
            } else {
                String::new()
            },
        );
        if let Some((client, used)) = self.clients.lock().await.get_mut(&key)
            && used.elapsed() < REUSE_IDLE
        {
            *used = Instant::now();
            return Ok(client.clone());
        }
        let _dial = self.dial_lock.lock().await;
        if let Some((client, used)) = self.clients.lock().await.get_mut(&key)
            && used.elapsed() < REUSE_IDLE
        {
            *used = Instant::now();
            return Ok(client.clone());
        }
        // A token given on the command line belongs to the daemon chosen there.
        let token = self
            .defaults
            .target
            .as_ref()
            .is_some_and(|default| default.portal == target.portal)
            .then(|| self.defaults.token.clone())
            .flatten();
        let mut client = Client::open_with(
            token,
            self.defaults.admin_token.clone(),
            target,
            "gui".into(),
        )
        .await?;
        if let Some(remote_target) = &remote {
            let (via_id, _) = client.select_instance(via_instance.as_deref()).await?;
            client.meta.instance_id = via_id;
            let options = crate::cli::remote::Options {
                target: remote_target.clone(),
                secret: remote_secret.to_owned(),
                meta: client.meta.clone(),
            };
            client.rpc = crate::cli::remote::wrap(client.rpc, options);
            client.meta.instance_id.clear();
            client.meta.control_token.clear();
            client.meta.admin_token = "remote-policy".into();
        }
        let (id, name) = client.select_instance(instance.as_deref()).await?;
        client.meta.instance_id = id;
        client.instance_name = Some(name);
        let client = Arc::new(client);
        self.clients
            .lock()
            .await
            .insert(key, (client.clone(), Instant::now()));
        Ok(client)
    }

    /// Drop a connection after a transport failure so the next request dials again.
    async fn forget(&self, client: &Arc<Client>, error: &CliError) {
        if matches!(error.0.code.as_str(), "unavailable" | "deadline_exceeded") {
            self.clients
                .lock()
                .await
                .retain(|_, (open, _)| !Arc::ptr_eq(open, client));
        }
    }

    async fn nodes(&self) -> Result<Value> {
        let records = if self.pinned {
            Vec::new()
        } else {
            tokio::task::spawn_blocking(runtime_registry::live_records)
                .await
                .map_err(|error| CliError::new("internal", error.to_string(), ""))?
        };
        let selected = self.defaults.target.as_ref().map(|target| &target.portal);
        let mut nodes: Vec<Value> = records
            .iter()
            .map(|record| {
                json!({
                    "name": record.name,
                    "pid": record.pid,
                    "portal": record.portal,
                    "instances": record.instances,
                    "version": record.version,
                    "default": Some(&record.portal) == selected,
                })
            })
            .collect();
        if let Some(target) = &self.defaults.target
            && !records.iter().any(|record| record.portal == target.portal)
        {
            nodes.insert(
                0,
                json!({
                    "name": target.name.clone().unwrap_or_else(|| target.portal.clone()),
                    "portal": target.portal,
                    "instances": [],
                    "default": true,
                }),
            );
        }
        let error = self
            .defaults
            .target_error
            .as_ref()
            .map(|error| json!({ "code": error.0.code, "message": error.0.message }));
        Ok(json!({ "nodes": nodes, "version": crate::VERSION, "error": error }))
    }

    async fn snapshot(&self, client: &Client) -> Result<Value> {
        let (view, routes, paths, subnets, offline_machines) = tokio::join!(
            status::fetch(client),
            client.rpc.list_routes(
                client.controller(),
                ListRoutesRequest {
                    meta: client.meta(),
                    page: Some(Page {
                        limit: 256,
                        page_token: String::new(),
                    }),
                    include_paths: true,
                },
            ),
            client.rpc.list_paths(
                client.controller(),
                ListPathsRequest {
                    meta: client.meta(),
                },
            ),
            client.rpc.get_subnets(
                client.controller(),
                GetSubnetsRequest {
                    meta: client.meta(),
                },
            ),
            self.offline_machines(client),
        );
        let view = view?;
        let routes = routes?;
        if let Some(error) = routes.error {
            return Err(error.into());
        }
        let paths = paths?;
        if let Some(error) = paths.error {
            return Err(error.into());
        }
        let subnets = subnets.ok().filter(|reply| reply.error.is_none());
        let peers = &view.peers;
        Ok(json!({
            "daemon": view.daemon,
            "portal": view.portal,
            "instance": client.instance_name,
            "sampled_at_unix_ms": chrono::Utc::now().timestamp_millis(),
            "node": serde_json::to_value(&view.node)?,
            "peers": serde_json::to_value(&peers.peers)?,
            "offline_machines": serde_json::to_value(offline_machines?)?,
            "active_policy": peers.active_policy,
            "relay": serde_json::to_value(&view.relay)?,
            "discovery": serde_json::to_value(&view.discovery)?,
            "listeners": serde_json::to_value(&view.listeners)?,
            "routes": serde_json::to_value(&routes.routes)?,
            "paths": serde_json::to_value(&paths.paths)?,
            "subnets": subnets.map(|value| serde_json::to_value(&value)).transpose()?,
        }))
    }

    async fn offline_machines(&self, client: &Client) -> Result<Vec<OfflineMachine>> {
        let mut machines = Vec::new();
        let mut token = String::new();
        loop {
            let response = client
                .rpc
                .list_offline_machines(
                    client.controller(),
                    ListOfflineMachinesRequest {
                        meta: client.meta(),
                        page: Some(Page {
                            limit: 128,
                            page_token: token,
                        }),
                    },
                )
                .await?;
            if let Some(error) = response.error {
                return Err(error.into());
            }
            machines.extend(response.machines);
            if response.next_page_token.is_empty() {
                return Ok(machines);
            }
            token = response.next_page_token;
        }
    }

    async fn config(&self, client: &Client) -> Result<Value> {
        let CliResponse::Config(view) = config::get(client, None).await? else {
            return Err(CliError::new(
                "internal",
                "Unexpected configuration reply.",
                "",
            ));
        };
        Ok(json!({
            "revision": view.revision,
            "restart_fields": view.restart_fields,
            "active": view.active,
            "desired": view.desired,
        }))
    }

    /// Apply JSON option values through the same transaction as CLI configuration changes.
    ///
    /// Empty updates fail. Clear paths restore defaults.
    /// The stage flag permits desired settings that require a restart.
    async fn set(&self, client: &Client, body: serde_json::Map<String, Value>) -> Result<Value> {
        let update: ConfigUpdate = serde_json::from_value(Value::Object(body))
            .map_err(|error| CliError::new("invalid_argument", error.to_string(), "body"))?;
        let mut values = toml::Table::new();
        let mut mask = Vec::new();
        let mut found = Vec::new();
        assignments("", &update.set, &mut found)?;
        for assignment in found {
            let spec = config_schema::apply_set(&mut values, &assignment)
                .map_err(|error| CliError::new("invalid_argument", format!("{error:#}"), "set"))?;
            mask.push(spec.path.to_owned());
        }
        let clear = update.clear;
        if mask.is_empty() && clear.is_empty() {
            return Err(CliError::new(
                "invalid_argument",
                "Nothing to change.",
                "set",
            ));
        }
        let apply = ApplyArgs {
            stage: update.stage,
            ..Default::default()
        };
        match config::patch_noting(client, values, mask, clear, &apply, None).await? {
            (CliResponse::PatchConfigResponse(response), unsaved) => {
                let mut reply = serde_json::to_value(&response)?;
                if let Some(reason) = unsaved {
                    reply["unsaved"] = Value::String(reason);
                }
                Ok(reply)
            }
            _ => Err(CliError::new("internal", "Unexpected patch reply.", "")),
        }
    }

    /// Dispatch generated protobuf JSON with authentication metadata from the server.
    ///
    /// Caller metadata is replaced before dispatch.
    /// Unknown methods return not_found. Invalid message fields return invalid_argument.
    /// Other RPC failures retain their normal CLI error mapping.
    async fn call(
        &self,
        client: &Client,
        method: &str,
        mut body: serde_json::Map<String, Value>,
    ) -> Result<Value> {
        body.insert("meta".into(), serde_json::to_value(&client.meta)?);
        let response = client
            .rpc
            .json_call_method(
                BaseController {
                    timeout_ms: 30_000,
                    ..Default::default()
                },
                method,
                Value::Object(body),
            )
            .await
            .map_err(CliError::from)?;
        if let Some(error) = response.get("error").filter(|error| !error.is_null()) {
            return Err(CliError(serde_json::from_value(error.clone())?));
        }
        Ok(response)
    }

    /// Dispatch an authenticated API request.
    ///
    /// Node and schema reads need no daemon connection.
    /// POST bodies must be JSON objects within the body limit.
    /// Remote snapshots receive a longer deadline for the overlay control exchange.
    /// Unknown method and path combinations return not_found.
    /// Failed daemon calls update the cached connection through [`Self::forget`].
    async fn api(&self, request: Request<Incoming>, path: &str) -> Result<Reply> {
        let method = request.method().clone();
        let params = query(&request);
        let remote_secret = request
            .headers()
            .get(REMOTE_SECRET_HEADER)
            .and_then(|value| value.to_str().ok())
            .unwrap_or("")
            .to_owned();
        match (&method, path) {
            (&Method::GET, "nodes") => return Ok(json_reply(self.nodes().await?)),
            (&Method::GET, "schema") => return Ok(json_reply(schema())),
            _ => {}
        }
        let body = if method == Method::POST {
            let bytes = Limited::new(request.into_body(), MAX_BODY)
                .collect()
                .await
                .map_err(|_| {
                    CliError::new("invalid_argument", "The request body is too large.", "")
                })?
                .to_bytes();
            serde_json::from_slice::<serde_json::Map<String, Value>>(&bytes)
                .map_err(|error| CliError::new("invalid_argument", error.to_string(), "body"))?
        } else {
            serde_json::Map::new()
        };
        let client = self.client(&params, &remote_secret).await?;
        let is_remote = params
            .get("remote")
            .is_some_and(|remote| !remote.trim().is_empty());
        let deadline = if is_remote {
            REMOTE_SNAPSHOT_DEADLINE
        } else {
            SNAPSHOT_DEADLINE
        };
        let result = match (&method, path) {
            (&Method::GET, "snapshot") => tokio::time::timeout(deadline, self.snapshot(&client))
                .await
                .unwrap_or_else(|_| {
                    Err(CliError::new(
                        "deadline_exceeded",
                        format!(
                            "No answer from {} for {}s.",
                            params
                                .get("remote")
                                .map(String::as_str)
                                .filter(|s| !s.trim().is_empty())
                                .unwrap_or(&client.target.portal),
                            deadline.as_secs()
                        ),
                        "",
                    ))
                }),
            (&Method::GET, "config") => self.config(&client).await,
            (&Method::POST, "config") => self.set(&client, body).await,
            (&Method::POST, rpc) if rpc.starts_with("rpc/") => {
                self.call(&client, &rpc["rpc/".len()..], body).await
            }
            _ => Err(CliError::new("not_found", format!("No API {path}."), "")),
        };
        if let Err(error) = &result {
            self.forget(&client, error).await;
        }
        result.map(json_reply)
    }

    async fn handle(self: Arc<Self>, request: Request<Incoming>, trusted: bool) -> Reply {
        if !self.same_origin(&request) {
            return reply(
                StatusCode::FORBIDDEN,
                "text/plain",
                "Forbidden host or origin.",
            );
        }
        let path = request.uri().path().to_owned();
        if let Some(api) = path.strip_prefix("/api/") {
            if !self.authorized(&request, trusted) {
                return error_reply(&CliError::new(
                    "unauthenticated",
                    "The access key is missing or wrong.",
                    "key",
                ));
            }
            return self
                .api(request, api)
                .await
                .unwrap_or_else(|error| error_reply(&error));
        }
        if request.method() != Method::GET {
            return reply(StatusCode::METHOD_NOT_ALLOWED, "text/plain", "");
        }
        match path.as_str() {
            "/app.js" => reply(StatusCode::OK, "text/javascript; charset=utf-8", SCRIPT),
            "/app.css" => reply(StatusCode::OK, "text/css; charset=utf-8", STYLE),
            _ if trusted => reply(StatusCode::OK, "text/html; charset=utf-8", open_index()),
            _ => reply(StatusCode::OK, "text/html; charset=utf-8", INDEX),
        }
    }
}

/// The page for a keyless peer: a marker tells the script not to ask for the key.
fn open_index() -> Bytes {
    let page = String::from_utf8_lossy(INDEX);
    Bytes::from(page.replacen(
        "<head>",
        "<head><meta name=\"lowertier-open\" content=\"1\">",
        1,
    ))
}

/// Serve HTTP/1 on one accepted connection until it closes.
///
/// `trusted` connections come from a `gui.open` network and need no key.
async fn serve_stream<S>(server: Arc<Server>, stream: S, trusted: bool)
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    let service = hyper::service::service_fn(move |request| {
        let server = server.clone();
        async move { Ok::<_, Infallible>(server.handle(request, trusted).await) }
    });
    let _ = hyper::server::conn::http1::Builder::new()
        .timer(hyper_util::rt::TokioTimer::new())
        .header_read_timeout(Duration::from_secs(10))
        .serve_connection(TokioIo::new(stream), service)
        .await;
}

/// The option registry for the settings view.
fn schema() -> Value {
    static CACHED: std::sync::OnceLock<Value> = std::sync::OnceLock::new();
    CACHED
        .get_or_init(|| {
            use config_schema::Kind;
            let options: Vec<Value> = config_schema::OPTIONS
                .iter()
                .map(|spec| {
                    let (kind, values) = match spec.kind {
                        Kind::Enum(values) => ("enum", values.to_vec()),
                        Kind::Bool => ("bool", vec![]),
                        Kind::Int => ("int", vec![]),
                        Kind::Str | Kind::Path | Kind::Proxy(_) => ("string", vec![]),
                        Kind::StrList => ("list", vec![]),
                        Kind::IntList => ("intlist", vec![]),
                        Kind::Duration => ("duration", vec![]),
                        Kind::BitRate => ("bitrate", vec![]),
                        Kind::Bytes => ("bytes", vec![]),
                        Kind::Table => ("table", vec![]),
                        Kind::Tables => ("tables", vec![]),
                    };
                    json!({
                        "path": spec.path,
                        "kind": kind,
                        "values": values,
                        "type": spec.kind.describe(),
                        "apply": spec.apply.as_str(),
                        "default": spec.default,
                        "secret": spec.secret,
                        "doc": spec.doc,
                        "fields": config_schema::table_fields(spec.path)
                            .iter()
                            .map(|(name, _)| *name)
                            .collect::<Vec<_>>(),
                    })
                })
                .collect();
            json!({ "options": options })
        })
        .clone()
}

fn open_browser(url: &str) {
    let mut command = if cfg!(target_os = "macos") {
        std::process::Command::new("open")
    } else if cfg!(windows) {
        let mut command = std::process::Command::new("rundll32");
        command.arg("url.dll,FileProtocolHandler");
        command
    } else {
        std::process::Command::new("xdg-open")
    };
    let _ = command
        .arg(url)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn();
}

pub async fn serve(args: &Arguments, gui: &GuiArgs) -> Result<()> {
    let listen = gui
        .listen
        .unwrap_or(SocketAddr::from(([127, 0, 0, 1], 15880)));
    if !listen.ip().is_loopback() {
        return Err(CliError::new(
            "invalid_argument",
            "The GUI serves plain HTTP and listens on loopback only. Use SSH port forwarding to \
             reach it from another machine.",
            "listen",
        ));
    }
    let bind = |address: SocketAddr| -> std::io::Result<_> {
        let socket = socket2::Socket::new(
            socket2::Domain::for_address(address),
            socket2::Type::STREAM,
            Some(socket2::Protocol::TCP),
        )?;
        socket.set_nonblocking(true)?;
        socket.bind(&address.into())?;
        let port = socket.local_addr()?.as_socket().unwrap().port();
        let guard = crate::rpc_service::protected_port::protect_gui_port(port)?;
        // Protect the selected port before the socket can accept proxy connections.
        socket.listen(128)?;
        let listener = tokio::net::TcpListener::from_std(socket.into())?;
        Ok((listener, guard))
    };
    let (listener, _port_guard) = match bind(listen) {
        Ok(bound) => bound,
        // The default port is taken, perhaps by another `lowertier gui`: use any free port.
        Err(_) if gui.listen.is_none() => bind(SocketAddr::new(listen.ip(), 0))
            .map_err(|error| CliError::new("unavailable", error.to_string(), "listen"))?,
        Err(error) => {
            return Err(CliError::new(
                "unavailable",
                format!("Cannot listen on {listen}: {error}"),
                "listen",
            ));
        }
    };
    let address = listener
        .local_addr()
        .map_err(|error| CliError::new("internal", error.to_string(), "listen"))?;
    let port = address.port();
    let mut hosts = vec![address.to_string(), format!("localhost:{port}")];
    if address.is_ipv4() {
        hosts.push(format!("127.0.0.1:{port}"));
    }
    let (target, target_error) = match client::target(args) {
        Ok(target) => (Some(target), None),
        Err(error) => (None, Some(error)),
    };
    let key = {
        use rand::RngCore as _;
        let mut bytes = [0u8; 24];
        rand::thread_rng().fill_bytes(&mut bytes);
        bytes
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>()
    };
    let url = format!("http://{address}/#key={key}");
    let server = Arc::new(Server {
        key,
        hosts,
        pinned: false,
        defaults: Defaults {
            target,
            target_error,
            token: args.token.clone(),
            admin_token: args.admin_token.clone(),
            instance: args.instance.clone(),
        },
        clients: Mutex::new(HashMap::new()),
        dial_lock: Mutex::new(()),
    });
    println!("LowTier GUI: {url}");
    println!("Press Ctrl-C to stop.");
    if !gui.no_open {
        open_browser(&url);
    }
    let accept = async {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                continue;
            };
            tokio::spawn(serve_stream(server.clone(), stream, false));
        }
    };
    tokio::select! {
        _ = accept => Ok(()),
        _ = tokio::signal::ctrl_c() => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn json_http_preserves_protobuf_integer_strings() {
        let peer = crate::proto::api::control::v1::PeerSnapshot {
            delivery_bps: Some(u64::MAX),
            ..Default::default()
        };
        let response = json_reply(serde_json::to_value(peer).unwrap());
        assert_eq!(response.headers()[header::CONTENT_TYPE], JSON);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let decoded: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(decoded["delivery_bps"], u64::MAX.to_string());
        assert!(decoded.get("rtt_us").is_none());
    }

    #[test]
    fn json_config_keeps_leaf_paths_and_rejects_invalid_envelopes() {
        let update: ConfigUpdate = serde_json::from_value(json!({
            "set": {"acl.tcp_ports": ["22"]},
            "clear": ["acl.udp_ports"],
            "stage": true,
        }))
        .unwrap();
        let mut found = Vec::new();
        assignments("", &update.set, &mut found).unwrap();
        let mut values = toml::Table::new();
        let spec = config_schema::apply_set(&mut values, &found[0]).unwrap();
        assert_eq!(spec.path, "acl.tcp_ports");
        assert_eq!(values["acl"]["tcp_ports"][0].as_str(), Some("22"));
        assert_eq!(update.clear, ["acl.udp_ports"]);
        assert!(update.stage);
        for invalid in [
            json!({"clear": [7]}),
            json!({"stage": "true"}),
            json!({"set": []}),
            json!({"unknown": true}),
        ] {
            assert!(serde_json::from_value::<ConfigUpdate>(invalid).is_err());
        }
    }
}
