#[cfg(feature = "ffi-dataplane")]
use crate::launcher::{DataPlaneTcpListener, DataPlaneTcpStream, DataPlaneUdpSocket};
use dashmap::DashMap;
use std::fmt::{Display, Formatter};
use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use tokio_util::task::AbortOnDropHandle;

use crate::{
    common::{
        config::{ConfigFileControl, ConfigLoader, TomlConfigLoader},
        global_ctx::{EventBusSubscriber, GlobalCtxEvent},
        log,
    },
    launcher::{NetworkInstance, NetworkInstanceRunningInfo},
    proto::{self},
    rpc_service::control::ControlInstance,
};

pub(crate) struct DaemonGuard {
    guard: Option<Arc<()>>,
    stop_check_notifier: Arc<tokio::sync::Notify>,
}

#[cfg(feature = "gui")]
#[derive(Clone)]
struct GuiEndpoint {
    manager: std::sync::Weak<NetworkInstanceManager>,
    portal: std::net::SocketAddr,
    token_file: PathBuf,
}
impl Drop for DaemonGuard {
    fn drop(&mut self) {
        drop(self.guard.take());
        self.stop_check_notifier.notify_one();
    }
}

struct ProcessRestart {
    owner: Option<uuid::Uuid>,
    sender: tokio::sync::oneshot::Sender<Vec<PathBuf>>,
}

pub struct NetworkInstanceManager {
    #[cfg(test)]
    pub(crate) temporary_configs: tempfile::TempDir,
    process_restart: std::sync::Mutex<Option<ProcessRestart>>,
    pub(crate) remote_control: crate::rpc_service::control::remote::Hub,
    #[cfg(feature = "gui")]
    gui_endpoint: std::sync::Mutex<Option<GuiEndpoint>>,
    #[cfg(feature = "gui")]
    gui_tasks: Arc<DashMap<uuid::Uuid, AbortOnDropHandle<()>>>,
    pub(crate) control_stats: crate::rpc_service::control::StatsCache,
    pub(crate) machine_history: std::sync::Mutex<
        BTreeMap<uuid::Uuid, crate::rpc_service::control::machines::MachineHistory>,
    >,
    instance_map: Arc<DashMap<uuid::Uuid, NetworkInstance>>,
    instance_stop_tasks: Arc<DashMap<uuid::Uuid, AbortOnDropHandle<()>>>,
    stop_check_notifier: Arc<tokio::sync::Notify>,
    instance_error_messages: Arc<DashMap<uuid::Uuid, String>>,
    config_dir: Option<PathBuf>,
    guard_counter: Arc<()>,
    remote_mutation_lock: Arc<tokio::sync::Mutex<()>>,
    shutting_down: AtomicBool,
    pub(crate) control_configs:
        std::sync::Mutex<BTreeMap<uuid::Uuid, crate::rpc_service::control::config::ConfigState>>,
    pub(crate) reload_errors: std::sync::Mutex<BTreeMap<uuid::Uuid, String>>,
    /// Instances stopped through the control API keep the process alive so they can start again.
    stopped_holds: DashMap<uuid::Uuid, DaemonGuard>,
}

impl Default for NetworkInstanceManager {
    fn default() -> Self {
        Self::new()
    }
}

impl NetworkInstanceManager {
    pub fn new() -> Self {
        NetworkInstanceManager {
            #[cfg(test)]
            temporary_configs: tempfile::tempdir().expect("create test configuration directory"),
            process_restart: Default::default(),
            remote_control: Default::default(),
            #[cfg(feature = "gui")]
            gui_endpoint: std::sync::Mutex::new(None),
            #[cfg(feature = "gui")]
            gui_tasks: Arc::new(DashMap::new()),
            control_stats: Arc::new(std::sync::Mutex::new(BTreeMap::new())),
            machine_history: Default::default(),
            instance_map: Arc::new(DashMap::new()),
            instance_stop_tasks: Arc::new(DashMap::new()),
            stop_check_notifier: Arc::new(tokio::sync::Notify::new()),
            instance_error_messages: Arc::new(DashMap::new()),
            config_dir: None,
            guard_counter: Arc::new(()),
            remote_mutation_lock: Arc::new(tokio::sync::Mutex::new(())),
            shutting_down: AtomicBool::new(false),
            control_configs: std::sync::Mutex::new(BTreeMap::new()),
            reload_errors: Default::default(),
            stopped_holds: DashMap::new(),
        }
    }

    pub fn with_config_path(mut self, config_dir: Option<PathBuf>) -> Self {
        self.config_dir = config_dir;
        self
    }

    pub(crate) fn with_process_restart(
        mut self,
        owner: Option<uuid::Uuid>,
        sender: tokio::sync::oneshot::Sender<Vec<PathBuf>>,
    ) -> Self {
        self.process_restart = std::sync::Mutex::new(Some(ProcessRestart { owner, sender }));
        self
    }

    pub(crate) fn process_restart_owner(&self) -> anyhow::Result<Option<uuid::Uuid>> {
        self.process_restart
            .lock()
            .unwrap()
            .as_ref()
            .filter(|restart| !restart.sender.is_closed())
            .map(|restart| restart.owner)
            .ok_or_else(|| anyhow::anyhow!("Automatic process restart is unavailable"))
    }

    pub(crate) fn request_process_restart(&self, files: Vec<PathBuf>) -> anyhow::Result<()> {
        self.process_restart
            .lock()
            .unwrap()
            .take()
            .ok_or_else(|| anyhow::anyhow!("Automatic process restart is unavailable"))?
            .sender
            .send(files)
            .map_err(|_| anyhow::anyhow!("The process is shutting down"))
    }

    #[cfg(feature = "gui")]
    pub(crate) fn configure_gui(
        self: &Arc<Self>,
        portal: std::net::SocketAddr,
        token_file: PathBuf,
    ) {
        *self.gui_endpoint.lock().unwrap() = Some(GuiEndpoint {
            manager: Arc::downgrade(self),
            portal,
            token_file,
        });
    }

    #[cfg(feature = "gui")]
    fn start_gui(&self, id: uuid::Uuid) -> anyhow::Result<()> {
        self.gui_tasks.remove(&id);
        let Some(endpoint) = self.gui_endpoint.lock().unwrap().clone() else {
            return Ok(());
        };
        let Some(manager) = endpoint.manager.upgrade() else {
            return Ok(());
        };
        let config = self
            .instance_map
            .get(&id)
            .ok_or_else(|| anyhow::anyhow!("The instance does not exist."))?
            .get_config();
        if let Some(task) =
            crate::gui::overlay::spawn(manager, id, &config, endpoint.portal, &endpoint.token_file)?
        {
            self.gui_tasks.insert(id, AbortOnDropHandle::new(task));
        }
        Ok(())
    }

    pub fn remote_mutation_lock(&self) -> Arc<tokio::sync::Mutex<()>> {
        self.remote_mutation_lock.clone()
    }

    pub(crate) fn begin_shutdown(&self) {
        self.shutting_down.store(true, Ordering::Release);
    }

    pub(crate) fn is_shutting_down(&self) -> bool {
        self.shutting_down.load(Ordering::Acquire)
    }

    pub(crate) fn config_revision(&self, id: uuid::Uuid) -> u64 {
        self.control_configs
            .lock()
            .unwrap()
            .get(&id)
            .map_or(1, |state| state.revision)
    }

    fn start_instance_task(&self, instance_id: uuid::Uuid) -> Result<(), anyhow::Error> {
        if tokio::runtime::Handle::try_current().is_err() {
            return Err(anyhow::anyhow!(
                "tokio runtime not found, cannot start instance task"
            ));
        }

        let instance = self
            .instance_map
            .get(&instance_id)
            .ok_or_else(|| anyhow::anyhow!("instance {} not found", instance_id))?;
        let instance_stop_notifier = instance.get_stop_notifier();
        let instance_event_receiver = instance.subscribe_event();

        let instance_map = self.instance_map.clone();
        let instance_stop_tasks = self.instance_stop_tasks.clone();
        let instance_error_messages = self.instance_error_messages.clone();
        #[cfg(feature = "gui")]
        let gui_tasks = self.gui_tasks.clone();

        let stop_check_notifier = self.stop_check_notifier.clone();
        self.instance_stop_tasks.insert(
            instance_id,
            AbortOnDropHandle::new(tokio::spawn(async move {
                let Some(instance_stop_notifier) = instance_stop_notifier else {
                    return;
                };
                let _t = instance_event_receiver
                    .map(|event| AbortOnDropHandle::new(handle_event(instance_id, event)));
                instance_stop_notifier.notified().await;
                let Some(instance) = instance_map.get(&instance_id) else {
                    return;
                };
                // A previous launch must not remove tasks from a restarted instance.
                if !instance
                    .get_stop_notifier()
                    .is_some_and(|current| Arc::ptr_eq(&current, &instance_stop_notifier))
                {
                    return;
                }
                #[cfg(feature = "gui")]
                gui_tasks.remove(&instance_id);
                if let Some(error) = instance.get_latest_error_msg() {
                    log::error!(%error, "instance {} stopped", instance_id);
                    instance_error_messages.insert(instance_id, error);
                }
                stop_check_notifier.notify_one();
                instance_stop_tasks.remove(&instance_id);
                instance_stop_tasks.shrink_to_fit();
                drop(instance);
            })),
        );
        Ok(())
    }

    pub fn run_network_instance(
        &self,
        cfg: TomlConfigLoader,
        watch_event: bool,
        config_file_control: ConfigFileControl,
    ) -> Result<uuid::Uuid, anyhow::Error> {
        let instance_id = cfg.get_id();
        if !cfg.get_enabled() {
            let id = self.create_network_instance(cfg, config_file_control)?;
            self.hold_stopped(id);
            return Ok(id);
        }
        if self.instance_map.contains_key(&instance_id) {
            anyhow::bail!("instance {} already exists", instance_id);
        }

        let mut instance = NetworkInstance::new(cfg, config_file_control);
        instance.start()?;

        self.instance_map.insert(instance_id, instance);
        #[cfg(feature = "gui")]
        self.start_gui(instance_id)?;
        if watch_event {
            self.start_instance_task(instance_id)?;
        }
        Ok(instance_id)
    }

    /// Remove every instance outside `instance_ids`, including its tasks and management state.
    ///
    /// Retained instances keep their configuration and stopped-instance guards.
    /// Removed guards release the process when no running instance or daemon guard remains.
    /// Hold the mutex from [`Self::remote_mutation_lock`] when lifecycle or configuration changes can run concurrently.
    pub fn retain_network_instance(
        &self,
        instance_ids: Vec<uuid::Uuid>,
    ) -> Result<Vec<uuid::Uuid>, anyhow::Error> {
        let ids: BTreeSet<_> = instance_ids.into_iter().collect();
        self.retain_instances(|id| ids.contains(id));
        Ok(self.list_network_instance_ids())
    }

    pub(crate) fn create_network_instance(
        &self,
        cfg: TomlConfigLoader,
        control: ConfigFileControl,
    ) -> anyhow::Result<uuid::Uuid> {
        let id = cfg.get_id();
        match self.instance_map.entry(id) {
            dashmap::mapref::entry::Entry::Vacant(entry) => {
                entry.insert(NetworkInstance::new(cfg, control));
                Ok(id)
            }
            dashmap::mapref::entry::Entry::Occupied(_) => {
                anyhow::bail!("The instance already exists.")
            }
        }
    }

    pub(crate) fn start_network_instance(&self, id: uuid::Uuid) -> anyhow::Result<()> {
        self.control_stats.lock().unwrap().remove(&id);
        #[cfg(feature = "gui")]
        self.start_gui(id)?;
        let started = self
            .instance_map
            .get_mut(&id)
            .ok_or_else(|| anyhow::anyhow!("The instance does not exist."))?
            .start();
        if let Err(error) = started {
            #[cfg(feature = "gui")]
            self.gui_tasks.remove(&id);
            return Err(error);
        }
        self.instance_error_messages.remove(&id);
        self.start_instance_task(id)
    }

    pub(crate) async fn stop_network_instance(&self, id: uuid::Uuid) -> anyhow::Result<()> {
        #[cfg(feature = "gui")]
        self.gui_tasks.remove(&id);
        self.control_stats.lock().unwrap().remove(&id);
        let launcher = self
            .instance_map
            .get_mut(&id)
            .ok_or_else(|| anyhow::anyhow!("The instance does not exist."))?
            .take_launcher();
        if let Some(launcher) = launcher {
            launcher.stop().await?;
        }
        self.instance_stop_tasks.remove(&id);
        Ok(())
    }

    /// Remove the named instances and all state that belongs to those instances.
    ///
    /// Unknown identifiers have no effect. Configuration files remain on disk.
    /// The control API checks deletion permission before it removes a configuration file.
    /// Hold the mutex from [`Self::remote_mutation_lock`] when lifecycle or configuration changes can run concurrently.
    pub fn delete_network_instance(
        &self,
        instance_ids: Vec<uuid::Uuid>,
    ) -> Result<Vec<uuid::Uuid>, anyhow::Error> {
        let ids: BTreeSet<_> = instance_ids.into_iter().collect();
        self.retain_instances(|id| !ids.contains(id));
        Ok(self.list_network_instance_ids())
    }

    /// Apply one ownership decision to every instance store.
    ///
    /// Drop stopped-instance guards last so shutdown observes the completed cleanup.
    fn retain_instances(&self, keep: impl Fn(&uuid::Uuid) -> bool) {
        self.instance_map.retain(|id, _| keep(id));
        self.instance_stop_tasks.retain(|id, _| keep(id));
        #[cfg(feature = "gui")]
        self.gui_tasks.retain(|id, _| keep(id));
        self.control_stats.lock().unwrap().retain(|id, _| keep(id));
        self.machine_history
            .lock()
            .unwrap()
            .retain(|id, _| keep(id));
        self.control_configs
            .lock()
            .unwrap()
            .retain(|id, _| keep(id));
        self.reload_errors.lock().unwrap().retain(|id, _| keep(id));
        self.instance_error_messages.retain(|id, _| keep(id));
        self.stopped_holds.retain(|id, _| keep(id));
    }

    pub async fn collect_network_infos(
        &self,
    ) -> Result<BTreeMap<uuid::Uuid, NetworkInstanceRunningInfo>, anyhow::Error> {
        let mut ret = BTreeMap::new();
        for instance in self.instance_map.iter() {
            if let Ok(info) = instance.get_running_info().await {
                ret.insert(*instance.key(), info);
            }
        }
        for v in self.instance_error_messages.iter() {
            ret.insert(
                *v.key(),
                NetworkInstanceRunningInfo {
                    error_msg: Some(v.value().clone()),
                    ..Default::default()
                },
            );
        }
        Ok(ret)
    }

    pub fn collect_network_infos_sync(
        &self,
    ) -> Result<BTreeMap<uuid::Uuid, NetworkInstanceRunningInfo>, anyhow::Error> {
        tokio::runtime::Runtime::new()?.block_on(self.collect_network_infos())
    }

    #[cfg(feature = "ffi-dataplane")]
    pub async fn data_plane_tcp_connect(
        &self,
        instance_id: &uuid::Uuid,
        dst_addr: std::net::SocketAddr,
        timeout: std::time::Duration,
    ) -> Result<DataPlaneTcpStream, anyhow::Error> {
        let instance = self
            .instance_map
            .get(instance_id)
            .ok_or_else(|| anyhow::anyhow!("instance {} not found", instance_id))?;
        instance.data_plane_tcp_connect(dst_addr, timeout).await
    }

    #[cfg(feature = "ffi-dataplane")]
    pub async fn data_plane_tcp_bind(
        &self,
        instance_id: &uuid::Uuid,
        local_port: u16,
        timeout: std::time::Duration,
    ) -> Result<DataPlaneTcpListener, anyhow::Error> {
        let instance = self
            .instance_map
            .get(instance_id)
            .ok_or_else(|| anyhow::anyhow!("instance {} not found", instance_id))?;
        instance.data_plane_tcp_bind(local_port, timeout).await
    }

    #[cfg(feature = "ffi-dataplane")]
    pub async fn data_plane_udp_bind(
        &self,
        instance_id: &uuid::Uuid,
        local_port: u16,
        timeout: std::time::Duration,
    ) -> Result<DataPlaneUdpSocket, anyhow::Error> {
        let instance = self
            .instance_map
            .get(instance_id)
            .ok_or_else(|| anyhow::anyhow!("instance {} not found", instance_id))?;
        instance.data_plane_udp_bind(local_port, timeout).await
    }

    #[cfg(feature = "ffi-dataplane")]
    pub fn data_plane_wait_runtime_handle(
        &self,
        instance_id: &uuid::Uuid,
        timeout: std::time::Duration,
    ) -> Option<tokio::runtime::Handle> {
        self.instance_map
            .get(instance_id)
            .and_then(|inst| inst.wait_runtime_handle(timeout))
    }

    pub async fn get_network_info(
        &self,
        instance_id: &uuid::Uuid,
    ) -> Option<NetworkInstanceRunningInfo> {
        if let Some(err_msg) = self.instance_error_messages.get(instance_id) {
            return Some(NetworkInstanceRunningInfo {
                error_msg: Some(err_msg.value().clone()),
                ..Default::default()
            });
        }
        self.instance_map
            .get(instance_id)?
            .get_running_info()
            .await
            .ok()
    }

    pub fn list_network_instance_ids(&self) -> Vec<uuid::Uuid> {
        self.instance_map.iter().map(|item| *item.key()).collect()
    }

    pub fn get_instance_name(&self, instance_id: &uuid::Uuid) -> Option<String> {
        self.instance_map
            .get(instance_id)
            .map(|instance| instance.value().get_inst_name())
    }

    pub fn get_network_name(&self, instance_id: &uuid::Uuid) -> Option<String> {
        self.instance_map
            .get(instance_id)
            .map(|instance| instance.value().get_network_name())
    }

    pub fn iter(&self) -> dashmap::iter::Iter<'_, uuid::Uuid, NetworkInstance> {
        self.instance_map.iter()
    }

    pub fn get_instance_config_control(
        &self,
        instance_id: &uuid::Uuid,
    ) -> Option<ConfigFileControl> {
        self.instance_map
            .get(instance_id)
            .map(|instance| instance.value().get_config_file_control().clone())
    }

    pub fn get_instance_config(&self, instance_id: &uuid::Uuid) -> Option<TomlConfigLoader> {
        self.instance_map
            .get(instance_id)
            .map(|instance| instance.value().get_config())
    }

    pub fn get_instance_service(&self, instance_id: &uuid::Uuid) -> Option<Arc<ControlInstance>> {
        self.instance_map
            .get(instance_id)
            .and_then(|instance| instance.value().get_api_service())
    }

    pub fn set_tun_fd(&self, instance_id: &uuid::Uuid, fd: i32) -> Result<(), anyhow::Error> {
        let sender = self
            .instance_map
            .get(instance_id)
            .ok_or_else(|| anyhow::anyhow!("instance not found"))?
            .get_tun_fd_sender()
            .ok_or_else(|| anyhow::anyhow!("tun fd sender not found"))?;

        sender
            .try_send(Some(fd))
            .map_err(|e| anyhow::anyhow!("failed to send tun fd: {}", e))?;

        Ok(())
    }

    /// Update the file policy for a registered instance.
    ///
    /// The caller must serialize this update with instance removal.
    /// A missing instance is the only error condition.
    pub(crate) fn set_instance_file_control(
        &self,
        id: uuid::Uuid,
        mut control: ConfigFileControl,
    ) -> anyhow::Result<()> {
        control.expected_exists |= control.path.as_ref().is_some_and(|path| path.exists());
        self.instance_map
            .get_mut(&id)
            .ok_or_else(|| anyhow::anyhow!("The instance does not exist"))?
            .set_config_file_control(control);
        Ok(())
    }

    pub fn get_config_dir(&self) -> Option<&PathBuf> {
        self.config_dir.as_ref()
    }

    /// Keep the process running while `id` is stopped, until it starts again or is deleted.
    pub(crate) fn hold_stopped(&self, id: uuid::Uuid) {
        self.stopped_holds.insert(id, self.register_daemon());
    }

    pub(crate) fn release_stopped(&self, id: &uuid::Uuid) {
        self.stopped_holds.remove(id);
    }

    pub(crate) fn register_daemon(&self) -> DaemonGuard {
        DaemonGuard {
            guard: Some(self.guard_counter.clone()),
            stop_check_notifier: self.stop_check_notifier.clone(),
        }
    }

    pub async fn wait(&self) {
        loop {
            let local_instance_running = self
                .instance_map
                .iter()
                .any(|item| item.value().is_lowertier_running());
            let daemon_running = Arc::strong_count(&self.guard_counter) > 1;

            if !local_instance_running && !daemon_running {
                break;
            }

            self.stop_check_notifier.notified().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    #[tokio::test]
    async fn removal_clears_owned_state_and_releases_stopped_guards() {
        for retain in [false, true] {
            let manager = NetworkInstanceManager::new();
            let mut ids = Vec::new();
            for name in ["removed", "retained"] {
                let config = TomlConfigLoader::default();
                config.set_id(uuid::Uuid::new_v4());
                config.set_inst_name(name.into());
                config.set_enabled(false);
                let id = manager
                    .run_network_instance(config, false, ConfigFileControl::STATIC_CONFIG)
                    .unwrap();
                manager
                    .reload_errors
                    .lock()
                    .unwrap()
                    .insert(id, name.into());
                manager
                    .control_configs
                    .lock()
                    .unwrap()
                    .insert(id, Default::default());
                ids.push(id);
            }
            if retain {
                manager.retain_network_instance(vec![ids[1]]).unwrap();
            } else {
                manager.delete_network_instance(vec![ids[0]]).unwrap();
            }
            assert_eq!(manager.list_network_instance_ids(), vec![ids[1]]);
            for id in &ids {
                let retained = *id == ids[1];
                assert_eq!(manager.stopped_holds.contains_key(id), retained);
                assert_eq!(
                    manager.reload_errors.lock().unwrap().contains_key(id),
                    retained
                );
                assert_eq!(
                    manager.control_configs.lock().unwrap().contains_key(id),
                    retained
                );
            }
            manager.delete_network_instance(vec![ids[1]]).unwrap();
            tokio::time::timeout(Duration::from_secs(1), manager.wait())
                .await
                .expect("removing the last stopped instance must release the process");
        }
    }
}

macro_rules! event {
    ($lvl:ident, category: $cat:expr, $($args:tt)+) => {
        event!(@impl $lvl, concat!("INSTANCE::", $cat), $($args)+)
    };

    ($lvl:ident, $($args:tt)+) => {
        event!(@impl $lvl, "INSTANCE", $($args)+)
    };

    (@impl $lvl:ident, $cat:expr, $($args:tt)+) => {
        log::$lvl!(
            category: $cat,
            $($args)+
        );
    };
}

#[tracing::instrument]
fn handle_event(
    instance_id: uuid::Uuid,
    mut events: EventBusSubscriber,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        loop {
            if let Ok(e) = events.recv().await {
                match e {
                    GlobalCtxEvent::PeerAdded(peer_id) => {
                        event!(info, peer_id, "[{}] new peer added", instance_id);
                    }

                    GlobalCtxEvent::PeerRemoved(peer_id) => {
                        event!(info, peer_id, "[{}] peer removed", instance_id);
                    }

                    GlobalCtxEvent::PeerConnAdded(conn_info) => {
                        event!(
                            info,
                            category: "CONNECTION",
                            %conn_info,
                            "[{}] new peer connection added",
                            instance_id,
                        );
                    }

                    GlobalCtxEvent::PeerConnRemoved(conn_info) => {
                        event!(
                            info,
                            category: "CONNECTION",
                            %conn_info,
                            "[{}] peer connection removed",
                            instance_id,
                        );
                    }

                    GlobalCtxEvent::ListenerAddFailed(listener, msg) => {
                        event!(warn, %listener, msg, "[{}] listener add failed", instance_id);
                    }

                    GlobalCtxEvent::ListenerAcceptFailed(listener, msg) => {
                        event!(warn,  %listener, msg, "[{}] listener accept failed", instance_id);
                    }

                    GlobalCtxEvent::ListenerAdded(listener) => {
                        if listener.scheme() == "ring" {
                            continue;
                        }
                        event!(
                            info,
                            %listener,
                            "[{}] new listener added",
                            instance_id
                        );
                    }

                    GlobalCtxEvent::ConnectionAccepted(local, remote) => {
                        event!(info, category: "CONNECTION", local, remote, "[{}] new connection accepted", instance_id);
                    }

                    GlobalCtxEvent::ConnectionError(local, remote, err) => {
                        event!(info, category: "CONNECTION", local, remote, err, "[{}] connection error", instance_id);
                    }

                    GlobalCtxEvent::TunDeviceReady(dev) => {
                        event!(info, dev, "[{}] tun device ready", instance_id);
                    }

                    GlobalCtxEvent::TunDeviceError(err) => {
                        event!(error, %err, "[{}] tun device error", instance_id);
                    }

                    GlobalCtxEvent::Connecting(dst) => {
                        event!(info, category: "CONNECTION", %dst, "[{}] connecting to peer", instance_id);
                    }

                    GlobalCtxEvent::ConnectError(dst, ip_version, error) => {
                        event!(
                            info,
                            category: "CONNECTION",
                            dst,
                            ip_version,
                            %error,
                            "[{}] connect to peer error",
                            instance_id
                        );
                    }

                    GlobalCtxEvent::DhcpIpv4Changed(old, new) => {
                        event!(info, ?old, ?new, "[{}] dhcp ip changed", instance_id);
                    }

                    GlobalCtxEvent::DhcpIpv4Conflicted(ip) => {
                        event!(info, ?ip, "[{}] dhcp ip conflict", instance_id);
                    }

                    GlobalCtxEvent::DelegatedAddrsChanged(added, removed) => {
                        event!(
                            info,
                            ?added,
                            ?removed,
                            "[{}] delegated addresses changed",
                            instance_id
                        );
                    }

                    GlobalCtxEvent::DelegatedRoutesUpdated(added, removed) => {
                        event!(
                            info,
                            ?added,
                            ?removed,
                            "[{}] delegated routes updated",
                            instance_id
                        );
                    }

                    GlobalCtxEvent::PortForwardAdded(cfg) => {
                        event!(
                            info,
                            local = %cfg.bind_addr.unwrap(),
                            remote = %cfg.dst_addr.unwrap(),
                            proto = %cfg.socket_type().as_str_name(),
                            "[{}] port forward added",
                            instance_id,
                        );
                    }

                    GlobalCtxEvent::ConfigPatched => {
                        event!(info, "[{}] configuration changed", instance_id);
                    }

                    GlobalCtxEvent::ProxyCidrsUpdated(added, removed) => {
                        event!(
                            info,
                            ?added,
                            ?removed,
                            "[{}] proxy CIDRs updated",
                            instance_id
                        );
                    }

                    GlobalCtxEvent::UdpBroadcastRelayStartResult {
                        capture_backend,
                        error,
                    } => {
                        if let Some(error) = error {
                            event!(
                                warn,
                                ?capture_backend,
                                %error,
                                "[{}] UDP broadcast relay start failed",
                                instance_id
                            );
                        } else {
                            event!(
                                info,
                                ?capture_backend,
                                "[{}] UDP broadcast relay started",
                                instance_id
                            );
                        }
                    }

                    GlobalCtxEvent::CredentialChanged => {
                        event!(info, "[{}] credential changed", instance_id);
                    }

                    GlobalCtxEvent::MulticastGroupsUpdated => {
                        event!(debug, "[{}] multicast membership changed", instance_id);
                    }
                    GlobalCtxEvent::NetworkChanged { major, .. } => {
                        event!(debug, major, "[{}] network path changed", instance_id);
                    }
                    GlobalCtxEvent::PeerRoutesUpdated => {}
                }
            } else {
                events = events.resubscribe();
            }
        }
    })
}

impl Display for proto::api::instance::PeerConnInfo {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("PeerConnInfo")
            .field("my_peer_id", &self.my_peer_id)
            .field("dst_peer_id", &self.peer_id)
            .field("tunnel_info", &self.tunnel)
            .finish()
    }
}
