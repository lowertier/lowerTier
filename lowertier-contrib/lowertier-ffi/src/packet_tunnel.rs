use std::ffi::{CString, c_char, c_int};

use lowertier::common::config::{ConfigLoader, TomlConfigLoader, process_secure_mode_cfg};
use serde_json::{Value, json};

use crate::{error::set_error_msg, strings::c_str_to_string};

fn reject_file_references(value: &toml::Value) -> Result<(), String> {
    match value {
        toml::Value::Table(table) => {
            for (key, value) in table {
                if key.ends_with("_file")
                    || key == "file"
                    || key == "dir"
                    || (matches!(key.as_str(), "tls_cert" | "tls_key")
                        && value.as_str().is_some_and(|path| !path.is_empty()))
                {
                    return Err("Import a standalone configuration without file references.".into());
                }
                reject_file_references(value)?;
            }
        }
        toml::Value::Array(values) => {
            for value in values {
                reject_file_references(value)?;
            }
        }
        _ => {}
    }
    Ok(())
}

fn prepare_config(text: &str) -> Result<Value, String> {
    let mut public: toml::Value = toml::from_str(text).map_err(|error| error.to_string())?;
    reject_file_references(&public)?;
    let table = public
        .as_table_mut()
        .ok_or("The configuration must be a TOML table.")?;
    // The extension owns the interface and exposes control through provider messages.
    for (section, key, value) in [
        ("gui", "enabled", toml::Value::Boolean(false)),
        ("tun", "mode", toml::Value::String("kernel".into())),
    ] {
        let section = table
            .entry(section)
            .or_insert_with(|| toml::Value::Table(Default::default()));
        section
            .as_table_mut()
            .ok_or("The configuration section must be a table.")?
            .insert(key.into(), value);
    }
    let config = TomlConfigLoader::new_from_str(
        &toml::to_string(&public).map_err(|error| error.to_string())?,
    )
    .map_err(|error| error.to_string())?;
    if config.get_dhcp() {
        return Err("Use a static overlay address for the iOS VPN profile.".into());
    }
    let ipv4 = config
        .get_ipv4()
        .ok_or("Set address.ipv4 before connecting.")?;
    let mut secure = config.get_secure_mode().unwrap_or_default();
    secure.enabled = true;
    let secure = process_secure_mode_cfg(secure).map_err(|error| error.to_string())?;
    config.set_secure_mode(Some(secure));
    let id = config.get_id();
    config.set_id(id);
    let mut flags = config.get_flags();
    // Use the fleet MTU and a single worker thread inside the 50 MiB iOS extension limit.
    flags.mtu = 1280;
    flags.threads = 1;
    config.set_flags(flags);
    let prefix = ipv4.network_length();
    let mask = if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    };
    let address = u32::from(ipv4.address());
    let mut routes = vec![json!({
        "address": std::net::Ipv4Addr::from(address & mask).to_string(),
        "mask": std::net::Ipv4Addr::from(mask).to_string(),
    })];
    let mut routes6 = Vec::new();
    for route in config.get_routes().unwrap_or_default() {
        let length = route.network_length();
        if route.first_address().is_ipv6() {
            routes6.push(json!({"address":route.first_address().to_string(),"prefix":length}));
            continue;
        }
        let mask = if length == 0 {
            0
        } else {
            u32::MAX << (32 - length)
        };
        routes.push(json!({
            "address": route.first_address().to_string(),
            "mask": std::net::Ipv4Addr::from(mask).to_string(),
        }));
    }
    let ipv6 = config
        .get_ipv6()
        .or_else(|| {
            if config.is_ipv6_disabled() {
                return None;
            }
            let secure = config.get_secure_mode();
            let seed = secure
                .as_ref()
                .and_then(|s| s.local_public_key.as_deref())
                .filter(|key| !key.is_empty())
                .map(str::as_bytes)
                .unwrap_or(id.as_bytes());
            Some(lowertier::common::global_ctx::derive_mesh_ipv6_ula(
                &config.get_network_identity().network_name,
                seed,
                None,
            ))
        })
        .map(|ip| {
            let prefix = ip.network_length();
            let mask = if prefix == 0 {
                0
            } else {
                u128::MAX << (128 - prefix)
            };
            json!({
                "address": ip.address().to_string(), "prefix": prefix,
                "network": std::net::Ipv6Addr::from(u128::from(ip.address()) & mask).to_string(),
            })
        });
    let mut flags = config.get_flags();
    let selection = lowertier::peers::path_policy::internet_selection(&flags);
    let custom = matches!(selection, Some(Err(_)));
    let exit = selection.is_some();
    if exit && ipv6.is_none() {
        return Err("Enable overlay IPv6 before selecting an exit.".into());
    }
    // Keep a simple gateway last, so the disconnected app can replace just
    // this canonical TOML suffix without linking a second copy of the core.
    let mut document = config.dump();
    if let Some(Ok(key)) = selection {
        let suffix = format!("\n[[path]]\nto = \"internet\"\ngateway = \"{key}\"\n");
        flags
            .path_policy
            .as_mut()
            .unwrap()
            .path
            .retain(|p| p.to != "internet");
        config.set_flags(flags);
        document = config.dump() + &suffix;
    }
    Ok(json!({
        "config": document,
        "exit": exit,
        "custom_exit": custom,
        "routes6": routes6,
        "exit_dns": hickory_resolver::config::QUAD9_IPS.iter()
            .filter(|ip| ip.is_ipv4()).map(ToString::to_string).collect::<Vec<_>>(),
        "instance_name": config.get_inst_name(),
        "instance_id": id.to_string(),
        "network_name": config.get_network_identity().network_name,
        "ipv4": ipv4.address().to_string(),
        "mask": std::net::Ipv4Addr::from(mask).to_string(),
        "routes": routes,
        "ipv6": ipv6,
        "mtu": 1280,
    }))
}

/// Only publish the validated path policy. All other live flags are retained.
pub(crate) fn apply_paths(name: &str, text: &str) -> Result<(), String> {
    use crate::state::{INSTANCE_MANAGER, find_instance_id_by_name};
    let id = find_instance_id_by_name(name).ok_or("Unknown tunnel")?;
    let service = INSTANCE_MANAGER
        .get_instance_service(&id)
        .ok_or("Stopped tunnel")?;
    let ctx = service.context().map_err(|e| e.to_string())?;
    let candidate = TomlConfigLoader::new_from_str(text).map_err(|_| "Invalid tunnel profile")?;
    if candidate.get_id() != ctx.get_id() {
        return Err("Tunnel profile changed".into());
    }
    let policy = candidate.get_flags().path_policy;
    let mut flags = ctx.get_flags();
    flags.path_policy = policy.clone();
    ctx.set_flags(flags);
    if ctx.flags_arc().path_policy != policy {
        return Err("Failed to apply exit policy".into());
    }
    Ok(())
}

pub(crate) unsafe fn prepare(config: *const c_char, output: *mut *const c_char) -> c_int {
    if output.is_null() {
        set_error_msg("output is null");
        return -1;
    }
    unsafe { *output = std::ptr::null() };
    let result = (|| {
        let text = unsafe { c_str_to_string(config, "config") }?;
        let value = prepare_config(&text)?;
        CString::new(value.to_string()).map_err(|error| error.to_string())
    })();
    match result {
        Ok(value) => {
            unsafe { *output = value.into_raw() };
            0
        }
        Err(error) => {
            set_error_msg(&error);
            -1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(target_os = "macos")]
    #[test]
    fn rust_join_code_to_swift_profile_to_packet_tunnel() {
        use lowertier::{
            common::join_code::JoinCode, peers::credential_manager::CredentialManager,
        };
        use std::{
            io::Write,
            process::{Command, Stdio},
        };

        let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
        let exe = std::env::temp_dir().join(format!("join-{}", uuid::Uuid::new_v4()));
        assert!(
            Command::new("xcrun")
                .current_dir(root)
                .args([
                    "swiftc",
                    "-swift-version",
                    "5",
                    "ios/App/JoinCode.swift",
                    "script/ios/JoinCodeTest.swift",
                    "-o"
                ])
                .arg(&exe)
                .status()
                .unwrap()
                .success()
        );
        let network = "Join \"fixture\"";
        let issuer = CredentialManager::new_with_network(None, network, Some("fixture"));
        let (_, bundle) = issuer
            .generate_credential_bundle(
                vec![],
                false,
                vec![],
                std::time::Duration::from_secs(3600),
                None,
                true,
            )
            .unwrap();
        for signed in [false, true] {
            let join = JoinCode {
                network: network.into(),
                secret: (!signed).then(|| "fixture".into()),
                credential: signed.then(|| bundle.clone()),
                admission: Some("fixture-admission-secret".into()),
                peers: vec![
                    "quic://192.0.2.1:11012".into(),
                    "h2://192.0.2.2:11012".into(),
                ],
                trackers: vec![
                    "udp://192.0.2.3:6969/announce".into(),
                    "https://192.0.2.4/announce".into(),
                ],
                offline_retention: -1,
            };
            let mut child = Command::new(&exe)
                .arg("--profile")
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()
                .unwrap();
            writeln!(
                child.stdin.take().unwrap(),
                "lowertier init node.toml --join {} --ipv4=10.44.0.2/24",
                join.encode().unwrap()
            )
            .unwrap();
            let result = child.wait_with_output().unwrap();
            assert!(result.status.success());
            let profile = CString::new(result.stdout).unwrap();
            let mut output = std::ptr::null();
            // SAFETY: input lives through the call and the ABI returns an owned CString on success.
            let prepared = unsafe {
                assert_eq!(
                    crate::prepare_packet_tunnel_config(profile.as_ptr(), &mut output),
                    0
                );
                CString::from_raw(output.cast_mut())
            };
            let doc: Value = serde_json::from_slice(prepared.as_bytes()).unwrap();
            assert_eq!(doc["network_name"], network);
            assert_eq!(doc["ipv4"], "10.44.0.2");
            assert_eq!(doc["ipv6"]["prefix"], 64);
            let cfg = TomlConfigLoader::new_from_str(doc["config"].as_str().unwrap()).unwrap();
            assert_eq!(cfg.get_offline_retention(), -1);
            assert_eq!(cfg.get_peers().len(), 2);
            assert_eq!(cfg.get_tracker_discovery().unwrap().trackers.len(), 2);
            assert_eq!(
                cfg.get_flags().camouflage_config().admission_secret,
                "fixture-admission-secret"
            );
            assert_eq!(cfg.get_network_identity().network_secret.is_none(), signed);
        }
        std::fs::remove_file(exe).unwrap();
    }

    #[test]
    fn exit_profile_roundtrip_preserves_other_paths_and_custom_policies() {
        let base = "[network]\nname='test'\nsecret='fixture'\n[address]\nipv4='10.44.0.2/24'\n[routes]\nmanual=['fd44:1::/64']\n[[path]]\nto='*'\nlayers=['10.44.0.3']\n";
        let key = "AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=";
        let suffix = format!("\n[[path]]\nto = \"internet\"\ngateway = \"{key}\"\n");
        let doc = prepare_config(&format!("{base}{suffix}")).unwrap();
        assert_eq!(doc["exit"], true);
        assert_eq!(doc["routes6"][0]["prefix"], 64);
        let saved = doc["config"].as_str().unwrap();
        assert!(saved.ends_with(&suffix));
        let cleared = prepare_config(saved.strip_suffix(&suffix).unwrap()).unwrap();
        assert_eq!(cleared["exit"], false);
        assert!(cleared["config"].as_str().unwrap().contains("10.44.0.3"));
        let custom = prepare_config(&format!("{base}{suffix}strict=true")).unwrap();
        assert_eq!(custom["custom_exit"], true);
        assert!(custom["config"].as_str().unwrap().contains("strict = true"));
        assert!(prepare_config(&saved.replace("ipv4 =", "ipv6 = 'off'\nipv4 =")).is_err());
    }

    #[test]
    fn automatic_mesh_address_survives_restart_and_respects_opt_out() {
        let text = r#"[network]
name = "test"
secret = "local-fixture"
[address]
ipv4 = "10.44.0.2/24"
"#;
        let prepared = prepare_config(text).unwrap();
        assert_eq!(prepared["ipv6"]["prefix"], 64);
        assert!(
            prepared["ipv6"]["address"]
                .as_str()
                .unwrap()
                .starts_with("fd")
        );
        let restored = prepare_config(prepared["config"].as_str().unwrap()).unwrap();
        assert_eq!(prepared["ipv6"], restored["ipv6"]);
        assert!(prepare_config(&format!("{text}ipv6 = 'off'")).unwrap()["ipv6"].is_null());
    }

    #[test]
    fn packet_profile_preserves_identity_and_matches_interface_settings() {
        let text = r#"
[node]
instance_name = "ios-test"
[network]
name = "ios-test"
secret = "local-fixture"
[address]
ipv4 = "10.44.0.9/24"
ipv6 = "fd44::9/64"
[tun]
mode = "none"
mtu = 1400
"#;
        let prepared = prepare_config(text).unwrap();
        let restored = prepare_config(prepared["config"].as_str().unwrap()).unwrap();
        assert_eq!(prepared["ipv4"], "10.44.0.9");
        assert_eq!(prepared["mask"], "255.255.255.0");
        assert_eq!(prepared["mtu"], 1280);
        assert_eq!(prepared["ipv6"]["address"], "fd44::9");
        assert_eq!(prepared["ipv6"]["network"], "fd44::");
        assert_eq!(prepared["ipv6"]["prefix"], 64);
        assert_eq!(prepared["instance_id"], restored["instance_id"]);
        let first = TomlConfigLoader::new_from_str(prepared["config"].as_str().unwrap()).unwrap();
        let second = TomlConfigLoader::new_from_str(restored["config"].as_str().unwrap()).unwrap();
        assert_eq!(
            first.get_secure_mode().unwrap().local_private_key,
            second.get_secure_mode().unwrap().local_private_key
        );
        assert_eq!(first.get_gui_config().enabled, Some(false));
        assert_eq!(first.get_flags().mtu, 1280);
        assert_eq!(first.get_flags().threads, 1);
        assert!(
            prepare_config("[network]\nsecret_file = '/missing'")
                .unwrap_err()
                .contains("standalone")
        );
        for field in ["tls_cert", "tls_key"] {
            assert!(
                prepare_config(&format!("[camouflage]\n{field} = '/missing'"))
                    .unwrap_err()
                    .contains("standalone")
            );
        }
        assert!(prepare_config("[address]\ndhcp = true").is_err());
        assert!(prepare_config("[network]\nname = 'missing-address'\nsecret = 'fixture'").is_err());
    }
}
