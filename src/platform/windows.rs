//! Windows platform integration.
//!
//! The desktop owns reversible WinINet settings. RuleEngine independently
//! handles per-process routing. IPC here is only used to stop the helper.

use serde::{Deserialize, Serialize};
use std::{fs, path::PathBuf, sync::Mutex, time::Duration};

use windows::{
    core::w,
    Win32::{
        Foundation::{ERROR_FILE_NOT_FOUND, WIN32_ERROR},
        Networking::WinInet::{
            InternetSetOptionW, INTERNET_OPTION_REFRESH, INTERNET_OPTION_SETTINGS_CHANGED,
        },
        System::Registry::{
            RegCloseKey, RegDeleteValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW, HKEY,
            HKEY_CURRENT_USER, KEY_READ, KEY_SET_VALUE, REG_DWORD, REG_SZ,
        },
    },
};

use crate::model::{ProxyEndpoint, ProxyProtocol};

use super::windows_ipc::NamedPipeClient;
use super::{PlatformError, TrafficRouter};
use crate::core::ipc::{Command, Reply};

const INTERNET_SETTINGS: windows::core::PCWSTR =
    w!("Software\\Microsoft\\Windows\\CurrentVersion\\Internet Settings");
const PROXY_ENABLE: windows::core::PCWSTR = w!("ProxyEnable");
const PROXY_SERVER: windows::core::PCWSTR = w!("ProxyServer");
const PROXY_OVERRIDE: windows::core::PCWSTR = w!("ProxyOverride");

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SystemProxySnapshot {
    pub enabled: u32,
    pub server: Option<String>,
    pub bypass: Option<String>,
}

#[derive(Default)]
struct WindowsSystemProxy {
    snapshot: Mutex<Option<SystemProxySnapshot>>,
}

impl WindowsSystemProxy {
    fn capture(&self) -> Result<(), PlatformError> {
        if let Some(previous) = load_system_proxy_snapshot()? {
            write_system_proxy(
                previous.enabled,
                previous.server.as_deref(),
                previous.bypass.as_deref(),
            )?;
            clear_system_proxy_snapshot()?;
        }
        let snapshot = read_system_proxy()?;
        save_system_proxy_snapshot(&snapshot)?;
        *self
            .snapshot
            .lock()
            .map_err(|error| PlatformError::Failed(error.to_string()))? = Some(snapshot);
        Ok(())
    }

    fn apply_endpoint(&self, endpoint: &ProxyEndpoint) -> Result<(), PlatformError> {
        let mut guard = self
            .snapshot
            .lock()
            .map_err(|error| PlatformError::Failed(error.to_string()))?;
        if guard.is_none() {
            let snapshot = read_system_proxy()?;
            save_system_proxy_snapshot(&snapshot)?;
            *guard = Some(snapshot);
        }
        let prior_bypass = guard.as_ref().and_then(|snapshot| snapshot.bypass.clone());
        drop(guard);

        let server = proxy_server_value(endpoint)?;
        let bypass = prior_bypass.unwrap_or_else(|| "<local>".to_string());
        write_system_proxy(1, Some(&server), Some(&bypass))
    }

    fn restore(&self) -> Result<(), PlatformError> {
        let mut guard = self
            .snapshot
            .lock()
            .map_err(|error| PlatformError::Failed(error.to_string()))?;
        let snapshot = match guard.as_ref() {
            Some(snapshot) => Some(snapshot.clone()),
            None => load_system_proxy_snapshot()?,
        };
        if let Some(snapshot) = snapshot {
            write_system_proxy(
                snapshot.enabled,
                snapshot.server.as_deref(),
                snapshot.bypass.as_deref(),
            )?;
            clear_system_proxy_snapshot()?;
            *guard = None;
        }
        Ok(())
    }
}

fn system_proxy_snapshot_path() -> PathBuf {
    let root = std::env::var_os("APPDATA")
        .map(PathBuf::from)
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| PathBuf::from(".")));
    root.join("Relay").join("system-proxy-snapshot.json")
}

fn save_system_proxy_snapshot(snapshot: &SystemProxySnapshot) -> Result<(), PlatformError> {
    let path = system_proxy_snapshot_path();
    let parent = path
        .parent()
        .ok_or_else(|| PlatformError::Failed("invalid snapshot path".into()))?;
    fs::create_dir_all(parent)
        .map_err(|error| PlatformError::Failed(format!("create snapshot directory: {error}")))?;
    let data = serde_json::to_vec(snapshot)
        .map_err(|error| PlatformError::Failed(format!("encode system proxy snapshot: {error}")))?;
    let temporary = path.with_extension("json.tmp");
    fs::write(&temporary, data)
        .map_err(|error| PlatformError::Failed(format!("write system proxy snapshot: {error}")))?;
    fs::rename(&temporary, &path)
        .map_err(|error| PlatformError::Failed(format!("commit system proxy snapshot: {error}")))
}

fn load_system_proxy_snapshot() -> Result<Option<SystemProxySnapshot>, PlatformError> {
    let path = system_proxy_snapshot_path();
    if !path.exists() {
        return Ok(None);
    }
    let data = fs::read(&path)
        .map_err(|error| PlatformError::Failed(format!("read system proxy snapshot: {error}")))?;
    serde_json::from_slice(&data)
        .map(Some)
        .map_err(|error| PlatformError::Failed(format!("decode system proxy snapshot: {error}")))
}

fn clear_system_proxy_snapshot() -> Result<(), PlatformError> {
    let path = system_proxy_snapshot_path();
    if path.exists() {
        fs::remove_file(path).map_err(|error| {
            PlatformError::Failed(format!("remove system proxy snapshot: {error}"))
        })?;
    }
    Ok(())
}

pub fn recover_stale_system_proxy_snapshot() -> Result<(), PlatformError> {
    if let Some(snapshot) = load_system_proxy_snapshot()? {
        write_system_proxy(
            snapshot.enabled,
            snapshot.server.as_deref(),
            snapshot.bypass.as_deref(),
        )?;
        clear_system_proxy_snapshot()?;
    }
    Ok(())
}

pub struct WindowsTrafficRouter {
    installed: Mutex<bool>,
    running: Mutex<bool>,
    system_proxy: WindowsSystemProxy,
}

impl WindowsTrafficRouter {
    pub fn new() -> Self {
        Self {
            installed: Mutex::new(false),
            running: Mutex::new(false),
            system_proxy: WindowsSystemProxy::default(),
        }
    }

    /// Apply the first enabled proxy to WinINet while preserving the original
    /// user setting for `uninstall` or a later stop operation.
    pub fn set_system_proxy(&self, endpoint: Option<&ProxyEndpoint>) -> Result<(), PlatformError> {
        if let Some(endpoint) = endpoint {
            self.system_proxy.apply_endpoint(endpoint)
        } else {
            self.system_proxy.restore()
        }
    }

    fn send_service_command(&self, command: Command) -> Result<Option<Reply>, PlatformError> {
        let client = match NamedPipeClient::connect(Duration::from_millis(100)) {
            Ok(client) => client,
            Err(error) => {
                return Err(PlatformError::Failed(format!(
                    "routing service is unavailable: {error}"
                )))
            }
        };
        client
            .request("ui", command)
            .map(Some)
            .map_err(|error| PlatformError::Failed(format!("routing service IPC failed: {error}")))
    }

    fn require_service_acceptance(reply: Option<Reply>) -> Result<(), PlatformError> {
        match reply {
            Some(Reply::Accepted) => Ok(()),
            None => Err(PlatformError::Failed(
                "routing service is unavailable".into(),
            )),
            Some(Reply::Error { message }) => Err(PlatformError::Failed(message)),
            Some(other) => Err(PlatformError::Failed(format!(
                "unexpected routing service reply: {other:?}"
            ))),
        }
    }
}

impl Default for WindowsTrafficRouter {
    fn default() -> Self {
        Self::new()
    }
}

impl TrafficRouter for WindowsTrafficRouter {
    fn install(&self) -> Result<(), PlatformError> {
        self.system_proxy.capture()?;
        *self
            .installed
            .lock()
            .map_err(|error| PlatformError::Failed(error.to_string()))? = true;
        Ok(())
    }

    fn uninstall(&self) -> Result<(), PlatformError> {
        self.set_system_proxy(None)?;
        *self
            .running
            .lock()
            .map_err(|error| PlatformError::Failed(error.to_string()))? = false;
        *self
            .installed
            .lock()
            .map_err(|error| PlatformError::Failed(error.to_string()))? = false;
        Ok(())
    }

    fn set_running(&self, running: bool) -> Result<(), PlatformError> {
        let installed = *self
            .installed
            .lock()
            .map_err(|error| PlatformError::Failed(error.to_string()))?;
        if running && !installed {
            return Err(PlatformError::Failed("router is not installed".into()));
        }
        if !running {
            self.set_system_proxy(None)?;
        }
        // WinINet is owned by this process. A service snapshot cannot commit
        // or roll back a registry change.
        *self
            .running
            .lock()
            .map_err(|error| PlatformError::Failed(error.to_string()))? = running;
        Ok(())
    }

    fn configure_proxy(&self, endpoint: Option<&ProxyEndpoint>) -> Result<(), PlatformError> {
        self.set_system_proxy(endpoint)
    }

    fn shutdown_service(&self) -> Result<(), PlatformError> {
        Self::require_service_acceptance(self.send_service_command(Command::Shutdown)?)
    }
}

fn proxy_server_value(endpoint: &ProxyEndpoint) -> Result<String, PlatformError> {
    if endpoint.username.is_some() {
        return Err(PlatformError::Failed(
            "WinINet system proxy settings cannot forward saved proxy credentials. Use rule routing or the global tunnel for authenticated proxies.".into(),
        ));
    }
    let unwrapped_host = endpoint
        .host
        .strip_prefix('[')
        .and_then(|host| host.strip_suffix(']'))
        .unwrap_or(&endpoint.host);
    let host = if unwrapped_host.parse::<std::net::Ipv6Addr>().is_ok() {
        format!("[{unwrapped_host}]")
    } else {
        endpoint.host.clone()
    };
    let address = format!("{host}:{}", endpoint.port);
    match endpoint.protocol {
        ProxyProtocol::Http => Ok(format!("http={address};https={address}")),
        ProxyProtocol::Https => Err(PlatformError::Failed(
            "WinINet system proxy settings cannot configure TLS to an HTTPS proxy. Use rule routing or the global tunnel for this endpoint.".into(),
        )),
        ProxyProtocol::Socks4 | ProxyProtocol::Socks5 => Ok(format!("socks={address}")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(host: &str, protocol: ProxyProtocol) -> ProxyEndpoint {
        ProxyEndpoint {
            id: "test".into(),
            name: "test".into(),
            protocol,
            host: host.into(),
            port: 1080,
            username: None,
            password_ref: None,
            enabled: true,
            health: crate::model::Health::Unknown,
            latency_ms: None,
        }
    }

    #[test]
    fn local_wininet_state_does_not_require_a_pipe_server() {
        let router = WindowsTrafficRouter::new();
        // Simulate completed snapshot capture without reading or writing the registry.
        *router.installed.lock().unwrap() = true;
        router.set_running(true).unwrap();
        assert!(*router.running.lock().unwrap());
    }

    #[test]
    fn wininet_proxy_value_brackets_ipv6_hosts() {
        assert_eq!(
            proxy_server_value(&endpoint("2001:db8::1", ProxyProtocol::Http)).unwrap(),
            "http=[2001:db8::1]:1080;https=[2001:db8::1]:1080"
        );
    }

    #[test]
    fn system_proxy_rejects_credentials_it_cannot_forward() {
        let mut endpoint = endpoint("proxy.example", ProxyProtocol::Http);
        endpoint.username = Some("user".into());
        endpoint.password_ref = Some("Relay/Proxy/test".into());

        assert!(proxy_server_value(&endpoint).is_err());
    }

    #[test]
    fn system_proxy_rejects_tls_to_proxy_endpoints() {
        assert!(proxy_server_value(&endpoint("proxy.example", ProxyProtocol::Https)).is_err());
    }

    #[test]
    fn wininet_write_failure_rolls_back_the_previous_values() {
        let previous = SystemProxySnapshot {
            enabled: 1,
            server: Some("old.proxy:1080".into()),
            bypass: Some("localhost".into()),
        };
        let next = SystemProxySnapshot {
            enabled: 1,
            server: Some("new.proxy:1080".into()),
            bypass: Some("<local>".into()),
        };
        let mut writes = Vec::new();
        let mut fail_first_write = true;
        let result = apply_system_proxy_transaction(
            &previous,
            &next,
            |snapshot| {
                writes.push(snapshot.clone());
                if fail_first_write {
                    fail_first_write = false;
                    Err(PlatformError::Failed("simulated registry failure".into()))
                } else {
                    Ok(())
                }
            },
            || Ok(()),
        );

        assert!(result.is_err());
        assert_eq!(writes, [next, previous]);
    }
}

fn read_system_proxy() -> Result<SystemProxySnapshot, PlatformError> {
    let key = RegistryKey::open(KEY_READ)?;
    Ok(SystemProxySnapshot {
        enabled: read_dword(key.raw(), PROXY_ENABLE)?.unwrap_or(0),
        server: read_string(key.raw(), PROXY_SERVER)?,
        bypass: read_string(key.raw(), PROXY_OVERRIDE)?,
    })
}

fn write_system_proxy(
    enabled: u32,
    server: Option<&str>,
    bypass: Option<&str>,
) -> Result<(), PlatformError> {
    let previous = read_system_proxy()?;
    let next = SystemProxySnapshot {
        enabled,
        server: server.map(str::to_owned),
        bypass: bypass.map(str::to_owned),
    };
    apply_system_proxy_transaction(
        &previous,
        &next,
        write_system_proxy_values,
        notify_system_proxy_changed,
    )
}

fn apply_system_proxy_transaction(
    previous: &SystemProxySnapshot,
    next: &SystemProxySnapshot,
    mut write_values: impl FnMut(&SystemProxySnapshot) -> Result<(), PlatformError>,
    mut notify: impl FnMut() -> Result<(), PlatformError>,
) -> Result<(), PlatformError> {
    match write_values(next).and_then(|()| notify()) {
        Ok(()) => Ok(()),
        Err(error) => {
            let rollback = write_values(previous).and_then(|()| notify());
            match rollback {
                Ok(()) => Err(error),
                Err(rollback_error) => Err(PlatformError::Failed(format!(
                    "{error}; restoring the previous WinINet settings also failed: {rollback_error}"
                ))),
            }
        }
    }
}

fn write_system_proxy_values(snapshot: &SystemProxySnapshot) -> Result<(), PlatformError> {
    let key = RegistryKey::open(KEY_SET_VALUE)?;
    write_dword(key.raw(), PROXY_ENABLE, 0)?;
    match snapshot.server.as_deref() {
        Some(server) => write_string(key.raw(), PROXY_SERVER, server)?,
        None => delete_value(key.raw(), PROXY_SERVER)?,
    }
    match snapshot.bypass.as_deref() {
        Some(bypass) => write_string(key.raw(), PROXY_OVERRIDE, bypass)?,
        None => delete_value(key.raw(), PROXY_OVERRIDE)?,
    }
    write_dword(key.raw(), PROXY_ENABLE, snapshot.enabled)
}

fn notify_system_proxy_changed() -> Result<(), PlatformError> {
    unsafe {
        InternetSetOptionW(None, INTERNET_OPTION_SETTINGS_CHANGED, None, 0).map_err(|error| {
            PlatformError::Failed(format!("WinINet settings notification failed: {error}"))
        })?;
        InternetSetOptionW(None, INTERNET_OPTION_REFRESH, None, 0)
            .map_err(|error| PlatformError::Failed(format!("WinINet refresh failed: {error}")))?;
    }
    Ok(())
}

struct RegistryKey(HKEY);

impl RegistryKey {
    fn open(
        access: windows::Win32::System::Registry::REG_SAM_FLAGS,
    ) -> Result<Self, PlatformError> {
        let mut key = HKEY::default();
        let status = unsafe {
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                INTERNET_SETTINGS,
                Some(0),
                access,
                &mut key,
            )
        };
        if status.0 != 0 {
            return Err(registry_error("RegOpenKeyExW", status));
        }
        Ok(Self(key))
    }

    fn raw(&self) -> HKEY {
        self.0
    }
}

impl Drop for RegistryKey {
    fn drop(&mut self) {
        let _ = unsafe { RegCloseKey(self.0) };
    }
}

fn registry_error(context: &str, status: WIN32_ERROR) -> PlatformError {
    PlatformError::Failed(format!("{context} failed with Win32 error {}", status.0))
}

fn read_dword(key: HKEY, name: windows::core::PCWSTR) -> Result<Option<u32>, PlatformError> {
    let mut value = 0u32;
    let mut value_type = REG_DWORD;
    let mut size = std::mem::size_of::<u32>() as u32;
    let status = unsafe {
        RegQueryValueExW(
            key,
            name,
            None,
            Some(&mut value_type),
            Some((&mut value as *mut u32).cast::<u8>()),
            Some(&mut size),
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if status.0 != 0 {
        return Err(registry_error("RegQueryValueExW", status));
    }
    Ok(Some(value))
}

fn read_string(key: HKEY, name: windows::core::PCWSTR) -> Result<Option<String>, PlatformError> {
    let mut value_type = REG_SZ;
    let mut size = 0u32;
    let status = unsafe {
        RegQueryValueExW(
            key,
            name,
            None,
            Some(&mut value_type),
            None,
            Some(&mut size),
        )
    };
    if status == ERROR_FILE_NOT_FOUND {
        return Ok(None);
    }
    if status.0 != 0 {
        return Err(registry_error("RegQueryValueExW", status));
    }
    if size == 0 {
        return Ok(Some(String::new()));
    }
    let mut bytes = vec![0u8; size as usize];
    let status = unsafe {
        RegQueryValueExW(
            key,
            name,
            None,
            Some(&mut value_type),
            Some(bytes.as_mut_ptr()),
            Some(&mut size),
        )
    };
    if status.0 != 0 {
        return Err(registry_error("RegQueryValueExW", status));
    }
    let words = bytes[..size as usize]
        .chunks_exact(2)
        .map(|chunk| u16::from_ne_bytes([chunk[0], chunk[1]]))
        .take_while(|value| *value != 0)
        .collect::<Vec<_>>();
    Ok(Some(String::from_utf16_lossy(&words)))
}

fn write_dword(key: HKEY, name: windows::core::PCWSTR, value: u32) -> Result<(), PlatformError> {
    let bytes = value.to_le_bytes();
    let status = unsafe { RegSetValueExW(key, name, Some(0), REG_DWORD, Some(&bytes)) };
    if status.0 != 0 {
        return Err(registry_error("RegSetValueExW", status));
    }
    Ok(())
}

fn write_string(key: HKEY, name: windows::core::PCWSTR, value: &str) -> Result<(), PlatformError> {
    let mut wide = value.encode_utf16().collect::<Vec<_>>();
    wide.push(0);
    let bytes = unsafe {
        std::slice::from_raw_parts(
            wide.as_ptr().cast::<u8>(),
            wide.len() * std::mem::size_of::<u16>(),
        )
    };
    let status = unsafe { RegSetValueExW(key, name, Some(0), REG_SZ, Some(bytes)) };
    if status.0 != 0 {
        return Err(registry_error("RegSetValueExW", status));
    }
    Ok(())
}

fn delete_value(key: HKEY, name: windows::core::PCWSTR) -> Result<(), PlatformError> {
    let status = unsafe { RegDeleteValueW(key, name) };
    if status.0 != 0 && status != ERROR_FILE_NOT_FOUND {
        return Err(registry_error("RegDeleteValueW", status));
    }
    Ok(())
}
