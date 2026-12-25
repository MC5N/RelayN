use crate::core::proxy_service::{CredentialProvider, ProxyCredentials};
use windows::{
    core::PCWSTR,
    Win32::Security::Credentials::{
        CredDeleteW, CredFree, CredReadW, CredWriteW, CREDENTIALW, CRED_PERSIST_LOCAL_MACHINE,
        CRED_TYPE_GENERIC,
    },
};

pub fn target_for_proxy(id: &str) -> String {
    format!("Relay/Proxy/{id}")
}

pub fn save(reference: &str, username: &str, password: &str) -> windows::core::Result<()> {
    let mut target = wide(reference);
    let mut username = wide(username);
    let mut blob = password.as_bytes().to_vec();
    let credential = CREDENTIALW {
        Type: CRED_TYPE_GENERIC,
        TargetName: windows::core::PWSTR(target.as_mut_ptr()),
        CredentialBlobSize: blob.len() as u32,
        CredentialBlob: blob.as_mut_ptr(),
        Persist: CRED_PERSIST_LOCAL_MACHINE,
        UserName: windows::core::PWSTR(username.as_mut_ptr()),
        ..Default::default()
    };
    unsafe { CredWriteW(&credential, 0) }
}

pub fn remove(reference: &str) -> windows::core::Result<()> {
    let target = wide(reference);
    match unsafe { CredDeleteW(PCWSTR(target.as_ptr()), CRED_TYPE_GENERIC, None) } {
        Err(e) if e.code() == windows::Win32::Foundation::ERROR_NOT_FOUND.to_hresult() => Ok(()),
        result => result,
    }
}

pub struct WindowsCredentialProvider;

impl CredentialProvider for WindowsCredentialProvider {
    fn resolve(&self, reference: &str) -> Option<ProxyCredentials> {
        let target = wide(reference);
        let mut credential = std::ptr::null_mut();
        unsafe {
            CredReadW(
                PCWSTR(target.as_ptr()),
                CRED_TYPE_GENERIC,
                None,
                &mut credential,
            )
        }
        .ok()?;
        let record = unsafe { &*credential };
        let password = unsafe {
            std::slice::from_raw_parts(record.CredentialBlob, record.CredentialBlobSize as usize)
        };
        let result = ProxyCredentials {
            username: if record.UserName.0.is_null() {
                String::new()
            } else {
                unsafe { PCWSTR(record.UserName.0).to_string() }.unwrap_or_default()
            },
            password: String::from_utf8_lossy(password).into_owned(),
        };
        unsafe { CredFree(credential.cast()) };
        Some(result)
    }
}

fn wide(value: &str) -> Vec<u16> {
    value.encode_utf16().chain(std::iter::once(0)).collect()
}
