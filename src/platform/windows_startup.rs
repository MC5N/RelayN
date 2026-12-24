use std::path::Path;
use windows::{
    core::w,
    Win32::System::Registry::{
        RegCloseKey, RegCreateKeyExW, RegDeleteValueW, RegSetValueExW, HKEY_CURRENT_USER,
        KEY_SET_VALUE, REG_OPTION_NON_VOLATILE, REG_SZ,
    },
};

const RUN_KEY: windows::core::PCWSTR = w!("Software\\Microsoft\\Windows\\CurrentVersion\\Run");
const APP_VALUE: windows::core::PCWSTR = w!("RelayN");
const LEGACY_APP_VALUE: windows::core::PCWSTR = w!("Relay");

pub fn set_enabled(enabled: bool, executable: &Path) -> Result<(), String> {
    let mut key = windows::Win32::System::Registry::HKEY::default();
    let status = unsafe {
        RegCreateKeyExW(
            HKEY_CURRENT_USER,
            RUN_KEY,
            Some(0),
            None,
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE,
            None,
            &mut key,
            None,
        )
    };
    if status.0 != 0 {
        return Err(format!(
            "RegCreateKeyExW failed with Win32 error {}",
            status.0
        ));
    }

    // Remove the previous product name so an existing install does not launch twice.
    let _ = unsafe { RegDeleteValueW(key, LEGACY_APP_VALUE) };

    let result = if enabled {
        let value = format!("\"{}\"", executable.display());
        let mut wide = value
            .encode_utf16()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let bytes =
            unsafe { std::slice::from_raw_parts(wide.as_mut_ptr().cast::<u8>(), wide.len() * 2) };
        let status = unsafe { RegSetValueExW(key, APP_VALUE, Some(0), REG_SZ, Some(bytes)) };
        if status.0 == 0 {
            Ok(())
        } else {
            Err(format!(
                "RegSetValueExW failed with Win32 error {}",
                status.0
            ))
        }
    } else {
        let status = unsafe { RegDeleteValueW(key, APP_VALUE) };
        if status.0 == 0 || status == windows::Win32::Foundation::ERROR_FILE_NOT_FOUND {
            Ok(())
        } else {
            Err(format!(
                "RegDeleteValueW failed with Win32 error {}",
                status.0
            ))
        }
    };
    let _ = unsafe { RegCloseKey(key) };
    result
}
