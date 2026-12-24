//! One UI per Windows session. The service has its own lifetime and IPC.
use gpui::Window;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::{
    os::windows::io::{FromRawHandle, OwnedHandle},
    ptr::{null, null_mut},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{GetLastError, ERROR_ALREADY_EXISTS, HWND, LPARAM, LRESULT, WPARAM},
    System::Threading::{CreateMutexExW, SYNCHRONIZATION_SYNCHRONIZE},
    UI::{Shell::*, WindowsAndMessaging::*},
};

const NAME: *const u16 = windows_sys::w!("Local\\RelayN.UI.SingleInstance.v1");
const MARKER: *const u16 = windows_sys::w!("RelayN.MainWindow.v1");
const WAKE: u32 = WM_APP + 0x354;

fn claim(name: *const u16) -> std::io::Result<Option<OwnedHandle>> {
    // Only keep a handle open. No thread needs to take ownership of the mutex.
    unsafe {
        let handle = CreateMutexExW(null(), name, 0, SYNCHRONIZATION_SYNCHRONIZE);
        if handle.is_null() {
            return Err(std::io::Error::last_os_error());
        }
        let exists = GetLastError() == ERROR_ALREADY_EXISTS;
        let guard = OwnedHandle::from_raw_handle(handle);
        Ok((!exists).then_some(guard))
    }
}

pub fn acquire_or_activate() -> Option<OwnedHandle> {
    acquire(NAME, MARKER)
}

fn acquire(name: *const u16, marker: *const u16) -> Option<OwnedHandle> {
    let deadline = Instant::now() + Duration::from_secs(6);
    loop {
        match claim(name) {
            Ok(Some(guard)) => return Some(guard),
            Ok(None) => {}
            Err(err) => {
                tracing::warn!(%err, "Could not acquire RelayN UI lock");
                wake(marker);
                return None;
            }
        }
        // The first process may still be starting GPUI. Retry without keeping
        // its mutex alive in case it exits before the window is ready.
        if wake(marker) || Instant::now() >= deadline {
            return None;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

fn wake(marker: *const u16) -> bool {
    struct Search {
        marker: *const u16,
        found: bool,
    }
    unsafe extern "system" fn visit(hwnd: HWND, data: LPARAM) -> i32 {
        let search = &mut *(data as *mut Search);
        if !GetPropW(hwnd, search.marker).is_null() {
            let mut pid = 0;
            GetWindowThreadProcessId(hwnd, &mut pid);
            AllowSetForegroundWindow(pid);
            search.found = PostMessageW(hwnd, WAKE, 0, 0) != 0;
        }
        i32::from(!search.found)
    }
    let mut search = Search {
        marker,
        found: false,
    };
    unsafe {
        EnumWindows(Some(visit), std::ptr::from_mut(&mut search) as LPARAM);
    }
    search.found
}

pub fn register(window: &Window) {
    if let Ok(RawWindowHandle::Win32(handle)) =
        HasWindowHandle::window_handle(window).map(|h| h.as_raw())
    {
        let hwnd = handle.hwnd.get() as HWND;
        unsafe {
            if SetWindowSubclass(hwnd, Some(window_proc), WAKE as usize, 0) != 0 {
                // Permit only this parameter-free activation message across integrity levels.
                ChangeWindowMessageFilterEx(hwnd, WAKE, MSGFLT_ALLOW, null_mut());
                SetPropW(hwnd, MARKER, hwnd);
            }
        }
    }
}

unsafe extern "system" fn window_proc(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
    id: usize,
    _: usize,
) -> LRESULT {
    if msg == WAKE {
        show(hwnd);
        return 0;
    }
    if msg == WM_NCDESTROY {
        RemovePropW(hwnd, MARKER);
        RemoveWindowSubclass(hwnd, Some(window_proc), id);
    }
    DefSubclassProc(hwnd, msg, wp, lp)
}

pub fn show(hwnd: HWND) {
    unsafe {
        if IsIconic(hwnd) != 0 {
            ShowWindow(hwnd, SW_RESTORE);
        } else if IsWindowVisible(hwnd) == 0 {
            ShowWindow(hwnd, SW_SHOW);
        }
        SetForegroundWindow(hwnd);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn repeat_launch_signals_the_hidden_window_and_releases_lock_on_exit() {
        const PARENT: &str = "RELAY_TEST_PARENT_PID";
        let parent = std::env::var(PARENT).ok();
        let pid = parent
            .clone()
            .unwrap_or_else(|| std::process::id().to_string());
        let name: Vec<u16> = format!("Local\\RelayN.Test.{pid}\0")
            .encode_utf16()
            .collect();
        let instance = acquire(name.as_ptr(), name.as_ptr());
        if parent.is_some() {
            assert!(instance.is_none());
            return;
        }
        let first = instance.unwrap();
        unsafe {
            let hwnd = CreateWindowExW(
                0,
                windows_sys::w!("STATIC"),
                null(),
                WS_POPUP,
                0,
                0,
                0,
                0,
                null_mut(),
                null_mut(),
                null_mut(),
                null(),
            );
            assert!(!hwnd.is_null());
            assert_ne!(SetPropW(hwnd, name.as_ptr(), hwnd), 0);
            assert_ne!(
                SetWindowSubclass(hwnd, Some(window_proc), WAKE as usize, 0),
                0
            );
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "windows_instance::tests::repeat_launch_signals_the_hidden_window_and_releases_lock_on_exit"])
                .env(PARENT, pid)
                .output().unwrap();
            assert!(child.status.success(), "{:?}", child);
            let mut msg = MSG::default();
            assert_ne!(PeekMessageW(&mut msg, hwnd, WAKE, WAKE, PM_REMOVE), 0);
            assert_eq!(IsWindowVisible(hwnd), 0);
            DispatchMessageW(&msg);
            assert_ne!(IsWindowVisible(hwnd), 0);
            RemovePropW(hwnd, name.as_ptr());
            DestroyWindow(hwnd);
        }
        drop(first);
        assert!(claim(name.as_ptr()).unwrap().is_some());
    }
}
