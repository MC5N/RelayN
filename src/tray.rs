//! Notification icon owned by the GPUI window and its UI thread.
use super::*;
use desktop::Action;
use raw_window_handle::{HasWindowHandle, RawWindowHandle};
use std::{cell::Cell, ptr::null, rc::Rc};
use tokio::sync::mpsc::{unbounded_channel, UnboundedSender};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, POINT, WPARAM},
    System::LibraryLoader::GetModuleHandleW,
    UI::{Shell::*, WindowsAndMessaging::*},
};

const ICON_ID: u32 = 1;
const ICON_MESSAGE: u32 = WM_APP + 0x352;
const HIDE_MINIMIZED: u32 = WM_APP + 0x353;
const NIN_KEYSELECT: u32 = NIN_SELECT | 1;

#[derive(Clone, Copy, PartialEq, Eq)]
struct View {
    zh: bool,
    status: &'static str,
    minimize: bool,
    close: bool,
    paused: bool,
    theme: ThemeMode,
    startup: bool,
}

impl RelayApp {
    fn tray_view(&self) -> View {
        let s = &self.state.settings;
        let zh = s.locale == Locale::ZhCn;
        let status = if self.state.running {
            self.tr("系统代理已开启", "System proxy on")
        } else if matches!(self.tunnel.state(), TunnelState::Starting) {
            self.tr("全局隧道正在启动", "Global tunnel starting")
        } else if matches!(self.tunnel.state(), TunnelState::Stopping) {
            self.tr("全局隧道正在停止", "Global tunnel stopping")
        } else if matches!(self.tunnel.state(), TunnelState::Running) {
            self.tr("全局隧道已开启", "Global tunnel on")
        } else {
            self.rule_status_text(zh)
        };
        View {
            zh,
            status,
            minimize: s.minimize_to_tray,
            close: s.close_to_tray,
            paused: self.monitor.paused,
            theme: s.theme,
            startup: s.start_with_windows,
        }
    }

    pub(super) fn install_tray(&mut self, window: &Window, cx: &mut Context<Self>) {
        let (tx, mut commands) = unbounded_channel();
        let Ok(RawWindowHandle::Win32(handle)) =
            HasWindowHandle::window_handle(window).map(|h| h.as_raw())
        else {
            return;
        };
        self.tray = Tray::attach(handle.hwnd.get() as HWND, self.tray_view(), tx);
        if !self
            .tray
            .as_ref()
            .is_some_and(|tray| tray.0.registered.get())
        {
            self.set_notice(
                self.tr(
                    "系统托盘暂不可用，窗口将保留在任务栏。",
                    "System tray unavailable. RelayN will stay on the taskbar.",
                ),
                cx,
            );
        }
        // Do not re-enter GPUI from a native window procedure or a nested menu loop.
        cx.spawn_in(window, async move |this, cx| {
            while let Some(command) = commands.recv().await {
                if !matches!(
                    cx.update(
                        |window, cx| this.update(cx, |app, cx| app.execute(command, window, cx))
                    ),
                    Ok(Ok(()))
                ) {
                    break;
                }
            }
        })
        .detach();
    }

    pub(super) fn sync_tray(&self) {
        if let Some(tray) = &self.tray {
            tray.0.update(self.tray_view());
        }
    }
}

pub(super) struct Tray(Rc<Native>);

struct Native {
    hwnd: HWND,
    icon: HICON,
    taskbar_created: u32,
    view: Cell<View>,
    registered: Cell<bool>,
    retry: Cell<Option<Instant>>,
    commands: UnboundedSender<desktop::Action>,
}

fn load_icon() -> HICON {
    // Use the same icon group as GPUI, selecting the frame for the tray size.
    const APP_ICON: *const u16 = 1 as *const u16;
    unsafe {
        LoadImageW(
            GetModuleHandleW(null()),
            APP_ICON,
            IMAGE_ICON,
            GetSystemMetrics(SM_CXSMICON),
            GetSystemMetrics(SM_CYSMICON),
            LR_DEFAULTCOLOR,
        )
    }
}

impl Tray {
    fn attach(hwnd: HWND, view: View, commands: UnboundedSender<desktop::Action>) -> Option<Self> {
        let icon = load_icon();
        if icon.is_null() {
            return None;
        }
        let taskbar_created = unsafe { RegisterWindowMessageW(windows_sys::w!("TaskbarCreated")) };
        let inner = Rc::new(Native {
            hwnd,
            icon,
            taskbar_created,
            commands,
            view: Cell::new(view),
            registered: Cell::new(false),
            retry: Cell::new(None),
        });
        unsafe {
            // The subclass owns one reference until WM_NCDESTROY.
            let ptr = Rc::into_raw(inner.clone());
            if SetWindowSubclass(hwnd, Some(tray_proc), ICON_ID as usize, ptr as usize) == 0 {
                drop(Rc::from_raw(ptr));
                return None;
            }
            if taskbar_created != 0 {
                // Explorer may have a lower integrity level than an elevated Relay.
                ChangeWindowMessageFilterEx(
                    hwnd,
                    taskbar_created,
                    MSGFLT_ALLOW,
                    std::ptr::null_mut(),
                );
            }
        }
        inner.update(view);
        Some(Self(inner))
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        self.0.remove();
    }
}

impl Drop for Native {
    fn drop(&mut self) {
        unsafe {
            DestroyIcon(self.icon);
        }
    }
}

impl Native {
    fn data(&self) -> NOTIFYICONDATAW {
        let mut data = NOTIFYICONDATAW {
            cbSize: size_of::<NOTIFYICONDATAW>() as u32,
            hWnd: self.hwnd,
            uID: ICON_ID,
            hIcon: self.icon,
            uFlags: NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP,
            uCallbackMessage: ICON_MESSAGE,
            ..Default::default()
        };
        let view = self.view.get();
        let hint = if view.zh {
            "单击显示窗口，右键打开菜单"
        } else {
            "Click to show, right-click for options"
        };
        let tip = format!("RelayN · {}\n{hint}", view.status);
        let mut buf = [0u16; 128];
        for (to, from) in buf[..127].iter_mut().zip(tip.encode_utf16()) {
            *to = from;
        }
        data.szTip = buf;
        #[cfg(test)]
        {
            data.uFlags |= NIF_STATE;
            data.dwState = NIS_HIDDEN;
            data.dwStateMask = NIS_HIDDEN;
        }
        data
    }

    fn update(&self, view: View) {
        let previous = self.view.replace(view);
        let registered = self.registered.get();
        if (registered && previous.status == view.status)
            || self.retry.get().is_some_and(|when| when > Instant::now())
        {
            return;
        }
        let mut data = self.data();
        unsafe {
            let added = !registered && Shell_NotifyIconW(NIM_ADD, &data) != 0;
            if added || Shell_NotifyIconW(NIM_MODIFY, &data) != 0 {
                if !registered {
                    data.Anonymous.uVersion = NOTIFYICON_VERSION_4;
                    Shell_NotifyIconW(NIM_SETVERSION, &data);
                }
                self.registered.set(true);
                self.retry.set(None);
            } else {
                self.registered.set(false);
                self.retry
                    .set(Some(Instant::now() + Duration::from_secs(5)));
                if registered && IsWindowVisible(self.hwnd) == 0 {
                    ShowWindowAsync(self.hwnd, SW_SHOWNA);
                }
            }
        }
    }

    fn remove(&self) {
        if self.registered.replace(false) {
            unsafe {
                Shell_NotifyIconW(NIM_DELETE, &self.data());
            }
        }
    }

    fn show(&self) {
        windows_instance::show(self.hwnd);
    }

    fn popup(&self, mut point: POINT) {
        let view = self.view.get();
        unsafe {
            let menu = build_menu(view);
            if menu.is_null() {
                self.show();
                return;
            }
            if point.x == -1 && point.y == -1 {
                GetCursorPos(&mut point);
            }
            SetForegroundWindow(self.hwnd);
            let result = TrackPopupMenu(
                menu,
                TPM_RETURNCMD | TPM_NONOTIFY | TPM_RIGHTBUTTON,
                point.x,
                point.y,
                0,
                self.hwnd,
                null(),
            );
            DestroyMenu(menu);
            PostMessageW(self.hwnd, WM_NULL, 0, 0);
            if result as usize == SHOW {
                self.show();
            } else if let Some(command) = menu_command(result as usize, view, self.view.get()) {
                let _ = self.commands.send(command);
            }
        }
    }
}

const SHOW: usize = 1;
const PAUSE: usize = 2;
const EXIT: usize = 3;
const SYSTEM: usize = 4;
const LIGHT: usize = 5;
const DARK: usize = 6;
const STARTUP: usize = 7;
const MINIMIZE: usize = 8;
const CLOSE: usize = 9;

fn menu_command(id: usize, opened: View, current: View) -> Option<Action> {
    // A native popup runs a nested message loop. Don't invert a changed toggle.
    Some(match id {
        PAUSE if opened.paused == current.paused => Action::Pause,
        SYSTEM => Action::Theme(ThemeMode::System),
        LIGHT => Action::Theme(ThemeMode::Light),
        DARK => Action::Theme(ThemeMode::Dark),
        STARTUP if opened.startup == current.startup => {
            Action::Toggle(SettingToggle::StartWithWindows)
        }
        MINIMIZE if opened.minimize == current.minimize => {
            Action::Toggle(SettingToggle::MinimizeToTray)
        }
        CLOSE if opened.close == current.close => Action::Toggle(SettingToggle::CloseToTray),
        EXIT => Action::Exit,
        _ => return None,
    })
}

fn append(menu: HMENU, flags: u32, id: usize, text: &str) -> bool {
    let title: Vec<u16> = text.encode_utf16().chain([0]).collect();
    unsafe { AppendMenuW(menu, flags, id, title.as_ptr()) != 0 }
}

fn build_menu(view: View) -> HMENU {
    let tr = |zh, en| if view.zh { zh } else { en };
    let checked = |on| if on { MF_CHECKED } else { MF_UNCHECKED };
    let pause = if view.paused {
        tr("继续显示连接", "Resume display")
    } else {
        tr("暂停显示连接", "Pause display")
    };
    unsafe {
        let menu = CreatePopupMenu();
        if menu.is_null() {
            return menu;
        }
        let theme = CreatePopupMenu();
        if theme.is_null() {
            DestroyMenu(menu);
            return std::ptr::null_mut();
        }
        for (id, mode, label) in [
            (SYSTEM, ThemeMode::System, tr("跟随系统", "System")),
            (LIGHT, ThemeMode::Light, tr("浅色", "Light")),
            (DARK, ThemeMode::Dark, tr("深色", "Dark")),
        ] {
            if !append(theme, checked(view.theme == mode), id, label) {
                DestroyMenu(theme);
                DestroyMenu(menu);
                return std::ptr::null_mut();
            }
        }
        let mut attached = false;
        for (flags, id, text) in [
            (MF_STRING, SHOW, tr("显示主窗口", "Show RelayN")),
            (MF_GRAYED, 0, view.status),
            (MF_SEPARATOR, 0, ""),
            (MF_STRING, PAUSE, pause),
            (MF_SEPARATOR, 0, ""),
            (MF_POPUP, theme as usize, tr("应用主题", "App theme")),
            (
                checked(view.startup),
                STARTUP,
                tr("开机自动启动", "Start with Windows"),
            ),
            (
                checked(view.minimize),
                MINIMIZE,
                tr("最小化到系统托盘", "Minimize to system tray"),
            ),
            (
                checked(view.close),
                CLOSE,
                tr("关闭窗口时收起到系统托盘", "Close to system tray"),
            ),
            (MF_SEPARATOR, 0, ""),
            (MF_STRING, EXIT, tr("退出 RelayN", "Exit RelayN")),
        ] {
            if !append(menu, flags, id, text) {
                if !attached {
                    DestroyMenu(theme);
                }
                DestroyMenu(menu);
                return std::ptr::null_mut();
            }
            attached |= flags == MF_POPUP;
        }
        SetMenuDefaultItem(menu, SHOW as u32, 0);
        menu
    }
}

unsafe extern "system" fn tray_proc(
    hwnd: HWND,
    msg: u32,
    wp: WPARAM,
    lp: LPARAM,
    id: usize,
    data: usize,
) -> LRESULT {
    // A modal menu or ShowWindow can re-enter this procedure and destroy the HWND.
    // Keep a local reference even if that releases the subclass's reference.
    let ptr = data as *const Native;
    if msg == WM_NCDESTROY {
        RemoveWindowSubclass(hwnd, Some(tray_proc), id);
        Rc::from_raw(ptr).remove();
        return DefSubclassProc(hwnd, msg, wp, lp);
    }
    Rc::increment_strong_count(ptr);
    let native = Rc::from_raw(ptr);
    let view = native.view.get();
    let ready = native.registered.get();
    match msg {
        WM_CLOSE if ready && view.close => {
            ShowWindow(hwnd, SW_HIDE);
            return 0;
        }
        WM_SIZE if ready && view.minimize && wp == SIZE_MINIMIZED as usize => {
            // Let GPUI save the renderer state before hiding the minimized window.
            PostMessageW(hwnd, HIDE_MINIMIZED, 0, 0);
        }
        HIDE_MINIMIZED => {
            if ready && view.minimize && IsIconic(hwnd) != 0 {
                ShowWindow(hwnd, SW_HIDE);
            }
            return 0;
        }
        ICON_MESSAGE if ready => {
            let event = lp as u32 & 0xffff;
            match event {
                NIN_SELECT | NIN_KEYSELECT | WM_LBUTTONUP | WM_LBUTTONDBLCLK => native.show(),
                WM_CONTEXTMENU | WM_RBUTTONUP => {
                    native.popup(POINT { x: -1, y: -1 });
                }
                _ => {}
            }
            return 0;
        }
        _ if msg != 0 && msg == native.taskbar_created => {
            native.registered.set(false);
            native.retry.set(None);
            native.update(view);
            if ready && !native.registered.get() && IsWindowVisible(hwnd) == 0 {
                ShowWindowAsync(hwnd, SW_SHOWNA);
            }
        }
        _ => {}
    }
    DefSubclassProc(hwnd, msg, wp, lp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ptr::null_mut;

    const VIEW: View = View {
        zh: true,
        status: "规则分流中",
        minimize: true,
        close: true,
        paused: false,
        theme: ThemeMode::Dark,
        startup: false,
    };

    #[test]
    fn embedded_tray_icon_loads_at_system_size() {
        let icon = load_icon();
        assert!(!icon.is_null(), "missing RelayN application icon");
        unsafe {
            assert_ne!(DestroyIcon(icon), 0);
        }
    }

    #[test]
    fn tray_commands_preserve_explicit_choices_and_reject_stale_toggles() {
        for (id, action) in [
            (SYSTEM, Action::Theme(ThemeMode::System)),
            (LIGHT, Action::Theme(ThemeMode::Light)),
            (DARK, Action::Theme(ThemeMode::Dark)),
            (STARTUP, Action::Toggle(SettingToggle::StartWithWindows)),
            (MINIMIZE, Action::Toggle(SettingToggle::MinimizeToTray)),
            (CLOSE, Action::Toggle(SettingToggle::CloseToTray)),
        ] {
            assert_eq!(menu_command(id, VIEW, VIEW), Some(action));
        }
        assert_eq!(
            menu_command(
                STARTUP,
                VIEW,
                View {
                    startup: true,
                    ..VIEW
                }
            ),
            None
        );
        assert_eq!(menu_command(0, VIEW, VIEW), None);
    }

    #[test]
    fn native_menus_reflect_language_and_display_state() {
        for (view, expected) in [
            (VIEW, "暂停显示连接"),
            (
                View {
                    zh: false,
                    paused: true,
                    ..VIEW
                },
                "Resume display",
            ),
        ] {
            unsafe {
                let menu = build_menu(view);
                assert!(!menu.is_null());
                let mut buf = [0u16; 64];
                let len = GetMenuStringW(menu, PAUSE as u32, buf.as_mut_ptr(), 64, MF_BYCOMMAND);
                let n = GetMenuItemCount(menu);
                let themes = GetSubMenu(menu, 5);
                assert_eq!(GetMenuItemCount(themes), 3);
                for (item, id, checked) in [
                    (themes, SYSTEM, false),
                    (themes, LIGHT, false),
                    (themes, DARK, true),
                    (menu, STARTUP, false),
                    (menu, MINIMIZE, true),
                    (menu, CLOSE, true),
                ] {
                    let flags = GetMenuState(item, id as u32, MF_BYCOMMAND);
                    assert_ne!(flags, u32::MAX);
                    assert_eq!(flags & MF_CHECKED != 0, checked);
                }
                DestroyMenu(menu);
                assert_eq!(n, 11);
                assert_eq!(String::from_utf16_lossy(&buf[..len as usize]), expected);
            }
        }
    }

    #[test]
    #[ignore = "requires Windows Explorer in the current session"]
    fn hidden_shell_icon_lifecycle() {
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
            let (tx, _rx) = unbounded_channel();
            let tray = Tray::attach(hwnd, VIEW, tx).expect("native icon and subclass");
            let native = &tray.0;
            assert!(native.registered.get());
            assert_eq!(IsWindowVisible(hwnd), 0);
            ShowWindow(hwnd, SW_MINIMIZE);
            SendMessageW(hwnd, WM_SIZE, SIZE_MINIMIZED as usize, 0);
            SendMessageW(hwnd, HIDE_MINIMIZED, 0, 0);
            assert_eq!(IsWindowVisible(hwnd), 0);
            SendMessageW(hwnd, ICON_MESSAGE, ICON_ID as usize, WM_LBUTTONUP as isize);
            assert_ne!(IsWindowVisible(hwnd), 0);
            SendMessageW(hwnd, WM_CLOSE, 0, 0);
            assert_eq!(IsWindowVisible(hwnd), 0);
            assert_ne!(IsWindow(hwnd), 0);
            assert_ne!(native.taskbar_created, 0);
            assert_ne!(Shell_NotifyIconW(NIM_DELETE, &native.data()), 0);
            SendMessageW(hwnd, native.taskbar_created, 0, 0);
            assert!(native.registered.get());
            assert_ne!(Shell_NotifyIconW(NIM_MODIFY, &native.data()), 0);
            native.update(View {
                close: false,
                ..VIEW
            });
            SendMessageW(hwnd, WM_CLOSE, 0, 0);
            assert_eq!(IsWindow(hwnd), 0);
            assert!(!native.registered.get());
            assert_eq!(Rc::strong_count(native), 1);
        }
    }
}
