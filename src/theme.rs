use crate::model::ThemeMode;
use gpui::{rgb, rgba, Rgba, Window, WindowAppearance};

#[derive(Clone, Copy)]
pub struct Theme {
    pub canvas: Rgba,
    pub panel: Rgba,
    pub elevated: Rgba,
    pub chrome: Rgba,
    pub text: Rgba,
    pub muted: Rgba,
    pub border: Rgba,
    pub control_border: Rgba,
    pub success: Rgba,
    pub warning: Rgba,
    pub interruption: Rgba,
    pub accent: Rgba,
    pub on_accent: Rgba,
    pub accent_hover: Rgba,
    pub accent_pressed: Rgba,
    pub hover: Rgba,
    pub pressed: Rgba,
    pub selected: Rgba,
    pub selection: Rgba,
    pub scrim: Rgba,
    pub upload: Rgba,
    pub download: Rgba,
    pub folder: Rgba,
}

impl ThemeMode {
    pub fn is_dark(self, appearance: WindowAppearance) -> bool {
        match self {
            Self::System => matches!(
                appearance,
                WindowAppearance::Dark | WindowAppearance::VibrantDark
            ),
            Self::Light => false,
            Self::Dark => true,
        }
    }
}

impl Theme {
    pub fn new(dark: bool) -> Self {
        let tone = |light, night| rgb(if dark { night } else { light });
        Self {
            canvas: tone(0xffffff, 0x282828),
            panel: tone(0xf9f9fa, 0x303030),
            elevated: tone(0xf2f4f6, 0x363636),
            chrome: tone(0xeff2f5, 0x202020),
            text: tone(0x1b1b1b, 0xf5f5f5),
            muted: tone(0x5d6269, 0xb9bdc2),
            border: tone(0xdfe3e7, 0x404040),
            control_border: tone(0xd1d4d8, 0x545454),
            success: tone(0x107c41, 0x6ee7a4),
            warning: tone(0xb42318, 0xff9994),
            interruption: tone(0xa14b00, 0xffb366),
            accent: tone(0x0067b8, 0x60cdff),
            on_accent: tone(0xffffff, 0x102130),
            accent_hover: tone(0x1976c0, 0x79d5ff),
            accent_pressed: tone(0x005597, 0x4ab1dc),
            hover: tone(0xe9edf1, 0x3d3d3d),
            pressed: tone(0xdde3e8, 0x494949),
            selected: tone(0xe0f0ff, 0x163f59),
            selection: tone(0xb4dbff, 0x155783),
            scrim: rgba(if dark { 0x00000087 } else { 0x111c2b52 }),
            upload: tone(0x00856b, 0x52e1ba),
            download: tone(0x0067bd, 0x65c9ff),
            folder: tone(0xa15a00, 0xffcb6b),
        }
    }
}

#[cfg(windows)]
impl Theme {
    pub fn apply_title_bar(&self, window: &Window, dark: bool) {
        use raw_window_handle::{HasWindowHandle, RawWindowHandle};
        if let Ok(RawWindowHandle::Win32(handle)) =
            HasWindowHandle::window_handle(window).map(|h| h.as_raw())
        {
            self.apply_caption(handle.hwnd.get() as _, dark);
        }
    }

    fn caption_attributes(&self, dark: bool) -> [(i32, u32); 3] {
        use windows_sys::Win32::Graphics::Dwm::{
            DWMWA_CAPTION_COLOR, DWMWA_TEXT_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE,
        };
        // GPUI packs RRGGBBAA. A Windows COLORREF uses 00BBGGRR.
        let colorref = |color: Rgba| {
            let [r, g, b, _] = u32::from(color).to_be_bytes();
            u32::from_le_bytes([r, g, b, 0])
        };
        // Dark mode alone leaves the title bar subject to the Windows accent
        // color. Keep it as a fallback on systems without Windows 11 captions.
        [
            (DWMWA_USE_IMMERSIVE_DARK_MODE, u32::from(dark)),
            (DWMWA_CAPTION_COLOR, colorref(self.chrome)),
            (DWMWA_TEXT_COLOR, colorref(self.text)),
        ]
    }

    fn apply_caption(&self, hwnd: windows_sys::Win32::Foundation::HWND, dark: bool) {
        use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;
        for (attribute, value) in self.caption_attributes(dark) {
            let hr = unsafe {
                DwmSetWindowAttribute(
                    hwnd,
                    attribute as u32,
                    std::ptr::from_ref(&value).cast(),
                    size_of::<u32>() as u32,
                )
            };
            if hr < 0 {
                tracing::debug!(attribute, hr, "Native title bar attribute unavailable");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{AppState, Settings};

    #[cfg(windows)]
    #[test]
    fn native_caption_tracks_app_theme_in_windows_colorref_order() {
        use windows_sys::Win32::Graphics::Dwm::{
            DWMWA_CAPTION_COLOR, DWMWA_TEXT_COLOR, DWMWA_USE_IMMERSIVE_DARK_MODE,
        };

        for (mode, system, dark) in [
            (ThemeMode::Dark, WindowAppearance::Light, true),
            (ThemeMode::Light, WindowAppearance::Dark, false),
            (ThemeMode::System, WindowAppearance::Dark, true),
            (ThemeMode::System, WindowAppearance::Light, false),
        ] {
            let actual = mode.is_dark(system);
            let (bg, fg) = if dark {
                (0x202020, 0xf5f5f5)
            } else {
                (0xf5f2ef, 0x1b1b1b)
            };
            assert_eq!(
                Theme::new(actual).caption_attributes(actual),
                [
                    (DWMWA_USE_IMMERSIVE_DARK_MODE, u32::from(dark)),
                    (DWMWA_CAPTION_COLOR, bg),
                    (DWMWA_TEXT_COLOR, fg),
                ]
            );
        }
    }

    #[test]
    fn appearance_changes_only_affect_system_mode() {
        for (appearance, dark) in [
            (WindowAppearance::Light, false),
            (WindowAppearance::Dark, true),
            (WindowAppearance::VibrantLight, false),
            (WindowAppearance::VibrantDark, true),
        ] {
            assert_eq!(ThemeMode::System.is_dark(appearance), dark);
            assert!(ThemeMode::Dark.is_dark(appearance));
            assert!(!ThemeMode::Light.is_dark(appearance));
        }
    }

    #[test]
    fn legacy_profiles_follow_windows_and_choices_round_trip() {
        let mut value = serde_json::to_value(AppState::default().settings).unwrap();
        value.as_object_mut().unwrap().remove("theme");
        let mut settings: Settings = serde_json::from_value(value).unwrap();
        assert_eq!(settings.theme, ThemeMode::System);
        for mode in [ThemeMode::Dark, ThemeMode::Light, ThemeMode::System] {
            settings.theme = mode;
            let json = serde_json::to_string(&settings).unwrap();
            assert_eq!(serde_json::from_str::<Settings>(&json).unwrap().theme, mode);
        }
    }
}
