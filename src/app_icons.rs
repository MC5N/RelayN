//! Windows application icons for the visible portion of the connection list.
use gpui::{App, RenderImage};
use std::{
    cell::{OnceCell, RefCell},
    collections::HashMap,
    sync::{mpsc, Arc},
};

type PathKey = Arc<str>;
type Icon = Arc<RenderImage>;
type ResultItem = (PathKey, Option<Icon>);

struct Worker {
    requests: mpsc::SyncSender<PathKey>,
    ready: mpsc::Receiver<ResultItem>,
}

impl Worker {
    fn start() -> Option<Self> {
        let (requests, jobs) = mpsc::sync_channel::<PathKey>(64);
        let (results, ready) = mpsc::channel();
        std::thread::Builder::new()
            .name("relay-app-icons".into())
            .spawn(move || {
                while let Ok(path) = jobs.recv() {
                    let image = extract(&path).map(Arc::new);
                    if results.send((path, image)).is_err() {
                        break;
                    }
                }
            })
            .ok()?;
        Some(Self { requests, ready })
    }
}

enum Entry {
    Pending,
    Loaded(Option<Icon>),
}

#[derive(Default)]
pub struct Icons {
    worker: OnceCell<Option<Worker>>,
    entries: RefCell<HashMap<PathKey, (Entry, u64)>>,
    tick: std::cell::Cell<u64>,
}

impl Icons {
    // Called only for visible rows. Inaccessible or iconless files also get cached.
    pub fn get(&self, path: Option<&PathKey>) -> Option<Icon> {
        let path = path?;
        let mut entries = self.entries.borrow_mut();
        let tick = self.tick.get().wrapping_add(1);
        self.tick.set(tick);
        if let Some((entry, used)) = entries.get_mut(path) {
            *used = tick;
            return match entry {
                Entry::Pending => None,
                Entry::Loaded(icon) => icon.clone(),
            };
        }
        let worker = self.worker.get_or_init(Worker::start).as_ref()?;
        worker.requests.try_send(path.clone()).ok()?;
        entries.insert(path.clone(), (Entry::Pending, tick));
        None
    }

    // Drain on the desktop timer, including while connection capture is paused.
    pub fn poll(&mut self, cx: &mut App) -> bool {
        let Some(Some(worker)) = self.worker.get() else {
            return false;
        };
        let entries = self.entries.get_mut();
        let mut changed = false;
        for (key, icon) in worker.ready.try_iter() {
            if let Some((entry, _)) = entries.get_mut(&key) {
                *entry = Entry::Loaded(icon);
                changed = true;
            }
        }
        if entries.len() > 512 {
            let mut oldest: Vec<_> = entries
                .iter()
                .filter(|(_, (entry, _))| matches!(entry, Entry::Loaded(_)))
                .map(|(k, (_, time))| (*time, k.clone()))
                .collect();
            oldest.sort_unstable_by_key(|(time, _)| *time);
            for (_, path) in oldest.into_iter().take(entries.len() - 448) {
                if let Some((Entry::Loaded(Some(image)), _)) = entries.remove(&path) {
                    cx.drop_image(image, None);
                }
            }
        }
        changed
    }
}

#[cfg(not(windows))]
fn extract(_: &str) -> Option<RenderImage> {
    None
}

#[cfg(windows)]
fn extract(path: &str) -> Option<RenderImage> {
    use std::ptr::null_mut;
    use windows_sys::Win32::{
        Graphics::Gdi::{
            CreateCompatibleDC, CreateDIBSection, DeleteDC, DeleteObject, GdiFlush, SelectObject,
            BITMAPINFO, BITMAPINFOHEADER, DIB_RGB_COLORS,
        },
        UI::{
            Shell::ExtractIconExW,
            WindowsAndMessaging::{DestroyIcon, DrawIconEx, DI_NORMAL},
        },
    };
    const SIDE: i32 = 32;
    const LEN: usize = (SIDE * SIDE * 4) as usize;
    // Only use a local absolute executable path reported by the OS. Do not resolve
    // a process name against the working directory or access UNC shares.
    if !std::path::Path::new(path).is_absolute() || path.starts_with(r"\\") || path.contains('\0') {
        return None;
    }
    let wide: Vec<u16> = path.encode_utf16().chain([0]).collect();
    let info = BITMAPINFO {
        bmiHeader: BITMAPINFOHEADER {
            biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
            biWidth: SIDE,
            biHeight: -SIDE,
            biPlanes: 1,
            biBitCount: 32,
            ..Default::default()
        },
        ..Default::default()
    };
    // SAFETY: one output handle, a top-down 32bpp DIB of exactly LEN bytes, and
    // no borrowed pixel slices across GDI draws. Release each acquired object here.
    unsafe {
        let mut icon = null_mut();
        if ExtractIconExW(wide.as_ptr(), 0, &mut icon, null_mut(), 1) != 1 || icon.is_null() {
            return None;
        }
        let dc = CreateCompatibleDC(null_mut());
        if dc.is_null() {
            DestroyIcon(icon);
            return None;
        }
        let mut bits = null_mut();
        let bmp = CreateDIBSection(dc, &info, DIB_RGB_COLORS, &mut bits, null_mut(), 0);
        let pixels = if !bmp.is_null() && !bits.is_null() {
            let old = SelectObject(dc, bmp);
            if old.is_null() {
                None
            } else {
                let draw = |background: u8| {
                    std::ptr::write_bytes(bits.cast::<u8>(), background, LEN);
                    let ok = DrawIconEx(dc, 0, 0, icon, SIDE, SIDE, 0, null_mut(), DI_NORMAL);
                    if GdiFlush() == 0 || ok == 0 {
                        return None;
                    }
                    Some(std::slice::from_raw_parts(bits.cast::<u8>(), LEN).to_vec())
                };
                let pair = draw(0).zip(draw(255));
                SelectObject(dc, old);
                pair
            }
        } else {
            None
        };
        if !bmp.is_null() {
            DeleteObject(bmp);
        }
        DeleteDC(dc);
        DestroyIcon(icon);
        let (mut black, white) = pixels?;
        // Recover transparency even for older icons that store a separate AND mask.
        for (dst, src) in black.chunks_exact_mut(4).zip(white.chunks_exact(4)) {
            dst[3] = 255 - src[0].saturating_sub(dst[0]);
        }
        let image =
            gpui::BgraImage::from_premultiplied_bgra(SIDE as u32, SIDE as u32, black).ok()?;
        Some(RenderImage::from_frames([gpui::ImageFrame {
            image,
            delay: std::time::Duration::ZERO,
        }]))
    }
}

#[cfg(all(test, windows))]
mod tests {
    use super::*;
    #[test]
    fn extracts_distinct_icons_and_rejects_unresolved_names() {
        let root = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap());
        let explorer = extract(root.join("explorer.exe").to_str().unwrap()).unwrap();
        let shell = extract(root.join(r"System32\cmd.exe").to_str().unwrap()).unwrap();
        let pixels = explorer.as_bytes(0).unwrap();
        assert_ne!(pixels, shell.as_bytes(0).unwrap());
        assert!(pixels.chunks_exact(4).any(|c| c[3] == 0));
        assert!(pixels.chunks_exact(4).any(|c| c[3] == 255));
        assert!(extract("explorer.exe").is_none());
        assert!(extract(r"\\server\share\foo.exe").is_none());
        assert!(extract(root.join("missing-relayn-icon-test.exe").to_str().unwrap()).is_none());
    }
}
