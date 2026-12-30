//! The live window. winit owns the main thread; the VM runs on a worker whose [`UiHost`]
//! shares only an event queue, a one-slot mailbox for frames and titles, and the window size.

use std::collections::VecDeque;
use std::num::NonZeroU32;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use binaric::bui::Cmd;
use binaric::ui::{
    FontLineMetrics, FontMetrics, ImageCreate, ImageEncode, ImageLoad, ImageStat, Key, UiEvent,
    UiHost, BUTTONS_LEFT, BUTTONS_MIDDLE, BUTTONS_RIGHT, BUTTON_LEFT, BUTTON_MIDDLE, BUTTON_RIGHT,
    EACCES, ENOENT, MOD_ALT, MOD_CTRL, MOD_SHIFT, MOD_SUPER,
};
use winit::application::ApplicationHandler;
use winit::dpi::LogicalSize;
use winit::event::{ElementState, Ime, MouseButton, MouseScrollDelta, WindowEvent};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop, EventLoopProxy};
use winit::keyboard::{Key as WinitKey, ModifiersState, NamedKey};
use winit::window::{Fullscreen as WinitFullscreen, Window, WindowId};

use crate::app::{net_label, App, Engine, Fullscreen, Grants};
use crate::fonts::{FontSet, FontStore};
use crate::images::ImageStore;
use crate::render::{font_database, to_softbuffer, FontMode, Renderer};

const EPIPE: i64 = 32;
/// How long a program may take to return after the window closes.
const CLOSE_GRACE: Duration = Duration::from_secs(5);
/// Most undelivered events; the oldest is dropped beyond this.
const MAX_QUEUED_EVENTS: usize = 1024;
/// Logical pixels per wheel line.
const LINE_PX: f64 = 40.0;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Default)]
struct Queued {
    events: VecDeque<UiEvent>,
    closed: bool,
}

/// Window events on their way to the VM. Consecutive moves (with the same buttons), resizes
/// and redraw requests are merged, so a slow program sees the latest one.
#[derive(Default)]
pub struct EventQueue {
    queued: Mutex<Queued>,
    ready: Condvar,
}

impl EventQueue {
    pub fn push(&self, event: UiEvent) {
        let mut q = lock(&self.queued);
        let merge = match (q.events.back(), &event) {
            (
                Some(UiEvent::PointerMove { buttons: a, .. }),
                UiEvent::PointerMove { buttons: b, .. },
            ) => a == b,
            (Some(UiEvent::Resized { .. }), UiEvent::Resized { .. }) => true,
            (Some(UiEvent::RedrawRequested { .. }), UiEvent::RedrawRequested { .. }) => true,
            _ => false,
        };
        if merge {
            q.events.pop_back();
        } else if q.events.len() >= MAX_QUEUED_EVENTS {
            q.events.pop_front();
        }
        q.events.push_back(event);
        self.ready.notify_all();
    }

    /// The window is gone: after what is queued, every poll is close requested.
    pub fn close(&self) {
        let mut q = lock(&self.queued);
        q.events.push_back(UiEvent::CloseRequested);
        q.closed = true;
        self.ready.notify_all();
    }

    pub fn is_closed(&self) -> bool {
        lock(&self.queued).closed
    }

    /// `timeout_ms` as `UiHost::poll_event` takes it: `-1` blocks, `0` does not.
    pub fn pop(&self, timeout_ms: i64) -> UiEvent {
        let deadline = u64::try_from(timeout_ms)
            .ok()
            .map(|ms| Instant::now() + Duration::from_millis(ms));
        let mut q = lock(&self.queued);
        loop {
            if let Some(event) = q.events.pop_front() {
                return event;
            }
            if q.closed {
                return UiEvent::CloseRequested;
            }
            q = match deadline {
                None => self.ready.wait(q).unwrap_or_else(PoisonError::into_inner),
                Some(deadline) => {
                    let Some(left) = deadline.checked_duration_since(Instant::now()) else {
                        return UiEvent::NoEvent;
                    };
                    self.ready
                        .wait_timeout(q, left)
                        .unwrap_or_else(PoisonError::into_inner)
                        .0
                }
            };
        }
    }
}

/// The app's side of the fullscreen switch. The user's exit chord always wins: it also drops a
/// switch still in flight, and the app cannot go back until the user presses something new.
#[derive(Debug, Default)]
pub struct FullscreenGate {
    granted: bool,
    /// The user left with the chord and has not pressed anything since.
    held_off: bool,
    /// The newest switch the main thread has not carried out.
    wanted: Option<bool>,
}

impl FullscreenGate {
    pub fn new(granted: bool) -> Self {
        Self {
            granted,
            ..Self::default()
        }
    }

    /// The app asks. `EACCES` to enter without a grant, or right after the user left.
    pub fn request(&mut self, enabled: bool) -> Result<(), i64> {
        if enabled && (!self.granted || self.held_off) {
            return Err(EACCES);
        }
        self.wanted = Some(enabled);
        Ok(())
    }

    /// The switch to carry out now.
    pub fn take(&mut self) -> Option<bool> {
        self.wanted.take()
    }

    /// The user pressed the exit chord.
    pub fn force_exit(&mut self) {
        self.wanted = None;
        self.held_off = true;
    }

    /// The user pressed a key or button that went to the app.
    pub fn user_input(&mut self) {
        self.held_off = false;
    }
}

/// What the app last heard about fullscreen, so every real change reaches it exactly once as
/// [`UiEvent::FullscreenChanged`]: the app's own switch, the shell's exit chord, or the window
/// system (for example, a window manager key).
#[derive(Debug, Default)]
pub struct FullscreenTracker {
    told: bool,
}

impl FullscreenTracker {
    /// The window is fullscreen (`now`) or not: the event to deliver if that is news.
    pub fn observe(&mut self, now: bool) -> Option<UiEvent> {
        (now != self.told).then(|| {
            self.told = now;
            UiEvent::FullscreenChanged { fullscreen: now }
        })
    }
}

/// Whether a key press is the shell's own way out of fullscreen: `Alt+F11` or `Super+Escape`.
pub fn is_fullscreen_exit(key: &WinitKey, modifiers: ModifiersState) -> bool {
    match key {
        WinitKey::Named(NamedKey::F11) => modifiers.alt_key(),
        WinitKey::Named(NamedKey::Escape) => modifiers.super_key(),
        _ => false,
    }
}

/// What the main thread has not taken yet: the newest frame, with the fonts it was accepted
/// with, the newest title, and the fullscreen switch.
#[derive(Default)]
struct Mailbox {
    frame: Option<(Vec<Cmd>, FontSet)>,
    title: Option<String>,
    fullscreen: FullscreenGate,
}

impl Mailbox {
    fn is_empty(&self) -> bool {
        self.frame.is_none() && self.title.is_none() && self.fullscreen.wanted.is_none()
    }
}

struct Shared {
    events: EventQueue,
    mailbox: Mutex<Mailbox>,
    size: Mutex<(i64, i64, i64)>,
    images: Mutex<ImageStore>,
}

enum Wake {
    Mail,
    Done(Result<u8, String>),
}

struct LiveHost {
    shared: Arc<Shared>,
    proxy: EventLoopProxy<Wake>,
    renderer: Renderer,
    fonts: FontStore,
}

impl LiveHost {
    /// Posts to the mailbox, waking the main thread only if it was empty.
    fn post(&self, put: impl FnOnce(&mut Mailbox) -> Result<(), i64>) -> Result<(), i64> {
        if self.shared.events.is_closed() {
            return Err(EPIPE);
        }
        let wake = {
            let mut mail = lock(&self.shared.mailbox);
            let empty = mail.is_empty();
            put(&mut mail)?;
            empty
        };
        if wake {
            self.proxy.send_event(Wake::Mail).map_err(|_| EPIPE)?;
        }
        Ok(())
    }
}

impl UiHost for LiveHost {
    fn size(&mut self) -> (i64, i64, i64) {
        *lock(&self.shared.size)
    }

    fn set_title(&mut self, title: &str) -> Result<(), i64> {
        self.post(|mail| {
            mail.title = Some(title.to_string());
            Ok(())
        })
    }

    fn measure_text(
        &mut self,
        font_id: u16,
        size_px: u16,
        max_w_px: Option<u32>,
        text: &str,
    ) -> (i64, i64) {
        self.renderer.measure_text(font_id, size_px, max_w_px, text)
    }

    fn present(&mut self, frame: Vec<Cmd>) -> Result<(), i64> {
        self.fonts.check_draws(&frame)?;
        lock(&self.shared.images).check_draws(&frame)?;
        let fonts = self.fonts.set();
        self.post(|mail| {
            mail.frame = Some((frame, fonts));
            Ok(())
        })
    }

    fn image_stat(&mut self, data: &[u8]) -> ImageStat {
        lock(&self.shared.images).stat(data)
    }

    fn image_load(&mut self, data: &[u8], max_w: i64, max_h: i64) -> ImageLoad {
        lock(&self.shared.images).load(data, max_w, max_h)
    }

    fn image_create(&mut self, w: i64, h: i64, rgba: i64) -> ImageCreate {
        lock(&self.shared.images).create(w, h, rgba)
    }

    fn image_encode_png(&mut self, img_id: i64) -> ImageEncode {
        lock(&self.shared.images).encode_png(img_id)
    }

    fn image_free(&mut self, img_id: i64) -> (bool, i64) {
        lock(&self.shared.images).free(img_id)
    }

    fn image_render(&mut self, img_id: i64, _frame: &[u8], cmds: Vec<Cmd>) -> Result<(), i64> {
        self.fonts.check_draws(&cmds)?;
        lock(&self.shared.images).render_into(img_id, &cmds, &mut self.renderer)
    }

    fn image_live(&mut self, img_id: u32) -> bool {
        lock(&self.shared.images).contains(img_id)
    }

    fn font_load(&mut self, data: &[u8], face_index: u32) -> Result<u16, i64> {
        let id = self.fonts.load(data, face_index)?;
        self.renderer.set_fonts(&self.fonts.set());
        Ok(id)
    }

    fn font_free(&mut self, font_id: i64) -> Result<(), i64> {
        self.fonts.free(font_id)?;
        self.renderer.set_fonts(&self.fonts.set());
        Ok(())
    }

    fn font_metrics(&mut self, font_id: i64, size_px: u16) -> Result<FontMetrics, i64> {
        let id = self.fonts.live_id(font_id).ok_or(ENOENT)?;
        self.renderer.font_metrics(id, size_px).ok_or(ENOENT)
    }

    fn measure_text_fx(
        &mut self,
        font_id: u16,
        size_64: u16,
        max_w_px: Option<f32>,
        text: &str,
    ) -> (i64, i64) {
        if self.fonts.live_id(font_id.into()).is_none() {
            return (0, 0);
        }
        self.renderer
            .measure_text_fx(font_id, size_64, max_w_px, text)
    }

    fn text_advances(&mut self, font_id: i64, size_64: u16, text: &str) -> Result<Vec<u8>, i64> {
        let id = self.fonts.live_id(font_id).ok_or(ENOENT)?;
        self.renderer.text_advances(id, size_64, text).ok_or(ENOENT)
    }

    fn font_line_metrics(&mut self, font_id: i64, size_64: u16) -> Result<FontLineMetrics, i64> {
        let id = self.fonts.live_id(font_id).ok_or(ENOENT)?;
        self.renderer.font_line_metrics(id, size_64).ok_or(ENOENT)
    }

    fn set_fullscreen(&mut self, enabled: bool) -> Result<(), i64> {
        self.post(|mail| mail.fullscreen.request(enabled))
    }

    fn poll_event(&mut self, timeout_ms: i64) -> UiEvent {
        self.shared.events.pop(timeout_ms)
    }
}

/// The title bar is outside what frames can paint: the shell's grant notice goes first, so a
/// program's title can neither replace it nor push it out of view.
pub fn window_title(title: &str) -> String {
    window_title_for(title, Grants::default())
}

/// As [`window_title`], naming what else was granted.
pub fn window_title_for(title: &str, grants: Grants) -> String {
    let title: String = title
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    let mut caps = String::from("window");
    if let Some(text) = &grants.net {
        caps.push(' ');
        caps.push_str(&net_label(text));
    }
    for (granted, name) in [
        (grants.dns, " dns"),
        (grants.sched, " sched"),
        (grants.fs_root, " fs_root"),
        (grants.clipboard, " clipboard"),
        (grants.trust, " trust"),
        (grants.mono, " mono"),
        (grants.args, " args"),
        (grants.fullscreen, " fullscreen"),
    ] {
        if granted {
            caps.push_str(name);
        }
    }
    format!("[binaric-ui caps={caps}] {title}")
}

/// The delivered key for a winit logical key.
pub fn map_key(key: &WinitKey) -> Option<Key> {
    Some(match key {
        WinitKey::Named(NamedKey::Enter) => Key::Enter,
        WinitKey::Named(NamedKey::Escape) => Key::Escape,
        WinitKey::Named(NamedKey::Backspace) => Key::Backspace,
        WinitKey::Named(NamedKey::Tab) => Key::Tab,
        WinitKey::Named(NamedKey::Space) => Key::Char(' '),
        WinitKey::Named(NamedKey::ArrowUp) => Key::ArrowUp,
        WinitKey::Named(NamedKey::ArrowDown) => Key::ArrowDown,
        WinitKey::Named(NamedKey::ArrowLeft) => Key::ArrowLeft,
        WinitKey::Named(NamedKey::ArrowRight) => Key::ArrowRight,
        WinitKey::Named(NamedKey::PageUp) => Key::PageUp,
        WinitKey::Named(NamedKey::PageDown) => Key::PageDown,
        WinitKey::Named(NamedKey::Home) => Key::Home,
        WinitKey::Named(NamedKey::End) => Key::End,
        WinitKey::Named(NamedKey::Insert) => Key::Insert,
        WinitKey::Named(NamedKey::Delete) => Key::Delete,
        WinitKey::Named(NamedKey::F1) => Key::F1,
        WinitKey::Named(NamedKey::F2) => Key::F2,
        WinitKey::Named(NamedKey::F3) => Key::F3,
        WinitKey::Named(NamedKey::F4) => Key::F4,
        WinitKey::Named(NamedKey::F5) => Key::F5,
        WinitKey::Named(NamedKey::F6) => Key::F6,
        WinitKey::Named(NamedKey::F7) => Key::F7,
        WinitKey::Named(NamedKey::F8) => Key::F8,
        WinitKey::Named(NamedKey::F9) => Key::F9,
        WinitKey::Named(NamedKey::F10) => Key::F10,
        WinitKey::Named(NamedKey::F11) => Key::F11,
        WinitKey::Named(NamedKey::F12) => Key::F12,
        WinitKey::Character(s) => {
            let mut chars = s.chars();
            match (chars.next(), chars.next()) {
                (Some(c), None) if !c.is_control() => Key::Char(c),
                _ => return None,
            }
        }
        _ => return None,
    })
}

pub fn modifier_bits(state: ModifiersState) -> i64 {
    [
        (state.shift_key(), MOD_SHIFT),
        (state.control_key(), MOD_CTRL),
        (state.alt_key(), MOD_ALT),
        (state.super_key(), MOD_SUPER),
    ]
    .iter()
    .filter(|(on, _)| *on)
    .map(|(_, bit)| bit)
    .sum()
}

/// `(dx_x10, dy_x10)`: positive scrolls right and down, the opposite of winit's deltas.
pub fn scroll_delta(delta: MouseScrollDelta, scale: f64) -> (i64, i64) {
    let (x, y) = match delta {
        MouseScrollDelta::LineDelta(x, y) => (f64::from(x) * LINE_PX, f64::from(y) * LINE_PX),
        MouseScrollDelta::PixelDelta(p) => (p.x / scale, p.y / scale),
    };
    ((-x * 10.0).round() as i64, (-y * 10.0).round() as i64)
}

pub(crate) struct Surface {
    pub(crate) window: Arc<Window>,
    surface: softbuffer::Surface<Arc<Window>, Arc<Window>>,
}

impl Surface {
    pub(crate) fn open(
        event_loop: &ActiveEventLoop,
        title: &str,
        size: (u32, u32),
        fullscreen: bool,
    ) -> Result<Self, String> {
        let attributes = Window::default_attributes()
            .with_title(title)
            .with_inner_size(LogicalSize::new(size.0, size.1))
            .with_fullscreen(fullscreen.then_some(WinitFullscreen::Borderless(None)));
        let window = Arc::new(
            event_loop
                .create_window(attributes)
                .map_err(|e| format!("cannot open a window: {e}"))?,
        );
        window.set_ime_allowed(true);
        let context = softbuffer::Context::new(Arc::clone(&window))
            .map_err(|e| format!("cannot create a drawing context: {e}"))?;
        let surface = softbuffer::Surface::new(&context, Arc::clone(&window))
            .map_err(|e| format!("cannot create a drawing surface: {e}"))?;
        Ok(Surface { window, surface })
    }

    /// Borderless on the window's current monitor, or back to a window with its title bar. The
    /// window system answers with ordinary resize events.
    fn set_fullscreen(&self, enabled: bool) {
        if enabled != self.window.fullscreen().is_some() {
            self.window
                .set_fullscreen(enabled.then_some(WinitFullscreen::Borderless(None)));
        }
    }

    /// `(logical width, logical height, scale x 1000)`.
    pub(crate) fn size(&self) -> (i64, i64, i64) {
        let scale = self.window.scale_factor();
        let logical = self.window.inner_size().to_logical::<f64>(scale);
        (
            logical.width.round() as i64,
            logical.height.round() as i64,
            (scale * 1000.0).round() as i64,
        )
    }

    pub(crate) fn draw(
        &mut self,
        renderer: &mut Renderer,
        frame: &[Cmd],
        images: &ImageStore,
    ) -> Result<(), String> {
        let size = self.window.inner_size();
        let (Some(w), Some(h)) = (NonZeroU32::new(size.width), NonZeroU32::new(size.height)) else {
            return Ok(());
        };
        let scale = self.window.scale_factor() as f32;
        let Some(pixmap) =
            renderer.render_device_with(frame, size.width, size.height, scale, Some(images))
        else {
            return Ok(());
        };
        self.surface.resize(w, h).map_err(|e| e.to_string())?;
        let mut buffer = self.surface.buffer_mut().map_err(|e| e.to_string())?;
        to_softbuffer(&pixmap, &mut buffer);
        self.window.pre_present_notify();
        buffer.present().map_err(|e| e.to_string())
    }
}

/// The VM's side, held until the window exists.
struct Pending {
    app: App,
    engine: Engine,
    fuel: u64,
    proxy: EventLoopProxy<Wake>,
    renderer: Renderer,
}

struct Shell {
    title: String,
    grants: Grants,
    start_fullscreen: bool,
    initial_size: (u32, u32),
    pending: Option<Pending>,
    shared: Arc<Shared>,
    surface: Option<Surface>,
    renderer: Renderer,
    frame: Vec<Cmd>,
    cursor: (i64, i64),
    buttons: i64,
    modifiers: ModifiersState,
    /// The exit chord's key, until it is released: neither it nor its repeats reach the app.
    exit_key: Option<WinitKey>,
    fullscreen_told: FullscreenTracker,
    close_deadline: Option<Instant>,
    outcome: Option<Result<u8, String>>,
}

impl Shell {
    fn start_vm(&mut self) {
        let Some(p) = self.pending.take() else { return };
        let shared = Arc::clone(&self.shared);
        let done = p.proxy.clone();
        let spawned = std::thread::Builder::new()
            .name("binaric-vm".to_string())
            .stack_size(8 << 20)
            .spawn(move || {
                let host = LiveHost {
                    shared,
                    proxy: p.proxy,
                    renderer: p.renderer,
                    fonts: FontStore::default(),
                };
                let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    let clip = if p.app.clipboard_granted() {
                        match crate::clipboard::DesktopClipboard::open() {
                            Ok(clip) => Some(Box::new(clip) as Box<dyn binaric::ui::ClipboardHost>),
                            Err(e) => return Err(e),
                        }
                    } else {
                        None
                    };
                    p.app.run(p.engine, p.fuel, Box::new(host), clip)
                }))
                .unwrap_or_else(|_| Err("the VM thread panicked".to_string()));
                // The loop may already be gone; then nobody is waiting.
                let _ = done.send_event(Wake::Done(result));
            });
        if let Err(e) = spawned {
            self.outcome = Some(Err(format!("cannot start the VM thread: {e}")));
        }
    }

    fn redraw(&self) {
        if let Some(s) = &self.surface {
            s.window.request_redraw();
        }
    }

    /// Tells the app if the window's fullscreen state is not what it last heard.
    fn note_fullscreen(&mut self, now: bool) {
        if let Some(event) = self.fullscreen_told.observe(now) {
            self.shared.events.push(event);
        }
    }

    fn update_size(&mut self) {
        if let Some(now) = self
            .surface
            .as_ref()
            .map(|s| s.window.fullscreen().is_some())
        {
            self.note_fullscreen(now);
        }
        let Some(size) = self.surface.as_ref().map(Surface::size) else {
            return;
        };
        let changed = {
            let mut shared = lock(&self.shared.size);
            let changed = *shared != size;
            *shared = size;
            changed
        };
        // A minimized window has no size to report.
        if changed && size.0 > 0 && size.1 > 0 {
            let (w, h, scale_x1000) = size;
            self.shared
                .events
                .push(UiEvent::Resized { w, h, scale_x1000 });
            self.shared.events.push(UiEvent::RedrawRequested { w, h });
        }
    }

    /// Handles the exit chord before the app can see it. True if the event was the shell's.
    fn intercept_key(&mut self, key: &WinitKey, pressed: bool) -> bool {
        if self.exit_key.as_ref() == Some(key) {
            if !pressed {
                self.exit_key = None;
            }
            return true;
        }
        let fullscreen = self
            .surface
            .as_ref()
            .filter(|s| s.window.fullscreen().is_some());
        let Some(surface) = fullscreen else {
            return false;
        };
        if !pressed || !is_fullscreen_exit(key, self.modifiers) {
            return false;
        }
        lock(&self.shared.mailbox).fullscreen.force_exit();
        surface.set_fullscreen(false);
        self.exit_key = Some(key.clone());
        self.note_fullscreen(false);
        true
    }

    fn close_window(&mut self) {
        if self.close_deadline.is_none() {
            self.close_deadline = Some(Instant::now() + CLOSE_GRACE);
            self.shared.events.close();
            self.surface = None;
        }
    }
}

impl ApplicationHandler<Wake> for Shell {
    fn resumed(&mut self, event_loop: &ActiveEventLoop) {
        if self.surface.is_some() || self.close_deadline.is_some() {
            return;
        }
        let title = window_title_for(&self.title, self.grants.clone());
        match Surface::open(event_loop, &title, self.initial_size, self.start_fullscreen) {
            Ok(surface) => {
                let (w, h, scale) = surface.size();
                *lock(&self.shared.size) = (w, h, scale);
                // `--fullscreen`: the app learns it before its first frame.
                self.note_fullscreen(self.start_fullscreen);
                self.shared.events.push(UiEvent::RedrawRequested { w, h });
                self.surface = Some(surface);
                self.start_vm();
            }
            Err(e) => self.outcome = Some(Err(e)),
        }
        if self.outcome.is_some() {
            event_loop.exit();
        }
    }

    fn user_event(&mut self, event_loop: &ActiveEventLoop, wake: Wake) {
        match wake {
            Wake::Mail => {
                let (frame, title, fullscreen) = {
                    let mut mail = lock(&self.shared.mailbox);
                    let fullscreen = mail.fullscreen.take();
                    (mail.frame.take(), mail.title.take(), fullscreen)
                };
                if let (Some(title), Some(s)) = (title, &self.surface) {
                    s.window
                        .set_title(&window_title_for(&title, self.grants.clone()));
                }
                if let (Some(enabled), Some(s)) = (fullscreen, &self.surface) {
                    s.set_fullscreen(enabled);
                    // The window system confirms with a resize; tell the app now as well,
                    // since some platforms report no size change (same monitor size).
                    self.note_fullscreen(enabled);
                }
                if let Some((frame, fonts)) = frame {
                    self.frame = frame;
                    self.renderer.set_fonts(&fonts);
                    self.redraw();
                }
            }
            Wake::Done(result) => {
                self.outcome = Some(result);
                event_loop.exit();
            }
        }
    }

    fn window_event(&mut self, _: &ActiveEventLoop, _: WindowId, event: WindowEvent) {
        match event {
            WindowEvent::CloseRequested | WindowEvent::Destroyed => self.close_window(),
            WindowEvent::RedrawRequested => {
                // Redraws replay the last frame; the program is not involved.
                if let Some(s) = &mut self.surface {
                    let images = lock(&self.shared.images);
                    if let Err(e) = s.draw(&mut self.renderer, &self.frame, &images) {
                        eprintln!("[binaric-ui] draw failed: {e}");
                    }
                }
            }
            WindowEvent::Resized(_) | WindowEvent::ScaleFactorChanged { .. } => {
                self.update_size();
                self.redraw();
            }
            WindowEvent::ModifiersChanged(m) => self.modifiers = m.state(),
            WindowEvent::CursorMoved { position, .. } => {
                let Some(s) = &self.surface else { return };
                let p = position.to_logical::<f64>(s.window.scale_factor());
                let at = (p.x.floor() as i64, p.y.floor() as i64);
                if at != self.cursor {
                    self.cursor = at;
                    self.shared.events.push(UiEvent::PointerMove {
                        x: at.0,
                        y: at.1,
                        buttons: self.buttons,
                    });
                }
            }
            WindowEvent::MouseInput { state, button, .. } => {
                let (button, bit) = match button {
                    MouseButton::Left => (BUTTON_LEFT, BUTTONS_LEFT),
                    MouseButton::Right => (BUTTON_RIGHT, BUTTONS_RIGHT),
                    MouseButton::Middle => (BUTTON_MIDDLE, BUTTONS_MIDDLE),
                    _ => return,
                };
                let (x, y) = self.cursor;
                if state == ElementState::Pressed {
                    lock(&self.shared.mailbox).fullscreen.user_input();
                }
                self.shared.events.push(if state == ElementState::Pressed {
                    self.buttons |= bit;
                    UiEvent::PointerDown { x, y, button }
                } else {
                    self.buttons &= !bit;
                    UiEvent::PointerUp { x, y, button }
                });
            }
            WindowEvent::MouseWheel { delta, .. } => {
                let Some(s) = &self.surface else { return };
                let (dx_x10, dy_x10) = scroll_delta(delta, s.window.scale_factor());
                self.shared.events.push(UiEvent::Scroll {
                    dx_x10,
                    dy_x10,
                    modifiers: modifier_bits(self.modifiers),
                });
            }
            WindowEvent::KeyboardInput { event, .. } => {
                let modifiers = modifier_bits(self.modifiers);
                let pressed = event.state == ElementState::Pressed;
                if self.intercept_key(&event.logical_key, pressed) {
                    return;
                }
                if let Some(key) = map_key(&event.logical_key) {
                    if pressed && !event.repeat {
                        lock(&self.shared.mailbox).fullscreen.user_input();
                    }
                    self.shared.events.push(if pressed {
                        UiEvent::KeyDown {
                            key,
                            modifiers,
                            repeat: event.repeat,
                        }
                    } else {
                        UiEvent::KeyUp { key, modifiers }
                    });
                }
                // Ctrl+Alt is AltGr on some layouts and does type text.
                let shortcut = self.modifiers.super_key()
                    || (self.modifiers.control_key() && !self.modifiers.alt_key());
                if let Some(text) = event.text.filter(|_| pressed && !shortcut) {
                    if !text.chars().any(char::is_control) {
                        self.shared.events.push(UiEvent::TextInput {
                            text: text.to_string(),
                            modifiers,
                        });
                    }
                }
            }
            WindowEvent::Ime(Ime::Commit(text)) => {
                self.shared.events.push(UiEvent::TextInput {
                    text,
                    modifiers: modifier_bits(self.modifiers),
                });
            }
            WindowEvent::Focused(false) => {
                // Releases may happen elsewhere; do not report keys or buttons as held.
                self.buttons = 0;
                self.modifiers = ModifiersState::empty();
                self.exit_key = None;
            }
            _ => {}
        }
    }

    fn about_to_wait(&mut self, event_loop: &ActiveEventLoop) {
        match self.close_deadline {
            Some(deadline) if Instant::now() >= deadline => {
                self.outcome = Some(Err(format!(
                    "the app did not return within {}s of the window closing",
                    CLOSE_GRACE.as_secs()
                )));
                event_loop.exit();
            }
            Some(deadline) => event_loop.set_control_flow(ControlFlow::WaitUntil(deadline)),
            None => event_loop.set_control_flow(ControlFlow::Wait),
        }
    }
}

/// Opens a window and runs `app` in it until the program returns. Must be called on the main
/// thread. Returns the app's `exit_set` status. The VM thread may still be running on an error
/// return; the caller exits.
pub fn run(
    app: App,
    engine: Engine,
    fuel: u64,
    title: String,
    size: (u32, u32),
) -> Result<u8, String> {
    let event_loop = EventLoop::<Wake>::with_user_event().build().map_err(|e| {
        format!("cannot open a window (is there a display? --screenshot needs none): {e}")
    })?;
    let db = font_database(FontMode::System);
    let shared = Arc::new(Shared {
        events: EventQueue::default(),
        mailbox: Mutex::new(Mailbox {
            fullscreen: FullscreenGate::new(app.grants().fullscreen),
            ..Mailbox::default()
        }),
        size: Mutex::new((size.0.into(), size.1.into(), 1000)),
        images: Mutex::new(ImageStore::default()),
    });
    let mut shell = Shell {
        title,
        grants: app.grants(),
        start_fullscreen: app.fullscreen() == Fullscreen::Start,
        initial_size: size,
        pending: Some(Pending {
            app,
            engine,
            fuel,
            proxy: event_loop.create_proxy(),
            renderer: Renderer::with_database(db.clone()),
        }),
        shared,
        surface: None,
        renderer: Renderer::with_database(db),
        frame: Vec::new(),
        cursor: (0, 0),
        buttons: 0,
        modifiers: ModifiersState::empty(),
        exit_key: None,
        fullscreen_told: FullscreenTracker::default(),
        close_deadline: None,
        outcome: None,
    };
    event_loop
        .run_app(&mut shell)
        .map_err(|e| format!("window system error: {e}"))?;
    shell
        .outcome
        .unwrap_or_else(|| Err("the window system stopped before the app returned".to_string()))
}

/// The frame of [`show_error_window`]: the app's title in bold, the error wrapped to the window.
pub fn error_frame(title: &str, message: &str, (w, h): (i64, i64)) -> Vec<Cmd> {
    let clean = |s: &str| -> String {
        s.chars()
            .filter(|c| *c == '\n' || !c.is_control())
            .collect()
    };
    let width = (w - 40).clamp(40, i64::from(i32::MAX)) as i32;
    vec![
        Cmd::Clear { rgba: 0x1d2b_4dff },
        Cmd::DrawText {
            x: 20,
            y: 18,
            max_w: width,
            font_id: binaric::bui::FONT_BOLD,
            size_px: 18,
            rgba: 0xf5b8_3dff,
            text: format!("{} could not start", clean(title)),
        },
        Cmd::DrawText {
            x: 20,
            y: 56,
            max_w: width,
            font_id: binaric::bui::FONT_SANS,
            size_px: 15,
            rgba: 0xffff_ffff,
            text: clean(message).chars().take(2000).collect(),
        },
        Cmd::DrawText {
            x: 20,
            y: (h - 32).clamp(80, 10_000) as i32,
            max_w: width,
            font_id: binaric::bui::FONT_SANS,
            size_px: 13,
            rgba: 0x9fb0_d0ff,
            text: "Close this window, or press Enter or Escape.".to_string(),
        },
    ]
}

/// A window showing why a packed app could not start (#35). Returns when it is closed;
/// an error if no window can be opened (no display).
pub fn show_error_window(title: &str, message: &str) -> Result<(), String> {
    struct ErrorWindow {
        title: String,
        message: String,
        surface: Option<Surface>,
        renderer: Renderer,
        images: ImageStore,
        failed: Option<String>,
    }
    impl ApplicationHandler for ErrorWindow {
        fn resumed(&mut self, event_loop: &ActiveEventLoop) {
            if self.surface.is_some() {
                return;
            }
            let title = format!("{} could not start", self.title);
            match Surface::open(event_loop, &title, (560, 240), false) {
                Ok(s) => self.surface = Some(s),
                Err(e) => {
                    self.failed = Some(e);
                    event_loop.exit();
                }
            }
        }

        fn window_event(&mut self, event_loop: &ActiveEventLoop, _: WindowId, event: WindowEvent) {
            match event {
                WindowEvent::CloseRequested | WindowEvent::Destroyed => event_loop.exit(),
                WindowEvent::KeyboardInput { event, .. }
                    if event.state == ElementState::Pressed
                        && matches!(
                            event.logical_key,
                            WinitKey::Named(NamedKey::Enter | NamedKey::Escape)
                        ) =>
                {
                    event_loop.exit();
                }
                WindowEvent::Resized(_) => {
                    if let Some(s) = &self.surface {
                        s.window.request_redraw();
                    }
                }
                WindowEvent::RedrawRequested => {
                    if let Some(s) = &mut self.surface {
                        let (w, h, _) = s.size();
                        let frame = error_frame(&self.title, &self.message, (w, h));
                        if let Err(e) = s.draw(&mut self.renderer, &frame, &self.images) {
                            self.failed = Some(e);
                            event_loop.exit();
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let event_loop = EventLoop::new().map_err(|e| format!("cannot open a window: {e}"))?;
    let mut window = ErrorWindow {
        title: title.to_string(),
        message: message.to_string(),
        surface: None,
        renderer: Renderer::with_database(font_database(FontMode::System)),
        images: ImageStore::default(),
        failed: None,
    };
    event_loop
        .run_app(&mut window)
        .map_err(|e| format!("window system error: {e}"))?;
    window.failed.map_or(Ok(()), Err)
}
