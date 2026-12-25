//! The live window. winit owns the main thread; the VM runs on a worker whose [`UiHost`]
//! shares only an event queue, a one-slot mailbox for frames and titles, and the window size.

use std::collections::VecDeque;
use std::num::NonZeroU32;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use binaric::bui::{Cmd, Font};
use binaric::ui::{
    ImageCreate, ImageEncode, ImageLoad, ImageStat, Key, UiEvent, UiHost, BUTTONS_LEFT,
    BUTTONS_MIDDLE, BUTTONS_RIGHT, BUTTON_LEFT, BUTTON_MIDDLE, BUTTON_RIGHT, MOD_ALT, MOD_CTRL,
    MOD_SHIFT, MOD_SUPER,
};
use winit::application::ApplicationHandler;
use winit::dpi::LogicalSize;
use winit::event::{ElementState, Ime, MouseButton, MouseScrollDelta, WindowEvent};
use winit::event_loop::{ActiveEventLoop, ControlFlow, EventLoop, EventLoopProxy};
use winit::keyboard::{Key as WinitKey, ModifiersState, NamedKey};
use winit::window::{Window, WindowId};

use crate::app::{App, Engine};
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

/// The newest frame and title the main thread has not taken yet.
#[derive(Default)]
struct Mailbox {
    frame: Option<Vec<Cmd>>,
    title: Option<String>,
}

struct Shared {
    events: EventQueue,
    mailbox: Mutex<Mailbox>,
    size: Mutex<(i64, i64, i64)>,
    images: Mutex<ImageStore>,
}

enum Wake {
    Mail,
    Done(Result<(), String>),
}

struct LiveHost {
    shared: Arc<Shared>,
    proxy: EventLoopProxy<Wake>,
    renderer: Renderer,
}

impl LiveHost {
    /// Posts to the mailbox, waking the main thread only if it was empty.
    fn post(&self, put: impl FnOnce(&mut Mailbox)) -> Result<(), i64> {
        if self.shared.events.is_closed() {
            return Err(EPIPE);
        }
        let wake = {
            let mut mail = lock(&self.shared.mailbox);
            let empty = mail.frame.is_none() && mail.title.is_none();
            put(&mut mail);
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
        self.post(|mail| mail.title = Some(title.to_string()))
    }

    fn measure_text(
        &mut self,
        font: Font,
        size_px: u16,
        max_w_px: Option<u32>,
        text: &str,
    ) -> (i64, i64) {
        self.renderer.measure_text(font, size_px, max_w_px, text)
    }

    fn present(&mut self, frame: Vec<Cmd>) -> Result<(), i64> {
        lock(&self.shared.images).check_draws(&frame)?;
        self.post(|mail| mail.frame = Some(frame))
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
        lock(&self.shared.images).render_into(img_id, &cmds, &mut self.renderer)
    }

    fn image_live(&mut self, img_id: u32) -> bool {
        lock(&self.shared.images).contains(img_id)
    }

    fn poll_event(&mut self, timeout_ms: i64) -> UiEvent {
        self.shared.events.pop(timeout_ms)
    }
}

/// The title bar is outside what frames can paint: the shell's grant notice goes first, so a
/// program's title can neither replace it nor push it out of view.
pub fn window_title(title: &str) -> String {
    let title: String = title
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    window_title_for(&title, false, false, false)
}

/// As [`window_title`], naming `fs_root`, `clipboard` and `trust` when those grants are present.
pub fn window_title_for(title: &str, fs_root: bool, clipboard: bool, trust: bool) -> String {
    let title: String = title
        .chars()
        .filter(|c| !c.is_control())
        .take(200)
        .collect();
    let mut caps = String::from("window");
    if fs_root {
        caps.push_str(" fs_root");
    }
    if clipboard {
        caps.push_str(" clipboard");
    }
    if trust {
        caps.push_str(" trust");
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

struct Surface {
    window: Arc<Window>,
    surface: softbuffer::Surface<Arc<Window>, Arc<Window>>,
}

impl Surface {
    fn open(event_loop: &ActiveEventLoop, title: &str, size: (u32, u32)) -> Result<Self, String> {
        let attributes = Window::default_attributes()
            .with_title(title)
            .with_inner_size(LogicalSize::new(size.0, size.1));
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

    /// `(logical width, logical height, scale x 1000)`.
    fn size(&self) -> (i64, i64, i64) {
        let scale = self.window.scale_factor();
        let logical = self.window.inner_size().to_logical::<f64>(scale);
        (
            logical.width.round() as i64,
            logical.height.round() as i64,
            (scale * 1000.0).round() as i64,
        )
    }

    fn draw(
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
    fs_root: bool,
    clipboard: bool,
    trust: bool,
    initial_size: (u32, u32),
    pending: Option<Pending>,
    shared: Arc<Shared>,
    surface: Option<Surface>,
    renderer: Renderer,
    frame: Vec<Cmd>,
    cursor: (i64, i64),
    buttons: i64,
    modifiers: ModifiersState,
    close_deadline: Option<Instant>,
    outcome: Option<Result<(), String>>,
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

    fn update_size(&mut self) {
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
        let title = window_title_for(&self.title, self.fs_root, self.clipboard, self.trust);
        match Surface::open(event_loop, &title, self.initial_size) {
            Ok(surface) => {
                let (w, h, scale) = surface.size();
                *lock(&self.shared.size) = (w, h, scale);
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
                let mail = std::mem::take(&mut *lock(&self.shared.mailbox));
                if let (Some(title), Some(s)) = (mail.title, &self.surface) {
                    s.window.set_title(&window_title_for(
                        &title,
                        self.fs_root,
                        self.clipboard,
                        self.trust,
                    ));
                }
                if let Some(frame) = mail.frame {
                    self.frame = frame;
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
                if let Some(key) = map_key(&event.logical_key) {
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
/// thread. The VM thread may still be running on an error return; the caller exits.
pub fn run(
    app: App,
    engine: Engine,
    fuel: u64,
    title: String,
    size: (u32, u32),
) -> Result<(), String> {
    let event_loop = EventLoop::<Wake>::with_user_event().build().map_err(|e| {
        format!("cannot open a window (is there a display? --screenshot needs none): {e}")
    })?;
    let db = font_database(FontMode::System);
    let shared = Arc::new(Shared {
        events: EventQueue::default(),
        mailbox: Mutex::default(),
        size: Mutex::new((size.0.into(), size.1.into(), 1000)),
        images: Mutex::new(ImageStore::default()),
    });
    let fs_root = app.fs_granted();
    let clipboard = app.clipboard_granted();
    let trust = app.trust_granted();
    let mut shell = Shell {
        title,
        fs_root,
        clipboard,
        trust,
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
