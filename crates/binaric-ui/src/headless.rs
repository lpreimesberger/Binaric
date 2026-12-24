//! `--screenshot`: runs an app against a scripted window, with no display and no winit, and
//! renders the last frame it presented. The window scale is 1.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex, PoisonError};

use binaric::bui::{Cmd, Font};
use binaric::ui::{UiEvent, UiHost};

use crate::app::{App, Engine};
use crate::render::{FontMode, Pixmap, Renderer, MAX_CANVAS};

/// The fuel budget of a screenshot run, so a looping app cannot hang CI.
pub const DEFAULT_FUEL: u64 = 10_000_000;

#[derive(Default)]
struct Shown {
    frame: Option<Vec<Cmd>>,
    size: (u32, u32),
}

struct ScriptedHost {
    events: VecDeque<UiEvent>,
    renderer: Renderer,
    shown: Arc<Mutex<Shown>>,
}

impl ScriptedHost {
    fn shown(&self) -> std::sync::MutexGuard<'_, Shown> {
        self.shown.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

impl UiHost for ScriptedHost {
    fn size(&mut self) -> (i64, i64, i64) {
        let (w, h) = self.shown().size;
        (w.into(), h.into(), 1000)
    }

    fn set_title(&mut self, _title: &str) -> Result<(), i64> {
        Ok(())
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
        self.shown().frame = Some(frame);
        Ok(())
    }

    fn poll_event(&mut self, _timeout_ms: i64) -> UiEvent {
        match self.events.pop_front() {
            None => UiEvent::CloseRequested,
            Some(UiEvent::Resized { w, h, scale_x1000 }) => {
                let side = |v: i64| v.clamp(1, i64::from(MAX_CANVAS)) as u32;
                self.shown().size = (side(w), side(h));
                UiEvent::Resized { w, h, scale_x1000 }
            }
            Some(UiEvent::RedrawRequested { w: 0, h: 0 }) => {
                let (w, h) = self.shown().size;
                UiEvent::RedrawRequested {
                    w: w.into(),
                    h: h.into(),
                }
            }
            Some(event) => event,
        }
    }
}

/// The script used without `--events`; polls after it see close requested.
pub fn default_events() -> Vec<UiEvent> {
    vec![
        UiEvent::RedrawRequested { w: 0, h: 0 },
        UiEvent::CloseRequested,
    ]
}

/// Runs `app` in a `width` x `height` window until it returns and renders its last frame.
/// An app that fails, or presents nothing, is an error.
pub fn screenshot(
    app: &App,
    engine: Engine,
    fuel: u64,
    (width, height): (u32, u32),
    events: Vec<UiEvent>,
    fonts: FontMode,
) -> Result<Pixmap, String> {
    let shown = Arc::new(Mutex::new(Shown {
        frame: None,
        size: (width, height),
    }));
    let db = crate::render::font_database(fonts);
    let host = ScriptedHost {
        events: events.into(),
        renderer: Renderer::with_database(db.clone()),
        shown: Arc::clone(&shown),
    };
    app.run(engine, fuel, Box::new(host))?;
    let shown = shown.lock().unwrap_or_else(PoisonError::into_inner);
    let frame = shown
        .frame
        .as_ref()
        .ok_or_else(|| "the app returned without presenting a frame".to_string())?;
    let (w, h) = shown.size;
    Renderer::with_database(db)
        .render(frame, w, h, 1.0)
        .ok_or_else(|| format!("cannot render a {w}x{h} frame"))
}
