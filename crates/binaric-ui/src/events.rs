//! The `--events` script: a JSON array of window events (UI_BEDROCK_v0.21.md section 8).

use binaric::ui::{Key, UiEvent};
use serde_json::{json, Map, Value};

/// One scripted event and how much scripted time passes before it is delivered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptEvent {
    pub event: UiEvent,
    /// `delay_ms`: milliseconds the headless clock advances before delivery. `None`: a `none`
    /// event advances it by the poll's timeout (the wait timed out), any other event by 0.
    pub delay_ms: Option<i64>,
}

impl From<UiEvent> for ScriptEvent {
    fn from(event: UiEvent) -> Self {
        ScriptEvent {
            event,
            delay_ms: None,
        }
    }
}

/// Parses a whole script. Unknown kinds, unknown or missing fields and wrong types are errors.
pub fn parse_events(json: &str) -> Result<Vec<UiEvent>, String> {
    Ok(parse_script(json)?.into_iter().map(|e| e.event).collect())
}

/// As [`parse_events`], keeping each event's `delay_ms`.
pub fn parse_script(json: &str) -> Result<Vec<ScriptEvent>, String> {
    let value: Value =
        serde_json::from_str(json).map_err(|e| format!("invalid events JSON: {e}"))?;
    let list = value
        .as_array()
        .ok_or_else(|| "invalid events JSON: expected an array".to_string())?;
    list.iter()
        .enumerate()
        .map(|(i, v)| parse_event(v).map_err(|e| format!("invalid event {i}: {e}")))
        .collect()
}

/// An event as a script object (the inverse of the parser), for traces.
pub fn event_to_json(event: &UiEvent) -> Value {
    match event {
        UiEvent::NoEvent => json!({"kind": "none"}),
        UiEvent::CloseRequested => json!({"kind": "close_requested"}),
        UiEvent::Resized { w, h, scale_x1000 } => {
            json!({"kind": "resized", "w": w, "h": h, "scale_x1000": scale_x1000})
        }
        UiEvent::PointerMove { x, y, buttons } => {
            json!({"kind": "pointer_move", "x": x, "y": y, "buttons": buttons})
        }
        UiEvent::PointerDown { x, y, button } => {
            json!({"kind": "pointer_down", "x": x, "y": y, "button": button})
        }
        UiEvent::PointerUp { x, y, button } => {
            json!({"kind": "pointer_up", "x": x, "y": y, "button": button})
        }
        UiEvent::Scroll {
            dx_x10,
            dy_x10,
            modifiers,
        } => json!({"kind": "scroll", "dx_x10": dx_x10, "dy_x10": dy_x10, "modifiers": modifiers}),
        UiEvent::KeyDown {
            key,
            modifiers,
            repeat,
        } => {
            json!({"kind": "key_down", "key": key.text(), "modifiers": modifiers, "repeat": repeat})
        }
        UiEvent::KeyUp { key, modifiers } => {
            json!({"kind": "key_up", "key": key.text(), "modifiers": modifiers})
        }
        UiEvent::TextInput { text, modifiers } => {
            json!({"kind": "text_input", "text": text, "modifiers": modifiers})
        }
        UiEvent::RedrawRequested { w, h } => json!({"kind": "redraw_requested", "w": w, "h": h}),
        UiEvent::FullscreenChanged { fullscreen } => {
            json!({"kind": "fullscreen_changed", "fullscreen": fullscreen})
        }
    }
}

/// The fields of one event object, each taken at most once.
struct Fields(Map<String, Value>);

impl Fields {
    fn take_int(&mut self, name: &str, default: Option<i64>) -> Result<i64, String> {
        match (self.0.remove(name), default) {
            (Some(v), _) => v
                .as_i64()
                .ok_or_else(|| format!("'{name}' must be an integer")),
            (None, Some(d)) => Ok(d),
            (None, None) => Err(format!("missing '{name}'")),
        }
    }

    fn take_str(&mut self, name: &str) -> Result<String, String> {
        match self.0.remove(name) {
            Some(Value::String(s)) => Ok(s),
            Some(_) => Err(format!("'{name}' must be a string")),
            None => Err(format!("missing '{name}'")),
        }
    }

    fn take_bool(&mut self, name: &str) -> Result<bool, String> {
        match self.0.remove(name) {
            Some(Value::Bool(b)) => Ok(b),
            Some(_) => Err(format!("'{name}' must be a boolean")),
            None => Ok(false),
        }
    }
}

fn parse_key(name: &str) -> Result<Key, String> {
    if let Some(key) = Key::from_name(name) {
        return Ok(key);
    }
    let mut chars = name.chars();
    match (chars.next(), chars.next()) {
        (Some(c), None) if !c.is_control() => Ok(Key::Char(c)),
        _ => Err(format!("unknown key '{name}'")),
    }
}

fn parse_event(value: &Value) -> Result<ScriptEvent, String> {
    let mut f = Fields(
        value
            .as_object()
            .ok_or_else(|| "expected an object".to_string())?
            .clone(),
    );
    let kind = f.take_str("kind")?;
    let delay_ms = match f.0.remove("delay_ms") {
        None => None,
        Some(v) => Some(
            v.as_i64()
                .filter(|d| *d >= 0)
                .ok_or_else(|| "'delay_ms' must be a non-negative integer".to_string())?,
        ),
    };
    let event = match kind.as_str() {
        "none" => UiEvent::NoEvent,
        "close_requested" => UiEvent::CloseRequested,
        "resized" => UiEvent::Resized {
            w: f.take_int("w", None)?,
            h: f.take_int("h", None)?,
            scale_x1000: f.take_int("scale_x1000", Some(1000))?,
        },
        "pointer_move" => UiEvent::PointerMove {
            x: f.take_int("x", None)?,
            y: f.take_int("y", None)?,
            buttons: f.take_int("buttons", Some(0))?,
        },
        "pointer_down" => UiEvent::PointerDown {
            x: f.take_int("x", None)?,
            y: f.take_int("y", None)?,
            button: f.take_int("button", Some(1))?,
        },
        "pointer_up" => UiEvent::PointerUp {
            x: f.take_int("x", None)?,
            y: f.take_int("y", None)?,
            button: f.take_int("button", Some(1))?,
        },
        "scroll" => UiEvent::Scroll {
            dx_x10: f.take_int("dx_x10", Some(0))?,
            dy_x10: f.take_int("dy_x10", Some(0))?,
            modifiers: f.take_int("modifiers", Some(0))?,
        },
        "key_down" => UiEvent::KeyDown {
            key: parse_key(&f.take_str("key")?)?,
            modifiers: f.take_int("modifiers", Some(0))?,
            repeat: f.take_bool("repeat")?,
        },
        "key_up" => UiEvent::KeyUp {
            key: parse_key(&f.take_str("key")?)?,
            modifiers: f.take_int("modifiers", Some(0))?,
        },
        "text_input" => UiEvent::TextInput {
            text: f.take_str("text")?,
            modifiers: f.take_int("modifiers", Some(0))?,
        },
        "redraw_requested" => UiEvent::RedrawRequested {
            // Zero means "the window's size", filled in when delivered.
            w: f.take_int("w", Some(0))?,
            h: f.take_int("h", Some(0))?,
        },
        "fullscreen_changed" => UiEvent::FullscreenChanged {
            fullscreen: f.take_bool("fullscreen")?,
        },
        other => return Err(format!("unknown kind '{other}'")),
    };
    if let Some(name) = f.0.keys().next() {
        return Err(format!("unknown field '{name}' for kind '{kind}'"));
    }
    Ok(ScriptEvent { event, delay_ms })
}
