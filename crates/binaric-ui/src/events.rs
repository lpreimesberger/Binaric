//! The `--events` script: a JSON array of window events (UI_BEDROCK_v0.21.md section 8).

use binaric::ui::{Key, UiEvent};
use serde_json::{Map, Value};

/// Parses a whole script. Unknown kinds, unknown or missing fields and wrong types are errors.
pub fn parse_events(json: &str) -> Result<Vec<UiEvent>, String> {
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
    Ok(match name {
        "Enter" => Key::Enter,
        "Escape" => Key::Escape,
        "Backspace" => Key::Backspace,
        "Tab" => Key::Tab,
        "ArrowUp" => Key::ArrowUp,
        "ArrowDown" => Key::ArrowDown,
        "ArrowLeft" => Key::ArrowLeft,
        "ArrowRight" => Key::ArrowRight,
        other => {
            let mut chars = other.chars();
            match (chars.next(), chars.next()) {
                (Some(c), None) if !c.is_control() => Key::Char(c),
                _ => return Err(format!("unknown key '{other}'")),
            }
        }
    })
}

fn parse_event(value: &Value) -> Result<UiEvent, String> {
    let mut f = Fields(
        value
            .as_object()
            .ok_or_else(|| "expected an object".to_string())?
            .clone(),
    );
    let kind = f.take_str("kind")?;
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
        other => return Err(format!("unknown kind '{other}'")),
    };
    if let Some(name) = f.0.keys().next() {
        return Err(format!("unknown field '{name}' for kind '{kind}'"));
    }
    Ok(event)
}
