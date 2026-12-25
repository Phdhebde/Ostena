//! The keys and the pointer of the portal, as the browser takes them.
//!
//! The portal sends X keysyms, as for VNC (ADR-0029, section 9): the symbol
//! typed, not the position of the key.

use serde_json::{Value, json};

/// `Alt`, `Ctrl`, `Meta` and `Shift` of the protocol of the browser.
const ALT: u8 = 1;
const CONTROL: u8 = 2;
const META: u8 = 4;
const SHIFT: u8 = 8;

/// A key as the pages see it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Key {
    /// `KeyboardEvent.key`.
    name: String,
    /// `KeyboardEvent.code`, for the keys at the same place on every
    /// keyboard, and the letters and digits.
    code: String,
    /// Windows virtual key, what `keyCode` gives.
    number: u32,
    /// What it types.
    text: Option<String>,
}

/// Names, `code`, virtual key and text of the named keys.
const NAMED: [(u32, &str, u32, &str); 26] = [
    (0xff08, "Backspace", 8, ""),
    (0xff09, "Tab", 9, ""),
    (0xff0d, "Enter", 13, "\r"),
    (0xff8d, "Enter", 13, "\r"),
    (0xff13, "Pause", 19, ""),
    (0xff14, "ScrollLock", 145, ""),
    (0xff1b, "Escape", 27, ""),
    (0xff50, "Home", 36, ""),
    (0xff51, "ArrowLeft", 37, ""),
    (0xff52, "ArrowUp", 38, ""),
    (0xff53, "ArrowRight", 39, ""),
    (0xff54, "ArrowDown", 40, ""),
    (0xff55, "PageUp", 33, ""),
    (0xff56, "PageDown", 34, ""),
    (0xff57, "End", 35, ""),
    (0xff61, "PrintScreen", 44, ""),
    (0xff63, "Insert", 45, ""),
    (0xff67, "ContextMenu", 93, ""),
    (0xff7f, "NumLock", 144, ""),
    (0xffe5, "CapsLock", 20, ""),
    (0xffff, "Delete", 46, ""),
    (0xfe03, "AltGraph", 225, ""),
    (0xffe7, "Meta", 91, ""),
    (0xffe8, "Meta", 91, ""),
    (0xffeb, "Meta", 91, ""),
    (0xffec, "Meta", 91, ""),
];

/// `Shift`, `Control` and `Alt`, left then right.
const MODIFIERS: [(u32, &str, &str, u32); 6] = [
    (0xffe1, "Shift", "ShiftLeft", 16),
    (0xffe2, "Shift", "ShiftRight", 16),
    (0xffe3, "Control", "ControlLeft", 17),
    (0xffe4, "Control", "ControlRight", 17),
    (0xffe9, "Alt", "AltLeft", 18),
    (0xffea, "Alt", "AltRight", 18),
];

fn key(keysym: u32) -> Option<Key> {
    if let Some((_, name, code, number)) = MODIFIERS.iter().find(|m| m.0 == keysym) {
        return Some(Key {
            name: (*name).into(),
            code: (*code).into(),
            number: *number,
            text: None,
        });
    }
    if let Some((_, name, number, text)) = NAMED.iter().find(|n| n.0 == keysym) {
        return Some(Key {
            name: (*name).into(),
            code: (*name).into(),
            number: *number,
            text: (!text.is_empty()).then(|| (*text).into()),
        });
    }
    if let Some(function) = keysym.checked_sub(0xffbe).filter(|f| *f < 24) {
        let name = format!("F{}", function + 1);
        return Some(Key {
            code: name.clone(),
            name,
            number: 112 + function,
            text: None,
        });
    }
    let point = match keysym {
        0x20..=0x7e | 0xa0..=0xff => keysym,
        0x0100_0100..=0x0110_ffff => keysym - 0x0100_0000,
        _ => return None,
    };
    let typed = char::from_u32(point).filter(|c| !c.is_control())?;
    let upper = typed.to_ascii_uppercase();
    let (code, number) = match upper {
        'A'..='Z' => (format!("Key{upper}"), u32::from(upper)),
        '0'..='9' => (format!("Digit{upper}"), u32::from(upper)),
        ' ' => ("Space".into(), 32),
        // The virtual keys of the punctuation depend on the keyboard.
        _ => (String::new(), 0),
    };
    Some(Key {
        name: typed.into(),
        code,
        number,
        text: Some(typed.into()),
    })
}

/// What the window of a browser does itself, and which has no window here.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Shortcut {
    /// Alt+left.
    Back,
    /// Alt+right.
    Forward,
    /// F5 or Ctrl+R.
    Reload,
    /// Ctrl+W: only a tab that a page opened.
    CloseTab,
    /// Ctrl+P: a PDF, as a file.
    Print,
}

/// What to do with a key.
#[derive(Debug, Clone, PartialEq)]
pub enum Action {
    /// Give it to the page: parameters of `Input.dispatchKeyEvent`.
    Page(Value),
    /// Do it for the page.
    Shortcut(Shortcut),
    /// Nothing: unknown, or the release of a shortcut.
    Nothing,
}

/// The modifiers held.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Keyboard {
    held: u8,
}

impl Keyboard {
    /// The modifiers, in the bits of the protocol of the browser.
    pub fn modifiers(self) -> u8 {
        self.held
    }

    /// A key pressed or released.
    pub fn key(&mut self, keysym: u32, pressed: bool) -> Action {
        let Some(key) = key(keysym) else {
            return Action::Nothing;
        };
        let bit = match key.name.as_str() {
            "Alt" => ALT,
            "Control" => CONTROL,
            "Meta" => META,
            "Shift" => SHIFT,
            _ => 0,
        };
        if pressed {
            self.held |= bit;
        } else {
            self.held &= !bit;
        }
        let shortcut = match (key.name.as_str(), self.held) {
            ("ArrowLeft", ALT) => Some(Shortcut::Back),
            ("ArrowRight", ALT) => Some(Shortcut::Forward),
            ("F5", 0 | CONTROL) | ("r", CONTROL) => Some(Shortcut::Reload),
            ("w", CONTROL) => Some(Shortcut::CloseTab),
            ("p", CONTROL) => Some(Shortcut::Print),
            _ => None,
        };
        if let Some(shortcut) = shortcut {
            return if pressed {
                Action::Shortcut(shortcut)
            } else {
                Action::Nothing
            };
        }
        let mut params = json!({
            "type": if pressed { "keyDown" } else { "keyUp" },
            "key": key.name,
            "code": key.code,
            "windowsVirtualKeyCode": key.number,
            "modifiers": self.held,
        });
        // With Ctrl or Alt, a key commands and does not type.
        if pressed
            && self.held & (CONTROL | ALT | META) == 0
            && let Some(text) = key.text
        {
            params["text"] = text.into();
        }
        Action::Page(params)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(action: Action) -> Value {
        match action {
            Action::Page(params) => params,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_character_is_typed() {
        let mut keyboard = Keyboard::default();
        for (keysym, name, code, number) in [
            (0x61, "a", "KeyA", 65),
            (0x39, "9", "Digit9", 57),
            (0xe9, "é", "", 0),
            (0x0100_20ac, "€", "", 0),
            (0x20, " ", "Space", 32),
        ] {
            let params = page(keyboard.key(keysym, true));
            assert_eq!(params["type"], "keyDown");
            assert_eq!(params["key"], name);
            assert_eq!(params["text"], name);
            assert_eq!(params["code"], code);
            assert_eq!(params["windowsVirtualKeyCode"], number);
            let params = page(keyboard.key(keysym, false));
            assert_eq!(params["type"], "keyUp");
            assert!(params.get("text").is_none());
        }
        assert_eq!(page(keyboard.key(0xff0d, true))["text"], "\r");
        assert_eq!(page(keyboard.key(0xffc9, true))["key"], "F12");
        for unknown in [
            0,
            0x1f,
            0x7f,
            0x80,
            0xfe00,
            0x0100_d800,
            0x0111_0000,
            u32::MAX,
        ] {
            assert_eq!(keyboard.key(unknown, true), Action::Nothing, "{unknown:x}");
        }
    }

    #[test]
    fn a_command_does_not_type() {
        let mut keyboard = Keyboard::default();
        assert_eq!(page(keyboard.key(0xffe3, true))["key"], "Control");
        let params = page(keyboard.key(0x61, true));
        assert_eq!(params["modifiers"], CONTROL);
        assert!(params.get("text").is_none());
        keyboard.key(0xffe3, false);
        assert_eq!(keyboard.modifiers(), 0);
        // AltGr is not Alt: it types.
        keyboard.key(0xfe03, true);
        assert_eq!(page(keyboard.key(0x40, true))["text"], "@");
        // Shift types too.
        keyboard.key(0xffe1, true);
        assert_eq!(page(keyboard.key(0x41, true))["text"], "A");
    }

    #[test]
    fn the_shortcuts_of_a_window() {
        let mut keyboard = Keyboard::default();
        assert_eq!(
            keyboard.key(0xffc2, true),
            Action::Shortcut(Shortcut::Reload)
        );
        assert_eq!(keyboard.key(0xffc2, false), Action::Nothing);
        keyboard.key(0xffe9, true);
        assert_eq!(keyboard.key(0xff51, true), Action::Shortcut(Shortcut::Back));
        assert_eq!(
            keyboard.key(0xff53, true),
            Action::Shortcut(Shortcut::Forward)
        );
        keyboard.key(0xffe9, false);
        keyboard.key(0xffe4, true);
        assert_eq!(
            keyboard.key(0x77, true),
            Action::Shortcut(Shortcut::CloseTab)
        );
    }
}
