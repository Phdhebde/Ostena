//! Inputs of a browser towards the target ([MS-RDPBCGR] 2.2.8.1.2,
//! fast-path): keys by scancode, pointer moves, buttons and wheels. The
//! frames of `ostena-frame` carry absolute states; the encoder keeps the
//! buttons pressed to send only the changes.
//!
//! A key never reaches a log: [`ostena_frame::KeyInput`] hides itself in
//! `Debug`, and nothing here prints it.

use ironrdp_core::encode_vec;
use ironrdp_pdu::input::fast_path::{FastPathInput, FastPathInputEvent, KeyboardFlags};
use ironrdp_pdu::input::mouse::{MousePdu, PointerFlags};
use ostena_frame::payload::{KeyInput, KeyKind, PointerInput};

use crate::error::RdpError;

/// The buttons of [`PointerInput::buttons`] the target knows without the
/// extended mouse events: left, right, middle. The extra buttons (bits 3
/// and 4) are dropped.
const BUTTONS: [(u8, PointerFlags); 3] = [
    (1, PointerFlags::LEFT_BUTTON),
    (1 << 1, PointerFlags::RIGHT_BUTTON),
    (1 << 2, PointerFlags::MIDDLE_BUTTON_OR_WHEEL),
];

/// The fast-path encoder of the inputs of one session.
#[derive(Debug, Default)]
pub struct InputEncoder {
    buttons: u8,
    width: u16,
    height: u16,
    /// The last position sent.
    at: (u16, u16),
}

fn encode(events: Vec<FastPathInputEvent>) -> Result<Vec<u8>, RdpError> {
    let input = FastPathInput::new(events)
        .map_err(|e| RdpError::Protocol(format!("entrées fast-path : {e}")))?;
    encode_vec(&input).map_err(|e| RdpError::Protocol(format!("entrées fast-path : {e}")))
}

impl InputEncoder {
    /// An encoder for a desktop of `width` × `height`: positions are
    /// clamped inside it.
    pub fn new(width: u16, height: u16) -> Self {
        Self {
            buttons: 0,
            width,
            height,
            at: (0, 0),
        }
    }

    /// Follows a new size of the desktop.
    pub fn resize(&mut self, width: u16, height: u16) {
        self.width = width;
        self.height = height;
    }

    /// The frame of a key, `None` for a keysym (VNC only) or a scancode out
    /// of the PC set: the low byte, `0xE0` and `0xE1` prefixes as the
    /// extended flags.
    ///
    /// # Errors
    ///
    /// [`RdpError::Protocol`] if the encoding fails.
    pub fn key(&self, key: &KeyInput) -> Result<Option<Vec<u8>>, RdpError> {
        if key.kind != KeyKind::Scancode || key.code > 0xE1FF {
            return Ok(None);
        }
        let mut flags = KeyboardFlags::empty();
        match key.code >> 8 {
            0 => {}
            0xE0 => flags |= KeyboardFlags::EXTENDED,
            0xE1 => flags |= KeyboardFlags::EXTENDED1,
            _ => return Ok(None),
        }
        if !key.pressed {
            flags |= KeyboardFlags::RELEASE;
        }
        let code = u8::try_from(key.code & 0xFF).unwrap_or(0);
        if code == 0 {
            return Ok(None);
        }
        encode(vec![FastPathInputEvent::KeyboardEvent(flags, code)]).map(Some)
    }

    /// The frame of a pointer state: a move, then each button changed, then
    /// the wheels.
    ///
    /// # Errors
    ///
    /// [`RdpError::Protocol`] if the encoding fails.
    pub fn pointer(&mut self, pointer: &PointerInput) -> Result<Vec<u8>, RdpError> {
        let x = pointer.x.min(self.width.saturating_sub(1));
        let y = pointer.y.min(self.height.saturating_sub(1));
        let event = |flags: PointerFlags, units: i16| {
            FastPathInputEvent::MouseEvent(MousePdu {
                flags,
                number_of_wheel_rotation_units: units,
                x_position: x,
                y_position: y,
            })
        };
        let mut events = vec![event(PointerFlags::MOVE, 0)];
        for (bit, flag) in BUTTONS {
            let now = pointer.buttons & bit != 0;
            if now != (self.buttons & bit != 0) {
                events.push(event(if now { flag | PointerFlags::DOWN } else { flag }, 0));
            }
        }
        self.buttons = pointer.buttons & 0b111;
        self.at = (x, y);
        for (delta, axis) in [
            (pointer.wheel_y, PointerFlags::VERTICAL_WHEEL),
            (pointer.wheel_x, PointerFlags::HORIZONTAL_WHEEL),
        ] {
            if delta != 0 {
                let units = delta.clamp(-255, 255);
                let flags = if units < 0 {
                    axis | PointerFlags::WHEEL_NEGATIVE
                } else {
                    axis
                };
                events.push(event(flags, units));
            }
        }
        encode(events)
    }

    /// The frame of a pointer state that must not act on the target
    /// (ADR-0045, section 7): only the buttons let go, where the pointer was
    /// last sent; `None` if there is none.
    ///
    /// # Errors
    ///
    /// [`RdpError::Protocol`] if the encoding fails.
    pub fn released(&mut self, pointer: &PointerInput) -> Result<Option<Vec<u8>>, RdpError> {
        let let_go = self.buttons & !pointer.buttons;
        if let_go == 0 {
            return Ok(None);
        }
        self.buttons &= pointer.buttons;
        let (x_position, y_position) = self.at;
        let events = BUTTONS
            .into_iter()
            .filter(|(bit, _)| let_go & bit != 0)
            .map(|(_, flags)| {
                FastPathInputEvent::MouseEvent(MousePdu {
                    flags,
                    number_of_wheel_rotation_units: 0,
                    x_position,
                    y_position,
                })
            })
            .collect();
        encode(events).map(Some)
    }
}

#[cfg(test)]
mod tests {
    use ironrdp_core::decode;
    use ironrdp_pdu::fast_path::FastPathHeader;

    use super::*;

    fn events(frame: &[u8]) -> Vec<FastPathInputEvent> {
        decode::<FastPathInput>(frame)
            .unwrap()
            .input_events()
            .to_vec()
    }

    fn key(code: u32, pressed: bool) -> KeyInput {
        KeyInput {
            code,
            kind: KeyKind::Scancode,
            pressed,
            modifiers: 0,
        }
    }

    #[test]
    fn keys_carry_their_extended_prefix() {
        let e = InputEncoder::new(1280, 720);
        let a = e.key(&key(0x1E, true)).unwrap().unwrap();
        assert_eq!(
            events(&a),
            [FastPathInputEvent::KeyboardEvent(
                KeyboardFlags::empty(),
                0x1E
            )]
        );
        let right_ctrl = e.key(&key(0xE01D, false)).unwrap().unwrap();
        assert_eq!(
            events(&right_ctrl),
            [FastPathInputEvent::KeyboardEvent(
                KeyboardFlags::EXTENDED | KeyboardFlags::RELEASE,
                0x1D
            )]
        );
        let pause = e.key(&key(0xE11D, true)).unwrap().unwrap();
        assert_eq!(
            events(&pause),
            [FastPathInputEvent::KeyboardEvent(
                KeyboardFlags::EXTENDED1,
                0x1D
            )]
        );
        // Keysyms and codes out of the set are dropped.
        let keysym = KeyInput {
            kind: KeyKind::Keysym,
            ..key(0x61, true)
        };
        assert_eq!(e.key(&keysym).unwrap(), None);
        assert_eq!(e.key(&key(0xE200, true)).unwrap(), None);
        assert_eq!(e.key(&key(0xE000, true)).unwrap(), None);
        // A fast-path frame, not a slow-path one.
        assert!(decode::<FastPathHeader>(&a).is_ok());
    }

    #[test]
    fn pointer_sends_only_the_changes() {
        let mut e = InputEncoder::new(100, 50);
        let state = |x, y, buttons, wheel_y| PointerInput {
            x,
            y,
            buttons,
            wheel_x: 0,
            wheel_y,
        };
        let moved = events(&e.pointer(&state(10, 20, 0, 0)).unwrap());
        assert_eq!(moved.len(), 1);
        let pressed = events(&e.pointer(&state(10, 20, 0b101, 0)).unwrap());
        let flags: Vec<PointerFlags> = pressed
            .iter()
            .map(|ev| match ev {
                FastPathInputEvent::MouseEvent(m) => m.flags,
                _ => panic!("not a mouse event"),
            })
            .collect();
        assert_eq!(
            flags,
            [
                PointerFlags::MOVE,
                PointerFlags::LEFT_BUTTON | PointerFlags::DOWN,
                PointerFlags::MIDDLE_BUTTON_OR_WHEEL | PointerFlags::DOWN,
            ]
        );
        // Held buttons are not repeated; released ones are sent; the
        // position is clamped inside the desktop.
        let released = events(&e.pointer(&state(500, 500, 0b100, -1000)).unwrap());
        assert_eq!(released.len(), 3);
        let FastPathInputEvent::MouseEvent(first) = released[0] else {
            panic!("not a mouse event");
        };
        assert_eq!((first.x_position, first.y_position), (99, 49));
        assert_eq!(
            released[1],
            FastPathInputEvent::MouseEvent(MousePdu {
                flags: PointerFlags::LEFT_BUTTON,
                number_of_wheel_rotation_units: 0,
                x_position: 99,
                y_position: 49,
            })
        );
        let FastPathInputEvent::MouseEvent(wheel) = released[2] else {
            panic!("not a mouse event");
        };
        // The low 8 bits carry the rotation once decoded.
        assert_eq!(
            PointerFlags::from_bits_retain(wheel.flags.bits() & 0xFF00),
            PointerFlags::VERTICAL_WHEEL | PointerFlags::WHEEL_NEGATIVE
        );
        assert_eq!(wheel.number_of_wheel_rotation_units, -255);
    }
}
