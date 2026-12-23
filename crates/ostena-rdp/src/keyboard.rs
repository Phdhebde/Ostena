//! The keyboard layout announced to the target ([MS-RDPBCGR] 2.2.1.3.2,
//! `keyboardLayout` of `TS_UD_CS_CORE`).
//!
//! The clients send scancodes: positions, not characters. The target turns
//! them into characters with the layout announced here, or with its own
//! when it is 0. The value comes from outside (the browser, the native
//! client) and never goes to the target as it came: [`KeyboardLayout`] has
//! no constructor that skips the check.

/// The layouts the portal offers (its list, `portal/src/rdp/layouts.ts`,
/// holds the same identifiers; a test of the portal compares them): the
/// keyboard identifiers Windows documents, present on every version since
/// Windows Server 2016.
pub const PORTAL_LAYOUTS: [u32; 12] = [
    0x0000_0407, // German
    0x0000_0409, // United States
    0x0000_040a, // Spanish
    0x0000_040c, // French (AZERTY)
    0x0000_0410, // Italian
    0x0000_0807, // Swiss German
    0x0000_0809, // United Kingdom
    0x0000_080c, // Belgian French
    0x0000_0816, // Portuguese
    0x0000_1009, // Canadian French
    0x0000_100c, // Swiss French
    0x0002_0409, // United States, international
];

/// A keyboard layout checked before it is announced to a target.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KeyboardLayout(u32);

impl KeyboardLayout {
    /// None announced: the target uses its own.
    pub const UNSPECIFIED: Self = Self(0);

    /// The layout a browser asked for: one of [`PORTAL_LAYOUTS`], or
    /// [`KeyboardLayout::UNSPECIFIED`].
    pub fn from_portal(layout: u32) -> Self {
        if PORTAL_LAYOUTS.contains(&layout) {
            Self(layout)
        } else {
            Self::UNSPECIFIED
        }
    }

    /// The layout a native client announced. Windows has several hundred
    /// layouts and the client knows its own: every value shaped as an
    /// input locale is relayed, a language identifier in the low word (its
    /// primary language not null), a variant or device in the high word.
    /// Anything else becomes [`KeyboardLayout::UNSPECIFIED`].
    pub fn from_native(layout: u32) -> Self {
        // MAKELANGID: the primary language in the low 10 bits.
        const PRIMARY_LANGUAGE: u32 = 0x03ff;
        if layout & PRIMARY_LANGUAGE == 0 {
            Self::UNSPECIFIED
        } else {
            Self(layout)
        }
    }

    /// The identifier for the target.
    pub const fn id(self) -> u32 {
        self.0
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::*;

    #[test]
    fn the_layouts_of_the_portal_are_kept() {
        for layout in PORTAL_LAYOUTS {
            assert_eq!(KeyboardLayout::from_portal(layout).id(), layout);
            assert_eq!(KeyboardLayout::from_native(layout).id(), layout);
        }
        assert!(PORTAL_LAYOUTS.is_sorted());
        // A Windows layout the portal does not offer.
        assert_eq!(KeyboardLayout::from_portal(0x0411).id(), 0);
        assert_eq!(KeyboardLayout::from_native(0x0411).id(), 0x0411);
        assert_eq!(KeyboardLayout::from_native(0xf001_0409).id(), 0xf001_0409);
        // No language.
        assert_eq!(KeyboardLayout::from_native(0x0001_0000).id(), 0);
        assert_eq!(KeyboardLayout::default(), KeyboardLayout::UNSPECIFIED);
    }

    proptest! {
        /// Whatever the browser sends, the target gets a listed layout or
        /// none.
        #[test]
        fn an_unlisted_layout_never_reaches_the_target(layout in any::<u32>()) {
            let kept = KeyboardLayout::from_portal(layout).id();
            prop_assert!(kept == 0 || (kept == layout && PORTAL_LAYOUTS.contains(&kept)));
        }
    }
}
