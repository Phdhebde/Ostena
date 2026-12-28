//! The window with Win32: `user32`, `gdi32` and the file dialog.
//!
//! One thread, one window. Its state lives in a [`State`] that the window
//! procedure finds through `GWLP_USERDATA`; it is behind `RefCell`s, and
//! each borrow is a `try_`: a message that arrives while the program works
//! (the file dialog runs its own loop) is left aside.

#![allow(
    unsafe_code,
    reason = "Win32 has no safe interface; every block says why it is sound"
)]
#![allow(
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::cast_sign_loss,
    reason = "Win32 packs small numbers in words of other widths"
)]

use std::cell::{Cell, RefCell};
use std::io;
use std::path::PathBuf;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Foundation::{
    COLORREF, FILETIME, HWND, LPARAM, LRESULT, RECT, SYSTEMTIME, WPARAM,
};
use windows_sys::Win32::Graphics::Gdi::{
    BeginPaint, CLEARTYPE_QUALITY, COLOR_BTNFACE, COLOR_BTNTEXT, COLOR_HIGHLIGHT,
    COLOR_HIGHLIGHTTEXT, COLOR_WINDOW, COLOR_WINDOWTEXT, CreateCompatibleBitmap,
    CreateCompatibleDC, CreateFontW, CreatePen, CreateSolidBrush, DEFAULT_CHARSET, DT_CALCRECT,
    DT_CENTER, DT_NOPREFIX, DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK, DeleteDC, DeleteObject,
    DrawTextW, Ellipse, EndPaint, FillRect, GetDC, GetMonitorInfoW, GetSysColor, HALFTONE, HBRUSH,
    HDC, HGDIOBJ, LineTo, MONITOR_DEFAULTTONEAREST, MONITORINFO, MonitorFromWindow, MoveToEx,
    PAINTSTRUCT, PS_SOLID, RDW_ALLCHILDREN, RDW_ERASE, RDW_FRAME, RDW_INVALIDATE, RedrawWindow,
    ReleaseDC, RoundRect, SRCCOPY, SelectObject, SetBkColor, SetBkMode, SetStretchBltMode,
    SetTextColor, StretchBlt, TRANSPARENT,
};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
use windows_sys::Win32::UI::Accessibility::{HCF_HIGHCONTRASTON, HIGHCONTRASTW};
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_DONTADDTORECENT, OFN_EXPLORER, OFN_FILEMUSTEXIST, OFN_HIDEREADONLY,
    OFN_NOCHANGEDIR, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::Controls::{DRAWITEMSTRUCT, ODS_FOCUS, ODS_NOFOCUSRECT, ODS_SELECTED};
use windows_sys::Win32::UI::HiDpi::{AdjustWindowRectExForDpi, GetDpiForWindow};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{GetFocus, SetFocus};
use windows_sys::Win32::UI::Shell::ShellExecuteW;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    BS_OWNERDRAW, CREATESTRUCTW, CS_HREDRAW, CS_VREDRAW, CW_USEDEFAULT, CreateWindowExW, DI_NORMAL,
    DefWindowProcW, DestroyWindow, DispatchMessageW, DrawIconEx, ES_AUTOVSCROLL, ES_MULTILINE,
    ES_READONLY, GW_CHILD, GWL_EXSTYLE, GWL_STYLE, GWLP_USERDATA, GetDlgCtrlID, GetDlgItem,
    GetMessageW, GetWindow, GetWindowLongPtrW, GetWindowRect, HICON, HMENU, IDC_ARROW, IDCANCEL,
    IDOK, IMAGE_ICON, IsDialogMessageW, KillTimer, LR_DEFAULTCOLOR, LoadCursorW, LoadImageW, MSG,
    PostMessageW, PostQuitMessage, RegisterClassExW, SPI_GETHIGHCONTRAST, SW_SHOW, SW_SHOWNORMAL,
    SWP_NOACTIVATE, SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, SendMessageW, SetTimer,
    SetWindowLongPtrW, SetWindowPos, ShowWindow, SystemParametersInfoW, TranslateMessage, WM_CLOSE,
    WM_COMMAND, WM_CTLCOLOREDIT, WM_CTLCOLORSTATIC, WM_DESTROY, WM_DPICHANGED, WM_DRAWITEM,
    WM_ERASEBKGND, WM_NCCREATE, WM_NCDESTROY, WM_PAINT, WM_SETFONT, WM_SETREDRAW,
    WM_SYSCOLORCHANGE, WM_TIMER, WNDCLASSEXW, WS_CAPTION, WS_CHILD, WS_CLIPCHILDREN,
    WS_EX_CONTROLPARENT, WS_MINIMIZEBOX, WS_OVERLAPPED, WS_SYSMENU, WS_TABSTOP, WS_VISIBLE,
    WS_VSCROLL,
};

use super::{App, Button, Item, Mark, Moment, Page, Shell, Tone};

/// Its class, also what the tests look for.
const CLASS: &str = "OstenaWindow";
/// Content width, in pixels at 96 DPI.
const WIDTH: i32 = 600;
const MIN_HEIGHT: i32 = 400;
const MARGIN: i32 = 32;
const ICON: i32 = 44;
const BUTTON_HEIGHT: i32 = 36;
/// Oversampling of the shapes, which GDI draws without smoothing.
const SMOOTH: i32 = 4;
const TIMER: usize = 1;
const TICK_MS: u32 = 250;
/// Resource of the icon (build script of the program).
const ICON_ID: u16 = 1;
/// First control of a button, above the numbers Windows gives a meaning.
const FIRST_BUTTON: u16 = 1000;

const fn rgb(value: u32) -> COLORREF {
    ((value & 0xff) << 16) | (value & 0xff00) | (value >> 16)
}

/// The colours: those of the charter, or those of the system in high
/// contrast.
#[derive(Clone, Copy)]
struct Colors {
    background: COLORREF,
    text: COLORREF,
    muted: COLORREF,
    accent: COLORREF,
    pressed: COLORREF,
    on_accent: COLORREF,
    button: COLORREF,
    line: COLORREF,
    border: COLORREF,
    /// Text and background of [`Tone`], in its order.
    tones: [(COLORREF, COLORREF); 4],
}

const CHARTER: Colors = Colors {
    background: rgb(0xfa_f7f5),
    text: rgb(0x1a_1214),
    muted: rgb(0x6f_6468),
    accent: rgb(0x8c_1d40),
    pressed: rgb(0x6e_1532),
    on_accent: rgb(0xff_ffff),
    button: rgb(0xff_ffff),
    line: rgb(0xe7_dfdb),
    border: rgb(0x8a_7b80),
    tones: [
        (rgb(0x1a_1214), rgb(0xff_ffff)),
        (rgb(0x1f_7a5c), rgb(0xe4_f2ec)),
        (rgb(0x7a_5c16), rgb(0xf6_efd9)),
        (rgb(0xc4_281c), rgb(0xfb_e9e7)),
    ],
};

impl Colors {
    fn now() -> Self {
        let mut contrast = HIGHCONTRASTW {
            cbSize: size_of::<HIGHCONTRASTW>() as u32,
            ..Default::default()
        };
        // SAFETY: the structure is of the size it says and outlives the call.
        let read = unsafe {
            SystemParametersInfoW(
                SPI_GETHIGHCONTRAST,
                contrast.cbSize,
                (&raw mut contrast).cast(),
                0,
            )
        };
        if read == 0 || contrast.dwFlags & HCF_HIGHCONTRASTON == 0 {
            return CHARTER;
        }
        // SAFETY: no memory is involved.
        let system = |i| unsafe { GetSysColor(i) };
        let (text, window) = (system(COLOR_WINDOWTEXT), system(COLOR_WINDOW));
        Self {
            background: window,
            text,
            muted: text,
            accent: system(COLOR_HIGHLIGHT),
            pressed: system(COLOR_HIGHLIGHT),
            on_accent: system(COLOR_HIGHLIGHTTEXT),
            button: system(COLOR_BTNFACE),
            line: text,
            border: system(COLOR_BTNTEXT),
            tones: [(text, window); 4],
        }
    }

    fn tone(&self, tone: Tone) -> (COLORREF, COLORREF) {
        self.tones[tone as usize]
    }
}

/// A GDI object, deleted with its owner.
struct Gdi(HGDIOBJ);

impl Drop for Gdi {
    fn drop(&mut self) {
        // SAFETY: created by this module, owned by this value only, and
        // selected in no device context (each selection is undone).
        unsafe { DeleteObject(self.0) };
    }
}

fn brush(color: COLORREF) -> Gdi {
    // SAFETY: no memory is involved.
    Gdi(unsafe { CreateSolidBrush(color) })
}

fn pen(width: i32, color: COLORREF) -> Gdi {
    // SAFETY: no memory is involved.
    Gdi(unsafe { CreatePen(PS_SOLID, width, color) })
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().filter(|&c| c != 0).chain([0]).collect()
}

fn font(height: i32, weight: i32, face: &str) -> Gdi {
    let face = wide(face);
    // SAFETY: the name is NUL-terminated and outlives the call.
    Gdi(unsafe {
        CreateFontW(
            -height,
            0,
            0,
            0,
            weight,
            0,
            0,
            0,
            u32::from(DEFAULT_CHARSET),
            0,
            0,
            u32::from(CLEARTYPE_QUALITY),
            0,
            face.as_ptr(),
        )
    })
}

struct Fonts {
    title: Gdi,
    text: Gdi,
    strong: Gdi,
    mono: Gdi,
}

impl Fonts {
    fn new(dpi: i32) -> Self {
        let px = |v: i32| v * dpi / 96;
        Self {
            title: font(px(25), 600, "Segoe UI"),
            text: font(px(15), 400, "Segoe UI"),
            strong: font(px(15), 600, "Segoe UI"),
            mono: font(px(13), 400, "Consolas"),
        }
    }
}

/// What the window paints itself, under the controls.
enum Shape {
    Card {
        rect: RECT,
        fill: COLORREF,
        line: COLORREF,
    },
    Mark(RECT, Mark),
    Line(RECT),
}

/// A control and its colours.
struct Control {
    window: HWND,
    text: COLORREF,
    back: COLORREF,
    brush: Gdi,
}

#[derive(Default)]
struct Look {
    controls: Vec<Control>,
    shapes: Vec<Shape>,
    icon: RECT,
}

struct State {
    app: RefCell<Box<dyn App>>,
    /// The page on the screen.
    page: RefCell<Option<Page>>,
    look: RefCell<Look>,
    fonts: RefCell<Fonts>,
    colors: Cell<Colors>,
    dpi: Cell<i32>,
    icon: Cell<HICON>,
}

/// A device context of the window, given back at the end.
struct WindowDc(HWND, HDC);

impl WindowDc {
    fn of(window: HWND) -> Self {
        // SAFETY: the window is ours and alive.
        Self(window, unsafe { GetDC(window) })
    }
}

impl Drop for WindowDc {
    fn drop(&mut self) {
        // SAFETY: obtained by GetDC for this window.
        unsafe { ReleaseDC(self.0, self.1) };
    }
}

/// Runs `draw` with `object` selected in `dc`.
fn with<T>(dc: HDC, object: &Gdi, draw: impl FnOnce() -> T) -> T {
    // SAFETY: both are valid; the former object is selected again below,
    // before `object` can be deleted.
    let former = unsafe { SelectObject(dc, object.0) };
    let result = draw();
    // SAFETY: as above.
    unsafe { SelectObject(dc, former) };
    result
}

/// The height of `text` in `font`, wrapped at `width`.
fn height_of(dc: HDC, font: &Gdi, text: &str, width: i32) -> i32 {
    let text = wide(text);
    let mut rect = RECT {
        right: width,
        ..Default::default()
    };
    with(dc, font, || {
        // SAFETY: the text is NUL-terminated, which -1 relies on; the
        // rectangle outlives the call.
        unsafe {
            DrawTextW(
                dc,
                text.as_ptr(),
                -1,
                &raw mut rect,
                DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX,
            )
        }
    });
    rect.bottom
}

fn width_of(dc: HDC, font: &Gdi, text: &str) -> i32 {
    let text = wide(text);
    let mut rect = RECT::default();
    with(dc, font, || {
        // SAFETY: as in `height_of`.
        unsafe {
            DrawTextW(
                dc,
                text.as_ptr(),
                -1,
                &raw mut rect,
                DT_CALCRECT | DT_SINGLELINE | DT_NOPREFIX,
            )
        }
    });
    rect.right
}

/// Draws in `rect` at a larger scale, then reduces: smooth edges. `draw`
/// gets a context whose origin is the corner of `rect`, and its size.
fn smooth(dc: HDC, rect: RECT, back: COLORREF, draw: impl FnOnce(HDC, i32, i32)) {
    let (w, h) = (rect.right - rect.left, rect.bottom - rect.top);
    let (big_w, big_h) = (w * SMOOTH, h * SMOOTH);
    // SAFETY: `dc` is valid; what is created here is released below.
    let (memory, bitmap) = unsafe {
        (
            CreateCompatibleDC(dc),
            Gdi(CreateCompatibleBitmap(dc, big_w, big_h)),
        )
    };
    with(memory, &bitmap, || {
        let all = RECT {
            right: big_w,
            bottom: big_h,
            ..Default::default()
        };
        let fill = brush(back);
        // SAFETY: the context, the brush and the rectangle are valid.
        unsafe { FillRect(memory, &raw const all, fill.0) };
        draw(memory, big_w, big_h);
        // SAFETY: two valid contexts, areas within both.
        unsafe {
            SetStretchBltMode(dc, HALFTONE);
            StretchBlt(
                dc, rect.left, rect.top, w, h, memory, 0, 0, big_w, big_h, SRCCOPY,
            );
        }
    });
    // SAFETY: created above; the bitmap is no longer selected.
    unsafe { DeleteDC(memory) };
}

/// A rounded rectangle, `radius` and `line` in the pixels of the screen.
fn rounded(
    dc: HDC,
    rect: RECT,
    back: COLORREF,
    fill: COLORREF,
    line: (i32, COLORREF),
    radius: i32,
) {
    smooth(dc, rect, back, |dc, w, h| {
        let (inside, border) = (brush(fill), pen(line.0 * SMOOTH, line.1));
        let half = line.0 * SMOOTH / 2;
        with(dc, &inside, || {
            with(dc, &border, || {
                let r = radius * 2 * SMOOTH;
                // SAFETY: a valid context, numbers only.
                unsafe { RoundRect(dc, half, half, w - half, h - half, r, r) };
            });
        });
    });
}

fn draw_mark(dc: HDC, rect: RECT, mark: Mark, colors: &Colors, back: COLORREF) {
    let (good, bad) = (colors.tone(Tone::Good).0, colors.tone(Tone::Bad).0);
    let (fill, line) = match mark {
        Mark::Todo => (back, colors.border),
        Mark::Now => (back, colors.accent),
        Mark::Done => (good, good),
        Mark::Failed => (bad, bad),
    };
    let lines = |dc: HDC, w: i32, points: &[(i32, i32)]| {
        for (i, &(x, y)) in points.iter().enumerate() {
            let (x, y) = (x * w / 100, y * w / 100);
            // SAFETY: a valid context; no position is asked back.
            unsafe {
                if i == 0 {
                    MoveToEx(dc, x, y, null_mut());
                } else {
                    LineTo(dc, x, y);
                }
            }
        }
    };
    smooth(dc, rect, back, |dc, w, h| {
        let inside = brush(fill);
        let border = pen(w / 10, line);
        let half = w / 20 + 1;
        with(dc, &inside, || {
            // SAFETY: a valid context, numbers only.
            with(dc, &border, || unsafe {
                Ellipse(dc, half, half, w - half, h - half);
            });
        });
        let white = pen(w / 9, back);
        match mark {
            Mark::Done => with(dc, &white, || lines(dc, w, &[(28, 52), (44, 68), (73, 36)])),
            Mark::Failed => with(dc, &white, || {
                lines(dc, w, &[(34, 34), (66, 66)]);
                lines(dc, w, &[(66, 34), (34, 66)]);
            }),
            // Its middle, full: not only another colour.
            Mark::Now => {
                let (dot, edge) = (brush(line), pen(1, line));
                let (a, b) = (w * 32 / 100, w * 68 / 100);
                with(dc, &dot, || {
                    // SAFETY: a valid context, numbers only.
                    with(dc, &edge, || unsafe {
                        Ellipse(dc, a, a, b, b);
                    });
                });
            }
            Mark::Todo => {}
        }
    });
}

/// A child control.
fn control(
    parent: HWND,
    class: &str,
    text: &str,
    style: u32,
    id: u16,
    rect: RECT,
    font: &Gdi,
) -> HWND {
    let (class, text) = (wide(class), wide(text));
    // SAFETY: both strings are NUL-terminated and outlive the call; the
    // parent is alive and owns the control from now on. For a child, the
    // menu is its number.
    unsafe {
        let child = CreateWindowExW(
            0,
            class.as_ptr(),
            text.as_ptr(),
            WS_CHILD | WS_VISIBLE | style,
            rect.left,
            rect.top,
            rect.right - rect.left,
            rect.bottom - rect.top,
            parent,
            usize::from(id) as HMENU,
            GetModuleHandleW(null()),
            null(),
        );
        SendMessageW(child, WM_SETFONT, font.0 as WPARAM, 0);
        child
    }
}

/// Style of the static texts: `&` is a letter (`SS_NOPREFIX`).
const STATIC: u32 = 0x80;

/// Places the content of a page from top to bottom.
struct Layout<'a> {
    window: HWND,
    dc: HDC,
    fonts: &'a Fonts,
    colors: Colors,
    dpi: i32,
    look: Look,
    y: i32,
}

impl Layout<'_> {
    fn px(&self, v: i32) -> i32 {
        v * self.dpi / 96
    }

    /// A text at (`x`, the current height), wrapped at `width`; its height.
    fn text(
        &mut self,
        text: &str,
        font: &Gdi,
        x: i32,
        width: i32,
        colors: (COLORREF, COLORREF),
    ) -> i32 {
        let height = height_of(self.dc, font, text, width);
        let rect = RECT {
            left: x,
            top: self.y,
            right: x + width,
            bottom: self.y + height,
        };
        let window = control(self.window, "STATIC", text, STATIC, 0, rect, font);
        self.keep(window, colors);
        height
    }

    fn keep(&mut self, window: HWND, (text, back): (COLORREF, COLORREF)) {
        self.look.controls.push(Control {
            window,
            text,
            back,
            brush: brush(back),
        });
    }

    fn header(&mut self, page: &Page) {
        let (margin, icon) = (self.px(MARGIN), self.px(ICON));
        let (fonts, back) = (self.fonts, self.colors.background);
        self.y = self.px(28);
        self.look.icon = RECT {
            left: margin,
            top: self.y,
            right: margin + icon,
            bottom: self.y + icon,
        };
        let x = margin + icon + self.px(16);
        let width = self.px(WIDTH) - x - margin;
        let top = self.y;
        self.y += self.text(
            &page.title,
            &fonts.title,
            x,
            width,
            (self.colors.text, back),
        ) + self.px(4);
        self.y += self.text(&page.lead, &fonts.text, x, width, (self.colors.muted, back));
        self.y = self.y.max(top + icon) + self.px(22);
    }

    fn items(&mut self, items: &[Item]) {
        let fonts = self.fonts;
        let (margin, width) = (self.px(MARGIN), self.px(WIDTH - 2 * MARGIN));
        let back = self.colors.background;
        let mut at = 0;
        while let Some(item) = items.get(at) {
            match item {
                Item::Text(text) => {
                    self.y += self.text(text, &fonts.text, margin, width, (self.colors.text, back));
                    self.y += self.px(14);
                }
                Item::Notice(tone, text) => {
                    let (ink, fill) = self.colors.tone(*tone);
                    let (pad_x, pad_y) = (self.px(16), self.px(12));
                    let top = self.y;
                    self.y += pad_y;
                    self.y += self.text(
                        text,
                        &fonts.strong,
                        margin + pad_x,
                        width - 2 * pad_x,
                        (ink, fill),
                    );
                    self.y += pad_y;
                    self.card(top, fill, ink);
                    self.y += self.px(16);
                }
                Item::Details(text) => {
                    let height = height_of(self.dc, &fonts.mono, text, width - self.px(48));
                    let height = (height + self.px(24)).clamp(self.px(56), self.px(150));
                    let (top, pad) = (self.y, self.px(10));
                    let fill = self.colors.tone(Tone::Plain).1;
                    let rect = RECT {
                        left: margin + pad,
                        top: top + pad,
                        right: margin + width - pad,
                        bottom: top + height - pad,
                    };
                    let style = ES_MULTILINE | ES_READONLY | ES_AUTOVSCROLL;
                    let edit = control(
                        self.window,
                        "EDIT",
                        &text.replace("\r\n", "\n").replace('\n', "\r\n"),
                        style as u32 | WS_VSCROLL | WS_TABSTOP,
                        0,
                        rect,
                        &fonts.mono,
                    );
                    self.keep(edit, (self.colors.text, fill));
                    self.y += height;
                    self.card(top, fill, self.colors.line);
                    self.y += self.px(16);
                }
                // The rows, and the steps, that follow each other share a
                // card.
                Item::Row(..) | Item::Step(..) => {
                    let same =
                        |i: &&Item| std::mem::discriminant(*i) == std::mem::discriminant(item);
                    let group = &items[at..at + items[at..].iter().take_while(same).count()];
                    self.group(group, margin, width);
                    at += group.len();
                    continue;
                }
            }
            at += 1;
        }
    }

    fn group(&mut self, group: &[Item], margin: i32, width: i32) {
        let fonts = self.fonts;
        let fill = self.colors.tone(Tone::Plain).1;
        let (top, pad, gap) = (self.y, self.px(16), self.px(11));
        self.y += gap;
        for (i, item) in group.iter().enumerate() {
            match item {
                Item::Row(name, value) => {
                    if i > 0 {
                        self.look.shapes.push(Shape::Line(RECT {
                            left: margin + pad,
                            top: self.y - gap / 2 - 1,
                            right: margin + width - pad,
                            bottom: self.y - gap / 2 - 1 + self.px(1),
                        }));
                        self.y += gap / 2;
                    }
                    let first = self.px(170);
                    let left = self.text(
                        name,
                        &fonts.text,
                        margin + pad,
                        first,
                        (self.colors.muted, fill),
                    );
                    let right = self.text(
                        value,
                        &fonts.text,
                        margin + pad + first,
                        width - 2 * pad - first,
                        (self.colors.text, fill),
                    );
                    self.y += left.max(right) + gap;
                }
                Item::Step(mark, text) => {
                    let size = self.px(20);
                    let (font, ink) = match mark {
                        Mark::Now => (&fonts.strong, self.colors.text),
                        Mark::Todo => (&fonts.text, self.colors.muted),
                        Mark::Done | Mark::Failed => (&fonts.text, self.colors.text),
                    };
                    let x = margin + pad + size + self.px(12);
                    let height = self.text(text, font, x, width - pad - (x - margin), (ink, fill));
                    let first = height_of(self.dc, font, "x", width);
                    let y = self.y + (first - size) / 2;
                    self.look.shapes.push(Shape::Mark(
                        RECT {
                            left: margin + pad,
                            top: y,
                            right: margin + pad + size,
                            bottom: y + size,
                        },
                        *mark,
                    ));
                    self.y += height.max(size) + gap;
                }
                _ => {}
            }
        }
        self.card(top, fill, self.colors.line);
        self.y += self.px(16);
    }

    /// A card from `top` to the current height, painted under the rest.
    fn card(&mut self, top: i32, fill: COLORREF, line: COLORREF) {
        let margin = self.px(MARGIN);
        let rect = RECT {
            left: margin,
            top,
            right: self.px(WIDTH) - margin,
            bottom: self.y,
        };
        self.look.shapes.insert(0, Shape::Card { rect, fill, line });
    }

    /// The buttons, at the bottom, aligned to the right; the content height.
    fn buttons(&mut self, buttons: &[Button]) -> i32 {
        let fonts = self.fonts;
        let (height, gap) = (self.px(BUTTON_HEIGHT), self.px(10));
        let bottom = (self.y + self.px(12) + height + self.px(24)).max(self.px(MIN_HEIGHT));
        let top = bottom - self.px(24) - height;
        let widths: Vec<i32> = buttons
            .iter()
            .map(|b| (width_of(self.dc, &fonts.strong, &b.text) + self.px(36)).max(self.px(96)))
            .collect();
        let total: i32 = widths.iter().sum::<i32>() + gap * (widths.len() as i32 - 1).max(0);
        let mut x = self.px(WIDTH - MARGIN) - total;
        for (button, width) in buttons.iter().zip(widths) {
            let rect = RECT {
                left: x,
                top,
                right: x + width,
                bottom: top + height,
            };
            let id = FIRST_BUTTON + button.id;
            let style = BS_OWNERDRAW as u32 | WS_TABSTOP;
            control(
                self.window,
                "BUTTON",
                &button.text,
                style,
                id,
                rect,
                &fonts.strong,
            );
            x += width + gap;
        }
        bottom
    }
}

struct Shown(HWND);

impl Shell for Shown {
    fn pick_file(&self, title: &str, kind: &str, extension: &str) -> Option<PathBuf> {
        use std::os::windows::ffi::OsStringExt as _;
        let title = wide(title);
        // Pairs of strings, and an empty one at the end.
        let filter: Vec<u16> = [
            kind,
            &format!("*.{extension}"),
            "Tous les fichiers",
            "*.*",
            "",
        ]
        .iter()
        .flat_map(|s| wide(s))
        .collect();
        let mut path = vec![0_u16; 32_768];
        let mut asked = OPENFILENAMEW {
            lStructSize: size_of::<OPENFILENAMEW>() as u32,
            hwndOwner: self.0,
            lpstrFilter: filter.as_ptr(),
            lpstrFile: path.as_mut_ptr(),
            nMaxFile: path.len() as u32,
            lpstrTitle: title.as_ptr(),
            Flags: OFN_EXPLORER
                | OFN_FILEMUSTEXIST
                | OFN_PATHMUSTEXIST
                | OFN_HIDEREADONLY
                | OFN_NOCHANGEDIR
                | OFN_DONTADDTORECENT,
            ..Default::default()
        };
        // SAFETY: every pointer is to a buffer of this function, which
        // outlives the call, and the size given is that of `path`.
        if unsafe { GetOpenFileNameW(&raw mut asked) } == 0 {
            return None;
        }
        let end = path.iter().position(|&c| c == 0)?;
        Some(PathBuf::from(std::ffi::OsString::from_wide(&path[..end])))
    }

    fn close(&self) {
        // SAFETY: our window; the message is handled after this call.
        unsafe { PostMessageW(self.0, WM_CLOSE, 0, 0) };
    }
}

impl State {
    /// Shows the page of the program, if it changed.
    fn refresh(&self, window: HWND, force: bool) {
        let Ok(app) = self.app.try_borrow() else {
            return;
        };
        let page = app.page();
        drop(app);
        if !force && self.page.borrow().as_ref() == Some(&page) {
            return;
        }
        // SAFETY: no memory is involved.
        let focus = unsafe { GetDlgCtrlID(GetFocus()) };
        // SAFETY: our window; its painting resumes below.
        unsafe { SendMessageW(window, WM_SETREDRAW, 0, 0) };
        let former = self.look.take();
        let same_title = self
            .page
            .borrow()
            .as_ref()
            .is_some_and(|p| p.title == page.title);
        let old_buttons = self.page.borrow().as_ref().map_or(0, |p| p.buttons.len());
        for c in &former.controls {
            // SAFETY: created by this window, destroyed once.
            unsafe { DestroyWindow(c.window) };
        }
        for _ in 0..old_buttons {
            // The buttons are the only controls left.
            // SAFETY: our window; a null result ends the loop.
            unsafe {
                let child = GetWindow(window, GW_CHILD);
                if child.is_null() {
                    break;
                }
                DestroyWindow(child);
            }
        }
        let height = {
            let dc = WindowDc::of(window);
            let fonts = self.fonts.borrow();
            let mut layout = Layout {
                window,
                dc: dc.1,
                fonts: &fonts,
                colors: self.colors.get(),
                dpi: self.dpi.get(),
                look: Look::default(),
                y: 0,
            };
            layout.header(&page);
            layout.items(&page.items);
            let height = layout.buttons(&page.buttons);
            self.look.replace(layout.look);
            height
        };
        let primary = page
            .buttons
            .iter()
            .find(|b| b.primary)
            .or(page.buttons.last());
        let wanted = if same_title
            && page
                .buttons
                .iter()
                .any(|b| i32::from(FIRST_BUTTON + b.id) == focus)
        {
            Some(focus)
        } else {
            primary.map(|b| i32::from(FIRST_BUTTON + b.id))
        };
        self.page.replace(Some(page));
        // SAFETY: our window; an unknown number gives a null control, which
        // takes the focus away and nothing else.
        unsafe {
            SendMessageW(window, WM_SETREDRAW, 1, 0);
            self.resize(window, height);
            RedrawWindow(
                window,
                null(),
                null_mut(),
                RDW_ERASE | RDW_FRAME | RDW_INVALIDATE | RDW_ALLCHILDREN,
            );
            if let Some(id) = wanted {
                SetFocus(GetDlgItem(window, id));
            }
        }
    }

    /// The window around a content of this height, kept on the screen.
    fn resize(&self, window: HWND, height: i32) {
        let mut rect = RECT {
            right: WIDTH * self.dpi.get() / 96,
            bottom: height,
            ..Default::default()
        };
        // SAFETY: our window; the structures outlive the calls.
        unsafe {
            let style = GetWindowLongPtrW(window, GWL_STYLE) as u32;
            let extended = GetWindowLongPtrW(window, GWL_EXSTYLE) as u32;
            AdjustWindowRectExForDpi(&raw mut rect, style, 0, extended, self.dpi.get() as u32);
            let (w, h) = (rect.right - rect.left, rect.bottom - rect.top);
            SetWindowPos(
                window,
                null_mut(),
                0,
                0,
                w,
                h,
                SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE,
            );
            let mut monitor = MONITORINFO {
                cbSize: size_of::<MONITORINFO>() as u32,
                ..Default::default()
            };
            let mut now = RECT::default();
            if GetMonitorInfoW(
                MonitorFromWindow(window, MONITOR_DEFAULTTONEAREST),
                &raw mut monitor,
            ) != 0
                && GetWindowRect(window, &raw mut now) != 0
                && now.bottom > monitor.rcWork.bottom
            {
                let top = (monitor.rcWork.bottom - h).max(monitor.rcWork.top);
                SetWindowPos(
                    window,
                    null_mut(),
                    now.left,
                    top,
                    0,
                    0,
                    SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE,
                );
            }
        }
    }

    fn press(&self, window: HWND, id: u16) {
        if let Ok(mut app) = self.app.try_borrow_mut() {
            app.press(id, &Shown(window));
        } else {
            return;
        }
        self.refresh(window, false);
    }

    /// `Enter`: the button that has the focus, or the primary one.
    fn enter(&self, window: HWND) {
        // SAFETY: no memory is involved.
        let focus = unsafe { GetDlgCtrlID(GetFocus()) };
        let id = self.page.borrow().as_ref().and_then(|p| {
            p.buttons
                .iter()
                .find(|b| i32::from(FIRST_BUTTON + b.id) == focus)
                .or_else(|| p.buttons.iter().find(|b| b.primary))
                .map(|b| b.id)
        });
        if let Some(id) = id {
            self.press(window, id);
        }
    }

    fn paint(&self, window: HWND) {
        let mut paint = PAINTSTRUCT::default();
        // SAFETY: called for WM_PAINT of our window; ended below.
        let dc = unsafe { BeginPaint(window, &raw mut paint) };
        let colors = self.colors.get();
        let back = brush(colors.background);
        // SAFETY: the context, the rectangle and the brush are valid.
        unsafe { FillRect(dc, &raw const paint.rcPaint, back.0) };
        if let Ok(look) = self.look.try_borrow() {
            let px = |v: i32| (v * self.dpi.get() / 96).max(1);
            for shape in &look.shapes {
                match shape {
                    Shape::Card { rect, fill, line } => {
                        rounded(dc, *rect, colors.background, *fill, (px(1), *line), px(8));
                    }
                    Shape::Mark(rect, mark) => {
                        draw_mark(dc, *rect, *mark, &colors, colors.tone(Tone::Plain).1);
                    }
                    Shape::Line(rect) => {
                        let line = brush(colors.line);
                        // SAFETY: as above.
                        unsafe { FillRect(dc, rect, line.0) };
                    }
                }
            }
            let i = look.icon;
            // SAFETY: a null icon draws nothing.
            unsafe {
                DrawIconEx(
                    dc,
                    i.left,
                    i.top,
                    self.icon.get(),
                    i.right - i.left,
                    i.bottom - i.top,
                    0,
                    null_mut(),
                    DI_NORMAL,
                );
            }
        }
        // SAFETY: begun above.
        unsafe { EndPaint(window, &raw const paint) };
    }

    fn draw_button(&self, item: &DRAWITEMSTRUCT) {
        let page = self.page.borrow();
        let Some(button) = page.as_ref().and_then(|p| {
            p.buttons
                .iter()
                .find(|b| u32::from(FIRST_BUTTON + b.id) == item.CtlID)
        }) else {
            return;
        };
        let colors = self.colors.get();
        let px = |v: i32| (v * self.dpi.get() / 96).max(1);
        let down = item.itemState & ODS_SELECTED != 0;
        let focus = item.itemState & ODS_FOCUS != 0 && item.itemState & ODS_NOFOCUSRECT == 0;
        let (fill, ink, edge) = match (button.primary, down) {
            (true, false) => (colors.accent, colors.on_accent, colors.accent),
            (true, true) => (colors.pressed, colors.on_accent, colors.pressed),
            (false, false) => (colors.button, colors.text, colors.border),
            (false, true) => (colors.line, colors.text, colors.border),
        };
        let all = item.rcItem;
        smooth(item.hDC, all, colors.background, |dc, w, h| {
            let draw = |inset: i32, width: i32, fill: COLORREF, edge: COLORREF, radius: i32| {
                let (inside, border) = (brush(fill), pen(width * SMOOTH, edge));
                let at = inset * SMOOTH + width * SMOOTH / 2;
                with(dc, &inside, || {
                    // SAFETY: a valid context, numbers only.
                    with(dc, &border, || unsafe {
                        let r = radius * 2 * SMOOTH;
                        RoundRect(dc, at, at, w - at, h - at, r, r);
                    });
                });
            };
            // The focus: a ring around the button, on the background.
            if focus {
                draw(0, px(2), colors.background, colors.text, px(8));
                draw(px(3), px(1), fill, edge, px(5));
            } else {
                draw(0, px(1), fill, edge, px(7));
            }
        });
        let text = wide(&button.text);
        let mut rect = all;
        with(item.hDC, &self.fonts.borrow().strong, || {
            // SAFETY: the context is valid during WM_DRAWITEM; the text is
            // NUL-terminated and the rectangle outlives the call.
            unsafe {
                SetBkMode(item.hDC, TRANSPARENT as i32);
                SetTextColor(item.hDC, ink);
                DrawTextW(
                    item.hDC,
                    text.as_ptr(),
                    -1,
                    &raw mut rect,
                    DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX,
                );
            }
        });
    }

    /// The colours of a text control.
    fn color(&self, dc: HDC, child: HWND) -> Option<HBRUSH> {
        let look = self.look.try_borrow().ok()?;
        let c = look.controls.iter().find(|c| c.window == child)?;
        // SAFETY: the context is valid during the message; the brush lives
        // as long as its control.
        unsafe {
            SetTextColor(dc, c.text);
            SetBkColor(dc, c.back);
        }
        Some(c.brush.0)
    }

    fn set_dpi(&self, window: HWND, dpi: i32) {
        self.dpi.set(dpi.max(96));
        self.fonts.replace(Fonts::new(self.dpi.get()));
        self.icon.set(load_icon(ICON * self.dpi.get() / 96));
        self.refresh(window, true);
    }

    /// A message of the window; `None` for the default handling.
    fn message(&self, window: HWND, message: u32, w: WPARAM, l: LPARAM) -> Option<LRESULT> {
        match message {
            WM_COMMAND => {
                let id = (w & 0xffff) as i32;
                if id == IDOK {
                    self.enter(window);
                } else if id != IDCANCEL && id >= i32::from(FIRST_BUTTON) && w >> 16 == 0 {
                    // 0: BN_CLICKED.
                    self.press(window, id as u16 - FIRST_BUTTON);
                }
                Some(0)
            }
            WM_TIMER => {
                if let Ok(mut app) = self.app.try_borrow_mut() {
                    app.tick();
                } else {
                    return Some(0);
                }
                self.refresh(window, false);
                Some(0)
            }
            WM_PAINT => {
                self.paint(window);
                Some(0)
            }
            // Painted whole by WM_PAINT.
            WM_ERASEBKGND => Some(1),
            WM_DRAWITEM => {
                // SAFETY: for this message, `l` is a pointer to this
                // structure, valid until the message returns.
                self.draw_button(unsafe { &*(l as *const DRAWITEMSTRUCT) });
                Some(1)
            }
            WM_CTLCOLORSTATIC | WM_CTLCOLOREDIT => {
                self.color(w as HDC, l as HWND).map(|b| b as LRESULT)
            }
            WM_DPICHANGED => {
                self.set_dpi(window, (w & 0xffff) as i32);
                Some(0)
            }
            WM_SYSCOLORCHANGE => {
                self.colors.set(Colors::now());
                self.refresh(window, true);
                Some(0)
            }
            _ => None,
        }
    }
}

/// The window procedure.
unsafe extern "system" fn procedure(window: HWND, message: u32, w: WPARAM, l: LPARAM) -> LRESULT {
    if message == WM_NCCREATE {
        // SAFETY: for this message, `l` is a pointer to the creation
        // parameters, whose first one is the state given by `run`.
        unsafe {
            let created = &*(l as *const CREATESTRUCTW);
            SetWindowLongPtrW(window, GWLP_USERDATA, created.lpCreateParams as isize);
        }
    }
    // SAFETY: null, or the state of `run`, which outlives the window and is
    // only shared (its cells give the mutability).
    let state = unsafe { (GetWindowLongPtrW(window, GWLP_USERDATA) as *const State).as_ref() };
    match message {
        WM_DESTROY => {
            // SAFETY: our window and its timer.
            unsafe {
                KillTimer(window, TIMER);
                PostQuitMessage(0);
            }
            return 0;
        }
        WM_NCDESTROY => {
            // SAFETY: our window; the state is no longer read.
            unsafe { SetWindowLongPtrW(window, GWLP_USERDATA, 0) };
        }
        _ => {
            if let Some(result) = state.and_then(|s| s.message(window, message, w, l)) {
                return result;
            }
        }
    }
    // SAFETY: the parameters are those received.
    unsafe { DefWindowProcW(window, message, w, l) }
}

/// The icon of the program, null if it has none.
fn load_icon(size: i32) -> HICON {
    // SAFETY: a number in place of the name (MAKEINTRESOURCE), a module that
    // is this program; the icon is freed at the end of the process.
    unsafe {
        LoadImageW(
            GetModuleHandleW(null()),
            ICON_ID as usize as *const u16,
            IMAGE_ICON,
            size,
            size,
            LR_DEFAULTCOLOR,
        )
    }
}

fn create(caption: &str, state: &State) -> io::Result<HWND> {
    let (class, caption) = (wide(CLASS), wide(caption));
    // SAFETY: the strings are NUL-terminated and outlive the calls; the
    // procedure has the expected signature; the state outlives the window
    // (see `run`).
    unsafe {
        let instance = GetModuleHandleW(null());
        let definition = WNDCLASSEXW {
            cbSize: size_of::<WNDCLASSEXW>() as u32,
            style: CS_HREDRAW | CS_VREDRAW,
            lpfnWndProc: Some(procedure),
            hInstance: instance,
            hIcon: load_icon(32),
            hCursor: LoadCursorW(null_mut(), IDC_ARROW),
            lpszClassName: class.as_ptr(),
            hIconSm: load_icon(16),
            ..Default::default()
        };
        if RegisterClassExW(&raw const definition) == 0 {
            return Err(io::Error::last_os_error());
        }
        let window = CreateWindowExW(
            WS_EX_CONTROLPARENT,
            class.as_ptr(),
            caption.as_ptr(),
            WS_OVERLAPPED | WS_CAPTION | WS_SYSMENU | WS_MINIMIZEBOX | WS_CLIPCHILDREN,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            WIDTH,
            MIN_HEIGHT,
            null_mut(),
            null_mut(),
            instance,
            std::ptr::from_ref(state).cast(),
        );
        if window.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(window)
    }
}

/// See [`super::run`].
pub(super) fn run(caption: &str, app: Box<dyn App>) -> io::Result<()> {
    let state = State {
        app: RefCell::new(app),
        page: RefCell::new(None),
        look: RefCell::default(),
        fonts: RefCell::new(Fonts::new(96)),
        colors: Cell::new(Colors::now()),
        dpi: Cell::new(96),
        icon: Cell::new(null_mut()),
    };
    let window = create(caption, &state)?;
    // SAFETY: our window, created above on this thread.
    let dpi = unsafe { GetDpiForWindow(window) };
    state.set_dpi(window, dpi as i32);
    // SAFETY: our window; the message structure outlives each call. The
    // loop ends once the window is destroyed: the state is dropped after.
    unsafe {
        ShowWindow(window, SW_SHOW);
        SetTimer(window, TIMER, TICK_MS, None);
        let mut message = MSG::default();
        while GetMessageW(&raw mut message, null_mut(), 0, 0) > 0 {
            if IsDialogMessageW(window, &raw const message) == 0 {
                TranslateMessage(&raw const message);
                DispatchMessageW(&raw const message);
            }
        }
    }
    Ok(())
}

/// See [`super::restart_as_administrator`].
pub(super) fn restart_as_administrator(arguments: &str) -> io::Result<()> {
    let program = std::env::current_exe()?;
    let program: Vec<u16> = std::os::windows::ffi::OsStrExt::encode_wide(program.as_os_str())
        .chain([0])
        .collect();
    let (verb, arguments) = (wide("runas"), wide(arguments));
    // SAFETY: the strings are NUL-terminated and outlive the call.
    let result = unsafe {
        ShellExecuteW(
            null_mut(),
            verb.as_ptr(),
            program.as_ptr(),
            arguments.as_ptr(),
            null(),
            SW_SHOWNORMAL,
        )
    };
    // Above 32: done. The handle is a number, for compatibility.
    if result as usize > 32 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// The moment in the time zone of this machine.
pub(super) fn local_time(unix: u64) -> Option<Moment> {
    // From 1601, in tenths of microseconds.
    let ticks = unix.checked_add(11_644_473_600)?.checked_mul(10_000_000)?;
    let file = FILETIME {
        dwLowDateTime: ticks as u32,
        dwHighDateTime: (ticks >> 32) as u32,
    };
    let (mut utc, mut local) = (SYSTEMTIME::default(), SYSTEMTIME::default());
    // SAFETY: the structures outlive the calls; a null time zone is the
    // current one.
    let done = unsafe {
        FileTimeToSystemTime(&raw const file, &raw mut utc) != 0
            && SystemTimeToTzSpecificLocalTime(null(), &raw const utc, &raw mut local) != 0
    };
    done.then(|| {
        let n = u64::from;
        (
            n(local.wYear),
            n(local.wMonth),
            n(local.wDay),
            n(local.wHour),
            n(local.wMinute),
        )
    })
}
