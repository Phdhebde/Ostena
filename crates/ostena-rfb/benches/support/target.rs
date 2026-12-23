//! The scripted VNC target of the benches: RFB 3.8, security type None, a
//! screen of 1280 × 720. In the process of `benches/relay.rs`, or on its
//! own (`examples/bench_target.rs`) for the bench of the portal
//! (docs/bancs.md).

#![allow(
    dead_code,
    unreachable_pub,
    clippy::unwrap_used,
    reason = "bench support: each user takes a part of it, fixed inputs"
)]

use ostena_rfb::Rect;
use ostena_rfb::server::{ClientMessage, ClientProgress, parse_client_message};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

pub const WIDTH: u16 = 1280;
pub const HEIGHT: u16 = 720;
/// What a key paints: a character cell.
const CELL: (u16, u16) = (8, 16);
/// The key of [`Paint::Counter`] that repaints a large zone: keysym of `b`.
pub const PAGE: u32 = 0x62;
/// Its size: a quarter of the screen, 900 KiB raw.
pub const PAGE_SIZE: (u16, u16) = (640, 360);

pub const BACKGROUND: u32 = 0x0012_3456;

/// The screen of the target.
struct Screen(Vec<u32>);

impl Screen {
    fn new() -> Self {
        Self(vec![BACKGROUND; usize::from(WIDTH) * usize::from(HEIGHT)])
    }

    fn row(&mut self, rect: Rect, y: u16) -> &mut [u32] {
        let start = usize::from(y) * usize::from(WIDTH) + usize::from(rect.x);
        &mut self.0[start..start + usize::from(rect.width)]
    }

    fn fill(&mut self, rect: Rect, colour: u32) {
        for y in rect.y..rect.y + rect.height {
            self.row(rect, y).fill(colour);
        }
    }

    /// Lines of text-like marks in `rect`, others for each `count`.
    fn text(&mut self, rect: Rect, count: u32) {
        for y in rect.y..rect.y + rect.height {
            let line = u32::from(y / CELL.1).wrapping_add(count);
            for (x, pixel) in (0u32..).zip(self.row(rect, y)) {
                let mark = (x / 2).wrapping_mul(line | 1).wrapping_mul(0x9e37_79b1) >> 30;
                *pixel = if mark == 0 && y % CELL.1 > 3 {
                    0x00e0_e0e0
                } else {
                    0x0010_1820
                };
            }
        }
    }

    /// The raw update of one rectangle.
    fn update(&mut self, rect: Rect) -> Vec<u8> {
        let pixels = usize::from(rect.width) * usize::from(rect.height);
        let mut update = Vec::with_capacity(16 + pixels * 4);
        update.extend_from_slice(&[0, 0, 0, 1]);
        for v in [rect.x, rect.y, rect.width, rect.height] {
            update.extend_from_slice(&v.to_be_bytes());
        }
        update.extend_from_slice(&0i32.to_be_bytes());
        for y in rect.y..rect.y + rect.height {
            for pixel in self.row(rect, y) {
                update.extend_from_slice(&pixel.to_le_bytes());
            }
        }
        update
    }
}

const fn at(x: u16, y: u16, (width, height): (u16, u16)) -> Rect {
    Rect {
        x,
        y,
        width,
        height,
    }
}

/// The cell a key paints.
pub fn cell(keysym: u32) -> (u16, u16) {
    let columns = u32::from(WIDTH / CELL.0);
    let rows = u32::from(HEIGHT / CELL.1);
    let n = keysym % (columns * rows);
    (
        u16::try_from(n % columns).unwrap() * CELL.0,
        u16::try_from(n / columns).unwrap() * CELL.1,
    )
}

/// The target of the benches in the process, on 127.0.0.1: a key pressed
/// paints its cell in the colour of its keysym, at once.
pub async fn start() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(serve(listener, Paint::Keysym));
    port
}

/// Serves RFB 3.8 with None to every connection: a full request of the
/// screen gets it whole, a key pressed what `paint` says.
pub async fn serve(listener: TcpListener, paint: Paint) {
    while let Ok((tcp, _)) = listener.accept().await {
        tcp.set_nodelay(true).unwrap();
        // An error is the client that left: the end of this one.
        tokio::spawn(screen(tcp, paint));
    }
}

/// What a key pressed paints.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Paint {
    /// Its cell, in the colour of its keysym.
    Keysym,
    /// The first cell of the screen, in a colour that changes each time:
    /// what a page can check in its canvas whatever the key. The key
    /// [`PAGE`] paints [`PAGE_SIZE`] pixels of the lower right corner
    /// instead, as a window that scrolls.
    Counter,
}

async fn screen(mut s: TcpStream, paint: Paint) -> std::io::Result<()> {
    s.write_all(b"RFB 003.008\n").await?;
    let mut version = [0u8; 12];
    s.read_exact(&mut version).await?;
    s.write_all(&[1, 1]).await?;
    let mut one = [0u8; 1];
    s.read_exact(&mut one).await?;
    s.write_all(&[0, 0, 0, 0]).await?;
    s.read_exact(&mut one).await?;
    let mut init = Vec::new();
    init.extend_from_slice(&WIDTH.to_be_bytes());
    init.extend_from_slice(&HEIGHT.to_be_bytes());
    init.extend_from_slice(&[32, 24, 0, 1, 0, 255, 0, 255, 0, 255, 16, 8, 0, 0, 0, 0]);
    init.extend_from_slice(&[0, 0, 0, 3]);
    init.extend_from_slice(b"tgt");
    s.write_all(&init).await?;
    let mut painted = Screen::new();
    let mut count = 0u32;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let message = match parse_client_message(&buf).unwrap() {
            ClientProgress::Message(n, m) => {
                buf.drain(..n);
                m
            }
            ClientProgress::More(_) => {
                let n = s.read(&mut chunk).await?;
                if n == 0 {
                    return Ok(());
                }
                buf.extend_from_slice(&chunk[..n]);
                continue;
            }
        };
        match message {
            // The whole screen first, then what the agent asks again.
            ClientMessage::UpdateRequest {
                incremental: false,
                rect,
            } => s.write_all(&painted.update(rect)).await?,
            ClientMessage::Key { down: true, keysym } => {
                count = count.wrapping_add(1);
                let rect = if paint == Paint::Keysym {
                    let (x, y) = cell(keysym);
                    let rect = at(x, y, CELL);
                    painted.fill(rect, keysym);
                    rect
                } else if keysym == PAGE {
                    let rect = at(WIDTH - PAGE_SIZE.0, HEIGHT - PAGE_SIZE.1, PAGE_SIZE);
                    painted.text(rect, count);
                    rect
                } else {
                    let rect = at(0, 0, CELL);
                    // Never twice the same colour in a row, never black.
                    painted.fill(rect, (count.wrapping_mul(0x0001_0307) & 0x00ff_ffff) | 1);
                    rect
                };
                s.write_all(&painted.update(rect)).await?;
            }
            _ => {}
        }
    }
}
