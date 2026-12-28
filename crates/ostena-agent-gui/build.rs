//! The resources of the window (MSVC): icon, manifest, version. The `.res`
//! file is written here, byte by byte: its format is a list of headers and
//! blobs, not worth a build dependency nor a resource compiler (ADR-0061).

use std::path::Path;
use std::{env, fs, io};

const RT_ICON: u16 = 3;
const RT_GROUP_ICON: u16 = 14;
const RT_VERSION: u16 = 16;
const RT_MANIFEST: u16 = 24;
/// English (United States), as the package.
const LANGUAGE: u16 = 0x409;

/// One resource, numbered, aligned on 4 bytes.
fn resource(out: &mut Vec<u8>, kind: u16, name: u16, data: &[u8]) {
    let size = u32::try_from(data.len()).unwrap_or(0);
    out.extend(size.to_le_bytes());
    out.extend(32_u32.to_le_bytes()); // size of this header
    for id in [kind, name] {
        out.extend([0xff, 0xff]);
        out.extend(id.to_le_bytes());
    }
    out.extend([0; 4]); // data version
    out.extend(0x1030_u16.to_le_bytes()); // moveable, pure, discardable
    out.extend(LANGUAGE.to_le_bytes());
    out.extend([0; 8]); // version, characteristics
    out.extend(data);
    out.resize(out.len().next_multiple_of(4), 0);
}

/// The images of an `.ico` file, then the directory that groups them.
fn icon(out: &mut Vec<u8>, ico: &[u8]) -> Option<()> {
    let count = u16::from_le_bytes(ico.get(4..6)?.try_into().ok()?);
    let mut group = ico.get(..6)?.to_vec();
    for i in 0..count {
        let entry = ico.get(6 + usize::from(i) * 16..)?.get(..16)?;
        let word = |at: usize| Some(u32::from_le_bytes(entry.get(at..at + 4)?.try_into().ok()?));
        let (size, at) = (word(8)? as usize, word(12)? as usize);
        resource(out, RT_ICON, i + 1, ico.get(at..at.checked_add(size)?)?);
        // The same entry, its position replaced by the number of the image.
        group.extend(&entry[..12]);
        group.extend((i + 1).to_le_bytes());
    }
    resource(out, RT_GROUP_ICON, 1, &group);
    Some(())
}

/// A node of the version tree: header, name, value, children.
fn node(name: &str, value: &[u8], text: bool, children: &[Vec<u8>]) -> Vec<u8> {
    let length = if text { value.len() / 2 } else { value.len() };
    let mut out = vec![0, 0];
    out.extend(u16::try_from(length).unwrap_or(0).to_le_bytes());
    out.extend(u16::from(text).to_le_bytes());
    out.extend(utf16(name));
    for part in std::iter::once(value).chain(children.iter().map(Vec::as_slice)) {
        if !part.is_empty() {
            out.resize(out.len().next_multiple_of(4), 0);
            out.extend(part);
        }
    }
    let size = u16::try_from(out.len()).unwrap_or(0).to_le_bytes();
    out[..2].copy_from_slice(&size);
    out
}

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16()
        .chain([0])
        .flat_map(u16::to_le_bytes)
        .collect()
}

/// What the properties of the file, and the question of Windows before it
/// runs as an administrator, show.
fn version(number: &str) -> Vec<u8> {
    let part = |i: usize| -> u32 {
        number
            .split(['.', '-'])
            .nth(i)
            .and_then(|p| p.parse().ok())
            .unwrap_or(0)
    };
    let (high, low) = (part(0) << 16 | part(1), part(2) << 16);
    let fixed: Vec<u8> = [
        0xfeef_04bd,
        0x1_0000,
        high,
        low,
        high,
        low,
        0x3f,
        0,
        0x4_0004,
        1,
        0,
        0,
        0,
    ]
    .iter()
    .flat_map(|v: &u32| v.to_le_bytes())
    .collect();
    let strings: Vec<Vec<u8>> = [
        ("CompanyName", "Ostena project"),
        ("FileDescription", "Ostena - Passerelle"),
        ("FileVersion", number),
        ("LegalCopyright", "AGPL-3.0-or-later"),
        ("ProductName", "Ostena"),
        ("ProductVersion", number),
    ]
    .iter()
    .map(|(name, value)| node(name, &utf16(value), true, &[]))
    .collect();
    let table = node("040904b0", &[], true, &strings);
    let translation: Vec<u8> = [LANGUAGE, 1200]
        .iter()
        .flat_map(|v| v.to_le_bytes())
        .collect();
    node(
        "VS_VERSION_INFO",
        &fixed,
        false,
        &[
            node("StringFileInfo", &[], true, &[table]),
            node(
                "VarFileInfo",
                &[],
                true,
                &[node("Translation", &translation, false, &[])],
            ),
        ],
    )
}

fn main() -> io::Result<()> {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=resources");
    if env::var("CARGO_CFG_TARGET_OS").as_deref() != Ok("windows") {
        return Ok(());
    }
    let mut out = Vec::new();
    resource(&mut out, 0, 0, &[]); // the mark of a 32-bit file
    icon(&mut out, &fs::read("resources/ostena.ico")?)
        .ok_or_else(|| io::Error::other("resources/ostena.ico"))?;
    resource(
        &mut out,
        RT_MANIFEST,
        1,
        &fs::read("resources/app.manifest")?,
    );
    resource(&mut out, RT_VERSION, 1, &version(env!("CARGO_PKG_VERSION")));
    let file = Path::new(&env::var_os("OUT_DIR").unwrap_or_default()).join("app.res");
    fs::write(&file, out)?;
    if env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc") {
        println!("cargo:rustc-link-arg-bins={}", file.display());
        // Ours, above, and no other.
        println!("cargo:rustc-link-arg-bins=/MANIFEST:NO");
    }
    Ok(())
}
