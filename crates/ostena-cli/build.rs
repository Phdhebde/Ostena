//! Link options of the `ostena` binary.
//!
//! Windows (MSVC): DLLs the agent does not need at rest are loaded on first
//! use only (`/DELAYLOAD`), as memory and as attack surface. `cargo xtask
//! check-release` checks that no GUI or COM DLL is imported statically, and
//! `cargo xtask footprint` that neither the SSH server nor the RDP driver
//! loads a DLL at rest.
//!
//! - SSH (ADR-0009): the SSH library imports two functions of
//!   `oleaut32.dll` (BSTR strings, through the client of the SSH agent of
//!   the user), which the agent never calls: imported statically, the DLL
//!   and the COM runtime it pulls in (`combase.dll`, `msvcp_win.dll`) would
//!   be loaded into the service at startup.
//! - RDP (ADR-0019, section 12): SSPI (`secur32.dll`), the certificate and
//!   key stores and DPAPI (`crypt32.dll`, `ncrypt.dll`) and the management
//!   of the Windows sessions (`wtsapi32.dll`) serve only while a session
//!   opens or closes.
//!
//! Set here rather than in `.cargo/config.toml`: it applies to this binary
//! only, not to the test binaries nor to the other crates, and to any
//! `cargo build` of it.

/// The DLLs loaded on first use with the SSH server.
const SSH_DELAYED: [&str; 1] = ["oleaut32.dll"];

/// The DLLs loaded on first use with the RDP driver.
const RDP_DELAYED: [&str; 4] = ["secur32.dll", "crypt32.dll", "ncrypt.dll", "wtsapi32.dll"];

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    let windows = std::env::var("CARGO_CFG_TARGET_OS").as_deref() == Ok("windows");
    let msvc = std::env::var("CARGO_CFG_TARGET_ENV").as_deref() == Ok("msvc");
    if !(windows && msvc) {
        return;
    }
    let mut delayed: Vec<&str> = Vec::new();
    if std::env::var_os("CARGO_FEATURE_SSH").is_some() {
        delayed.extend(SSH_DELAYED);
    }
    if std::env::var_os("CARGO_FEATURE_RDP").is_some() {
        delayed.extend(RDP_DELAYED);
    }
    if delayed.is_empty() {
        return;
    }
    for dll in delayed {
        println!("cargo:rustc-link-arg-bin=ostena=/DELAYLOAD:{dll}");
    }
    println!("cargo:rustc-link-arg-bin=ostena=delayimp.lib");
}
