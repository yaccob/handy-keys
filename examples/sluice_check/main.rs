//! The sluice measured on a real Mac (see `check.rs`); elsewhere it only
//! says so, so that every system can compile and lint all the examples.

#[cfg(target_os = "macos")]
mod check;

#[cfg(target_os = "macos")]
fn main() {
    check::main();
}

#[cfg(not(target_os = "macos"))]
fn main() {
    eprintln!("sluice_check runs on macOS only");
}
