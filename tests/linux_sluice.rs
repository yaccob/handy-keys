//! The sluice on Linux against the real kernel: a uinput keyboard typed
//! on, a blocking manager that holds its keys, and a second, read-only
//! listener that sees only what the manager's clone sends on, as the
//! desktop would.
//!
//! `#[ignore]`d: they need read access to /dev/input and write access to
//! /dev/uinput, as the synthetic-input tests do. Run:
//!
//! ```sh
//! cargo test --test linux_sluice -- --ignored --test-threads=1
//! ```
//!
//! They type F13 to F15 only, keys no desktop or terminal acts on.

#![cfg(target_os = "linux")]

use std::process::{Command, Stdio};
use std::sync::Mutex;
use std::thread::sleep;
use std::time::{Duration, Instant};

use evdev::raw_stream::RawDevice;
use evdev::uinput::VirtualDevice;
use evdev::{AttributeSet, EventType, InputEvent, KeyCode};
use handy_keys::{HotkeyManager, Key, KeyboardListener, Release, SluiceState};

static SERIAL: Mutex<()> = Mutex::new(());

/// udev grants the input group the new node, and a listener picks it up.
const DEVICE_SETTLE: Duration = Duration::from_millis(600);

const NAME: &str = "handy-keys sluice test keyboard";

fn virtual_keyboard() -> VirtualDevice {
    let mut keys = AttributeSet::<KeyCode>::new();
    for key in [KeyCode::KEY_F13, KeyCode::KEY_F14, KeyCode::KEY_F15] {
        keys.insert(key);
    }
    VirtualDevice::builder()
        .expect("needs write access to /dev/uinput")
        .name(NAME)
        .with_keys(&keys)
        .expect("keys")
        .build()
        .expect("uinput keyboard")
}

fn node_of(keyboard: &mut VirtualDevice) -> std::path::PathBuf {
    keyboard
        .enumerate_dev_nodes_blocking()
        .expect("nodes")
        .find_map(|n| n.ok())
        .expect("a node")
}

fn tap(keyboard: &mut VirtualDevice, code: KeyCode) {
    for value in [1, 0] {
        keyboard
            .emit(&[InputEvent::new(EventType::KEY.0, code.0, value)])
            .expect("emit");
    }
}

/// The keys `observer` sees within `window`, as (key, down).
fn seen(observer: &KeyboardListener, window: Duration) -> Vec<(Key, bool)> {
    let until = Instant::now() + window;
    let mut keys = Vec::new();
    while let Some(left) = until.checked_duration_since(Instant::now()) {
        match observer.recv_timeout(left) {
            Ok(e) => {
                if let Some(key) = e.key {
                    keys.push((key, e.is_key_down));
                }
            }
            Err(_) => break,
        }
    }
    keys
}

/// Whether somebody holds an exclusive grab on `node` (EVIOCGRAB answers
/// EBUSY); takes and lets go of the grab where nobody does.
fn grabbed_by_somebody(node: &std::path::Path) -> bool {
    let mut dev = RawDevice::open(node).expect("open the test keyboard");
    match dev.grab() {
        Ok(()) => {
            let _ = dev.ungrab();
            false
        }
        Err(_) => true,
    }
}

#[test]
#[ignore = "needs /dev/input + /dev/uinput access"]
fn held_keys_reach_the_desktop_only_once_the_sluice_opens_in_order() {
    let _serial = SERIAL.lock().unwrap();
    let mut keyboard = virtual_keyboard();
    sleep(DEVICE_SETTLE);
    let manager = HotkeyManager::new_with_blocking().expect("blocking manager");
    sleep(DEVICE_SETTLE);
    let observer = KeyboardListener::new().expect("observer");

    manager.close_sluice().unwrap();
    tap(&mut keyboard, KeyCode::KEY_F13);
    tap(&mut keyboard, KeyCode::KEY_F14);
    assert_eq!(seen(&observer, Duration::from_millis(500)), vec![]);
    assert_eq!(
        manager.sluice_state().unwrap(),
        SluiceState::Closed { held: 4 }
    );

    manager.open_sluice(Release::Replay).unwrap();
    tap(&mut keyboard, KeyCode::KEY_F15);
    assert_eq!(
        seen(&observer, Duration::from_millis(800)),
        vec![
            (Key::F13, true),
            (Key::F13, false),
            (Key::F14, true),
            (Key::F14, false),
            (Key::F15, true),
            (Key::F15, false),
        ]
    );
    assert_eq!(manager.sluice_state().unwrap(), SluiceState::Open);
}

#[test]
#[ignore = "needs /dev/input + /dev/uinput access"]
fn a_manager_that_ends_lets_out_what_it_held_and_frees_the_keyboard() {
    let _serial = SERIAL.lock().unwrap();
    let mut keyboard = virtual_keyboard();
    let node = node_of(&mut keyboard);
    sleep(DEVICE_SETTLE);
    let manager = HotkeyManager::new_with_blocking().expect("blocking manager");
    sleep(DEVICE_SETTLE);
    let observer = KeyboardListener::new().expect("observer");
    manager.close_sluice().unwrap();
    tap(&mut keyboard, KeyCode::KEY_F13);
    sleep(Duration::from_millis(200));
    assert!(grabbed_by_somebody(&node));

    drop(manager);
    assert_eq!(
        seen(&observer, Duration::from_millis(800)),
        vec![(Key::F13, true), (Key::F13, false)]
    );
    assert!(!grabbed_by_somebody(&node), "the keyboard is still grabbed");
}

/// The child's part of the next test: a blocking manager whose sluice is
/// closed, until it is killed.
#[test]
#[ignore = "run by a_killed_process_frees_the_keyboard_at_once"]
fn child_holding_the_keyboard() {
    if std::env::var_os("HANDY_KEYS_SLUICE_CHILD").is_none() {
        return;
    }
    let manager = HotkeyManager::new_with_blocking().expect("blocking manager");
    manager.close_sluice().unwrap();
    println!("closed");
    loop {
        sleep(Duration::from_secs(1));
    }
}

#[test]
#[ignore = "needs /dev/input + /dev/uinput access"]
fn a_killed_process_frees_the_keyboard_at_once() {
    let _serial = SERIAL.lock().unwrap();
    let mut keyboard = virtual_keyboard();
    let node = node_of(&mut keyboard);
    sleep(DEVICE_SETTLE);

    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "child_holding_the_keyboard",
            "--ignored",
            "--nocapture",
        ])
        .env("HANDY_KEYS_SLUICE_CHILD", "1")
        .stdout(Stdio::null())
        .spawn()
        .expect("child");
    let until = Instant::now() + Duration::from_secs(5);
    while !grabbed_by_somebody(&node) {
        assert!(
            Instant::now() < until,
            "the child never grabbed the keyboard"
        );
        sleep(Duration::from_millis(50));
    }
    // A key held by the child's sluice, and one still down when it dies.
    tap(&mut keyboard, KeyCode::KEY_F13);
    keyboard
        .emit(&[InputEvent::new(EventType::KEY.0, KeyCode::KEY_F14.0, 1)])
        .unwrap();
    sleep(Duration::from_millis(200));

    child.kill().expect("kill");
    let killed = Instant::now();
    child.wait().unwrap();
    while grabbed_by_somebody(&node) {
        assert!(
            killed.elapsed() < Duration::from_millis(500),
            "the keyboard stayed grabbed after its holder died"
        );
        sleep(Duration::from_millis(10));
    }
    // Free: what is typed now reaches a reader of the keyboard itself.
    let observer = KeyboardListener::new().expect("observer");
    keyboard
        .emit(&[InputEvent::new(EventType::KEY.0, KeyCode::KEY_F14.0, 0)])
        .unwrap();
    tap(&mut keyboard, KeyCode::KEY_F15);
    let keys = seen(&observer, Duration::from_millis(800));
    assert!(keys.contains(&(Key::F15, true)), "{keys:?}");
    assert!(keys.contains(&(Key::F15, false)), "{keys:?}");
}
