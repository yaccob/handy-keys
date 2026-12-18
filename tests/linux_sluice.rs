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

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::sync::Mutex;
use std::thread::sleep;
use std::time::{Duration, Instant};

use evdev::raw_stream::RawDevice;
use evdev::uinput::VirtualDevice;
use evdev::{AttributeSet, EventType, InputEvent, KeyCode};
use handy_keys::{HotkeyManager, Key, KeyboardListener, Release, SluiceState, LINUX_WINDOW};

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

/// The caller's look found no password field: the manager may hold.
fn open_gate(manager: &HotkeyManager) {
    manager
        .sluice_gate()
        .unwrap()
        .allow_until(LINUX_WINDOW, Instant::now() + Duration::from_secs(600));
}

/// The node of the clone a blocking manager made of the test keyboard.
fn clone_node() -> Option<std::path::PathBuf> {
    let wanted = format!("handy-keys passthrough: {NAME}");
    std::fs::read_dir("/dev/input").ok()?.find_map(|entry| {
        let path = entry.ok()?.path();
        let is_event = path
            .file_name()
            .and_then(|n| n.to_str())
            .is_some_and(|n| n.starts_with("event"));
        if !is_event {
            return None;
        }
        let dev = RawDevice::open(&path).ok()?;
        (dev.name() == Some(wanted.as_str())).then_some(path)
    })
}

/// Whether `key` is down on the device at `node`, as the kernel keeps it.
fn down_on(node: &std::path::Path, key: KeyCode) -> bool {
    RawDevice::open(node)
        .ok()
        .and_then(|dev| dev.get_key_state().ok())
        .is_some_and(|keys| keys.contains(key))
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

    open_gate(&manager);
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
    open_gate(&manager);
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

/// The child's part of the tests below: a blocking manager with its gate
/// open. `kill`: it says "ready", closes its sluice at the parent's line,
/// says "closed" and waits to be killed. `exit`: it closes its sluice, says
/// "closed", and at the parent's line ends as DanyWhere ends: it opens the
/// sluice, waits until the sluice is open, and exits without dropping
/// anything.
#[test]
#[ignore = "run by the tests below"]
fn child_holding_the_keyboard() {
    let Some(mode) = std::env::var_os("HANDY_KEYS_SLUICE_CHILD") else {
        return;
    };
    let manager = HotkeyManager::new_with_blocking().expect("blocking manager");
    open_gate(&manager);
    let mut line = String::new();
    if mode == "kill" {
        println!("ready");
        std::io::stdin().read_line(&mut line).unwrap();
    }
    manager.close_sluice().unwrap();
    println!("closed");
    if mode == "exit" {
        std::io::stdin().read_line(&mut line).unwrap();
        manager.open_sluice(Release::Replay).unwrap();
        let until = Instant::now() + Duration::from_millis(500);
        while manager.sluice_state().unwrap() != SluiceState::Open && Instant::now() < until {
            sleep(Duration::from_millis(5));
        }
        std::process::exit(0);
    }
    loop {
        sleep(Duration::from_secs(1));
    }
}

/// The child in `mode`, and its lines.
fn child(mode: &str) -> (Child, impl Iterator<Item = String>) {
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "child_holding_the_keyboard",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("HANDY_KEYS_SLUICE_CHILD", mode)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("child");
    let lines = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .map_while(Result::ok);
    (child, lines)
}

/// Reads on until the child said `word`. With one test thread the harness
/// writes "test … ... " before the child's first word, on the same line.
fn wait_for(lines: &mut impl Iterator<Item = String>, word: &str) {
    assert!(
        lines.any(|l| l.trim_end().ends_with(word)),
        "the child never said {word}"
    );
}

#[test]
#[ignore = "needs /dev/input + /dev/uinput access"]
fn a_killed_process_frees_the_keyboard_and_takes_its_clone_with_the_keys_down_on_it() {
    let _serial = SERIAL.lock().unwrap();
    let mut keyboard = virtual_keyboard();
    let node = node_of(&mut keyboard);
    sleep(DEVICE_SETTLE);

    let (mut child, mut lines) = child("kill");
    wait_for(&mut lines, "ready");
    let until = Instant::now() + Duration::from_secs(5);
    while !grabbed_by_somebody(&node) {
        assert!(
            Instant::now() < until,
            "the child never grabbed the keyboard"
        );
        sleep(Duration::from_millis(50));
    }
    // Down before the sluice closes: it went on, and is down on the clone.
    keyboard
        .emit(&[InputEvent::new(EventType::KEY.0, KeyCode::KEY_F14.0, 1)])
        .unwrap();
    sleep(Duration::from_millis(200));
    let clone = clone_node().expect("the child's clone of the keyboard");
    assert!(
        down_on(&clone, KeyCode::KEY_F14),
        "F14 isn't down on the clone"
    );
    writeln!(child.stdin.as_mut().unwrap()).unwrap();
    wait_for(&mut lines, "closed");
    // Held by the child's sluice when it dies.
    tap(&mut keyboard, KeyCode::KEY_F13);
    sleep(Duration::from_millis(200));
    assert!(!down_on(&clone, KeyCode::KEY_F13));

    child.kill().expect("kill");
    let killed = Instant::now();
    child.wait().unwrap();
    // The grab goes, and so does the clone, with every key down on it: the
    // kernel releases them to its readers as it unregisters the device
    // (input_dev_release_keys), and a desktop that loses a device lets go
    // of what it held down.
    while grabbed_by_somebody(&node) || clone_node().is_some() {
        assert!(
            killed.elapsed() < Duration::from_millis(500),
            "the keyboard stayed grabbed or its clone stayed after its holder died"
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

#[test]
#[ignore = "needs /dev/input + /dev/uinput access"]
fn a_process_that_exits_as_danywhere_does_lets_out_what_it_held_first() {
    let _serial = SERIAL.lock().unwrap();
    let mut keyboard = virtual_keyboard();
    let node = node_of(&mut keyboard);
    sleep(DEVICE_SETTLE);

    let (mut child, mut lines) = child("exit");
    wait_for(&mut lines, "closed");
    sleep(DEVICE_SETTLE);
    let observer = KeyboardListener::new().expect("observer");
    tap(&mut keyboard, KeyCode::KEY_F13);
    assert_eq!(seen(&observer, Duration::from_millis(300)), vec![]);

    writeln!(child.stdin.as_mut().unwrap()).unwrap();
    assert!(child.wait().unwrap().success());
    assert_eq!(
        seen(&observer, Duration::from_millis(800)),
        vec![(Key::F13, true), (Key::F13, false)]
    );
    assert!(!grabbed_by_somebody(&node), "the keyboard is still grabbed");
}
