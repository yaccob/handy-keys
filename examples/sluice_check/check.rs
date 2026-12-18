//! Measures the sluice on a real Mac (macOS only, needs Accessibility).
//!
//! Synthetic keys go in at the HID level; a sink tap behind every session
//! tap records what would reach the application in front and swallows every
//! key event while the check runs, so nothing is typed anywhere. Do not type
//! while it runs: your keys are swallowed too, and would count as noise.
//!
//! - `order`: close the sluice, type a known sequence (letters, Shift, an
//!   Option dead key, autorepeats, Backspace), open it, type two more keys
//!   at once; compare what the sink got with what was typed.
//! - `trigger`, `channel`, `register`: F19 is a blocking start key; a letter
//!   follows it after a gap. `trigger` closes the sluice in the tap
//!   (set_sluice_trigger), `channel` closes it when the hotkey event arrives
//!   through the manager's channel, `register` registers the letter as a
//!   hotkey then (as DanyWhere registers its keys after a state change).
//!   Counts how often the letter slipped through to the sink.
//!
//! Usage: sluice_check <results.jsonl> [reps]
//!        sluice_check --ax   (only whether Accessibility is granted)

use std::ffi::c_void;
use std::io::Write;
use std::ptr::NonNull;
use std::sync::atomic::{AtomicPtr, Ordering};
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use handy_keys::{HotkeyManager, HotkeyState, Release, SluiceConfig, SluiceState};
use objc2_core_foundation::{CFMachPort, CFRetained, CFRunLoop};
use objc2_core_graphics::{
    CGEvent, CGEventField, CGEventFlags, CGEventTapCallBack, CGEventTapLocation, CGEventTapOptions,
    CGEventTapPlacement, CGEventTapProxy, CGEventType,
};

const VK_A: u16 = 0x00;
const VK_B: u16 = 0x0B;
const VK_D: u16 = 0x02;
const VK_E: u16 = 0x0E;
const VK_U: u16 = 0x20;
const VK_X: u16 = 0x07;
const VK_Y: u16 = 0x10;
const VK_DELETE: u16 = 0x33;
const VK_F19: u16 = 0x50;
const TEST_KEYS: [u16; 8] = [VK_A, VK_B, VK_D, VK_E, VK_U, VK_X, VK_Y, VK_DELETE];

/// What the sink saw: when, keycode, key-down, flags (Shift, Option only).
#[derive(Clone, Copy, Debug, PartialEq)]
struct Seen {
    at: Instant,
    key: u16,
    down: bool,
    flags: u64,
}

static SEEN: Mutex<Vec<Seen>> = Mutex::new(Vec::new());
static SINK_TAP: AtomicPtr<CFMachPort> = AtomicPtr::new(std::ptr::null_mut());

fn typing_flags(flags: CGEventFlags) -> u64 {
    (flags & (CGEventFlags::MaskShift | CGEventFlags::MaskAlternate)).0
}

unsafe extern "C-unwind" fn sink(
    _proxy: CGEventTapProxy,
    event_type: CGEventType,
    event: NonNull<CGEvent>,
    _info: *mut c_void,
) -> *mut CGEvent {
    if matches!(
        event_type,
        CGEventType::TapDisabledByTimeout | CGEventType::TapDisabledByUserInput
    ) {
        if let Some(tap) = NonNull::new(SINK_TAP.load(Ordering::SeqCst)) {
            CGEvent::tap_enable(tap.as_ref(), true);
        }
        return event.as_ptr();
    }
    let e = event.as_ref();
    let key = CGEvent::integer_value_field(Some(e), CGEventField::KeyboardEventKeycode) as u16;
    if let Ok(mut seen) = SEEN.lock() {
        seen.push(Seen {
            at: Instant::now(),
            key,
            down: event_type == CGEventType::KeyDown,
            flags: typing_flags(CGEvent::flags(Some(e))),
        });
    }
    std::ptr::null_mut()
}

/// Start the sink: a tap behind every session tap that records and swallows
/// every key event.
fn start_sink() {
    let (tx, rx) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let mask = (1u64 << CGEventType::KeyDown.0) | (1u64 << CGEventType::KeyUp.0);
        let callback: CGEventTapCallBack = Some(sink);
        let tap: Option<CFRetained<CFMachPort>> = unsafe {
            CGEvent::tap_create(
                CGEventTapLocation::AnnotatedSessionEventTap,
                CGEventTapPlacement::TailAppendEventTap,
                CGEventTapOptions::Default,
                mask,
                callback,
                std::ptr::null_mut(),
            )
        };
        let Some(tap) = tap else {
            let _ = tx.send(false);
            return;
        };
        SINK_TAP.store(
            &*tap as *const CFMachPort as *mut CFMachPort,
            Ordering::SeqCst,
        );
        let source = CFMachPort::new_run_loop_source(None, Some(&tap), 0).expect("source");
        let run_loop = CFRunLoop::current().expect("run loop");
        run_loop.add_source(Some(&source), unsafe {
            objc2_core_foundation::kCFRunLoopCommonModes
        });
        CGEvent::tap_enable(&tap, true);
        let _ = tx.send(true);
        CFRunLoop::run();
    });
    assert!(rx.recv().unwrap_or(false), "sink tap failed");
}

fn post(key: u16, down: bool, flags: CGEventFlags, repeat: bool) {
    let e = CGEvent::new_keyboard_event(None, key, down).expect("event");
    CGEvent::set_flags(Some(&e), flags);
    CGEvent::set_integer_value_field(
        Some(&e),
        CGEventField::KeyboardEventAutorepeat,
        i64::from(repeat),
    );
    CGEvent::post(CGEventTapLocation::HIDEventTap, Some(&e));
}

fn tap(key: u16, flags: CGEventFlags) {
    post(key, true, flags, false);
    post(key, false, flags, false);
}

/// Take what the sink saw of the test keys since the last call.
fn take_seen() -> Vec<Seen> {
    let mut seen = SEEN.lock().unwrap();
    seen.drain(..)
        .filter(|s| TEST_KEYS.contains(&s.key))
        .collect()
}

fn drain_hotkeys(m: &HotkeyManager) {
    while m.try_recv().is_some() {}
}

fn order_round(m: &HotkeyManager, out: &mut impl Write, rep: u32) {
    let none = CGEventFlags::empty();
    let shift = CGEventFlags::MaskShift;
    let alt = CGEventFlags::MaskAlternate;
    take_seen();
    m.close_sluice().unwrap();
    tap(VK_A, none);
    tap(VK_B, shift);
    tap(VK_U, alt); // dead key
    tap(VK_E, none);
    post(VK_D, true, none, false);
    post(VK_D, true, none, true);
    post(VK_D, true, none, true);
    post(VK_D, false, none, false);
    tap(VK_DELETE, none);
    thread::sleep(Duration::from_millis(300));
    let leaked = take_seen().len();
    let held = match m.sluice_state().unwrap() {
        SluiceState::Closed { held } => held,
        _ => 0,
    };
    let opened = Instant::now();
    m.open_sluice(Release::Replay).unwrap();
    // Typed while the replay is on its way.
    tap(VK_X, none);
    tap(VK_Y, none);
    thread::sleep(Duration::from_millis(500));
    let seen = take_seen();
    let k = |key: u16, down: bool, flags: CGEventFlags| (key, down, typing_flags(flags));
    let expected = vec![
        k(VK_A, true, none),
        k(VK_A, false, none),
        k(VK_B, true, shift),
        k(VK_B, false, shift),
        k(VK_U, true, alt),
        k(VK_U, false, alt),
        k(VK_E, true, none),
        k(VK_E, false, none),
        k(VK_D, true, none),
        k(VK_D, false, none),
        k(VK_D, true, none),
        k(VK_D, false, none),
        k(VK_D, true, none),
        k(VK_D, false, none),
        k(VK_DELETE, true, none),
        k(VK_DELETE, false, none),
        k(VK_X, true, none),
        k(VK_X, false, none),
        k(VK_Y, true, none),
        k(VK_Y, false, none),
    ];
    let got: Vec<_> = seen.iter().map(|s| (s.key, s.down, s.flags)).collect();
    let last_ms = seen
        .last()
        .map_or(-1.0, |s| s.at.duration_since(opened).as_secs_f64() * 1000.0);
    let ok = got == expected;
    let missing = expected.len().saturating_sub(got.len());
    writeln!(
        out,
        "{{\"test\":\"order\",\"rep\":{rep},\"held\":{held},\"leaked\":{leaked},\"ok\":{ok},\"got\":{},\"expected\":{},\"missing\":{missing},\"last_ms\":{last_ms:.2},\"seen\":\"{:?}\"}}",
        got.len(),
        expected.len(),
        got
    )
    .unwrap();
    println!(
        "order rep {rep}: held {held}, leaked {leaked}, {} of {} in order: {ok}, last after {last_ms:.1} ms",
        got.len(),
        expected.len()
    );
}

#[derive(Clone, Copy)]
enum Mode {
    Trigger,
    Channel,
    Register,
}

fn gap_round(m: &HotkeyManager, mode: Mode, gap_ms: u64, out: &mut impl Write, rep: u32) {
    take_seen();
    drain_hotkeys(m);
    let sent = Instant::now();
    let poster = thread::spawn(move || {
        tap(VK_F19, CGEventFlags::empty());
        thread::sleep(Duration::from_millis(gap_ms));
        tap(VK_D, CGEventFlags::empty());
    });
    // Wait for the start key's press through the channel and react.
    let mut reacted_ms = -1.0;
    let mut registered = None;
    let deadline = Instant::now() + Duration::from_secs(2);
    while Instant::now() < deadline {
        if let Some(ev) = m.try_recv() {
            if ev.state == HotkeyState::Pressed {
                match mode {
                    Mode::Trigger => {}
                    Mode::Channel => m.close_sluice().unwrap(),
                    Mode::Register => registered = m.register("D".parse().unwrap()).ok(),
                }
                reacted_ms = sent.elapsed().as_secs_f64() * 1000.0;
                break;
            }
        }
        thread::sleep(Duration::from_micros(200));
    }
    poster.join().unwrap();
    thread::sleep(Duration::from_millis(150));
    let slipped = take_seen().iter().any(|s| s.key == VK_D && s.down);
    m.open_sluice(Release::Drop).unwrap();
    if let Some(id) = registered {
        m.unregister(id).unwrap();
    }
    drain_hotkeys(m);
    let name = match mode {
        Mode::Trigger => "trigger",
        Mode::Channel => "channel",
        Mode::Register => "register",
    };
    writeln!(
        out,
        "{{\"test\":\"{name}\",\"gap_ms\":{gap_ms},\"rep\":{rep},\"slipped\":{slipped},\"reacted_ms\":{reacted_ms:.3}}}"
    )
    .unwrap();
}

pub fn main() {
    let args: Vec<String> = std::env::args().collect();
    let path = args
        .get(1)
        .expect("usage: sluice_check <results.jsonl> [reps]");
    let reps: u32 = args.get(2).and_then(|r| r.parse().ok()).unwrap_or(20);
    if path == "--ax" {
        // Only say whether this process may tap and post; touches nothing.
        println!("accessibility: {}", handy_keys::check_accessibility());
        return;
    }
    if !handy_keys::check_accessibility() {
        eprintln!("NO ACCESSIBILITY for this process: nothing done");
        std::process::exit(2);
    }
    // Never swallow the keyboard for longer than this, whatever happens.
    thread::spawn(|| {
        thread::sleep(Duration::from_secs(360));
        eprintln!("WATCHDOG: 6 min passed, exiting");
        std::process::exit(3);
    });
    let mut out = std::fs::File::create(path).expect("results file");
    start_sink();
    let m = HotkeyManager::new_with_blocking().expect("manager");
    // The check posts its keys from this process: hold them like typed ones.
    m.set_sluice_config(SluiceConfig {
        hold_own_events: true,
        ..SluiceConfig::default()
    })
    .unwrap();
    let f19 = m.register("F19".parse().unwrap()).expect("F19");
    thread::sleep(Duration::from_millis(200));
    take_seen();

    println!("PHASE order");
    for rep in 0..reps {
        order_round(&m, &mut out, rep);
    }
    for (mode, trigger, label) in [
        (Mode::Trigger, true, "trigger"),
        (Mode::Channel, false, "channel"),
        (Mode::Register, false, "register"),
    ] {
        println!("PHASE {label}");
        m.set_sluice_trigger(f19, trigger).unwrap();
        for gap in [0u64, 2, 5, 10, 20, 50, 100] {
            for rep in 0..reps {
                gap_round(&m, mode, gap, &mut out, rep);
            }
            println!("{label} gap {gap} ms: done");
        }
    }
    m.set_sluice_trigger(f19, false).unwrap();
    println!("PHASE done");
}
