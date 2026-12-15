//! macOS keyboard listener using CGEventTap

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::ffi::c_void;
use std::ptr::NonNull;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use objc2_core_foundation::{CFMachPort, CFRetained, CFRunLoop, CFRunLoopSource};
use objc2_core_graphics::{
    CGEvent, CGEventField, CGEventFlags, CGEventMask, CGEventSource, CGEventSourceStateID,
    CGEventTapCallBack, CGEventTapLocation, CGEventTapOptions, CGEventTapPlacement,
    CGEventTapProxy, CGEventType,
};

use crate::error::{Error, Result};
use crate::platform::state::{BlockingHotkeys, ListenerState};
use crate::sluice::{
    KeyKind, Numbered, Release, Replay, SluiceConfig, SluiceControl, SluiceShared, SluiceState,
    Verdict,
};
use crate::tap_through::{
    self, Current, Flushed, PressPart, TapConfig, TapPhase, TapReporter, TapShared,
    TapThroughHotkeys,
};
use crate::types::{Hotkey, Key, KeyEvent, Modifiers};

use super::keycode::{flags_have_alpha_shift, flags_have_fn, keycode_to_key, keycode_to_modifier};
use super::permissions::check_accessibility;

/// The tap thread's run loop, handed back to the public listener so Drop can
/// stop it. CFRunLoop is one of the documented thread-safe CF types; objc2
/// doesn't mark it Send, hence the wrapper.
pub(crate) struct TapRunLoop(CFRetained<CFRunLoop>);

unsafe impl Send for TapRunLoop {}

impl TapRunLoop {
    /// Stop the tap thread's run loop. Callable from any thread.
    ///
    /// A bare CFRunLoopStop only affects a loop that is currently between
    /// entry and exit — the stop flag lives in per-run data that is reset on
    /// every entry — so a stop landing in the gap between the `running`
    /// check and CFRunLoopRun entering would be silently lost and the tap
    /// thread would park forever. Enqueue the stop as a run-loop block
    /// instead: the block queue persists across entries, so the request
    /// executes either right away (after the wake-up) or at the next entry.
    /// Both behaviors verified empirically on macOS 26.5: a pre-entry
    /// CFRunLoopStop is a no-op, a pre-entry enqueued block stops the loop
    /// the moment it is entered.
    pub(crate) fn stop(&self) {
        let block = block2::StackBlock::new(|| {
            if let Some(rl) = CFRunLoop::current() {
                rl.stop();
            }
        });
        unsafe {
            self.0.perform_block(
                objc2_core_foundation::kCFRunLoopCommonModes.map(|m| m.as_ref()),
                Some(&block),
            );
        }
        self.0.wake_up();
    }
}

/// Internal listener state returned to KeyboardListener
pub(crate) struct MacOSListenerState {
    pub event_receiver: Receiver<KeyEvent>,
    pub thread_handle: Option<JoinHandle<()>>,
    pub running: Arc<AtomicBool>,
    pub blocking_hotkeys: Option<BlockingHotkeys>,
    pub run_loop: TapRunLoop,
    /// The sluice, when the listener applies tap-through hotkeys.
    pub sluice: Option<Arc<dyn SluiceControl>>,
}

/// Spawn a macOS keyboard listener using CGEventTap
pub(crate) fn spawn(
    blocking_hotkeys: Option<BlockingHotkeys>,
    tap: Option<TapConfig>,
) -> Result<MacOSListenerState> {
    if !check_accessibility() {
        return Err(Error::AccessibilityNotGranted);
    }

    let (tx, rx) = mpsc::channel();
    let state = Arc::new(Mutex::new(ListenerState::new(tx, blocking_hotkeys.clone())));
    let running = Arc::new(AtomicBool::new(true));

    // Channel reporting event tap creation: the tap thread's run loop on
    // success (needed to stop it later), or an error message.
    let (init_tx, init_rx) = mpsc::channel::<std::result::Result<TapRunLoop, String>>();

    let thread_state = Arc::clone(&state);
    let thread_running = Arc::clone(&running);

    // Tap-through hotkeys: the state the tap callback and the deadline
    // watcher share.
    let tap_through = tap.map(|config| {
        let shared = Arc::new(TapShared::with_pause(Arc::clone(&config.paused)));
        tap_through::spawn_deadline_watcher(
            Arc::clone(&shared),
            Arc::clone(&running),
            Arc::clone(&config.report),
        );
        MacTap {
            hotkeys: config.hotkeys,
            shared,
            report: config.report,
        }
    });

    // The sluice comes with the tap-through state: both need a blocking tap.
    let sluice: Option<MacSluice> = tap_through.as_ref().map(|_| {
        let shared: MacSluice = Arc::new(SluiceShared::new());
        let watched = Arc::clone(&shared);
        let watching = Arc::clone(&running);
        thread::spawn(move || run_sluice_watcher(watched, watching));
        shared
    });
    let control: Option<Arc<dyn SluiceControl>> = sluice
        .as_ref()
        .map(|s| Arc::new(MacSluiceControl(Arc::clone(s))) as Arc<dyn SluiceControl>);

    let handle = thread::spawn(move || {
        run_event_tap(thread_state, thread_running, init_tx, tap_through, sluice);
    });

    // Wait for the event tap to be created
    let run_loop = match init_rx.recv() {
        Ok(Ok(run_loop)) => run_loop,
        Ok(Err(msg)) => {
            return Err(Error::EventTapCreationFailed(msg));
        }
        Err(_) => {
            return Err(Error::EventTapCreationFailed(
                "Event tap thread terminated unexpectedly".to_string(),
            ));
        }
    };

    Ok(MacOSListenerState {
        event_receiver: rx,
        thread_handle: Some(handle),
        running,
        blocking_hotkeys,
        run_loop,
        sluice: control,
    })
}

/// Reconcile internally tracked modifiers against the actual CGEventFlags from the OS.
///
/// This corrects drift caused by missed events (e.g., tap disabled by timeout, system
/// interruptions like Mission Control or screen lock). Should only be called for
/// non-FlagsChanged events, where flags reflect the current state with no change pending.
fn reconcile_modifiers(current: &mut Modifiers, flags: CGEventFlags) {
    // If OS says a modifier group is NOT held, clear our tracked bits.
    // This fixes "stuck modifier" from missed release events.
    if !flags.contains(CGEventFlags::MaskControl) {
        current.remove(Modifiers::CTRL_LEFT | Modifiers::CTRL_RIGHT);
    }
    if !flags.contains(CGEventFlags::MaskShift) {
        current.remove(Modifiers::SHIFT_LEFT | Modifiers::SHIFT_RIGHT);
    }
    if !flags.contains(CGEventFlags::MaskCommand) {
        current.remove(Modifiers::CMD_LEFT | Modifiers::CMD_RIGHT);
    }
    if !flags.contains(CGEventFlags::MaskAlternate) {
        current.remove(Modifiers::OPT_LEFT | Modifiers::OPT_RIGHT);
    }

    // If OS says a modifier group IS held but we have no bits for it,
    // we missed a press event. Default to left side as fallback.
    if flags.contains(CGEventFlags::MaskControl) && !current.intersects(Modifiers::CTRL) {
        current.insert(Modifiers::CTRL_LEFT);
    }
    if flags.contains(CGEventFlags::MaskShift) && !current.intersects(Modifiers::SHIFT) {
        current.insert(Modifiers::SHIFT_LEFT);
    }
    if flags.contains(CGEventFlags::MaskCommand) && !current.intersects(Modifiers::CMD) {
        current.insert(Modifiers::CMD_LEFT);
    }
    if flags.contains(CGEventFlags::MaskAlternate) && !current.intersects(Modifiers::OPT) {
        current.insert(Modifiers::OPT_LEFT);
    }
}

/// Which part of a key press a KeyDown/KeyUp event is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PressPhase {
    /// The initial key-down.
    Down,
    /// An autorepeat key-down.
    Repeat,
    /// The key-up.
    Up,
}

/// Blocking decisions per key press. A key-down blocked as a hotkey keeps its
/// autorepeats and key-up blocked, whatever the modifiers are by then. A
/// key-up always follows its key-down's decision.
///
/// The repeats of a press whose key-down passed are still judged on their own
/// modifiers: pressing Space just before Opt and holding fires Opt+Space from
/// the repeats, and those repeats must not also type into the app.
///
/// Judging every event on its own modifiers splits a press between us and the
/// focused app as soon as the modifiers change mid-press: releasing Cmd before
/// Space leaked an orphan Space key-up, and a modifier dropped while the key
/// was held let its autorepeats through, typing spaces while the hotkey was
/// still pressed (cjpais/Handy#2228). The reverse also happened: a press that
/// passed could have its key-up blocked, leaving the key stuck down in the app.
///
/// A press whose key-down we never saw (the listener started mid-press, or the
/// tap was disabled) has no decision; its events are judged on their own
/// modifiers, exactly as before.
#[derive(Debug, Default)]
struct PressBlocking {
    /// Keycode of each press in progress -> whether it is blocked.
    decided: HashMap<u16, bool>,
}

impl PressBlocking {
    /// Whether to block this event. `matches_hotkey`: whether the event, judged
    /// on its own modifiers, matches a blocking hotkey.
    fn decide(&mut self, keycode: u16, phase: PressPhase, matches_hotkey: bool) -> bool {
        match phase {
            PressPhase::Down => {
                // A fresh press always decides anew, which also replaces a
                // stale decision left by a key-up we missed.
                self.decided.insert(keycode, matches_hotkey);
                matches_hotkey
            }
            // A blocked press stays blocked. The repeats of a press that
            // passed (or that we never saw) are judged on their own, as
            // before: the manager fires the hotkey on a matching repeat, so
            // letting it through would reach the app as well.
            PressPhase::Repeat => self.decided.get(&keycode) == Some(&true) || matches_hotkey,
            PressPhase::Up => self.decided.remove(&keycode).unwrap_or(matches_hotkey),
        }
    }

    /// Forget every press in progress. Used when the tap was disabled: key
    /// events may have been missed, so recorded decisions can be stale.
    fn forget_all(&mut self) {
        self.decided.clear();
    }
}

/// Whether an event was posted by this process (e.g. text typed or pasted
/// with enigo by the app that owns this listener).
fn posted_by_this_process(event: &CGEvent) -> bool {
    CGEvent::integer_value_field(Some(event), CGEventField::EventSourceUnixProcessID)
        == i64::from(std::process::id())
}

/// Context handed to the event tap callback through the refcon pointer.
///
/// `tap` is filled in right after `CGEventTapCreate` returns. The callback and
/// `run_event_tap` execute on the same thread (callbacks only fire while that
/// thread runs its run loop), so a plain `Cell`/`RefCell` is sound.
struct CallbackCtx {
    state: Arc<Mutex<ListenerState>>,
    tap: Cell<Option<NonNull<CFMachPort>>>,
    presses: RefCell<PressBlocking>,
    /// Tap-through hotkeys, when the listener applies them.
    tap_through: Option<MacTap>,
    /// The sluice, when the listener has one.
    sluice: Option<MacSluice>,
    /// Sends an event on to the applications; `CGEventTapPostEvent`, or a
    /// recorder in tests.
    post: fn(CGEventTapProxy, &CGEvent),
    /// An event's time on a clock that counts up steadily; [`event_time`],
    /// or the raw timestamp in tests.
    clock: fn(&CGEvent) -> Duration,
}

/// Marker in `EventSourceUserData` of the events this listener sends on for
/// a tapped tap-through key ("HKTT"), so that it never judges them again.
const REPLAY_MARKER: i64 = 0x484B_5454;

/// Tag in the upper half of `EventSourceUserData` of the events the sluice
/// lets out from outside the tap callback ("HKSL"); the lower half is the
/// event's number ([`Numbered`]).
const SLUICE_TAG: i64 = 0x484B_534C;

/// A listener's sluice on macOS.
type MacSluice = Arc<SluiceShared<Option<HeldEvent>>>;

/// The manager's handle on the sluice.
struct MacSluiceControl(MacSluice);

impl SluiceControl for MacSluiceControl {
    fn close(&self) {
        if let Ok(mut s) = self.0.state.lock() {
            s.close(Instant::now());
        }
        self.0.wake.notify_all();
    }

    fn open(&self, release: Release) {
        // Posted under the lock: a key the tap judges meanwhile waits for
        // the lock and then finds the sluice draining.
        if let Ok(mut s) = self.0.state.lock() {
            post_numbered(s.open(release, Instant::now()));
        }
        self.0.wake.notify_all();
    }

    fn state(&self) -> SluiceState {
        self.0.state.lock().map_or(SluiceState::Open, |s| s.state())
    }

    fn set_config(&self, config: SluiceConfig) {
        if let Ok(mut s) = self.0.state.lock() {
            s.set_config(config);
        }
        self.0.wake.notify_all();
    }

    fn set_trigger(&self, hotkey: Hotkey, on: bool) {
        if let Ok(mut t) = self.0.triggers.lock() {
            if on {
                t.insert(hotkey);
            } else {
                t.remove(&hotkey);
            }
        }
    }

    fn mark(&self) {
        if let Ok(mut s) = self.0.state.lock() {
            s.mark();
        }
    }

    fn held_before_mark(&self) -> usize {
        self.0.state.lock().map_or(0, |s| s.held_before_mark())
    }

    fn open_to_mark(&self) {
        if let Ok(mut s) = self.0.state.lock() {
            post_numbered(s.open_to_mark(Instant::now()));
        }
        self.0.wake.notify_all();
    }

    fn refresh(&self) {
        if let Ok(mut s) = self.0.state.lock() {
            s.refresh(Instant::now());
        }
        self.0.wake.notify_all();
    }

    fn set_mark_key(&self, hotkey: Hotkey, on: bool) {
        if let Ok(mut m) = self.0.marks.lock() {
            if on {
                m.insert(hotkey);
            } else {
                m.remove(&hotkey);
            }
        }
    }

    fn set_switch_keys(&self, hotkeys: &[Hotkey]) {
        if let Ok(mut s) = self.0.switches.lock() {
            s.clear();
            s.extend(hotkeys.iter().copied());
        }
    }
}

/// Post events the sluice lets out from outside the tap callback, at the
/// HID level, so they pass this tap again (marked, never judged) and come
/// behind whatever the tap is judging now.
fn post_numbered(events: Vec<Numbered<Option<HeldEvent>>>) {
    let post = |event: &CGEvent, seq: u32| {
        CGEvent::set_integer_value_field(
            Some(event),
            CGEventField::EventSourceUserData,
            (SLUICE_TAG << 32) | i64::from(seq),
        );
        CGEvent::post(CGEventTapLocation::HIDEventTap, Some(event));
    };
    for n in events {
        match n.replay {
            Replay::Down(Some(e)) | Replay::Up(Some(e)) => post(&e.0, n.seq),
            Replay::RepeatAsPress(Some(e)) => {
                if let Some(up) = key_up_of(&e.0) {
                    post(&up, 0);
                }
                CGEvent::set_integer_value_field(
                    Some(&e.0),
                    CGEventField::KeyboardEventAutorepeat,
                    0,
                );
                post(&e.0, n.seq);
            }
            _ => {}
        }
    }
}

/// A key-up made from a key-down.
fn key_up_of(down: &CGEvent) -> Option<CFRetained<CGEvent>> {
    let up = CGEvent::new_copy(Some(down))?;
    CGEvent::set_type(Some(&up), CGEventType::KeyUp);
    CGEvent::set_integer_value_field(Some(&up), CGEventField::KeyboardEventAutorepeat, 0);
    Some(up)
}

/// The sluice's watcher: opens it after its hold time and stops waiting
/// for a lost replay.
fn run_sluice_watcher(shared: MacSluice, running: Arc<AtomicBool>) {
    let Ok(mut s) = shared.state.lock() else {
        return;
    };
    while running.load(Ordering::SeqCst) {
        let now = Instant::now();
        let wait = match s.next_deadline() {
            Some(due) if due <= now => {
                post_numbered(s.tick(now));
                continue;
            }
            Some(due) => (due - now).min(Duration::from_secs(1)),
            None => Duration::from_secs(1),
        };
        s = match shared.wake.wait_timeout(s, wait) {
            Ok((guard, _)) => guard,
            Err(poisoned) => poisoned.into_inner().0,
        };
    }
}

/// A held-back key event: a copy, kept until it goes to the applications or
/// is dropped.
struct HeldEvent(CFRetained<CGEvent>);

// Safety: a CGEvent is a CF object, whose retain and release are
// thread-safe. The copy is read only on the tap thread; the deadline watcher
// at most drops it.
unsafe impl Send for HeldEvent {}

impl HeldEvent {
    fn copy(event: &CGEvent) -> Option<Self> {
        CGEvent::new_copy(Some(event)).map(HeldEvent)
    }
}

/// The tap's part of tap-through hotkeys.
struct MacTap {
    hotkeys: TapThroughHotkeys,
    shared: Arc<TapShared<Option<HeldEvent>>>,
    report: TapReporter,
}

/// Send an event on through the tap, after this tap.
fn post_through_tap(proxy: CGEventTapProxy, event: &CGEvent) {
    unsafe { CGEvent::tap_post_event(proxy, Some(event)) };
}

extern "C" {
    fn mach_absolute_time() -> u64;
    fn mach_timebase_info(info: *mut MachTimebaseInfo) -> i32;
    fn clock_gettime_nsec_np(clock_id: u32) -> u64;
}

#[repr(C)]
#[derive(Default)]
struct MachTimebaseInfo {
    numer: u32,
    denom: u32,
}

/// `CLOCK_UPTIME_RAW` of <time.h>.
const CLOCK_UPTIME_RAW: u32 = 8;

/// How far an event's timestamp may lie from now to be taken as its time.
const PLAUSIBLE_EVENT_AGE: u64 = 10_000_000_000;

/// An event's time since boot, in nanoseconds of the uptime clock.
/// `CGEventGetTimestamp` is documented in nanoseconds, but gives mach ticks
/// on Apple silicon (about 41.67 ns each); the value is read as whichever of
/// the two it is closer to now. An event stamped with neither (synthetic
/// events carry 0) counts as now.
fn event_time(event: &CGEvent) -> Duration {
    let ts = CGEvent::timestamp(Some(event));
    let (now_ticks, now_ns) = unsafe {
        (
            mach_absolute_time(),
            clock_gettime_nsec_np(CLOCK_UPTIME_RAW),
        )
    };
    let mut info = MachTimebaseInfo::default();
    unsafe { mach_timebase_info(&mut info) };
    read_event_time(ts, now_ticks, now_ns, &info)
}

/// [`event_time`] on given clock readings. Both readings of `ts` are
/// compared with now in nanoseconds; an unstamped event (0) or one far from
/// now by either reading counts as now.
fn read_event_time(ts: u64, now_ticks: u64, now_ns: u64, timebase: &MachTimebaseInfo) -> Duration {
    let ticks_to_ns = |ticks: u64| -> u64 {
        if timebase.denom == 0 {
            return ticks;
        }
        let ns = u128::from(ticks) * u128::from(timebase.numer) / u128::from(timebase.denom);
        u64::try_from(ns).unwrap_or(u64::MAX)
    };
    if ts == 0 {
        return Duration::from_nanos(now_ns);
    }
    let off_as_ticks = ticks_to_ns(now_ticks.abs_diff(ts));
    let off_as_ns = now_ns.abs_diff(ts);
    if off_as_ticks.min(off_as_ns) > PLAUSIBLE_EVENT_AGE {
        return Duration::from_nanos(now_ns);
    }
    if off_as_ticks < off_as_ns {
        Duration::from_nanos(ticks_to_ns(ts))
    } else {
        Duration::from_nanos(ts)
    }
}

impl CallbackCtx {
    /// Judge a key event against the tap-through hotkeys. Returns whether
    /// held-back events were just sent on (then the event at hand must
    /// follow them, not overtake them), and what happens to the event.
    fn tap_key(
        &self,
        proxy: CGEventTapProxy,
        event: &CGEvent,
        keycode: u16,
        part: PressPart,
        modifiers: Modifiers,
        key: Option<Key>,
    ) -> (bool, Current) {
        let Some(tt) = &self.tap_through else {
            return (false, Current::Undecided);
        };
        let matched = if part == PressPart::Down {
            tap_through::lookup(&tt.hotkeys, modifiers, key)
        } else {
            None
        };
        let Ok(mut state) = tt.shared.state.lock() else {
            return (false, Current::Undecided);
        };
        let outcome = state.on_key(
            u32::from(keycode),
            part,
            matched,
            (self.clock)(event),
            Instant::now(),
            || HeldEvent::copy(event),
        );
        // Reported under the lock, so a press's reports keep their order
        // against the deadline watcher's.
        for e in &outcome.events {
            (tt.report)(*e);
        }
        drop(state);
        if outcome.events.iter().any(|e| e.phase == TapPhase::Pressed) {
            tt.shared.wake.notify_all();
        }
        let flushed = outcome.flush.is_some();
        if let Some(f) = outcome.flush {
            self.post_flushed(proxy, f);
        }
        (flushed, outcome.current)
    }

    /// A modifier change or a mouse button press: a held-back press goes
    /// out ahead of it. Returns whether something was sent.
    fn tap_other(&self, proxy: CGEventTapProxy, event: &CGEvent) -> bool {
        let Some(tt) = &self.tap_through else {
            return false;
        };
        let Ok(mut state) = tt.shared.state.lock() else {
            return false;
        };
        let outcome = state.on_other_input((self.clock)(event));
        for e in &outcome.events {
            (tt.report)(*e);
        }
        drop(state);
        match outcome.flush {
            Some(f) => {
                self.post_flushed(proxy, f);
                true
            }
            None => false,
        }
    }

    /// Send held-back events on, marked as ours, one press per event: each
    /// key-down without its autorepeat mark, followed by a key-up made from
    /// it, except the last, whose key-up comes next (the original one, sent
    /// on behind these, or the real one later if the key is still held).
    ///
    /// Sent on as they came, the autorepeats arrive after the key went up,
    /// and macOS drops them: the user's check of 2026-12-06 held Space about
    /// a second and got 1 space instead of about 27, with every repeat
    /// delivered to TextEdit. Separate presses each type their character.
    fn post_flushed(&self, proxy: CGEventTapProxy, flushed: Flushed<Option<HeldEvent>>) {
        let held: Vec<HeldEvent> = flushed.events.into_iter().flatten().collect();
        let last = held.len().saturating_sub(1);
        for (i, event) in held.iter().enumerate() {
            let down = &event.0;
            CGEvent::set_integer_value_field(Some(down), CGEventField::KeyboardEventAutorepeat, 0);
            self.post_marked(proxy, down);
            if i < last {
                if let Some(up) = CGEvent::new_copy(Some(down)) {
                    CGEvent::set_type(Some(&up), CGEventType::KeyUp);
                    self.post_marked(proxy, &up);
                }
            }
        }
    }

    /// Send a copy of `event` on, marked as ours.
    fn repost(&self, proxy: CGEventTapProxy, event: &CGEvent) {
        if let Some(copy) = CGEvent::new_copy(Some(event)) {
            self.post_marked(proxy, &copy);
        }
    }

    /// A key event no hotkey claimed, judged by the sluice. Returns
    /// whether to swallow the original and whether it must follow what the
    /// sluice just let out.
    fn sluice_key(
        &self,
        proxy: CGEventTapProxy,
        event: &CGEvent,
        keycode: u16,
        part: PressPart,
        modifiers: Modifiers,
        key: Option<Key>,
    ) -> (bool, bool) {
        let Some(sl) = &self.sluice else {
            return (false, false);
        };
        let Ok(mut s) = sl.state.lock() else {
            return (false, false);
        };
        // The caller's own paste and keys pass, unless it asks otherwise.
        if !s.config().hold_own_events && posted_by_this_process(event) {
            return (false, false);
        }
        let kind = if key == Some(Key::Escape) {
            KeyKind::Release
        } else if part == PressPart::Down && sl.is_switch(modifiers, key) {
            KeyKind::Switch
        } else if modifiers.intersects(Modifiers::CMD | Modifiers::CTRL) {
            KeyKind::Command
        } else {
            KeyKind::Plain
        };
        let out = s.on_key(u32::from(keycode), part, kind, Instant::now(), || {
            HeldEvent::copy(event)
        });
        drop(s);
        sl.wake.notify_all();
        let after = out.verdict == Verdict::PassAfter;
        self.post_replays(proxy, out.release);
        (out.verdict == Verdict::Hold, after)
    }

    /// A blocking hotkey's key-down: sets the mark if it is a mark key,
    /// closes the sluice if it is a trigger.
    fn close_sluice_on_trigger(&self, modifiers: Modifiers, key: Option<Key>) {
        let Some(sl) = &self.sluice else {
            return;
        };
        if sl.is_mark(modifiers, key) {
            if let Ok(mut s) = sl.state.lock() {
                s.mark();
            }
        }
        if sl.is_trigger(modifiers, key) {
            if let Ok(mut s) = sl.state.lock() {
                s.close(Instant::now());
            }
            sl.wake.notify_all();
        }
    }

    /// Send what the sluice let out on through the tap, marked as ours;
    /// an autorepeat as a press of its own.
    fn post_replays(&self, proxy: CGEventTapProxy, replays: Vec<Replay<Option<HeldEvent>>>) {
        for r in replays {
            match r {
                Replay::Down(Some(e)) | Replay::Up(Some(e)) => self.post_marked(proxy, &e.0),
                Replay::RepeatAsPress(Some(e)) => {
                    if let Some(up) = key_up_of(&e.0) {
                        self.post_marked(proxy, &up);
                    }
                    CGEvent::set_integer_value_field(
                        Some(&e.0),
                        CGEventField::KeyboardEventAutorepeat,
                        0,
                    );
                    self.post_marked(proxy, &e.0);
                }
                _ => {}
            }
        }
    }

    fn post_marked(&self, proxy: CGEventTapProxy, event: &CGEvent) {
        CGEvent::set_integer_value_field(
            Some(event),
            CGEventField::EventSourceUserData,
            REPLAY_MARKER,
        );
        (self.post)(proxy, event);
    }
}

/// The callback function for the event tap
///
/// Returns NULL to block the event, or the event pointer to pass it through.
unsafe extern "C-unwind" fn event_tap_callback(
    proxy: CGEventTapProxy,
    event_type: CGEventType,
    event: NonNull<CGEvent>,
    user_info: *mut c_void,
) -> *mut CGEvent {
    // Safety: user_info is the CallbackCtx owned by run_event_tap
    let ctx = &*(user_info as *const CallbackCtx);

    // Handle tap-disable pseudo-events before touching the state lock: macOS
    // stops delivering real events until the tap is re-enabled, so recovery
    // must not depend on the mutex being healthy. Re-enabling from the
    // callback (rather than polling CGEventTapIsEnabled from the run loop) is
    // the Apple-documented pattern and avoids recurring WindowServer RPCs —
    // those leak kernel IPC vouchers and eventually panic the whole machine
    // (cjpais/Handy#1827).
    if matches!(
        event_type,
        CGEventType::TapDisabledByTimeout | CGEventType::TapDisabledByUserInput
    ) {
        if let Some(tap) = ctx.tap.get() {
            CGEvent::tap_enable(tap.as_ref(), true);
        }
        // Key events may have been missed while disabled; forget per-press
        // decisions so they cannot apply to a later, unrelated press.
        ctx.presses.borrow_mut().forget_all();
        // A press held back for a tap-through hotkey goes out as a tap
        // rather than being lost.
        if let Some(tt) = &ctx.tap_through {
            let flushed = tt.shared.state.lock().ok().and_then(|mut state| {
                let outcome = state.forget((ctx.clock)(event.as_ref()));
                for e in &outcome.events {
                    (tt.report)(*e);
                }
                outcome.flush
            });
            if let Some(flushed) = flushed {
                ctx.post_flushed(proxy, flushed);
            }
        }
        // The sluice lets everything out rather than lose it.
        if let Some(sl) = &ctx.sluice {
            let out = sl.state.lock().map(|mut s| s.forget()).unwrap_or_default();
            ctx.post_replays(proxy, out);
        }
        // Reconcile modifiers: we may have missed events while disabled.
        if let Ok(mut state) = ctx.state.lock() {
            reconcile_modifiers(
                &mut state.current_modifiers,
                CGEventSource::flags_state(CGEventSourceStateID::CombinedSessionState),
            );
        }
        return event.as_ptr();
    }

    let cg_event = event.as_ref();
    let flags = CGEvent::flags(Some(cg_event));

    // What the sluice let out from outside the callback: never judged
    // again; the last of a replay ends its draining.
    let user_data = CGEvent::integer_value_field(Some(cg_event), CGEventField::EventSourceUserData);
    if user_data >> 32 == SLUICE_TAG {
        if let Some(sl) = &ctx.sluice {
            let rest = sl
                .state
                .lock()
                .map(|mut s| s.on_replayed(user_data as u32))
                .unwrap_or_default();
            ctx.post_replays(proxy, rest);
        }
        return event.as_ptr();
    }

    // What this listener sent on for a tapped tap-through key: never judged
    // again.
    if CGEvent::integer_value_field(Some(cg_event), CGEventField::EventSourceUserData)
        == REPLAY_MARKER
    {
        return event.as_ptr();
    }

    // A mouse button pressed while a tap-through key is held back: the key
    // goes out first, as a tap. The click itself passes unchanged.
    if matches!(
        event_type,
        CGEventType::LeftMouseDown | CGEventType::RightMouseDown | CGEventType::OtherMouseDown
    ) {
        ctx.tap_other(proxy, cg_event);
    }
    // ... and, by its policy, what the sluice holds.
    let mut click_flushed = false;
    if matches!(
        event_type,
        CGEventType::LeftMouseDown | CGEventType::RightMouseDown | CGEventType::OtherMouseDown
    ) {
        if let Some(sl) = &ctx.sluice {
            let out = sl
                .state
                .lock()
                .map(|mut s| s.on_click())
                .unwrap_or_default();
            click_flushed = !out.is_empty();
            ctx.post_replays(proxy, out);
        }
    }

    let mut should_block = false;
    // Held-back events were just sent on: the event at hand must follow
    // them, so if it passes it goes as a copy behind them.
    let mut follows_flush = click_flushed;

    if let Ok(mut state) = ctx.state.lock() {
        // Reconcile tracked modifiers against OS flags for non-FlagsChanged events.
        // On FlagsChanged, flags reflect the state *after* the current change, so
        // reconciling would fight with the toggle logic.
        let mut event_modifiers = state.current_modifiers;
        if event_type != CGEventType::FlagsChanged {
            reconcile_modifiers(&mut event_modifiers, flags);

            // Our own posted events (e.g. enigo typing with flags forced to
            // zero) don't reflect what the user is holding; storing them would
            // invert the FlagsChanged toggle below. Still report them with
            // their own flags.
            if !posted_by_this_process(cg_event) {
                state.current_modifiers = event_modifiers;
            }
        }

        // Build side-specific modifiers from internally tracked state + FN from flags
        let modifiers = if flags_have_fn(flags) {
            event_modifiers | Modifiers::FN
        } else {
            event_modifiers & !Modifiers::FN
        };

        match event_type {
            CGEventType::KeyDown => {
                let keycode = CGEvent::integer_value_field(
                    Some(cg_event),
                    CGEventField::KeyboardEventKeycode,
                ) as u16;

                let key = keycode_to_key(keycode);

                // Skip keycodes we can't map (e.g. special function keys like
                // Mission Control's 0xA0, or the Globe key's configured action).
                // A key-less KeyEvent carries no usable information, and the
                // Windows/Linux backends already emit mapped keys only.
                if key.is_none() {
                    return event.as_ptr();
                }

                let phase = if CGEvent::integer_value_field(
                    Some(cg_event),
                    CGEventField::KeyboardEventAutorepeat,
                ) != 0
                {
                    PressPhase::Repeat
                } else {
                    PressPhase::Down
                };
                let part = if phase == PressPhase::Repeat {
                    PressPart::Repeat
                } else {
                    PressPart::Down
                };
                let (flushed, current) =
                    ctx.tap_key(proxy, cg_event, keycode, part, modifiers, key);
                follows_flush = flushed;
                should_block = match current {
                    Current::Block => true,
                    Current::Pass => false,
                    Current::Undecided => ctx.presses.borrow_mut().decide(
                        keycode,
                        phase,
                        state.should_block(modifiers, key),
                    ),
                };
                if current == Current::Undecided {
                    if should_block {
                        if phase == PressPhase::Down {
                            ctx.close_sluice_on_trigger(modifiers, key);
                        }
                    } else {
                        let (hold, after) =
                            ctx.sluice_key(proxy, cg_event, keycode, part, modifiers, key);
                        should_block = hold;
                        follows_flush |= after;
                    }
                }

                let _ = state.event_sender.send(KeyEvent {
                    modifiers,
                    key,
                    is_key_down: true,
                    changed_modifier: None,
                });
            }
            CGEventType::KeyUp => {
                let keycode = CGEvent::integer_value_field(
                    Some(cg_event),
                    CGEventField::KeyboardEventKeycode,
                ) as u16;

                let key = keycode_to_key(keycode);

                // Skip unmapped keycodes (same as KeyDown)
                if key.is_none() {
                    return event.as_ptr();
                }

                let (flushed, current) =
                    ctx.tap_key(proxy, cg_event, keycode, PressPart::Up, modifiers, key);
                follows_flush = flushed;
                should_block = match current {
                    Current::Block => true,
                    Current::Pass => false,
                    // Block the key-up iff its key-down was blocked
                    Current::Undecided => ctx.presses.borrow_mut().decide(
                        keycode,
                        PressPhase::Up,
                        state.should_block(modifiers, key),
                    ),
                };
                if current == Current::Undecided && !should_block {
                    let (hold, after) =
                        ctx.sluice_key(proxy, cg_event, keycode, PressPart::Up, modifiers, key);
                    should_block = hold;
                    follows_flush |= after;
                }

                let _ = state.event_sender.send(KeyEvent {
                    modifiers,
                    key,
                    is_key_down: false,
                    changed_modifier: None,
                });
            }
            CGEventType::FlagsChanged => {
                // A modifier change while a tap-through key is held back:
                // the key goes out first, as a tap.
                follows_flush = ctx.tap_other(proxy, cg_event);

                let keycode = CGEvent::integer_value_field(
                    Some(cg_event),
                    CGEventField::KeyboardEventKeycode,
                ) as u16;

                let changed_modifier = keycode_to_modifier(keycode);

                // Check if this is a lock key (e.g., Caps Lock) which comes through
                // as FlagsChanged but isn't a traditional modifier
                let lock_key = keycode_to_key(keycode);

                // Handle lock keys specially - they come through FlagsChanged
                // but don't change our tracked modifier state
                if let Some(key) = lock_key {
                    let is_key_down = flags_have_alpha_shift(flags);

                    should_block = state.should_block(modifiers, Some(key));

                    let _ = state.event_sender.send(KeyEvent {
                        modifiers,
                        key: Some(key),
                        is_key_down,
                        changed_modifier: None,
                    });
                } else if let Some(modifier_bit) = changed_modifier {
                    // Regular modifier key — use keycode to toggle the specific bit
                    let was_set = state.current_modifiers.contains(modifier_bit);
                    let is_key_down = !was_set;

                    if is_key_down {
                        state.current_modifiers |= modifier_bit;
                    } else {
                        state.current_modifiers &= !modifier_bit;
                    }

                    // Re-derive modifiers after update (include FN from flags)
                    let new_modifiers = if flags_have_fn(flags) {
                        state.current_modifiers | Modifiers::FN
                    } else {
                        state.current_modifiers & !Modifiers::FN
                    };

                    // Check if this modifier-only combo should be blocked
                    if is_key_down {
                        should_block = state.should_block(new_modifiers, None);
                    }

                    let _ = state.event_sender.send(KeyEvent {
                        modifiers: new_modifiers,
                        key: None,
                        is_key_down,
                        changed_modifier,
                    });
                } else if keycode == 0x3F {
                    // FN key itself — tracked via flags, not keycode state
                    let had_fn = modifiers.contains(Modifiers::FN);
                    let has_fn = flags_have_fn(flags);
                    if had_fn != has_fn {
                        let new_modifiers = if has_fn {
                            state.current_modifiers | Modifiers::FN
                        } else {
                            state.current_modifiers & !Modifiers::FN
                        };

                        if has_fn {
                            should_block = state.should_block(new_modifiers, None);
                        }

                        let _ = state.event_sender.send(KeyEvent {
                            modifiers: new_modifiers,
                            key: None,
                            is_key_down: has_fn,
                            changed_modifier: Some(Modifiers::FN),
                        });
                    }
                }
            }
            // Mouse button events
            // Only report left/right clicks when modifiers are held (to avoid noise)
            CGEventType::LeftMouseDown if !modifiers.is_empty() => {
                let _ = state.event_sender.send(KeyEvent {
                    modifiers,
                    key: Some(Key::MouseLeft),
                    is_key_down: true,
                    changed_modifier: None,
                });
            }
            CGEventType::LeftMouseUp if !modifiers.is_empty() => {
                let _ = state.event_sender.send(KeyEvent {
                    modifiers,
                    key: Some(Key::MouseLeft),
                    is_key_down: false,
                    changed_modifier: None,
                });
            }
            CGEventType::RightMouseDown if !modifiers.is_empty() => {
                let _ = state.event_sender.send(KeyEvent {
                    modifiers,
                    key: Some(Key::MouseRight),
                    is_key_down: true,
                    changed_modifier: None,
                });
            }
            CGEventType::RightMouseUp if !modifiers.is_empty() => {
                let _ = state.event_sender.send(KeyEvent {
                    modifiers,
                    key: Some(Key::MouseRight),
                    is_key_down: false,
                    changed_modifier: None,
                });
            }
            // Pass through unmodified left/right clicks
            CGEventType::LeftMouseDown
            | CGEventType::LeftMouseUp
            | CGEventType::RightMouseDown
            | CGEventType::RightMouseUp => {}
            CGEventType::OtherMouseDown => {
                let button_number = CGEvent::integer_value_field(
                    Some(cg_event),
                    CGEventField::MouseEventButtonNumber,
                );
                let key = match button_number {
                    2 => Some(Key::MouseMiddle),
                    3 => Some(Key::MouseX1),
                    4 => Some(Key::MouseX2),
                    _ => None, // Unknown button
                };
                if let Some(key) = key {
                    let _ = state.event_sender.send(KeyEvent {
                        modifiers,
                        key: Some(key),
                        is_key_down: true,
                        changed_modifier: None,
                    });
                }
            }
            CGEventType::OtherMouseUp => {
                let button_number = CGEvent::integer_value_field(
                    Some(cg_event),
                    CGEventField::MouseEventButtonNumber,
                );
                let key = match button_number {
                    2 => Some(Key::MouseMiddle),
                    3 => Some(Key::MouseX1),
                    4 => Some(Key::MouseX2),
                    _ => None,
                };
                if let Some(key) = key {
                    let _ = state.event_sender.send(KeyEvent {
                        modifiers,
                        key: Some(key),
                        is_key_down: false,
                        changed_modifier: None,
                    });
                }
            }
            // TapDisabledByTimeout/TapDisabledByUserInput are handled (and
            // returned from) before the state lock above.
            _ => {}
        }
    }

    if follows_flush && !should_block {
        // Sent on as a copy behind the held-back events; the original stops
        // here.
        ctx.repost(proxy, cg_event);
        return std::ptr::null_mut();
    }

    if should_block {
        // Block the event from reaching other applications
        std::ptr::null_mut()
    } else {
        // Pass the event through unchanged
        event.as_ptr()
    }
}

/// Run the event tap in a dedicated thread
fn run_event_tap(
    state: Arc<Mutex<ListenerState>>,
    running: Arc<AtomicBool>,
    init_tx: Sender<std::result::Result<TapRunLoop, String>>,
    tap_through: Option<MacTap>,
    sluice: Option<MacSluice>,
) {
    // Event types we want to monitor
    let event_mask: CGEventMask = (1 << CGEventType::KeyDown.0)
        | (1 << CGEventType::KeyUp.0)
        | (1 << CGEventType::FlagsChanged.0)
        // Mouse buttons
        | (1 << CGEventType::LeftMouseDown.0)
        | (1 << CGEventType::LeftMouseUp.0)
        | (1 << CGEventType::RightMouseDown.0)
        | (1 << CGEventType::RightMouseUp.0)
        | (1 << CGEventType::OtherMouseDown.0)
        | (1 << CGEventType::OtherMouseUp.0);

    // Callback context, handed to the tap as a raw refcon pointer
    let ctx_ptr = Box::into_raw(Box::new(CallbackCtx {
        state: Arc::clone(&state),
        tap: Cell::new(None),
        presses: RefCell::new(PressBlocking::default()),
        tap_through,
        sluice,
        post: post_through_tap,
        clock: event_time,
    }));

    let callback: CGEventTapCallBack = Some(event_tap_callback);

    // Use Default mode (not ListenOnly) to enable optional event blocking
    let tap: Option<CFRetained<CFMachPort>> = unsafe {
        CGEvent::tap_create(
            CGEventTapLocation::SessionEventTap,
            CGEventTapPlacement::HeadInsertEventTap,
            CGEventTapOptions::Default,
            event_mask,
            callback,
            ctx_ptr as *mut c_void,
        )
    };

    let tap = match tap {
        Some(t) => t,
        None => {
            // Cleanup
            unsafe {
                drop(Box::from_raw(ctx_ptr));
            }
            let _ = init_tx.send(Err(
                "Failed to create event tap. Your terminal app may need accessibility permission in System Settings > Privacy & Security > Accessibility".to_string()
            ));
            return;
        }
    };

    // Give the callback the tap port so it can re-enable on TapDisabledBy*
    // pseudo-events. No race: callbacks only run on this thread's run loop,
    // which hasn't started yet.
    unsafe { (*ctx_ptr).tap.set(Some(NonNull::from(&*tap))) };

    // Create run loop source
    let source: Option<CFRetained<CFRunLoopSource>> =
        CFMachPort::new_run_loop_source(None, Some(&tap), 0);

    let source = match source {
        Some(s) => s,
        None => {
            unsafe {
                CFMachPort::invalidate(&tap);
                drop(Box::from_raw(ctx_ptr));
            }
            let _ = init_tx.send(Err("Failed to create run loop source".to_string()));
            return;
        }
    };

    // Get the current run loop and add the source
    let run_loop = CFRunLoop::current();

    // Unwrap the Option<CFRetained<CFRunLoop>> - current() should always succeed on a valid thread
    let run_loop = match run_loop {
        Some(rl) => rl,
        None => {
            unsafe {
                CFMachPort::invalidate(&tap);
                drop(Box::from_raw(ctx_ptr));
            }
            let _ = init_tx.send(Err("Failed to get current run loop".to_string()));
            return;
        }
    };

    run_loop.add_source(Some(&source), unsafe {
        objc2_core_foundation::kCFRunLoopCommonModes
    });
    CGEvent::tap_enable(&tap, true);

    // Signal successful initialization, handing back this thread's run loop
    // so KeyboardListener::drop can stop it.
    let _ = init_tx.send(Ok(TapRunLoop(run_loop.clone())));

    // Park in the run loop: no periodic wakeups, no watchdog. v0.3.2 cycled
    // CFRunLoopRunInMode every 100ms and polled CGEventTapIsEnabled each
    // pass; that RPC leaked kernel IPC vouchers until macOS panicked with
    // "Cannot grow ipc space beyond IVAC_ENTRIES_MAX" (cjpais/Handy#1827),
    // and even the bare 100ms cycling cost ~10 mach messages/sec. Tap
    // recovery is event-driven in event_tap_callback; shutdown goes through
    // TapRunLoop::stop. Guarded by `running` in case the loop returns
    // without a stop request; bail out if the tap's port died (e.g. the
    // accessibility permission was revoked) so we don't spin on a dead
    // source.
    while running.load(std::sync::atomic::Ordering::SeqCst) {
        CFRunLoop::run();

        if !CFMachPort::is_valid(&tap) {
            break;
        }
    }

    // Cleanup
    run_loop.remove_source(Some(&source), unsafe {
        objc2_core_foundation::kCFRunLoopCommonModes
    });
    CGEvent::tap_enable(&tap, false);
    CFMachPort::invalidate(&tap);
    unsafe {
        drop(Box::from_raw(ctx_ptr));
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};

    use objc2_core_foundation::CFRunLoopTimer;

    unsafe extern "C-unwind" fn noop_timer(_timer: *mut CFRunLoopTimer, _info: *mut c_void) {}

    /// The stop request must survive being issued before the run loop has
    /// been entered. A bare CFRunLoopStop is lost in that window (the stop
    /// flag lives in per-run data reset on entry), which would park the tap
    /// thread forever and hang KeyboardListener::drop. Needs no
    /// accessibility permission, so it runs everywhere including CI.
    #[test]
    fn stop_requested_before_run_entry_is_not_lost() {
        let (tx, rx) = mpsc::channel();
        let handle = thread::spawn(move || {
            let rl = CFRunLoop::current().expect("thread has a run loop");

            // A far-future timer keeps the mode non-empty so run_in_mode
            // actually blocks instead of returning Finished immediately.
            let timer = unsafe {
                CFRunLoopTimer::new(
                    None,
                    objc2_core_foundation::CFAbsoluteTimeGetCurrent() + 3600.0,
                    0.0,
                    0,
                    0,
                    Some(noop_timer),
                    std::ptr::null_mut(),
                )
            }
            .expect("create timer");
            rl.add_timer(Some(&timer), unsafe {
                objc2_core_foundation::kCFRunLoopDefaultMode
            });

            tx.send(TapRunLoop(rl.clone())).unwrap();

            // Guarantee the main thread's stop lands while this thread is
            // provably outside the run loop.
            thread::sleep(Duration::from_millis(200));

            let started = Instant::now();
            // Bounded run: if the stop request was lost this returns at the
            // 5s timeout and the elapsed assertion below fails, instead of
            // hanging the test.
            CFRunLoop::run_in_mode(
                unsafe { objc2_core_foundation::kCFRunLoopDefaultMode },
                5.0,
                false,
            );
            started.elapsed()
        });

        let run_loop = rx.recv().expect("run loop handle");
        run_loop.stop(); // lands before the thread enters the run loop

        let elapsed = handle.join().expect("tap thread panicked");
        assert!(
            elapsed < Duration::from_secs(2),
            "stop issued before run-loop entry was lost; loop ran for {elapsed:?}"
        );
    }

    unsafe extern "C-unwind" fn noop_callback(
        _proxy: CGEventTapProxy,
        _event_type: CGEventType,
        event: NonNull<CGEvent>,
        _user_info: *mut c_void,
    ) -> *mut CGEvent {
        event.as_ptr()
    }

    /// A real (listen-only) event tap, or None when the test runner has no
    /// accessibility permission (CI, unprivileged terminals) — tests skip.
    fn create_test_tap() -> Option<CFRetained<CFMachPort>> {
        if !check_accessibility() {
            eprintln!("SKIPPED: accessibility permission not granted to the test runner");
            return None;
        }
        unsafe {
            CGEvent::tap_create(
                CGEventTapLocation::SessionEventTap,
                CGEventTapPlacement::HeadInsertEventTap,
                CGEventTapOptions::ListenOnly,
                1 << CGEventType::KeyDown.0,
                Some(noop_callback),
                std::ptr::null_mut(),
            )
        }
    }

    fn make_ctx(tap: &CFRetained<CFMachPort>) -> CallbackCtx {
        let (tx, _rx) = mpsc::channel();
        CallbackCtx {
            state: Arc::new(Mutex::new(ListenerState::new(tx, None))),
            tap: Cell::new(Some(NonNull::from(&**tap))),
            presses: RefCell::new(PressBlocking::default()),
            tap_through: None,
            sluice: None,
            post: post_through_tap,
            clock: event_time,
        }
    }

    fn deliver_tap_disabled(ctx: &CallbackCtx, event_type: CGEventType) {
        let event = CGEvent::new(None).expect("failed to create CGEvent");
        let returned = unsafe {
            event_tap_callback(
                std::ptr::null_mut(),
                event_type,
                NonNull::from(&*event),
                ctx as *const CallbackCtx as *mut c_void,
            )
        };
        assert_eq!(
            returned,
            NonNull::from(&*event).as_ptr(),
            "pseudo-events must be passed through, not blocked"
        );
    }

    /// Recovery is event-driven now (no polling watchdog): receiving a
    /// TapDisabledBy* pseudo-event must re-enable the tap from the callback.
    #[test]
    fn tap_disabled_pseudo_event_reenables_tap() {
        let Some(tap) = create_test_tap() else { return };

        for event_type in [
            CGEventType::TapDisabledByTimeout,
            CGEventType::TapDisabledByUserInput,
        ] {
            let ctx = make_ctx(&tap);
            CGEvent::tap_enable(&tap, false);
            assert!(!CGEvent::tap_is_enabled(&tap));

            deliver_tap_disabled(&ctx, event_type);

            assert!(
                CGEvent::tap_is_enabled(&tap),
                "callback must re-enable the tap after {event_type:?}"
            );
        }
    }

    /// Re-enabling must not depend on the state mutex being healthy: a
    /// poisoned mutex (a panic on some other thread holding it) must not
    /// leave the tap permanently dead.
    #[test]
    fn tap_reenabled_even_with_poisoned_state_mutex() {
        let Some(tap) = create_test_tap() else { return };

        let ctx = make_ctx(&tap);
        let state = Arc::clone(&ctx.state);
        let _ = thread::spawn(move || {
            let _guard = state.lock().unwrap();
            panic!("poison the listener state mutex");
        })
        .join();
        assert!(ctx.state.lock().is_err(), "mutex should be poisoned");

        CGEvent::tap_enable(&tap, false);
        assert!(!CGEvent::tap_is_enabled(&tap));

        deliver_tap_disabled(&ctx, CGEventType::TapDisabledByTimeout);

        assert!(
            CGEvent::tap_is_enabled(&tap),
            "re-enable must happen even when the state lock is unusable"
        );
    }

    /// The pseudo-event handler must reconcile modifier state (the original
    /// purpose of PR #4): stale tracked modifiers with no physically-held
    /// keys must be cleared.
    #[test]
    fn tap_disabled_pseudo_event_reconciles_modifiers() {
        let Some(tap) = create_test_tap() else { return };

        let ctx = make_ctx(&tap);
        ctx.state.lock().unwrap().current_modifiers = Modifiers::CTRL_LEFT | Modifiers::SHIFT_RIGHT;

        deliver_tap_disabled(&ctx, CGEventType::TapDisabledByTimeout);

        // No modifier keys are physically held while tests run, so
        // reconciliation against OS flags must clear the stale state.
        assert_eq!(
            ctx.state.lock().unwrap().current_modifiers,
            Modifiers::empty(),
            "stale modifiers must be reconciled away on tap-disable"
        );
    }

    // ---- Per-press blocking (cjpais/Handy#2228) ----
    //
    // These drive the real tap callback with synthetic CGEvents, so they need
    // no accessibility permission and run everywhere.

    const VK_SPACE: u16 = 0x31;
    const VK_A: u16 = 0x00;

    /// Super-key style modifiers: added to key events' flags, with no
    /// FlagsChanged events (what Vorssaint and similar remappers do).
    fn hyper() -> CGEventFlags {
        CGEventFlags::MaskControl
            | CGEventFlags::MaskAlternate
            | CGEventFlags::MaskShift
            | CGEventFlags::MaskCommand
    }

    fn blocking_ctx(hotkeys: &[&str]) -> (CallbackCtx, Receiver<KeyEvent>, BlockingHotkeys) {
        let (tx, rx) = mpsc::channel();
        let set: BlockingHotkeys = Arc::new(Mutex::new(
            hotkeys
                .iter()
                .map(|h| h.parse().expect("hotkey parses"))
                .collect(),
        ));
        let ctx = CallbackCtx {
            state: Arc::new(Mutex::new(ListenerState::new(tx, Some(Arc::clone(&set))))),
            tap: Cell::new(None),
            presses: RefCell::new(PressBlocking::default()),
            tap_through: None,
            sluice: None,
            post: post_through_tap,
            clock: event_time,
        };
        (ctx, rx, set)
    }

    /// Deliver one keyboard event to the callback; returns whether it was blocked.
    fn send_key(ctx: &CallbackCtx, keycode: u16, phase: PressPhase, flags: CGEventFlags) -> bool {
        let event = CGEvent::new_keyboard_event(None, keycode, phase != PressPhase::Up)
            .expect("failed to create keyboard event");
        CGEvent::set_flags(Some(&event), flags);
        CGEvent::set_integer_value_field(
            Some(&event),
            CGEventField::KeyboardEventAutorepeat,
            i64::from(phase == PressPhase::Repeat),
        );
        let event_type = if phase == PressPhase::Up {
            CGEventType::KeyUp
        } else {
            CGEventType::KeyDown
        };
        let returned = unsafe {
            event_tap_callback(
                std::ptr::null_mut(),
                event_type,
                NonNull::from(&*event),
                ctx as *const CallbackCtx as *mut c_void,
            )
        };
        returned.is_null()
    }

    use PressPhase::{Down, Repeat, Up};

    #[test]
    fn press_blocking_decision_table() {
        let mut p = PressBlocking::default();
        // Blocked press: repeats and key-up follow it.
        assert!(p.decide(1, Down, true));
        assert!(p.decide(1, Repeat, false));
        assert!(p.decide(1, Up, false));
        // Passed press: repeats are judged on their own; key-up follows it.
        assert!(!p.decide(1, Down, false));
        assert!(!p.decide(1, Repeat, false));
        assert!(p.decide(1, Repeat, true));
        assert!(!p.decide(1, Up, true));
        // No recorded press: judged on its own, as before.
        assert!(p.decide(2, Repeat, true));
        assert!(!p.decide(2, Repeat, false));
        assert!(p.decide(2, Up, true));
        assert!(!p.decide(2, Up, false));
        // Key-up consumes the decision.
        assert!(p.decide(3, Down, true));
        assert!(p.decide(3, Up, false));
        assert!(!p.decide(3, Up, false));
        // Keys are independent.
        assert!(p.decide(4, Down, true));
        assert!(!p.decide(5, Down, false));
        assert!(p.decide(4, Repeat, false));
        assert!(!p.decide(5, Repeat, false));
        // forget_all drops everything.
        p.forget_all();
        assert!(p.decided.is_empty());
    }

    /// cjpais/Handy#2228: the modifiers vanish mid-hold (Vorssaint's watchdog
    /// stops adding them). The hotkey is still pressed, so its key's repeats
    /// and key-up must stay blocked instead of typing into the focused app.
    #[test]
    fn modifiers_dropping_mid_hold_keep_the_press_blocked() {
        let (ctx, _rx, _set) = blocking_ctx(&["Ctrl+Opt+Shift+Cmd+Space"]);
        assert!(send_key(&ctx, VK_SPACE, Down, hyper()));
        assert!(send_key(&ctx, VK_SPACE, Repeat, hyper()));
        assert!(
            send_key(&ctx, VK_SPACE, Repeat, CGEventFlags::empty()),
            "repeat leaked"
        );
        assert!(
            send_key(&ctx, VK_SPACE, Repeat, CGEventFlags::empty()),
            "repeat leaked"
        );
        assert!(
            send_key(&ctx, VK_SPACE, Up, CGEventFlags::empty()),
            "key-up leaked"
        );
    }

    /// Releasing the modifier before the key: the key-up belongs to a blocked
    /// press and must not reach the app as an orphan.
    #[test]
    fn modifier_released_first_does_not_leak_key_up() {
        let (ctx, _rx, _set) = blocking_ctx(&["Cmd+Space"]);
        assert!(send_key(&ctx, VK_SPACE, Down, CGEventFlags::MaskCommand));
        assert!(send_key(&ctx, VK_SPACE, Up, CGEventFlags::empty()));
    }

    /// Space pressed just before Opt, then held: the repeats match the hotkey
    /// (the manager fires on them) and are blocked, but the key-up passes,
    /// since the app saw the key-down and would otherwise keep the key down.
    #[test]
    fn key_before_modifier_blocks_matching_repeats_but_not_key_up() {
        let (ctx, _rx, _set) = blocking_ctx(&["Opt+Space"]);
        assert!(!send_key(&ctx, VK_SPACE, Down, CGEventFlags::empty()));
        assert!(!send_key(&ctx, VK_SPACE, Repeat, CGEventFlags::empty()));
        assert!(send_key(
            &ctx,
            VK_SPACE,
            Repeat,
            CGEventFlags::MaskAlternate
        ));
        assert!(send_key(
            &ctx,
            VK_SPACE,
            Repeat,
            CGEventFlags::MaskAlternate
        ));
        assert!(!send_key(&ctx, VK_SPACE, Up, CGEventFlags::MaskAlternate));
    }

    /// The ordinary case is unchanged.
    #[test]
    fn plain_hotkey_press_is_blocked_and_other_keys_pass() {
        let (ctx, _rx, _set) = blocking_ctx(&["Cmd+Space"]);
        assert!(send_key(&ctx, VK_SPACE, Down, CGEventFlags::MaskCommand));
        assert!(send_key(&ctx, VK_SPACE, Repeat, CGEventFlags::MaskCommand));
        assert!(send_key(&ctx, VK_SPACE, Up, CGEventFlags::MaskCommand));

        assert!(!send_key(&ctx, VK_A, Down, CGEventFlags::MaskCommand));
        assert!(!send_key(&ctx, VK_A, Up, CGEventFlags::MaskCommand));
        assert!(!send_key(&ctx, VK_SPACE, Down, CGEventFlags::empty()));
        assert!(!send_key(&ctx, VK_SPACE, Up, CGEventFlags::empty()));
    }

    /// A press whose key-down we never saw (listener started mid-hold) has no
    /// decision; its events are judged on their own modifiers, as before.
    #[test]
    fn unseen_press_falls_back_to_modifier_matching() {
        let (ctx, _rx, _set) = blocking_ctx(&["Cmd+Space"]);
        assert!(send_key(&ctx, VK_SPACE, Repeat, CGEventFlags::MaskCommand));
        assert!(!send_key(&ctx, VK_SPACE, Repeat, CGEventFlags::empty()));
        assert!(!send_key(&ctx, VK_SPACE, Up, CGEventFlags::empty()));
    }

    /// A missed key-up must not decide a later press: every fresh key-down
    /// decides anew.
    #[test]
    fn fresh_press_decides_anew_after_a_missed_key_up() {
        let (ctx, _rx, _set) = blocking_ctx(&["Cmd+Space"]);
        assert!(send_key(&ctx, VK_SPACE, Down, CGEventFlags::MaskCommand));
        // (key-up lost)
        assert!(!send_key(&ctx, VK_SPACE, Down, CGEventFlags::empty()));
        assert!(!send_key(&ctx, VK_SPACE, Repeat, CGEventFlags::empty()));
        assert!(!send_key(&ctx, VK_SPACE, Up, CGEventFlags::empty()));
    }

    /// While the tap was disabled events may have been missed, so decisions
    /// are forgotten and events fall back to modifier matching.
    #[test]
    fn tap_disable_forgets_press_decisions() {
        let (ctx, _rx, _set) = blocking_ctx(&["Cmd+Space"]);
        assert!(send_key(&ctx, VK_SPACE, Down, CGEventFlags::MaskCommand));
        deliver_tap_disabled(&ctx, CGEventType::TapDisabledByTimeout);
        assert!(ctx.presses.borrow().decided.is_empty());
        assert!(!send_key(&ctx, VK_SPACE, Up, CGEventFlags::empty()));
    }

    /// Unregistering a hotkey mid-press still blocks that press's key-up, so
    /// the app never sees a key-up without its key-down.
    #[test]
    fn hotkey_unregistered_mid_press_still_blocks_its_key_up() {
        let (ctx, _rx, set) = blocking_ctx(&["Cmd+Space"]);
        assert!(send_key(&ctx, VK_SPACE, Down, CGEventFlags::MaskCommand));
        set.lock().unwrap().clear();
        assert!(send_key(&ctx, VK_SPACE, Up, CGEventFlags::MaskCommand));
        // The next press sees the new hotkey set.
        assert!(!send_key(&ctx, VK_SPACE, Down, CGEventFlags::MaskCommand));
    }

    /// Only blocking changed: the events reported to the manager are the same
    /// as before, modifiers included.
    #[test]
    fn reported_events_are_unchanged() {
        let (ctx, rx, _set) = blocking_ctx(&["Cmd+Space"]);
        send_key(&ctx, VK_SPACE, Down, CGEventFlags::MaskCommand);
        send_key(&ctx, VK_SPACE, Repeat, CGEventFlags::empty());
        send_key(&ctx, VK_SPACE, Up, CGEventFlags::empty());
        let events: Vec<_> = rx
            .try_iter()
            .map(|e| (e.key, e.is_key_down, e.modifiers))
            .collect();
        assert_eq!(
            events,
            vec![
                (Some(Key::Space), true, Modifiers::CMD_LEFT),
                (Some(Key::Space), true, Modifiers::empty()),
                (Some(Key::Space), false, Modifiers::empty()),
            ]
        );
    }

    const KC_A: u16 = 0x00;
    const KC_RIGHT_CTRL: u16 = 0x3E;
    const FLAG_CONTROL: u64 = CGEventFlags::MaskControl.0;
    const FLAG_COMMAND: u64 = CGEventFlags::MaskCommand.0;
    const HARDWARE: i64 = 0;

    fn own() -> i64 {
        i64::from(std::process::id())
    }

    fn make_ctx_with_events() -> (CallbackCtx, Receiver<KeyEvent>) {
        let (tx, rx) = mpsc::channel();
        let ctx = CallbackCtx {
            state: Arc::new(Mutex::new(ListenerState::new(tx, None))),
            tap: Cell::new(None),
            presses: RefCell::new(PressBlocking::default()),
            tap_through: None,
            sluice: None,
            post: post_through_tap,
            clock: event_time,
        };
        (ctx, rx)
    }

    /// Run one keyboard event through the tap callback and return what it
    /// emitted. The event is never posted, so no accessibility permission is
    /// needed.
    fn deliver(
        ctx: &CallbackCtx,
        rx: &Receiver<KeyEvent>,
        event_type: CGEventType,
        keycode: u16,
        flags: u64,
        source_pid: i64,
    ) -> Vec<KeyEvent> {
        let event = CGEvent::new_keyboard_event(None, keycode, true).expect("create CGEvent");
        CGEvent::set_type(Some(&event), event_type);
        CGEvent::set_flags(Some(&event), CGEventFlags(flags));
        CGEvent::set_integer_value_field(
            Some(&event),
            CGEventField::EventSourceUnixProcessID,
            source_pid,
        );
        unsafe {
            event_tap_callback(
                std::ptr::null_mut(),
                event_type,
                NonNull::from(&*event),
                ctx as *const CallbackCtx as *mut c_void,
            );
        }
        rx.try_iter().collect()
    }

    /// Text we type with enigo (flags forced to zero) while the user holds a
    /// modifier-only hotkey must not clear that modifier, or the release is
    /// reported as a press (cjpais/Handy#2501).
    #[test]
    fn own_posted_key_event_does_not_clear_a_held_modifier() {
        let (ctx, rx) = make_ctx_with_events();
        let flags_changed = CGEventType::FlagsChanged;

        let down = deliver(
            &ctx,
            &rx,
            flags_changed,
            KC_RIGHT_CTRL,
            FLAG_CONTROL,
            HARDWARE,
        );
        assert!(down[0].is_key_down);

        deliver(&ctx, &rx, CGEventType::KeyDown, KC_A, 0, own());
        assert_eq!(
            ctx.state.lock().unwrap().current_modifiers,
            Modifiers::CTRL_RIGHT
        );

        let up = deliver(&ctx, &rx, flags_changed, KC_RIGHT_CTRL, 0, HARDWARE);
        assert_eq!(up.len(), 1);
        assert!(!up[0].is_key_down);
        assert_eq!(up[0].modifiers, Modifiers::empty());
    }

    /// Our own posted events are still reported with their own flags.
    #[test]
    fn own_posted_key_event_reports_modifiers_from_its_own_flags() {
        let (ctx, rx) = make_ctx_with_events();
        deliver(
            &ctx,
            &rx,
            CGEventType::FlagsChanged,
            KC_RIGHT_CTRL,
            FLAG_CONTROL,
            HARDWARE,
        );

        let plain = deliver(&ctx, &rx, CGEventType::KeyDown, KC_A, 0, own());
        assert_eq!(plain[0].modifiers, Modifiers::empty());

        let with_cmd = deliver(&ctx, &rx, CGEventType::KeyDown, KC_A, FLAG_COMMAND, own());
        assert_eq!(with_cmd[0].modifiers, Modifiers::CMD_LEFT);
    }

    /// Events from any other source still reconcile tracked state: a stale
    /// modifier is cleared and a missed press is filled in.
    #[test]
    fn other_key_events_still_reconcile_modifiers() {
        let (ctx, rx) = make_ctx_with_events();
        let other = own() + 1;
        ctx.state.lock().unwrap().current_modifiers = Modifiers::SHIFT_LEFT;

        deliver(&ctx, &rx, CGEventType::KeyDown, KC_A, FLAG_CONTROL, other);
        assert_eq!(
            ctx.state.lock().unwrap().current_modifiers,
            Modifiers::CTRL_LEFT
        );
    }
}

#[cfg(test)]
mod tap_through_tests {
    use super::*;
    use crate::tap_through::TapEvent;
    use crate::types::Hotkey;

    const VK_SPACE: u16 = 0x31;
    const VK_A: u16 = 0x00;
    const VK_SHIFT: u16 = 0x38;
    const HOLD: Duration = Duration::from_millis(300);

    /// What a test's tap sent on: keycode, key-down, autorepeat, marked.
    type Posted = (u16, bool, bool, bool);

    thread_local! {
        static POSTED: RefCell<Vec<Posted>> = const { RefCell::new(Vec::new()) };
    }

    fn record_post(_proxy: CGEventTapProxy, event: &CGEvent) {
        let keycode =
            CGEvent::integer_value_field(Some(event), CGEventField::KeyboardEventKeycode) as u16;
        let down = CGEvent::r#type(Some(event)) != CGEventType::KeyUp;
        let repeat =
            CGEvent::integer_value_field(Some(event), CGEventField::KeyboardEventAutorepeat) != 0;
        let marked = CGEvent::integer_value_field(Some(event), CGEventField::EventSourceUserData)
            == REPLAY_MARKER;
        POSTED.with(|p| p.borrow_mut().push((keycode, down, repeat, marked)));
    }

    fn posted() -> Vec<Posted> {
        POSTED.with(|p| p.borrow_mut().drain(..).collect())
    }

    /// The test events carry their time in nanoseconds.
    fn raw_clock(event: &CGEvent) -> Duration {
        Duration::from_nanos(CGEvent::timestamp(Some(event)))
    }

    struct Rig {
        ctx: CallbackCtx,
        reports: Arc<Mutex<Vec<TapEvent>>>,
    }

    impl Rig {
        fn new(tap_through: &str, blocking: &[&str]) -> Self {
            posted();
            let (tx, _rx) = mpsc::channel();
            let blocking: BlockingHotkeys = Arc::new(Mutex::new(
                blocking.iter().map(|h| h.parse().unwrap()).collect(),
            ));
            let hotkeys: TapThroughHotkeys = Arc::new(Mutex::new(HashMap::new()));
            let hotkey: Hotkey = tap_through.parse().unwrap();
            hotkeys.lock().unwrap().insert(hotkey, HOLD);
            let reports = Arc::new(Mutex::new(Vec::new()));
            let report: TapReporter = {
                let reports = Arc::clone(&reports);
                Arc::new(move |e| reports.lock().unwrap().push(e))
            };
            let ctx = CallbackCtx {
                state: Arc::new(Mutex::new(ListenerState::new(tx, Some(blocking)))),
                tap: Cell::new(None),
                presses: RefCell::new(PressBlocking::default()),
                tap_through: Some(MacTap {
                    hotkeys,
                    shared: Arc::new(TapShared::default()),
                    report,
                }),
                sluice: None,
                post: record_post,
                clock: raw_clock,
            };
            Self { ctx, reports }
        }

        fn phases(&self) -> Vec<TapPhase> {
            self.reports
                .lock()
                .unwrap()
                .drain(..)
                .map(|e| e.phase)
                .collect()
        }

        /// The deadline watcher's tick, long after every hold time.
        fn hold_time_passes(&self) {
            let tt = self.ctx.tap_through.as_ref().unwrap();
            let mut state = tt.shared.state.lock().unwrap();
            for e in state.on_deadline(Instant::now() + Duration::from_secs(60)) {
                (tt.report)(e);
            }
        }

        /// Deliver one event at `at_ms`; returns whether the original was
        /// stopped.
        fn send(
            &self,
            event_type: CGEventType,
            keycode: u16,
            autorepeat: bool,
            flags: CGEventFlags,
            at_ms: u64,
        ) -> bool {
            // Not posted by any process: as the hardware sends it.
            self.send_from(0, event_type, keycode, autorepeat, flags, at_ms)
        }

        /// [`Rig::send`] for an event the process `source_pid` posted.
        fn send_from(
            &self,
            source_pid: i64,
            event_type: CGEventType,
            keycode: u16,
            autorepeat: bool,
            flags: CGEventFlags,
            at_ms: u64,
        ) -> bool {
            let event =
                CGEvent::new_keyboard_event(None, keycode, event_type != CGEventType::KeyUp)
                    .expect("keyboard event");
            CGEvent::set_type(Some(&event), event_type);
            CGEvent::set_flags(Some(&event), flags);
            CGEvent::set_integer_value_field(
                Some(&event),
                CGEventField::EventSourceUnixProcessID,
                source_pid,
            );
            CGEvent::set_integer_value_field(
                Some(&event),
                CGEventField::KeyboardEventAutorepeat,
                i64::from(autorepeat),
            );
            CGEvent::set_timestamp(Some(&event), at_ms * 1_000_000);
            let returned = unsafe {
                event_tap_callback(
                    std::ptr::null_mut(),
                    event_type,
                    NonNull::from(&*event),
                    &self.ctx as *const CallbackCtx as *mut c_void,
                )
            };
            returned.is_null()
        }

        fn key(&self, keycode: u16, part: PressPart, at_ms: u64) -> bool {
            let event_type = if part == PressPart::Up {
                CGEventType::KeyUp
            } else {
                CGEventType::KeyDown
            };
            self.send(
                event_type,
                keycode,
                part == PressPart::Repeat,
                CGEventFlags::empty(),
                at_ms,
            )
        }
    }

    use PressPart::{Down, Repeat, Up};

    #[test]
    fn a_tapped_space_reaches_the_app_with_its_repeats_in_order() {
        let rig = Rig::new("Space", &[]);
        assert!(rig.key(VK_SPACE, Down, 0), "the key-down is held back");
        assert!(rig.key(VK_SPACE, Repeat, 225), "so is its repeat");
        assert!(posted().is_empty());
        assert!(
            rig.key(VK_SPACE, Up, 240),
            "the original key-up follows as a copy"
        );
        // Each held-back event goes out as a press of its own: macOS drops
        // autorepeats that arrive after the key went up (the user's check of
        // 2026-12-06: Space held about 1 s typed 1 space instead of about 27,
        // with every repeat delivered to TextEdit).
        assert_eq!(
            posted(),
            vec![
                (VK_SPACE, true, false, true),
                (VK_SPACE, false, false, true),
                (VK_SPACE, true, false, true),
                (VK_SPACE, false, false, true),
            ]
        );
        assert_eq!(rig.phases(), vec![TapPhase::Pressed, TapPhase::Tapped]);
    }

    #[test]
    fn many_repeats_go_out_as_one_press_each() {
        let rig = Rig::new("Space", &[]);
        // Within the rig's hold time of 300 ms.
        assert!(rig.key(VK_SPACE, Down, 0));
        for i in 0..26 {
            assert!(rig.key(VK_SPACE, Repeat, 100 + 7 * i));
        }
        assert!(rig.key(VK_SPACE, Up, 290));
        let posted = posted();
        let presses = posted.iter().filter(|p| p.1).count();
        let releases = posted.iter().filter(|p| !p.1).count();
        assert_eq!(
            (presses, releases),
            (27, 27),
            "27 key-downs, each followed by its key-up: {posted:?}"
        );
        assert!(
            posted.iter().all(|p| !p.2 && p.3),
            "none marked as autorepeat, every one marked as ours: {posted:?}"
        );
        assert!(
            posted.chunks(2).all(|pair| pair[0].1 && !pair[1].1),
            "down and up alternate: {posted:?}"
        );
    }

    #[test]
    fn an_interrupted_press_leaves_its_key_down_for_the_real_key_up() {
        let rig = Rig::new("Space", &[]);
        assert!(rig.key(VK_SPACE, Down, 0));
        assert!(rig.key(VK_SPACE, Repeat, 225));
        assert!(rig.key(VK_A, Down, 240), "A follows as a copy");
        // Space is still held: its last press stays down, and the real
        // key-up that comes later ends it.
        assert_eq!(
            posted(),
            vec![
                (VK_SPACE, true, false, true),
                (VK_SPACE, false, false, true),
                (VK_SPACE, true, false, true),
                (VK_A, true, false, true),
            ]
        );
        assert!(!rig.key(VK_SPACE, Up, 300), "the real key-up passes");
        assert!(posted().is_empty());
    }

    #[test]
    fn a_held_space_never_reaches_the_app() {
        let rig = Rig::new("Space", &[]);
        assert!(rig.key(VK_SPACE, Down, 0));
        rig.hold_time_passes();
        assert!(rig.key(VK_SPACE, Repeat, 330));
        assert!(rig.key(VK_SPACE, Up, 1500));
        assert!(posted().is_empty());
        assert_eq!(
            rig.phases(),
            vec![TapPhase::Pressed, TapPhase::Held, TapPhase::Released]
        );
    }

    #[test]
    fn another_key_sends_the_held_back_space_ahead_of_it() {
        let rig = Rig::new("Space", &[]);
        assert!(rig.key(VK_SPACE, Down, 0));
        assert!(rig.key(VK_A, Down, 50), "A follows as a copy behind Space");
        assert_eq!(
            posted(),
            vec![(VK_SPACE, true, false, true), (VK_A, true, false, true)]
        );
        // From here on both keys pass as they come.
        assert!(!rig.key(VK_A, Up, 80));
        assert!(!rig.key(VK_SPACE, Up, 120));
        assert!(posted().is_empty());
        assert_eq!(rig.phases(), vec![TapPhase::Pressed, TapPhase::Tapped]);
    }

    #[test]
    fn a_modifier_change_sends_the_held_back_space_ahead_of_it() {
        let rig = Rig::new("Space", &[]);
        assert!(rig.key(VK_SPACE, Down, 0));
        assert!(rig.send(
            CGEventType::FlagsChanged,
            VK_SHIFT,
            false,
            CGEventFlags::MaskShift,
            40
        ));
        assert_eq!(
            posted(),
            vec![(VK_SPACE, true, false, true), (VK_SHIFT, true, false, true)]
        );
        assert_eq!(rig.phases(), vec![TapPhase::Pressed, TapPhase::Tapped]);
    }

    #[test]
    fn a_combination_that_doesnt_match_passes_untouched() {
        let rig = Rig::new("Ctrl+Space", &[]);
        assert!(!rig.key(VK_SPACE, Down, 0));
        assert!(!rig.key(VK_SPACE, Up, 50));
        assert!(posted().is_empty());
        assert!(rig.phases().is_empty());
    }

    #[test]
    fn what_the_tap_sent_on_is_never_judged_again() {
        // Even a blocking hotkey lets our own copies through.
        let rig = Rig::new("F5", &["Space"]);
        let event = CGEvent::new_keyboard_event(None, VK_SPACE, true).unwrap();
        CGEvent::set_integer_value_field(
            Some(&event),
            CGEventField::EventSourceUserData,
            REPLAY_MARKER,
        );
        let returned = unsafe {
            event_tap_callback(
                std::ptr::null_mut(),
                CGEventType::KeyDown,
                NonNull::from(&*event),
                &rig.ctx as *const CallbackCtx as *mut c_void,
            )
        };
        assert!(!returned.is_null());
    }

    fn assert_near_uptime(event: &CGEvent, what: &str) {
        let read = event_time(event);
        let uptime = Duration::from_nanos(unsafe { clock_gettime_nsec_np(CLOCK_UPTIME_RAW) });
        let gap = read.abs_diff(uptime);
        assert!(
            gap < Duration::from_secs(1),
            "{what}: event_time {read:?} vs uptime {uptime:?}"
        );
    }

    #[test]
    fn event_time_reads_the_timestamp_on_the_uptime_clock() {
        // Stamped in mach ticks (Apple silicon's real events), in
        // nanoseconds (Intel's, and the documentation's), or not at all
        // (synthetic events): every reading lands on the uptime clock.
        let event = CGEvent::new_keyboard_event(None, VK_A, true).unwrap();
        assert_near_uptime(&event, "unstamped");
        CGEvent::set_timestamp(Some(&event), unsafe { mach_absolute_time() });
        assert_near_uptime(&event, "mach ticks");
        CGEvent::set_timestamp(Some(&event), unsafe {
            clock_gettime_nsec_np(CLOCK_UPTIME_RAW)
        });
        assert_near_uptime(&event, "nanoseconds");
    }

    #[test]
    fn event_time_holds_on_a_mac_booted_a_minute_ago() {
        // Apple silicon's timebase: 125/3 ns per tick. 82 s after boot an
        // unstamped event (0) is closer to now in ticks than in nanoseconds;
        // it must still count as now (found on a fresh CI runner).
        let apple_silicon = MachTimebaseInfo {
            numer: 125,
            denom: 3,
        };
        let now_ns = 82_000_000_000;
        let now_ticks = now_ns * 3 / 125;
        let read = |ts| read_event_time(ts, now_ticks, now_ns, &apple_silicon);
        assert_eq!(read(0), Duration::from_nanos(now_ns));
        assert_eq!(
            read(now_ticks - 24_000),
            Duration::from_nanos(now_ns - 1_000_000)
        );
        assert_eq!(
            read(now_ns - 1_000_000),
            Duration::from_nanos(now_ns - 1_000_000)
        );
        // Intel: ticks are nanoseconds.
        let intel = MachTimebaseInfo { numer: 1, denom: 1 };
        assert_eq!(
            read_event_time(now_ns - 5, now_ns, now_ns, &intel),
            Duration::from_nanos(now_ns - 5)
        );
    }

    const VK_C: u16 = 0x08;
    const VK_ESCAPE: u16 = 0x35;
    const VK_F19: u16 = 0x50;

    /// A rig whose tap has a sluice; closed unless `open`.
    fn sluiced(blocking: &[&str], open: bool) -> (Rig, MacSluice) {
        let mut rig = Rig::new("F18", blocking);
        let shared: MacSluice = Arc::new(SluiceShared::new());
        if !open {
            shared.state.lock().unwrap().close(Instant::now());
        }
        rig.ctx.sluice = Some(Arc::clone(&shared));
        (rig, shared)
    }

    #[test]
    fn a_closed_sluice_swallows_letters_and_escape_lets_them_out_first() {
        let (rig, shared) = sluiced(&[], false);
        assert!(rig.key(VK_A, Down, 0), "held");
        assert!(rig.key(VK_A, Up, 10), "its key-up too");
        assert!(posted().is_empty());
        assert_eq!(
            shared.state.lock().unwrap().state(),
            SluiceState::Closed { held: 2 }
        );
        assert!(
            rig.key(VK_ESCAPE, Down, 20),
            "esc goes on as a copy behind them"
        );
        assert_eq!(
            posted(),
            vec![
                (VK_A, true, false, true),
                (VK_A, false, false, true),
                (VK_ESCAPE, true, false, true)
            ]
        );
        assert_eq!(shared.state.lock().unwrap().state(), SluiceState::Open);
    }

    #[test]
    fn a_held_repeat_goes_out_as_a_press_of_its_own() {
        let (rig, shared) = sluiced(&[], false);
        rig.key(VK_A, Down, 0);
        rig.key(VK_A, Repeat, 500);
        rig.key(VK_A, Up, 600);
        let out = shared.state.lock().unwrap().forget();
        rig.ctx.post_replays(std::ptr::null_mut(), out);
        assert_eq!(
            posted(),
            vec![
                (VK_A, true, false, true),
                (VK_A, false, false, true),
                (VK_A, true, false, true),
                (VK_A, false, false, true)
            ]
        );
    }

    #[test]
    fn a_trigger_closes_the_sluice_before_the_next_key() {
        let (rig, shared) = sluiced(&["F19"], true);
        shared
            .triggers
            .lock()
            .unwrap()
            .insert("F19".parse().unwrap());
        assert!(!rig.key(VK_A, Down, 0), "open: a letter passes");
        rig.key(VK_A, Up, 5);
        assert!(rig.key(VK_F19, Down, 10), "the trigger is its hotkey's");
        assert!(rig.key(VK_A, Down, 15), "the letter right after it is held");
        assert_eq!(
            shared.state.lock().unwrap().state(),
            SluiceState::Closed { held: 1 }
        );
    }

    #[test]
    fn a_blocking_hotkey_that_is_no_trigger_leaves_the_sluice_open() {
        let (rig, shared) = sluiced(&["F19"], true);
        assert!(rig.key(VK_F19, Down, 10));
        assert!(!rig.key(VK_A, Down, 15));
        assert_eq!(shared.state.lock().unwrap().state(), SluiceState::Open);
    }

    const VK_TAB: u16 = 0x30;
    const VK_V: u16 = 0x09;

    fn this_process() -> i64 {
        i64::from(std::process::id())
    }

    #[test]
    fn the_callers_own_paste_passes_a_closed_sluice() {
        let (rig, shared) = sluiced(&[], false);
        assert!(rig.key(VK_A, Down, 0), "a typed letter is held");
        assert!(
            !rig.send_from(
                this_process(),
                CGEventType::KeyDown,
                VK_V,
                false,
                CGEventFlags::MaskCommand,
                10
            ),
            "the caller's own cmd-v passes"
        );
        assert!(
            !rig.send_from(
                this_process(),
                CGEventType::KeyUp,
                VK_V,
                false,
                CGEventFlags::MaskCommand,
                20
            ),
            "and its key-up"
        );
        assert_eq!(
            shared.state.lock().unwrap().state(),
            SluiceState::Closed { held: 1 }
        );
        // Unless the caller wants its own events held too (the check program).
        shared.state.lock().unwrap().set_config(SluiceConfig {
            hold_own_events: true,
            ..SluiceConfig::default()
        });
        assert!(rig.send_from(
            this_process(),
            CGEventType::KeyDown,
            VK_A,
            false,
            CGEventFlags::empty(),
            30
        ));
    }

    #[test]
    fn a_mark_key_sets_the_mark_in_the_tap() {
        let (rig, shared) = sluiced(&["F19"], false);
        shared.marks.lock().unwrap().insert("F19".parse().unwrap());
        assert!(rig.key(VK_A, Down, 0));
        assert!(rig.key(VK_A, Up, 5));
        assert!(rig.key(VK_F19, Down, 10), "the end key is its hotkey's");
        assert!(rig.key(VK_C, Down, 15), "typed after the end key: held");
        let before = shared.state.lock().unwrap().open_to_mark(Instant::now());
        assert_eq!(before.len(), 2, "only what came before the end key");
    }

    #[test]
    fn a_window_switch_key_sends_the_held_keys_first() {
        let (rig, shared) = sluiced(&[], false);
        shared
            .switches
            .lock()
            .unwrap()
            .insert("Cmd+Tab".parse().unwrap());
        shared.state.lock().unwrap().set_config(SluiceConfig {
            commands: crate::sluice::Interrupt::Hold,
            ..SluiceConfig::default()
        });
        assert!(rig.key(VK_A, Down, 0));
        assert!(rig.key(VK_A, Up, 5));
        assert!(
            rig.send(
                CGEventType::KeyDown,
                VK_C,
                false,
                CGEventFlags::MaskCommand,
                8
            ),
            "a command is held like any key"
        );
        assert!(
            rig.send(
                CGEventType::KeyDown,
                VK_TAB,
                false,
                CGEventFlags::MaskCommand,
                10
            ),
            "cmd-tab goes on as a copy behind them"
        );
        let out = posted();
        assert_eq!(out.len(), 4, "a, a-up, cmd-c, then cmd-tab: {out:?}");
        assert_eq!(out[3].0, VK_TAB);
        assert_eq!(
            shared.state.lock().unwrap().state(),
            SluiceState::Closed { held: 0 }
        );
    }

    #[test]
    fn a_command_acts_while_the_sluice_holds() {
        let (rig, shared) = sluiced(&[], false);
        assert!(rig.key(VK_A, Down, 0));
        assert!(
            !rig.send(
                CGEventType::KeyDown,
                VK_C,
                false,
                CGEventFlags::MaskCommand,
                10
            ),
            "cmd-c passes at once"
        );
        assert_eq!(
            shared.state.lock().unwrap().state(),
            SluiceState::Closed { held: 1 }
        );
    }
}
