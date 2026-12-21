//! macOS keyboard listener using CGEventTap

use std::cell::{Cell, RefCell};
use std::collections::{HashMap, HashSet};
use std::ffi::c_void;
use std::ptr::NonNull;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::mpsc::{self, Receiver, Sender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use objc2_core_foundation::{
    CFMachPort, CFRetained, CFRunLoop, CFRunLoopSource, CFRunLoopTimer, CFRunLoopTimerContext,
};
use objc2_core_graphics::{
    CGEvent, CGEventField, CGEventFlags, CGEventMask, CGEventSource, CGEventSourceStateID,
    CGEventTapCallBack, CGEventTapLocation, CGEventTapOptions, CGEventTapPlacement,
    CGEventTapProxy, CGEventType,
};

use crate::error::{Error, Result};
use crate::platform::state::{
    reports_click, BlockingHotkeys, ListenerState, PressBlocking, PressPhase, ReportedDown,
    MOUSE_BUTTON_CODES,
};
use crate::sluice::{
    KeyKind, Numbered, Release, Replay, SluiceConfig, SluiceControl, SluiceShared, SluiceState,
    Tapped, Verdict,
};
use crate::tap_through::{
    self, Current, Flushed, PressPart, TapConfig, TapEvent, TapPhase, TapReporter, TapShared,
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

    // The sluice comes with the tap-through state: both need a blocking tap.
    let sluice: Option<MacSluice> = tap.as_ref().map(|_| {
        let shared: MacSluice = Arc::new(SluiceShared::new());
        let watched = Arc::clone(&shared);
        let watching = Arc::clone(&running);
        thread::spawn(move || run_sluice_watcher(watched, watching));
        shared
    });

    // Tap-through hotkeys: the state the tap callback and the deadline
    // watcher share. A trigger's hold closes the sluice as it is reported.
    let tap_through = tap.map(|config| {
        let report = match &sluice {
            Some(sluice) => close_on_held(config.report, Arc::clone(sluice)),
            None => config.report,
        };
        let shared = Arc::new(TapShared::with_pause(Arc::clone(&config.paused)));
        tap_through::spawn_deadline_watcher(
            Arc::clone(&shared),
            Arc::clone(&running),
            Arc::clone(&report),
        );
        MacTap {
            hotkeys: config.hotkeys,
            shared,
            report,
        }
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

/// Whether the key of `code` is up now, as the HID system reads it: below
/// every event tap, so a key let go of while the tap heard nothing (a locked
/// screen, Secure Input, a keyboard unplugged) reads as up. Whether it reads
/// a press this way is judged per press, at the press ([`Trust`]); whether it
/// reads a press the tap swallows as down hasn't been measured.
fn hid_key_is_up(code: u16) -> bool {
    !CGEventSource::key_state(CGEventSourceStateID::HIDSystemState, code)
}

/// How often, in seconds, a main key reported down is read while it is
/// ([`Watch`]).
const WATCH_EVERY: f64 = 0.5;

/// A fire date the timer never reaches.
const FAR_OFF: f64 = 1.0e12;

/// The shortest silence after which a key that repeated up to a modifier's
/// release counts as let go of, where readings say nothing of its press
/// ([`Watch`]). A slower repeat waits twice its gap.
const SILENT_AT_LEAST: Duration = Duration::from_secs(1);

/// How long after a key watched was last heard it is still read where its
/// readings count for nothing ([`Watch::worth_a_look`]): a press macOS
/// hadn't taken in yet reads down at the next look; a key a program holds
/// never does, and isn't read for ever.
const READ_SILENT_FOR: Duration = Duration::from_secs(10);

/// Whether what the HID system reads of a press can be believed: as its
/// reading at the press found it, until a later reading finds the key down.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Trust {
    /// It read the key down: its reading the key up is the key-up.
    Down,
    /// It read the key up although the press came this moment (a key a
    /// program pressed, a code past its table, a press the tap swallowed if
    /// it reads those so, or a press macOS hadn't taken in yet while the tap
    /// heard it): it says nothing about this press, until a later reading
    /// finds the key down, which makes it [`Trust::Down`].
    Worthless,
}

/// A hotkey's main key reported down, read while it is so that a key-up the
/// tap never hears (a locked screen, sleep, Secure Input, a keyboard
/// unplugged, a disabled tap) still ends its hotkey.
///
/// It is read when it fires its hotkey, and that reading decides whether
/// readings count ([`Trust`]); a later reading that finds it down makes
/// them count from then on. Where they don't, the hotkey ends
/// only where the key was repeating right up to the release of a modifier
/// it fired with, and then stays silent for a second, or twice the gap
/// between its last two events if that is longer: the repeats a held key
/// makes stopped. A key that didn't repeat (the repeat is off, its delay
/// longer than the hold so far) or whose repeats another key's press
/// stopped (Tab typed meanwhile) can't tell its silence from its release:
/// its hotkey lasts until the key's next event, its key-up or a fresh
/// press.
#[derive(Clone, Copy, Debug)]
struct Watch {
    trust: Trust,
    /// The modifiers held when it fired its hotkey.
    modifiers: Modifiers,
    /// When the key was last heard, its press or a repeat, on the events'
    /// clock.
    heard_at: Duration,
    /// The gap between its last two events heard; zero before a repeat.
    gap: Duration,
    /// It repeated, and no other key was pressed since.
    repeating: bool,
    /// A modifier it fired with went up while it was repeating, readings
    /// not counting: its silence ends it.
    lifted: bool,
    /// Its press came from the hardware: only then is a program's event of
    /// the same key while it is held the program's, not the person's.
    by_hardware: bool,
}

impl Watch {
    /// Whether the key, silent since it was last heard, counts as let go of
    /// `now`.
    fn silent_too_long(&self, now: Duration) -> bool {
        self.lifted
            && now.saturating_sub(self.heard_at) >= SILENT_AT_LEAST.max(self.gap.saturating_mul(2))
    }

    /// Whether a look at `now` may still end it: readings count, or its
    /// silence ends it, or it was heard within [`READ_SILENT_FOR`], in which
    /// a reading may still find it down. A key past that ends at its next
    /// event, and the timer rests for it until then.
    fn worth_a_look(&self, now: Duration) -> bool {
        self.trust == Trust::Down
            || self.lifted
            || now.saturating_sub(self.heard_at) < READ_SILENT_FOR
    }
}

/// A reading of the keys watched at `now`: the codes whose key-up was lost,
/// which are no longer watched. A key whose tap-through press is still held
/// back (`held_back`) stays watched: its hold time makes it a hold, which
/// a later look ends.
fn look_at_watched(
    watched: &mut HashMap<u16, Watch>,
    mut is_up: impl FnMut(u16) -> bool,
    held_back: impl Fn(u16) -> bool,
    now: Duration,
) -> Vec<u16> {
    let mut lost: Vec<u16> = watched
        .iter_mut()
        .filter(|(&code, _)| !held_back(code))
        .filter_map(|(&code, watch)| {
            let gone = match watch.trust {
                Trust::Down => is_up(code),
                Trust::Worthless if !is_up(code) => {
                    watch.trust = Trust::Down;
                    false
                }
                Trust::Worthless => watch.silent_too_long(now),
            };
            gone.then_some(code)
        })
        .collect();
    lost.sort_unstable();
    for code in &lost {
        watched.remove(code);
    }
    lost
}

/// A modifier of `changed` went up: a key that fired its hotkey with it and
/// is repeating, where readings don't count, may have been let go of
/// meanwhile ([`Watch`]).
fn modifier_lifted(watched: &mut HashMap<u16, Watch>, changed: Modifiers) {
    for watch in watched.values_mut() {
        if watch.trust == Trust::Worthless && watch.repeating && watch.modifiers.intersects(changed)
        {
            watch.lifted = true;
        }
    }
}

/// A key or button event about to be reported: noted as reported down or
/// up. A fresh press of a key still reported down reports the key-up the
/// tap missed first, where both presses came from the hardware. A key that
/// fires a hotkey (`fires`) is read and watched ([`Watch`]); a key pressed on
/// the hardware stops the repeats of every other key held.
#[allow(clippy::too_many_arguments)]
fn note_reported(
    ctx: &CallbackCtx,
    state: &ListenerState,
    event: &CGEvent,
    modifiers: Modifiers,
    code: u16,
    key: Key,
    is_key_down: bool,
    fresh_press: bool,
    fires: bool,
) {
    let by_hardware = from_hardware(event);
    if fresh_press && by_hardware && ctx.hardware_down.borrow().contains(&code) {
        // The tap-through state ended its own hold of the key at this
        // press already, and holds the new press now.
        if let Some(lost) = ctx.reported.borrow_mut().release(code, modifiers) {
            let _ = state.event_sender.send(lost);
        }
        ctx.watched.borrow_mut().remove(&code);
    }
    ctx.reported.borrow_mut().note(code, key, is_key_down);
    if !is_key_down {
        ctx.hardware_down.borrow_mut().remove(&code);
        ctx.watched.borrow_mut().remove(&code);
        return;
    }
    let at = (ctx.clock)(event);
    if fresh_press {
        if by_hardware && code < MOUSE_BUTTON_CODES {
            for (other, watch) in ctx.watched.borrow_mut().iter_mut() {
                if *other != code {
                    watch.repeating = false;
                    watch.lifted = false;
                }
            }
        }
        if by_hardware {
            ctx.hardware_down.borrow_mut().insert(code);
        }
    } else if let Some(watch) = ctx.watched.borrow_mut().get_mut(&code) {
        watch.gap = at.saturating_sub(watch.heard_at);
        watch.heard_at = at;
        watch.repeating = true;
        ctx.wake_timer();
        return;
    }
    if fires && code < MOUSE_BUTTON_CODES {
        // No log line here: it would tell when a key without a modifier
        // (Space as a tap-through hotkey) was typed.
        let up = (ctx.key_is_up)(code);
        ctx.watched.borrow_mut().insert(
            code,
            Watch {
                trust: if up { Trust::Worthless } else { Trust::Down },
                modifiers,
                heard_at: at,
                gap: Duration::ZERO,
                repeating: !fresh_press,
                lifted: false,
                by_hardware,
            },
        );
        ctx.arm_timer();
    }
}

/// Whether an event came from the hardware, not from a program (a remote
/// screen, a Stream Deck, a key a program posts): the HID system's state
/// knows only the hardware's keys.
fn from_hardware(event: &CGEvent) -> bool {
    CGEvent::integer_value_field(Some(event), CGEventField::EventSourceUnixProcessID) == 0
}

/// The code a mouse button is kept by in [`ReportedDown`].
fn mouse_code(button: i64) -> u16 {
    MOUSE_BUTTON_CODES + u16::try_from(button).unwrap_or(0xFF).min(0xFF)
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
    /// Keys and mouse buttons reported down to the manager, so that a fresh
    /// press reports the key-up the tap missed first, and a button's
    /// release is reported whenever its press was.
    reported: RefCell<ReportedDown<u16>>,
    /// The hotkeys' main keys reported down, read every [`WATCH_EVERY`]
    /// while there are any ([`Watch`]).
    watched: RefCell<HashMap<u16, Watch>>,
    /// The keys and buttons reported down whose press came from the
    /// hardware.
    hardware_down: RefCell<HashSet<u16>>,
    /// The keys a look counted as let go of while no key-up or fresh press
    /// of theirs came since ([`CallbackCtx::of_a_press_let_go_of`]).
    let_go_of: RefCell<HashSet<u16>>,
    /// The timer that reads [`CallbackCtx::watched`]: in the run loop and
    /// armed while a key is watched, out of it otherwise. `None` in most
    /// tests, which look themselves. Without it a lost key-up counts at the
    /// key's next press.
    timer: Cell<Option<NonNull<CFRunLoopTimer>>>,
    /// Whether a key is up now, by its code: the HID system's state
    /// ([`hid_key_is_up`]), or a test's.
    key_is_up: fn(u16) -> bool,
    /// Tap-through hotkeys, when the listener applies them.
    tap_through: Option<MacTap>,
    /// The sluice, when the listener has one.
    sluice: Option<MacSluice>,
    /// The modifiers down because this process pressed them (the caller's
    /// paste), which a key the sluice holds never takes along.
    own_modifiers: RefCell<OwnModifiers>,
    /// Sends an event on to the applications; `CGEventTapPostEvent`, or a
    /// recorder in tests.
    post: fn(CGEventTapProxy, &CGEvent),
    /// An event's time on a clock that counts up steadily; [`event_time`],
    /// or the raw timestamp in tests.
    clock: fn(&CGEvent) -> Duration,
    /// Now, on the clock of [`CallbackCtx::clock`]: [`uptime_now`], or a
    /// test's.
    now: fn() -> Duration,
    /// The modifiers down now, the hardware's and the system's, read where
    /// the tap was off: [`system_modifier_states`], or a test's.
    modifier_states: fn() -> ModifierStates,
}

/// The modifiers down now: on the hardware (`HIDSystemState`) and as the
/// system combines them with what programs posted (`CombinedSessionState`).
#[derive(Debug, Clone, Copy)]
struct ModifierStates {
    hid: CGEventFlags,
    combined: CGEventFlags,
}

/// [`ModifierStates`] as the system says them now.
fn system_modifier_states() -> ModifierStates {
    ModifierStates {
        hid: CGEventSource::flags_state(CGEventSourceStateID::HIDSystemState),
        combined: CGEventSource::flags_state(CGEventSourceStateID::CombinedSessionState),
    }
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

    fn gate(&self) -> Arc<crate::sluice::SluiceGate> {
        Arc::clone(&self.0.gate)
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

/// `report`, closing `sluice` first where a tap-through hotkey that is a
/// trigger turns out a hold ([`TapPhase::Held`]): from then on the press is
/// the hotkey's, and no key after it may overtake what the caller is about
/// to do. Its key-down closes nothing, since most such presses are typed
/// keys (a Space), which a closed sluice would hold back behind them.
///
/// Called, as every report, with the tap-through state locked, by the tap
/// callback or the deadline watcher: before any key after the hold is
/// judged. Nothing takes the tap-through lock while it holds the sluice's.
fn close_on_held(report: TapReporter, sluice: MacSluice) -> TapReporter {
    Arc::new(move |event: TapEvent| {
        if event.phase == TapPhase::Held && sluice.is_trigger_hotkey(event.hotkey) {
            if let Ok(mut s) = sluice.state.lock() {
                s.close(Instant::now());
            }
            sluice.wake.notify_all();
        }
        report(event);
    })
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

/// The modifier groups down because this process pressed them, and the
/// modifier keys the person holds, so that a key typed while the caller's
/// paste holds ⌘ (Enigo's ⌘V) goes out of the sluice as typed: the
/// hardware's event carries every modifier the system has down, the
/// caller's among them, and a copy let out later as it was would be ⌘ and
/// the key (⌘A selects everything, and the next key replaces the text).
#[derive(Debug, Default)]
struct OwnModifiers {
    /// The groups (`MaskCommand`, …) this process pressed and didn't let
    /// go of, as their bits.
    own: u64,
    /// The modifier keys down on the hardware, by keycode.
    person: HashSet<u16>,
}

/// The modifier groups with their keycodes and their device-dependent bits
/// (IOKit's `NX_DEVICE…KEYMASK`, left and right).
const MODIFIER_GROUPS: [(CGEventFlags, [u16; 2], u64); 4] = [
    (CGEventFlags::MaskCommand, [0x37, 0x36], 0x08 | 0x10),
    (CGEventFlags::MaskShift, [0x38, 0x3C], 0x02 | 0x04),
    (CGEventFlags::MaskControl, [0x3B, 0x3E], 0x01 | 0x2000),
    (CGEventFlags::MaskAlternate, [0x3A, 0x3D], 0x20 | 0x40),
];

/// Who sent a key event the tap sees, for [`OwnModifiers::note`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum KeySender {
    /// The hardware (no process): its flags are the system's.
    Hardware,
    /// This process: the caller's paste through Enigo, or its own keys
    /// after its text, which carry [`REPLAY_MARKER`] to pass. (What the tap
    /// sends on itself goes behind it and never comes back to it.)
    Us,
    /// Anything else: another program, or the sluice's own replays (from
    /// this process or none, whichever id the system gives them), whose
    /// flags are those of the moment the key was held. They say nothing
    /// about whose modifiers are down now.
    Other,
}

impl KeySender {
    fn of(event: &CGEvent, user_data: i64) -> Self {
        if user_data >> 32 == SLUICE_TAG {
            KeySender::Other
        } else if posted_by_this_process(event) {
            KeySender::Us
        } else if from_hardware(event) && user_data != REPLAY_MARKER {
            KeySender::Hardware
        } else {
            KeySender::Other
        }
    }
}

/// The keycodes of a modifier group's sides that `flags` has down, by their
/// device-dependent bits (left, then right); the left one where the flags
/// carry the group without them.
fn sides_down(flags: CGEventFlags, codes: [u16; 2], device: u64) -> Vec<u16> {
    let left = 1u64 << device.trailing_zeros();
    let right = device ^ left;
    let mut down: Vec<u16> = [(left, codes[0]), (right, codes[1])]
        .into_iter()
        .filter(|(bit, _)| flags.0 & bit != 0)
        .map(|(_, code)| code)
        .collect();
    if down.is_empty() {
        down.push(codes[0]);
    }
    down
}

impl OwnModifiers {
    /// A key event the tap sees, before it is judged.
    fn note(
        &mut self,
        event_type: CGEventType,
        keycode: u16,
        flags: CGEventFlags,
        sender: KeySender,
    ) {
        let group = MODIFIER_GROUPS
            .into_iter()
            .find(|(_, codes, _)| codes.contains(&keycode));
        match sender {
            KeySender::Other => {}
            KeySender::Us => {
                let Some((group, _, _)) = group else {
                    return;
                };
                let down = match event_type {
                    CGEventType::KeyDown => true,
                    CGEventType::KeyUp => false,
                    _ => flags.contains(group),
                };
                if down {
                    self.own |= group.0;
                } else {
                    self.own &= !group.0;
                }
            }
            KeySender::Hardware => {
                if let (Some((group, _, _)), CGEventType::FlagsChanged) = (group, event_type) {
                    // A hardware key's change is its own press or release:
                    // a release where the system has its group up, else the
                    // opposite of what the key was (the group stays down
                    // where the caller or the other side holds it too).
                    if !flags.contains(group) || self.person.contains(&keycode) {
                        self.person.remove(&keycode);
                    } else {
                        self.person.insert(keycode);
                    }
                }
                // The system's flags: a group it has up is nobody's.
                for (group, codes, _) in MODIFIER_GROUPS {
                    if !flags.contains(group) {
                        self.own &= !group.0;
                        self.person.retain(|code| !codes.contains(code));
                    }
                }
                // A hardware key's flags with a group down that the caller
                // doesn't hold and nobody was heard pressing (the tap was
                // off, Secure Input, before the listener started, a
                // remapper's): the person's.
                if event_type != CGEventType::FlagsChanged {
                    self.learn_unheard(flags);
                }
            }
        }
    }

    /// The groups `flags` has down that the caller doesn't hold and no key
    /// of the person's was heard for: the person holds them.
    fn learn_unheard(&mut self, flags: CGEventFlags) {
        for (group, codes, device) in MODIFIER_GROUPS {
            if flags.contains(group)
                && self.own & group.0 == 0
                && !codes.iter().any(|c| self.person.contains(c))
            {
                self.person.extend(sides_down(flags, codes, device));
            }
        }
    }

    /// The tap was off and may have missed modifier events: `hid`, the
    /// hardware's modifiers now, and `combined`, the system's. A group the
    /// system has up is nobody's, one the hardware has up isn't the
    /// person's, and one the hardware has down that the caller doesn't
    /// hold is.
    fn reconcile(&mut self, hid: CGEventFlags, combined: CGEventFlags) {
        for (group, codes, _) in MODIFIER_GROUPS {
            if !combined.contains(group) {
                self.own &= !group.0;
            }
            if !hid.contains(group) {
                self.person.retain(|code| !codes.contains(code));
            }
        }
        self.learn_unheard(hid);
    }

    /// The groups the caller holds and the person doesn't.
    fn only_ours(&self) -> Vec<(CGEventFlags, u64)> {
        MODIFIER_GROUPS
            .into_iter()
            .filter(|(group, codes, _)| {
                self.own & group.0 != 0 && !codes.iter().any(|c| self.person.contains(c))
            })
            .map(|(group, _, device)| (group, device))
            .collect()
    }

    /// `flags` without the modifiers only this process holds.
    fn persons_flags(&self, flags: CGEventFlags) -> CGEventFlags {
        self.only_ours()
            .into_iter()
            .fold(flags, |flags, (group, device)| {
                CGEventFlags(flags.0 & !(group.0 | device))
            })
    }

    /// `modifiers` without those only this process holds.
    fn persons_modifiers(&self, modifiers: Modifiers) -> Modifiers {
        self.only_ours()
            .into_iter()
            .fold(modifiers, |modifiers, (group, _)| {
                modifiers
                    - match group {
                        g if g == CGEventFlags::MaskCommand => Modifiers::CMD,
                        g if g == CGEventFlags::MaskShift => Modifiers::SHIFT,
                        g if g == CGEventFlags::MaskControl => Modifiers::CTRL,
                        _ => Modifiers::OPT,
                    }
            })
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

/// Now on the uptime clock, the clock [`event_time`] reads events by.
fn uptime_now() -> Duration {
    Duration::from_nanos(unsafe { clock_gettime_nsec_np(CLOCK_UPTIME_RAW) })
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

/// What kind of key an event is, for the sluice.
fn sl_kind(sl: &MacSluice, part: PressPart, modifiers: Modifiers, key: Option<Key>) -> KeyKind {
    if key == Some(Key::Escape) {
        KeyKind::Release
    } else if part == PressPart::Down && sl.is_switch(modifiers, key) {
        KeyKind::Switch
    } else if modifiers.intersects(Modifiers::CMD | Modifiers::CTRL) {
        KeyKind::Command
    } else {
        KeyKind::Plain
    }
}

impl CallbackCtx {
    /// Whether a key-down of `key` with `modifiers` fires a hotkey this
    /// listener blocks or holds back.
    fn fires_hotkey(&self, state: &ListenerState, modifiers: Modifiers, key: Key) -> bool {
        state.should_block(modifiers, Some(key))
            || self
                .tap_through
                .as_ref()
                .is_some_and(|tt| tap_through::lookup(&tt.hotkeys, modifiers, Some(key)).is_some())
    }

    /// Whether `event` of `code` comes from a program while the person
    /// holds `code` on the hardware as a hotkey's main key.
    fn programs_event_of_a_held_hotkey(&self, event: &CGEvent, code: u16) -> bool {
        !from_hardware(event)
            && self.hardware_down.borrow().contains(&code)
            && self
                .watched
                .borrow()
                .get(&code)
                .is_some_and(|watch| watch.by_hardware)
    }

    /// Whether a key event of `code` belongs to a press a look counted as
    /// let go of ([`CallbackCtx::let_go_of`]): its repeats and its key-up
    /// are reported to nobody, so a repeat doesn't fire its hotkey anew. A
    /// fresh press is a new press.
    fn of_a_press_let_go_of(&self, code: u16, phase: PressPhase) -> bool {
        let mut let_go_of = self.let_go_of.borrow_mut();
        match phase {
            PressPhase::Down => {
                let_go_of.remove(&code);
                false
            }
            PressPhase::Repeat => let_go_of.contains(&code),
            PressPhase::Up => let_go_of.remove(&code),
        }
    }

    /// Whether a press of `code` is held back for a tap-through hotkey.
    fn held_back(&self, code: u16) -> bool {
        self.tap_through.as_ref().is_some_and(|tt| {
            tt.shared
                .state
                .lock()
                .is_ok_and(|state| state.is_pending(u32::from(code)))
        })
    }

    /// Have the timer read the keys watched in [`WATCH_EVERY`]: it joins
    /// the run loop for as long as a key is watched.
    fn arm_timer(&self) {
        if let Some(timer) = self.timer.get() {
            // SAFETY: the timer lives as long as this context.
            let timer = unsafe { timer.as_ref() };
            if let Some(run_loop) = CFRunLoop::current() {
                let modes = unsafe { objc2_core_foundation::kCFRunLoopCommonModes };
                if !run_loop.contains_timer(Some(timer), modes) {
                    run_loop.add_timer(Some(timer), modes);
                }
            }
            timer.set_next_fire_date(
                objc2_core_foundation::CFAbsoluteTimeGetCurrent() + WATCH_EVERY,
            );
        }
    }

    /// A key watched was heard: the timer, resting since no look could end
    /// anything ([`Watch::worth_a_look`]), reads again. A timer already
    /// armed keeps its fire date, so repeats don't put the look off.
    fn wake_timer(&self) {
        if let Some(timer) = self.timer.get() {
            // SAFETY: the timer lives as long as this context.
            let timer = unsafe { timer.as_ref() };
            let resting = CFRunLoop::current().is_none_or(|run_loop| {
                !run_loop.contains_timer(Some(timer), unsafe {
                    objc2_core_foundation::kCFRunLoopCommonModes
                })
            });
            if resting {
                self.arm_timer();
            }
        }
    }

    /// Nothing is watched: the timer leaves the run loop, so an idle tap
    /// thread never wakes, and a run loop whose tap died has nothing left
    /// to run.
    fn rest_timer(&self) {
        if let Some(timer) = self.timer.get() {
            // SAFETY: the timer lives as long as this context.
            let timer = unsafe { timer.as_ref() };
            timer.set_next_fire_date(FAR_OFF);
            if let Some(run_loop) = CFRunLoop::current() {
                run_loop.remove_timer(Some(timer), unsafe {
                    objc2_core_foundation::kCFRunLoopCommonModes
                });
            }
        }
    }

    /// The timer's reading: each key watched that is found up, or whose
    /// silence ends it where readings don't count, is reported up; the
    /// timer is armed again while a key is watched.
    fn look_at_watched(&self) {
        let Ok(state) = self.state.lock() else {
            return;
        };
        let now = (self.now)();
        let lost = look_at_watched(
            &mut self.watched.borrow_mut(),
            self.key_is_up,
            |code| self.held_back(code),
            now,
        );
        let modifiers = state.current_modifiers;
        for code in lost {
            if let Some(event) = self.reported.borrow_mut().release(code, modifiers) {
                let _ = state.event_sender.send(event);
            }
            self.hardware_down.borrow_mut().remove(&code);
            self.let_go_of.borrow_mut().insert(code);
            self.lost_tap_through_key_up(code);
        }
        let watching = self
            .watched
            .borrow()
            .iter()
            .any(|(&code, watch)| watch.worth_a_look(now) || self.held_back(code));
        drop(state);
        if watching {
            self.arm_timer();
        } else {
            self.rest_timer();
        }
    }

    /// The key-up of `code` was lost: a tap-through hold on it ends.
    fn lost_tap_through_key_up(&self, code: u16) {
        let Some(tt) = &self.tap_through else {
            return;
        };
        if let Ok(mut state) = tt.shared.state.lock() {
            for e in state.lost_key_up(u32::from(code)) {
                (tt.report)(e);
            }
        }
    }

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
        // A copy held back carries the person's modifiers, not those of
        // the caller's that were down in its moment: what goes out of it
        // later, the press or a repeat, goes out as typed.
        let flags = self
            .own_modifiers
            .borrow()
            .persons_flags(CGEvent::flags(Some(event)));
        let Ok(mut state) = tt.shared.state.lock() else {
            return (false, Current::Undecided);
        };
        let outcome = state.on_key(
            u32::from(keycode),
            part,
            matched,
            (self.clock)(event),
            Instant::now(),
            || HeldEvent::copy(event).inspect(|held| CGEvent::set_flags(Some(&held.0), flags)),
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
        let flushed = outcome
            .flush
            .is_some_and(|f| self.deliver_flushed(proxy, f));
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
        outcome
            .flush
            .is_some_and(|f| self.deliver_flushed(proxy, f))
    }

    /// A modifier key went down or up: a held-back press goes out ahead of
    /// it where that ends its combination
    /// ([`tap_through::TapThrough::on_modifier_change`]). Returns whether
    /// something was sent.
    fn tap_modifier(
        &self,
        proxy: CGEventTapProxy,
        event: &CGEvent,
        changed: Modifiers,
        is_key_down: bool,
    ) -> bool {
        let Some(tt) = &self.tap_through else {
            return false;
        };
        let Ok(mut state) = tt.shared.state.lock() else {
            return false;
        };
        let outcome = state.on_modifier_change((self.clock)(event), changed, is_key_down);
        for e in &outcome.events {
            (tt.report)(*e);
        }
        drop(state);
        outcome
            .flush
            .is_some_and(|f| self.deliver_flushed(proxy, f))
    }

    /// A held-back press that turned out a tap is a key the person typed:
    /// while the sluice holds keys it waits there in the order typed, as
    /// any key typed now would ([`crate::sluice::Sluice::on_tapped`]), and
    /// its repeats and key-up to come wait with it; else it goes out now.
    /// Returns whether it was sent (then the event at hand must follow it).
    fn deliver_flushed(&self, proxy: CGEventTapProxy, flushed: Flushed<Option<HeldEvent>>) -> bool {
        let Some(sl) = &self.sluice else {
            self.post_flushed(proxy, flushed.events);
            return true;
        };
        let first = flushed.events.iter().flatten().next();
        let own = first.is_some_and(|e| posted_by_this_process(&e.0));
        let kind = first.map_or(KeyKind::Plain, |e| {
            let mut modifiers = Modifiers::empty();
            reconcile_modifiers(&mut modifiers, CGEvent::flags(Some(&e.0)));
            let keycode = flushed.key_id as u16;
            sl_kind(sl, PressPart::Down, modifiers, keycode_to_key(keycode))
        });
        let tapped = match sl.state.lock() {
            // The caller's own events pass, unless it asks otherwise.
            Ok(s) if own && !s.config().hold_own_events => Tapped::Out {
                release: Vec::new(),
                events: flushed.events,
            },
            Ok(mut s) => s.on_tapped(flushed.key_id, kind, flushed.events, Instant::now()),
            Err(_) => Tapped::Out {
                release: Vec::new(),
                events: flushed.events,
            },
        };
        sl.wake.notify_all();
        match tapped {
            Tapped::Held => false,
            Tapped::Out { release, events } => {
                self.post_replays(proxy, release);
                self.post_flushed(proxy, events);
                true
            }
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
    fn post_flushed(&self, proxy: CGEventTapProxy, events: Vec<Option<HeldEvent>>) {
        let held: Vec<HeldEvent> = events.into_iter().flatten().collect();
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
        let by_us = posted_by_this_process(event);
        if !s.config().hold_own_events && by_us {
            return (false, false);
        }
        // A key typed while the caller's paste holds its modifier is the
        // person's key as typed.
        let raw_flags = CGEvent::flags(Some(event));
        let (modifiers, flags) = if by_us {
            (modifiers, raw_flags)
        } else {
            let own = self.own_modifiers.borrow();
            (
                own.persons_modifiers(modifiers),
                own.persons_flags(raw_flags),
            )
        };
        let kind = sl_kind(sl, part, modifiers, key);
        let out = s.on_key(u32::from(keycode), part, kind, Instant::now(), || {
            HeldEvent::copy(event).inspect(|held| CGEvent::set_flags(Some(&held.0), flags))
        });
        drop(s);
        sl.wake.notify_all();
        let after = out.verdict == Verdict::PassAfter;
        if out.verdict != Verdict::Hold && flags != raw_flags {
            // Whatever goes on, as a copy behind what was let out (the
            // callback's end) or as it came (a repeat of a key down since
            // before the sluice closed, Escape with nothing held), goes on
            // as the person typed it, never with the caller's ⌘ (⌘⌫ would
            // delete a whole line).
            CGEvent::set_flags(Some(event), flags);
        }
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
        // Key events may have been missed while disabled; forget the
        // per-press decisions of keys let go of meanwhile, so they cannot
        // apply to a later, unrelated press. A key still held keeps its
        // own, so its repeats and key-up don't reach the application.
        ctx.presses.borrow_mut().forget_where(ctx.key_is_up);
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
                ctx.deliver_flushed(proxy, flushed);
            }
        }
        // The sluice lets everything out rather than lose it; one that
        // drains keeps what it holds behind the replay still on its way
        // from the HID level, which its watcher lets out after it where the
        // replay was lost.
        if let Some(sl) = &ctx.sluice {
            let out = sl
                .state
                .lock()
                .map(|mut s| {
                    if matches!(s.state(), SluiceState::Draining { .. }) {
                        Vec::new()
                    } else {
                        s.forget()
                    }
                })
                .unwrap_or_default();
            ctx.post_replays(proxy, out);
        }
        // Reconcile modifiers: we may have missed events while disabled.
        // (The key-ups of main keys reported down are the timer's.)
        let ModifierStates { hid, combined } = (ctx.modifier_states)();
        ctx.own_modifiers.borrow_mut().reconcile(hid, combined);
        if let Ok(mut state) = ctx.state.lock() {
            reconcile_modifiers(&mut state.current_modifiers, combined);
            // Only the person's are tracked (see below).
            state.current_modifiers = ctx
                .own_modifiers
                .borrow()
                .persons_modifiers(state.current_modifiers);
        }
        return event.as_ptr();
    }

    let cg_event = event.as_ref();
    let flags = CGEvent::flags(Some(cg_event));

    // What the sluice let out from outside the callback: never judged
    // again; the last of a replay ends its draining.
    let user_data = CGEvent::integer_value_field(Some(cg_event), CGEventField::EventSourceUserData);
    // Whose modifiers are down, before anything returns: the caller's own
    // keys carry the replay marker too.
    if matches!(
        event_type,
        CGEventType::KeyDown | CGEventType::KeyUp | CGEventType::FlagsChanged
    ) {
        let keycode =
            CGEvent::integer_value_field(Some(cg_event), CGEventField::KeyboardEventKeycode) as u16;
        ctx.own_modifiers.borrow_mut().note(
            event_type,
            keycode,
            flags,
            KeySender::of(cg_event, user_data),
        );
    }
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
    ) && !posted_by_this_process(cg_event)
    {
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
            // their own flags. Another's flags carry the caller's modifiers
            // too (its paste's ⌘, its marked ⇧): only the person's are
            // tracked, so the person's own press of one is read as a press.
            if !posted_by_this_process(cg_event) {
                state.current_modifiers = ctx
                    .own_modifiers
                    .borrow()
                    .persons_modifiers(event_modifiers);
            }
        }

        // Build side-specific modifiers from internally tracked state + FN from flags
        let modifiers = if flags_have_fn(flags) {
            event_modifiers | Modifiers::FN
        } else {
            event_modifiers & !Modifiers::FN
        };
        // The caller's own keys (its paste) are no input of the person's:
        // they end no held-back press and see every modifier down. The
        // person's are judged, by the hotkeys and the hold keys alike, with
        // the person's modifiers, without those only the caller holds (the
        // ⌘ of its ⌘V), as they typed them.
        let by_us = posted_by_this_process(cg_event);
        let modifiers = if by_us {
            modifiers
        } else {
            ctx.own_modifiers.borrow().persons_modifiers(modifiers)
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

                // A program's key-down of a hotkey's main key the person
                // holds on the hardware (the app's own key after a
                // dictation): it passes, judged by nothing and reported to
                // nobody, so the person's press keeps its decision and its
                // hotkey.
                if ctx.programs_event_of_a_held_hotkey(cg_event, keycode) {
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
                let (flushed, current) = if by_us {
                    (false, Current::Undecided)
                } else {
                    ctx.tap_key(proxy, cg_event, keycode, part, modifiers, key)
                };
                follows_flush = flushed;
                should_block = match current {
                    Current::Block => true,
                    // A repeat of a tapped press stays with it: held
                    // where the sluice holds it.
                    Current::Pass => {
                        let (hold, after) =
                            ctx.sluice_key(proxy, cg_event, keycode, part, modifiers, key);
                        follows_flush |= after;
                        hold
                    }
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

                // A repeat of a press a look counted as let go of is
                // reported to nobody: the manager would fire its hotkey
                // anew.
                if !ctx.of_a_press_let_go_of(keycode, phase) {
                    if let Some(key) = key {
                        let fires = ctx.fires_hotkey(&state, modifiers, key);
                        note_reported(
                            ctx,
                            &state,
                            cg_event,
                            modifiers,
                            keycode,
                            key,
                            true,
                            phase == PressPhase::Down,
                            fires,
                        );
                    }
                    let _ = state.event_sender.send(KeyEvent {
                        modifiers,
                        key,
                        is_key_down: true,
                        changed_modifier: None,
                    });
                }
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

                // A program's key-up of a key the person holds (as above).
                if ctx.programs_event_of_a_held_hotkey(cg_event, keycode) {
                    return event.as_ptr();
                }

                let (flushed, current) = if by_us {
                    (false, Current::Undecided)
                } else {
                    ctx.tap_key(proxy, cg_event, keycode, PressPart::Up, modifiers, key)
                };
                follows_flush = flushed;
                should_block = match current {
                    Current::Block => true,
                    // The key-up of a tapped press stays with it: held
                    // where the sluice holds it.
                    Current::Pass => {
                        let (hold, after) =
                            ctx.sluice_key(proxy, cg_event, keycode, PressPart::Up, modifiers, key);
                        follows_flush |= after;
                        hold
                    }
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

                // The key-up of a press a look counted as let go of was
                // reported then already.
                if !ctx.of_a_press_let_go_of(keycode, PressPhase::Up) {
                    if let Some(key) = key {
                        note_reported(
                            ctx, &state, cg_event, modifiers, keycode, key, false, false, false,
                        );
                    }
                    let _ = state.event_sender.send(KeyEvent {
                        modifiers,
                        key,
                        is_key_down: false,
                        changed_modifier: None,
                    });
                }
            }
            CGEventType::FlagsChanged => {
                let keycode = CGEvent::integer_value_field(
                    Some(cg_event),
                    CGEventField::KeyboardEventKeycode,
                ) as u16;

                let changed_modifier = keycode_to_modifier(keycode);

                // A modifier change while a tap-through key is held back:
                // the key goes out first, as a tap, unless the change can't
                // end its combination (a modifier lifted, or one of its own
                // pressed again: it ends when its main key goes up).
                follows_flush = match changed_modifier {
                    _ if by_us => false,
                    Some(bit) if keycode_to_key(keycode).is_none() => ctx.tap_modifier(
                        proxy,
                        cg_event,
                        bit,
                        !state.current_modifiers.contains(bit),
                    ),
                    _ => ctx.tap_other(proxy, cg_event),
                };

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
                } else if let (Some(_), true) = (changed_modifier, by_us) {
                    // The caller's own modifier (its paste's ⌘ through
                    // Enigo): no input of the person's. It toggles none of
                    // the person's modifiers (who may hold the same one),
                    // and the manager hears nothing of it; its ⌘ is known
                    // by `own_modifiers`, and a key of the caller's still
                    // sees it in its own flags.
                } else if let Some(modifier_bit) = changed_modifier {
                    // Regular modifier key — use keycode to toggle the specific bit
                    let was_set = state.current_modifiers.contains(modifier_bit);
                    let is_key_down = !was_set;

                    if is_key_down {
                        state.current_modifiers |= modifier_bit;
                    } else {
                        state.current_modifiers &= !modifier_bit;
                        modifier_lifted(&mut ctx.watched.borrow_mut(), modifier_bit);
                        ctx.wake_timer();
                    }

                    // Re-derive modifiers after update (include FN from flags)
                    let new_modifiers = if flags_have_fn(flags) {
                        state.current_modifiers | Modifiers::FN
                    } else {
                        state.current_modifiers & !Modifiers::FN
                    };
                    let new_modifiers = if by_us {
                        new_modifiers
                    } else {
                        ctx.own_modifiers.borrow().persons_modifiers(new_modifiers)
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
            // Mouse button events: left and right clicks only when
            // modifiers are held (to avoid noise), and the release of every
            // click reported; the other buttons always.
            CGEventType::LeftMouseDown
            | CGEventType::LeftMouseUp
            | CGEventType::RightMouseDown
            | CGEventType::RightMouseUp
            | CGEventType::OtherMouseDown
            | CGEventType::OtherMouseUp => {
                let is_down = matches!(
                    event_type,
                    CGEventType::LeftMouseDown
                        | CGEventType::RightMouseDown
                        | CGEventType::OtherMouseDown
                );
                let button = match event_type {
                    CGEventType::LeftMouseDown | CGEventType::LeftMouseUp => 0,
                    CGEventType::RightMouseDown | CGEventType::RightMouseUp => 1,
                    _ => CGEvent::integer_value_field(
                        Some(cg_event),
                        CGEventField::MouseEventButtonNumber,
                    ),
                };
                let key = match button {
                    0 => Some(Key::MouseLeft),
                    1 => Some(Key::MouseRight),
                    2 => Some(Key::MouseMiddle),
                    3 => Some(Key::MouseX1),
                    4 => Some(Key::MouseX2),
                    _ => None, // Unknown button
                };
                let code = mouse_code(button);
                let reported = key.is_some_and(|key| {
                    !matches!(key, Key::MouseLeft | Key::MouseRight)
                        || reports_click(&ctx.reported.borrow(), code, is_down, modifiers)
                });
                if let (Some(key), true) = (key, reported) {
                    note_reported(
                        ctx, &state, cg_event, modifiers, code, key, is_down, is_down, false,
                    );
                    let _ = state.event_sender.send(KeyEvent {
                        modifiers,
                        key: Some(key),
                        is_key_down: is_down,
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

/// The timer of [`CallbackCtx::timer`] fired: the keys watched are read.
unsafe extern "C-unwind" fn watch_timer_fired(_timer: *mut CFRunLoopTimer, info: *mut c_void) {
    // Safety: info is the CallbackCtx owned by run_event_tap, which
    // invalidates the timer before freeing it; both run on this thread.
    let ctx = &*(info as *const CallbackCtx);
    // The tap's port died (the permission was taken back): the run loop
    // stops, so the thread ends rather than run on for the timer alone.
    if ctx.tap.get().is_some_and(|tap| !tap.as_ref().is_valid()) {
        ctx.rest_timer();
        if let Some(run_loop) = CFRunLoop::current() {
            run_loop.stop();
        }
        return;
    }
    ctx.look_at_watched();
}

/// The timer of [`CallbackCtx::timer`], resting far off, for the context at
/// `info`.
fn new_watch_timer(info: *mut c_void) -> Option<CFRetained<CFRunLoopTimer>> {
    let mut timer_context = CFRunLoopTimerContext {
        version: 0,
        info,
        retain: None,
        release: None,
        copyDescription: None,
    };
    // SAFETY: the context is copied by the call; `info` outlives the timer
    // (the caller invalidates it first).
    unsafe {
        CFRunLoopTimer::new(
            None,
            FAR_OFF,
            FAR_OFF,
            0,
            0,
            Some(watch_timer_fired),
            &mut timer_context,
        )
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
        reported: RefCell::new(ReportedDown::default()),
        watched: RefCell::new(HashMap::new()),
        hardware_down: RefCell::new(HashSet::new()),
        let_go_of: RefCell::new(HashSet::new()),
        timer: Cell::new(None),
        key_is_up: hid_key_is_up,
        tap_through,
        sluice,
        own_modifiers: RefCell::new(OwnModifiers::default()),
        post: post_through_tap,
        clock: event_time,
        now: uptime_now,
        modifier_states: system_modifier_states,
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

    // The timer that reads the main keys reported down: out of the run loop
    // until a key is watched, so an idle tap thread still never wakes.
    let timer = new_watch_timer(ctx_ptr as *mut c_void);
    if let Some(timer) = &timer {
        // It joins the run loop while a key is watched
        // ([`CallbackCtx::arm_timer`]). No race: the run loop hasn't started.
        unsafe { (*ctx_ptr).timer.set(Some(NonNull::from(&**timer))) };
    }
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
    if let Some(timer) = &timer {
        timer.invalidate();
    }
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
thread_local! {
    /// The keycodes a test's HID system reads as up.
    static KEYS_UP: RefCell<Vec<u16>> = const { RefCell::new(Vec::new()) };
    /// How often a test read a key.
    static KEY_READS: Cell<usize> = const { Cell::new(0) };
    /// A test's now, in milliseconds on the events' clock.
    static NOW_MS: Cell<u64> = const { Cell::new(0) };
    /// The modifiers a test's system has down, the hardware's and the
    /// combined ones.
    static MODIFIER_STATES: Cell<(u64, u64)> = const { Cell::new((0, 0)) };
}

/// [`system_modifier_states`] in tests: what [`modifiers_down`] set,
/// nothing by default.
#[cfg(test)]
fn test_modifier_states() -> ModifierStates {
    let (hid, combined) = MODIFIER_STATES.with(Cell::get);
    ModifierStates {
        hid: CGEventFlags(hid),
        combined: CGEventFlags(combined),
    }
}

/// Set the modifiers a test's system has down: on the hardware, and
/// combined with what programs posted.
#[cfg(test)]
fn modifiers_down(hid: CGEventFlags, combined: CGEventFlags) {
    MODIFIER_STATES.with(|states| states.set((hid.0, combined.0)));
}

/// [`uptime_now`] in tests: what [`now_is`] set.
#[cfg(test)]
fn test_now() -> Duration {
    Duration::from_millis(NOW_MS.with(Cell::get))
}

/// Set a test's now to `ms` on the events' clock.
#[cfg(test)]
fn now_is(ms: u64) {
    NOW_MS.with(|now| now.set(ms));
}

/// [`hid_key_is_up`] in tests: what [`reads_up`] set, nothing by default.
#[cfg(test)]
fn test_key_is_up(keycode: u16) -> bool {
    KEY_READS.with(|reads| reads.set(reads.get() + 1));
    KEYS_UP.with(|k| k.borrow().contains(&keycode))
}

/// How often a test read a key.
#[cfg(test)]
fn key_reads() -> usize {
    KEY_READS.with(Cell::get)
}

#[cfg(test)]
fn reads_up(keycodes: &[u16]) {
    KEYS_UP.with(|k| *k.borrow_mut() = keycodes.to_vec());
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
            reported: RefCell::new(ReportedDown::default()),
            watched: RefCell::new(HashMap::new()),
            hardware_down: RefCell::new(HashSet::new()),
            let_go_of: RefCell::new(HashSet::new()),
            timer: Cell::new(None),
            key_is_up: test_key_is_up,
            tap_through: None,
            sluice: None,
            own_modifiers: RefCell::new(OwnModifiers::default()),
            post: post_through_tap,
            clock: event_time,
            now: test_now,
            modifier_states: test_modifier_states,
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
    const VK_RETURN: u16 = 0x24;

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
            reported: RefCell::new(ReportedDown::default()),
            watched: RefCell::new(HashMap::new()),
            hardware_down: RefCell::new(HashSet::new()),
            let_go_of: RefCell::new(HashSet::new()),
            timer: Cell::new(None),
            key_is_up: test_key_is_up,
            tap_through: None,
            sluice: None,
            own_modifiers: RefCell::new(OwnModifiers::default()),
            post: post_through_tap,
            clock: event_time,
            now: test_now,
            modifier_states: test_modifier_states,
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

    fn reported(rx: &Receiver<KeyEvent>) -> Vec<(Option<Key>, bool)> {
        rx.try_iter().map(|e| (e.key, e.is_key_down)).collect()
    }

    /// [`blocking_ctx`] on the events' own timestamps (nanoseconds).
    fn timed_ctx(hotkeys: &[&str]) -> (CallbackCtx, Receiver<KeyEvent>, BlockingHotkeys) {
        let (mut ctx, rx, set) = blocking_ctx(hotkeys);
        ctx.clock = |event| Duration::from_nanos(CGEvent::timestamp(Some(event)));
        (ctx, rx, set)
    }

    /// Who sent an event: the hardware (pid 0) or a program.
    const HW: i64 = 0;
    const PROGRAM: i64 = 4711;

    /// Deliver a keyboard event at `at_ms` from `pid`; whether it was blocked.
    fn send_key_at(
        ctx: &CallbackCtx,
        keycode: u16,
        phase: PressPhase,
        flags: CGEventFlags,
        at_ms: u64,
        pid: i64,
    ) -> bool {
        let event = CGEvent::new_keyboard_event(None, keycode, phase != PressPhase::Up)
            .expect("failed to create keyboard event");
        CGEvent::set_flags(Some(&event), flags);
        CGEvent::set_timestamp(Some(&event), at_ms * 1_000_000);
        CGEvent::set_integer_value_field(Some(&event), CGEventField::EventSourceUnixProcessID, pid);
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

    /// Deliver a mouse button event at `at_ms`.
    fn click_at(ctx: &CallbackCtx, event_type: CGEventType, flags: CGEventFlags, at_ms: u64) {
        let event = CGEvent::new(None).expect("failed to create CGEvent");
        CGEvent::set_type(Some(&event), event_type);
        CGEvent::set_flags(Some(&event), flags);
        CGEvent::set_timestamp(Some(&event), at_ms * 1_000_000);
        CGEvent::set_integer_value_field(Some(&event), CGEventField::EventSourceUnixProcessID, HW);
        unsafe {
            event_tap_callback(
                std::ptr::null_mut(),
                event_type,
                NonNull::from(&*event),
                ctx as *const CallbackCtx as *mut c_void,
            );
        }
    }

    const VK_CTRL: u16 = 0x3B;

    /// Deliver Ctrl's FlagsChanged at `at_ms`, down or up.
    fn ctrl_at(ctx: &CallbackCtx, down: bool, at_ms: u64) {
        let event = CGEvent::new_keyboard_event(None, VK_CTRL, down).expect("keyboard event");
        CGEvent::set_type(Some(&event), CGEventType::FlagsChanged);
        let flags = if down {
            CGEventFlags::MaskControl
        } else {
            CGEventFlags::empty()
        };
        CGEvent::set_flags(Some(&event), flags);
        CGEvent::set_timestamp(Some(&event), at_ms * 1_000_000);
        CGEvent::set_integer_value_field(Some(&event), CGEventField::EventSourceUnixProcessID, HW);
        unsafe {
            event_tap_callback(
                std::ptr::null_mut(),
                CGEventType::FlagsChanged,
                NonNull::from(&*event),
                ctx as *const CallbackCtx as *mut c_void,
            );
        }
    }

    fn keys_reported(rx: &Receiver<KeyEvent>) -> Vec<(Option<Key>, bool)> {
        reported(rx)
            .into_iter()
            .filter(|(key, _)| key.is_some())
            .collect()
    }

    /// The key-up of Return went missing (a locked screen, sleep): the
    /// timer's reading finds it up and reports it, once. Its first reading
    /// found Return down, so readings count for this press.
    #[test]
    fn a_main_key_found_up_is_reported_up_once() {
        let (ctx, rx, _set) = timed_ctx(&["Ctrl+Return"]);
        reads_up(&[]);
        send_key_at(&ctx, VK_RETURN, Down, CGEventFlags::MaskControl, 1_000, HW);
        assert_eq!(reported(&rx), vec![(Some(Key::Return), true)]);
        ctx.look_at_watched();
        assert!(reported(&rx).is_empty(), "Return is down");
        reads_up(&[VK_RETURN]);
        ctx.look_at_watched();
        assert_eq!(reported(&rx), vec![(Some(Key::Return), false)]);
        ctx.look_at_watched();
        assert!(reported(&rx).is_empty());
        assert!(ctx.watched.borrow().is_empty(), "nothing left to read");
        reads_up(&[]);
    }

    /// Only a hotkey's main key is watched, and only while it is reported
    /// down: typing reads nothing.
    #[test]
    fn only_a_hotkeys_main_key_held_is_read() {
        let (ctx, rx, _set) = timed_ctx(&["Ctrl+Return"]);
        reads_up(&[VK_A, VK_SPACE]);
        send_key_at(&ctx, VK_A, Down, CGEventFlags::empty(), 1_000, HW);
        send_key_at(&ctx, VK_SPACE, Down, CGEventFlags::empty(), 1_010, HW);
        assert!(ctx.watched.borrow().is_empty());
        let reads = key_reads();
        ctx.look_at_watched();
        assert_eq!(key_reads(), reads, "no key read");
        let _ = reported(&rx);
        send_key_at(&ctx, VK_RETURN, Down, CGEventFlags::MaskControl, 1_100, HW);
        send_key_at(&ctx, VK_RETURN, Up, CGEventFlags::MaskControl, 1_200, HW);
        assert!(ctx.watched.borrow().is_empty(), "its key-up came");
        reads_up(&[]);
    }

    /// A reading at the press that finds the key up, though no key-up came
    /// (a key a program pressed, a key past the HID table, a swallowed press
    /// if the HID system reads those so), counts for nothing: later
    /// readings end nothing, and the key's own key-up ends the hotkey.
    #[test]
    fn a_reading_that_finds_the_press_up_counts_for_nothing() {
        for pid in [HW, PROGRAM] {
            let (ctx, rx, _set) = timed_ctx(&["Ctrl+Return"]);
            reads_up(&[VK_RETURN]);
            ctrl_at(&ctx, true, 900);
            send_key_at(&ctx, VK_RETURN, Down, CGEventFlags::MaskControl, 1_000, pid);
            look_at(&ctx, 1_500);
            look_at(&ctx, 60_000);
            assert_eq!(keys_reported(&rx), vec![(Some(Key::Return), true)], "{pid}");
            send_key_at(&ctx, VK_RETURN, Up, CGEventFlags::MaskControl, 60_100, pid);
            assert_eq!(
                keys_reported(&rx),
                vec![(Some(Key::Return), false)],
                "{pid}"
            );
            reads_up(&[]);
        }
    }

    /// The reading at the press found the key up, maybe because macOS
    /// hadn't taken the press in yet; a later look that reads it down makes
    /// readings count from then on, and its reading up is the key-up.
    #[test]
    fn a_later_reading_down_makes_readings_count() {
        let (ctx, rx, _set) = ctrl_return_read_up(1_000);
        look_at(&ctx, 1_500);
        assert!(!return_released(&rx), "still read up: says nothing");
        reads_up(&[]);
        look_at(&ctx, 2_000);
        assert!(!return_released(&rx), "read down now");
        reads_up(&[VK_RETURN]);
        look_at(&ctx, 2_500);
        assert!(return_released(&rx), "read up after down: its key-up");
        assert!(ctx.watched.borrow().is_empty());
        reads_up(&[]);
    }

    /// A fresh press (no autorepeat) of a key still reported down: its
    /// key-up went missing, and is reported ahead of the press, where both
    /// presses came from the hardware. A program typing the same key while
    /// the person holds it ends nothing.
    #[test]
    fn a_fresh_press_reports_its_lost_key_up_only_where_both_came_from_the_hardware() {
        let (ctx, rx, _set) = timed_ctx(&["Opt+A"]);
        reads_up(&[]);
        send_key_at(&ctx, VK_A, Down, CGEventFlags::MaskAlternate, 1_000, HW);
        send_key_at(&ctx, VK_A, Repeat, CGEventFlags::MaskAlternate, 1_500, HW);
        assert_eq!(
            reported(&rx),
            vec![(Some(Key::A), true), (Some(Key::A), true)]
        );
        // The app types "a" while Opt+A is held: it passes, unreported.
        assert!(!send_key_at(
            &ctx,
            VK_A,
            Down,
            CGEventFlags::empty(),
            1_550,
            PROGRAM
        ));
        assert!(!send_key_at(
            &ctx,
            VK_A,
            Up,
            CGEventFlags::empty(),
            1_560,
            PROGRAM
        ));
        assert!(reported(&rx).is_empty());
        // The person's key-up was lost, then a fresh press.
        send_key_at(&ctx, VK_A, Down, CGEventFlags::MaskAlternate, 1_600, HW);
        assert_eq!(
            reported(&rx),
            vec![(Some(Key::A), false), (Some(Key::A), true)]
        );
    }

    const VK_TAB: u16 = 0x30;

    /// Ctrl+Return pressed at `at` with Ctrl, its reading at the press
    /// finding Return up although it is held: readings say nothing of it.
    fn ctrl_return_read_up(at: u64) -> (CallbackCtx, Receiver<KeyEvent>, BlockingHotkeys) {
        let (ctx, rx, set) = timed_ctx(&["Ctrl+Return"]);
        reads_up(&[VK_RETURN]);
        now_is(at - 100);
        ctrl_at(&ctx, true, at - 100);
        send_key_at(&ctx, VK_RETURN, Down, CGEventFlags::MaskControl, at, HW);
        (ctx, rx, set)
    }

    fn look_at(ctx: &CallbackCtx, ms: u64) {
        now_is(ms);
        ctx.look_at_watched();
    }

    fn return_released(rx: &Receiver<KeyEvent>) -> bool {
        keys_reported(rx).contains(&(Some(Key::Return), false))
    }

    /// Without a reading worth anything, Ctrl lifted before Return
    /// repeated ends nothing (the repeat may be off, or its delay longer):
    /// the hold lasts until Return's own key-up.
    #[test]
    fn a_modifier_lifted_before_the_key_repeated_ends_nothing() {
        let (ctx, rx, _set) = ctrl_return_read_up(1_000);
        ctrl_at(&ctx, false, 1_100);
        look_at(&ctx, 1_200);
        look_at(&ctx, 60_000);
        assert_eq!(keys_reported(&rx), vec![(Some(Key::Return), true)]);
        send_key_at(&ctx, VK_RETURN, Up, CGEventFlags::empty(), 60_100, HW);
        assert_eq!(keys_reported(&rx), vec![(Some(Key::Return), false)]);
        reads_up(&[]);
    }

    /// Tab typed while Return is held stops Return's repeats: Ctrl lifted
    /// after it ends nothing, however long Return stays silent.
    #[test]
    fn a_modifier_lifted_after_another_key_stopped_the_repeats_ends_nothing() {
        let (ctx, rx, _set) = ctrl_return_read_up(1_000);
        for at in [1_500, 1_550, 1_600] {
            send_key_at(&ctx, VK_RETURN, Repeat, CGEventFlags::MaskControl, at, HW);
        }
        send_key_at(&ctx, VK_TAB, Down, CGEventFlags::MaskControl, 1_620, HW);
        send_key_at(&ctx, VK_TAB, Up, CGEventFlags::MaskControl, 1_650, HW);
        ctrl_at(&ctx, false, 1_700);
        look_at(&ctx, 1_710);
        look_at(&ctx, 60_000);
        assert!(!return_released(&rx));
        reads_up(&[]);
    }

    /// Return repeating right up to Ctrl's lift, then silent: the hold ends
    /// once Return was silent for a second, not in a gap between repeats.
    #[test]
    fn a_key_repeating_up_to_the_lift_ends_after_a_second_of_silence() {
        let (ctx, rx, _set) = ctrl_return_read_up(1_000);
        for at in (1_500..=1_700).step_by(50) {
            send_key_at(&ctx, VK_RETURN, Repeat, CGEventFlags::MaskControl, at, HW);
        }
        ctrl_at(&ctx, false, 1_720);
        look_at(&ctx, 1_730);
        assert!(!return_released(&rx), "a gap between two repeats");
        send_key_at(&ctx, VK_RETURN, Repeat, CGEventFlags::empty(), 1_750, HW);
        look_at(&ctx, 2_700);
        assert!(!return_released(&rx), "silent for 950 ms");
        look_at(&ctx, 2_760);
        assert!(return_released(&rx), "silent for over a second");
        reads_up(&[]);
    }

    /// A slow repeat (1.8 s apart): silence counts against twice its gap.
    #[test]
    fn a_slow_repeat_waits_twice_its_gap() {
        let (ctx, rx, _set) = ctrl_return_read_up(1_000);
        send_key_at(
            &ctx,
            VK_RETURN,
            Repeat,
            CGEventFlags::MaskControl,
            2_800,
            HW,
        );
        send_key_at(
            &ctx,
            VK_RETURN,
            Repeat,
            CGEventFlags::MaskControl,
            4_600,
            HW,
        );
        ctrl_at(&ctx, false, 4_700);
        look_at(&ctx, 6_000);
        send_key_at(&ctx, VK_RETURN, Repeat, CGEventFlags::empty(), 6_400, HW);
        look_at(&ctx, 8_000);
        look_at(&ctx, 9_900);
        assert!(!return_released(&rx));
        look_at(&ctx, 10_100);
        assert!(return_released(&rx));
        reads_up(&[]);
    }

    /// A press that fires a hotkey reads its key at once, so a key-up lost
    /// within the first moments is found by the next look.
    #[test]
    fn a_press_that_fires_a_hotkey_is_read_at_once() {
        let (ctx, rx, _set) = timed_ctx(&["Ctrl+Return"]);
        reads_up(&[]);
        ctrl_at(&ctx, true, 900);
        let reads = key_reads();
        send_key_at(&ctx, VK_RETURN, Down, CGEventFlags::MaskControl, 1_000, HW);
        assert_eq!(key_reads(), reads + 1, "read at the press");
        reads_up(&[VK_RETURN]);
        look_at(&ctx, 1_100);
        assert!(return_released(&rx));
        reads_up(&[]);
    }

    /// A main key pressed without its combination is neither read nor
    /// watched; once a repeat fires the combination, it is read then.
    #[test]
    fn a_main_key_is_read_only_once_it_fires_its_hotkey() {
        let (ctx, _rx, _set) = timed_ctx(&["Ctrl+Return"]);
        reads_up(&[]);
        let reads = key_reads();
        send_key_at(&ctx, VK_RETURN, Down, CGEventFlags::empty(), 1_000, HW);
        assert!(ctx.watched.borrow().is_empty());
        assert_eq!(key_reads(), reads);
        ctrl_at(&ctx, true, 1_100);
        send_key_at(
            &ctx,
            VK_RETURN,
            Repeat,
            CGEventFlags::MaskControl,
            1_500,
            HW,
        );
        assert!(ctx.watched.borrow().contains_key(&VK_RETURN));
        assert_eq!(key_reads(), reads + 1);
    }

    /// Ctrl+Return held on the hardware, Ctrl lifted, the app sends Return
    /// (the previous dictation's key): its key-down and key-up pass
    /// unreported and decide nothing, and the person's repeats stay blocked.
    #[test]
    fn a_programs_events_of_a_key_held_on_the_hardware_pass_untouched() {
        let (ctx, rx, _set) = timed_ctx(&["Ctrl+Return"]);
        reads_up(&[]);
        ctrl_at(&ctx, true, 900);
        assert!(send_key_at(
            &ctx,
            VK_RETURN,
            Down,
            CGEventFlags::MaskControl,
            1_000,
            HW
        ));
        ctrl_at(&ctx, false, 1_100);
        assert!(send_key_at(
            &ctx,
            VK_RETURN,
            Repeat,
            CGEventFlags::empty(),
            1_500,
            HW
        ));
        let _ = keys_reported(&rx);
        assert!(!send_key_at(
            &ctx,
            VK_RETURN,
            Down,
            CGEventFlags::empty(),
            1_550,
            PROGRAM
        ));
        assert!(!send_key_at(
            &ctx,
            VK_RETURN,
            Up,
            CGEventFlags::empty(),
            1_560,
            PROGRAM
        ));
        assert!(keys_reported(&rx).is_empty(), "nothing reported");
        assert!(
            send_key_at(&ctx, VK_RETURN, Repeat, CGEventFlags::empty(), 1_600, HW),
            "the person's repeat stays blocked"
        );
        assert!(send_key_at(
            &ctx,
            VK_RETURN,
            Up,
            CGEventFlags::empty(),
            1_700,
            HW
        ));
        assert_eq!(
            keys_reported(&rx),
            vec![(Some(Key::Return), true), (Some(Key::Return), false)]
        );
    }

    /// The timer rests outside the run loop while nothing is watched, so a
    /// dead tap's run loop has nothing left to run.
    #[test]
    fn the_watch_timer_is_in_the_run_loop_only_while_a_key_is_watched() {
        thread::spawn(|| {
            let (ctx, _rx, _set) = timed_ctx(&["Ctrl+Return"]);
            reads_up(&[]);
            let timer = new_watch_timer(&ctx as *const CallbackCtx as *mut c_void).expect("timer");
            ctx.timer.set(Some(NonNull::from(&*timer)));
            let rl = CFRunLoop::current().expect("run loop");
            let mode = unsafe { objc2_core_foundation::kCFRunLoopDefaultMode };
            assert!(!rl.contains_timer(Some(&timer), mode));
            ctrl_at(&ctx, true, 900);
            send_key_at(&ctx, VK_RETURN, Down, CGEventFlags::MaskControl, 1_000, HW);
            assert!(rl.contains_timer(Some(&timer), mode), "watching");
            send_key_at(&ctx, VK_RETURN, Up, CGEventFlags::MaskControl, 1_100, HW);
            look_at(&ctx, 1_200);
            assert!(!rl.contains_timer(Some(&timer), mode), "resting");
            timer.invalidate();
        })
        .join()
        .expect("test thread");
    }

    /// The person's Return alone lost its key-up (Secure Input came on), so
    /// the hardware holds it for the listener; a program then posts
    /// Ctrl+Return (a Stream Deck, Keyboard Maestro): its key-up ends its
    /// hotkey, and its next post is blocked and reported again.
    #[test]
    fn a_programs_hotkey_ends_at_its_own_key_up_after_a_lost_key_up_on_the_hardware() {
        let (ctx, rx, _set) = timed_ctx(&["Ctrl+Return"]);
        reads_up(&[VK_RETURN]);
        send_key_at(&ctx, VK_RETURN, Down, CGEventFlags::empty(), 1_000, HW);
        let _ = keys_reported(&rx);
        for at in [2_000, 11_000] {
            ctrl_at(&ctx, true, at);
            let down = send_key_at(
                &ctx,
                VK_RETURN,
                Down,
                CGEventFlags::MaskControl,
                at + 100,
                PROGRAM,
            );
            let up = send_key_at(
                &ctx,
                VK_RETURN,
                Up,
                CGEventFlags::MaskControl,
                at + 150,
                PROGRAM,
            );
            ctrl_at(&ctx, false, at + 200);
            look_at(&ctx, at + 5_000);
            assert!(down && up, "blocked at {at}");
            assert_eq!(
                keys_reported(&rx),
                vec![(Some(Key::Return), true), (Some(Key::Return), false)],
                "at {at}"
            );
        }
        reads_up(&[]);
    }

    /// Return's repeats stopped for a second after Ctrl's lift, so a look
    /// counted it as let go of; its repeats that come after are reported to
    /// nobody (the manager would fire Ctrl+Return anew), nor its key-up,
    /// and a fresh press is a press again.
    #[test]
    fn a_repeat_after_a_look_let_go_of_its_key_fires_nothing() {
        let (ctx, rx, _set) = ctrl_return_read_up(1_000);
        send_key_at(
            &ctx,
            VK_RETURN,
            Repeat,
            CGEventFlags::MaskControl,
            1_500,
            HW,
        );
        ctrl_at(&ctx, false, 1_550);
        let _ = keys_reported(&rx);
        look_at(&ctx, 3_000);
        assert_eq!(keys_reported(&rx), vec![(Some(Key::Return), false)]);
        ctrl_at(&ctx, true, 3_100);
        let blocked = send_key_at(
            &ctx,
            VK_RETURN,
            Repeat,
            CGEventFlags::MaskControl,
            3_200,
            HW,
        );
        send_key_at(&ctx, VK_RETURN, Up, CGEventFlags::MaskControl, 3_300, HW);
        assert!(blocked, "still the blocked press");
        assert_eq!(keys_reported(&rx), vec![]);
        send_key_at(&ctx, VK_RETURN, Down, CGEventFlags::MaskControl, 4_000, HW);
        assert_eq!(keys_reported(&rx), vec![(Some(Key::Return), true)]);
        reads_up(&[]);
    }

    /// A key whose readings count for nothing (a program holds Ctrl+Return)
    /// is read for ten seconds after it was last heard, then the timer
    /// rests; a repeat or a modifier lifted wakes it.
    #[test]
    fn the_timer_rests_for_a_key_no_look_can_end() {
        thread::spawn(|| {
            let (ctx, _rx, _set) = timed_ctx(&["Ctrl+Return"]);
            reads_up(&[VK_RETURN]);
            let timer = new_watch_timer(&ctx as *const CallbackCtx as *mut c_void).expect("timer");
            ctx.timer.set(Some(NonNull::from(&*timer)));
            let rl = CFRunLoop::current().expect("run loop");
            let mode = unsafe { objc2_core_foundation::kCFRunLoopDefaultMode };
            ctrl_at(&ctx, true, 900);
            send_key_at(
                &ctx,
                VK_RETURN,
                Down,
                CGEventFlags::MaskControl,
                1_000,
                PROGRAM,
            );
            look_at(&ctx, 10_900);
            assert!(rl.contains_timer(Some(&timer), mode), "within ten seconds");
            look_at(&ctx, 11_100);
            assert!(!rl.contains_timer(Some(&timer), mode), "resting");
            send_key_at(
                &ctx,
                VK_RETURN,
                Repeat,
                CGEventFlags::MaskControl,
                12_000,
                PROGRAM,
            );
            assert!(rl.contains_timer(Some(&timer), mode), "a repeat wakes it");
            look_at(&ctx, 22_100);
            assert!(!rl.contains_timer(Some(&timer), mode), "resting again");
            ctrl_at(&ctx, false, 22_200);
            assert!(
                rl.contains_timer(Some(&timer), mode),
                "Ctrl lifted while it repeats"
            );
            timer.invalidate();
            reads_up(&[]);
        })
        .join()
        .expect("test thread");
    }

    /// The listener writes no log line: one at a key's press would tell
    /// when a key without a modifier was typed (Space as a tap-through
    /// hotkey), whatever level it had.
    #[test]
    fn the_listener_logs_nothing() {
        let source = include_str!("listener.rs");
        assert!(!source.contains(concat!("log", "::")));
    }

    unsafe extern "C-unwind" fn noop_port(
        _port: *mut CFMachPort,
        _msg: *mut c_void,
        _size: objc2_core_foundation::CFIndex,
        _info: *mut c_void,
    ) {
    }

    /// The tap's port died while a key is watched: the timer stops the run
    /// loop, so the listener's thread ends instead of waiting on a timer.
    #[test]
    fn a_dead_tap_stops_the_run_loop_at_the_timer() {
        let result = thread::spawn(|| {
            let (ctx, _rx, _set) = timed_ctx(&["Ctrl+Return"]);
            reads_up(&[]);
            let mut port_context = objc2_core_foundation::CFMachPortContext {
                version: 0,
                info: std::ptr::null_mut(),
                retain: None,
                release: None,
                copyDescription: None,
            };
            let port = unsafe {
                CFMachPort::new(
                    None,
                    Some(noop_port),
                    &mut port_context,
                    std::ptr::null_mut(),
                )
            }
            .expect("port");
            ctx.tap.set(Some(NonNull::from(&*port)));
            let timer = new_watch_timer(&ctx as *const CallbackCtx as *mut c_void).expect("timer");
            ctx.timer.set(Some(NonNull::from(&*timer)));
            ctrl_at(&ctx, true, 900);
            send_key_at(&ctx, VK_RETURN, Down, CGEventFlags::MaskControl, 1_000, HW);
            port.invalidate();
            let result = CFRunLoop::run_in_mode(
                unsafe { objc2_core_foundation::kCFRunLoopDefaultMode },
                3.0,
                false,
            );
            timer.invalidate();
            result.0
        })
        .join()
        .expect("test thread");
        assert_eq!(result, objc2_core_foundation::CFRunLoopRunResult::Stopped.0);
    }

    /// Space down first (to the app), Ctrl, Space's repeat fires
    /// Ctrl+Space, Ctrl up: Space's repeats type nothing while the hotkey
    /// is held, and its key-up passes, as its key-down did.
    #[test]
    fn a_press_whose_repeat_fired_a_hotkey_keeps_its_repeats_from_the_app() {
        let (ctx, _rx, _set) = timed_ctx(&["Ctrl+Space"]);
        assert!(!send_key_at(
            &ctx,
            VK_SPACE,
            Down,
            CGEventFlags::empty(),
            0,
            HW
        ));
        ctrl_at(&ctx, true, 10);
        assert!(send_key_at(
            &ctx,
            VK_SPACE,
            Repeat,
            CGEventFlags::MaskControl,
            500,
            HW
        ));
        ctrl_at(&ctx, false, 520);
        assert!(
            send_key_at(&ctx, VK_SPACE, Repeat, CGEventFlags::empty(), 540, HW),
            "a space typed during the recording"
        );
        assert!(!send_key_at(
            &ctx,
            VK_SPACE,
            Up,
            CGEventFlags::empty(),
            900,
            HW
        ));
    }

    /// A disabled tap forgets only the decisions of keys let go of: Space,
    /// blocked as Ctrl+Space and still held, keeps its repeats and key-up
    /// blocked once Ctrl is gone.
    #[test]
    fn a_disabled_tap_keeps_the_decision_of_a_key_still_held() {
        let (ctx, _rx, _set) = timed_ctx(&["Ctrl+Space"]);
        reads_up(&[]);
        ctrl_at(&ctx, true, 0);
        assert!(send_key_at(
            &ctx,
            VK_SPACE,
            Down,
            CGEventFlags::MaskControl,
            10,
            HW
        ));
        ctrl_at(&ctx, false, 100);
        deliver_tap_disabled(&ctx, CGEventType::TapDisabledByTimeout);
        assert!(
            send_key_at(&ctx, VK_SPACE, Repeat, CGEventFlags::empty(), 600, HW),
            "repeat leaked"
        );
        assert!(
            send_key_at(&ctx, VK_SPACE, Up, CGEventFlags::empty(), 900, HW),
            "key-up leaked"
        );
    }

    /// Ctrl+right click held, Ctrl lifted first: the button's release is
    /// still reported, so the hotkey on it ends with the button; a click
    /// alone stays unreported.
    #[test]
    fn a_click_whose_modifier_went_up_first_reports_its_release() {
        let (ctx, rx, _set) = timed_ctx(&["Ctrl+MouseRight"]);
        click_at(
            &ctx,
            CGEventType::RightMouseDown,
            CGEventFlags::MaskControl,
            1_000,
        );
        assert_eq!(reported(&rx), vec![(Some(Key::MouseRight), true)]);
        click_at(
            &ctx,
            CGEventType::RightMouseUp,
            CGEventFlags::empty(),
            1_200,
        );
        assert_eq!(reported(&rx), vec![(Some(Key::MouseRight), false)]);
        click_at(
            &ctx,
            CGEventType::RightMouseDown,
            CGEventFlags::empty(),
            1_300,
        );
        click_at(
            &ctx,
            CGEventType::RightMouseUp,
            CGEventFlags::empty(),
            1_400,
        );
        assert!(reported(&rx).is_empty());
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

    /// A disabled tap may have missed a key-up: the decision of a key
    /// found up is forgotten, so its next events are judged anew.
    #[test]
    fn tap_disable_forgets_the_decisions_of_keys_found_up() {
        let (ctx, _rx, _set) = blocking_ctx(&["Cmd+Space"]);
        assert!(send_key(&ctx, VK_SPACE, Down, CGEventFlags::MaskCommand));
        reads_up(&[VK_SPACE]);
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
            reported: RefCell::new(ReportedDown::default()),
            watched: RefCell::new(HashMap::new()),
            hardware_down: RefCell::new(HashSet::new()),
            let_go_of: RefCell::new(HashSet::new()),
            timer: Cell::new(None),
            key_is_up: test_key_is_up,
            tap_through: None,
            sluice: None,
            own_modifiers: RefCell::new(OwnModifiers::default()),
            post: post_through_tap,
            clock: event_time,
            now: test_now,
            modifier_states: test_modifier_states,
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
        deliver(&ctx, &rx, CGEventType::KeyUp, KC_A, 0, own());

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
        /// The flags of each event in [`POSTED`], in the same order.
        static POSTED_FLAGS: RefCell<Vec<CGEventFlags>> = const { RefCell::new(Vec::new()) };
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
        POSTED_FLAGS.with(|p| p.borrow_mut().push(CGEvent::flags(Some(event))));
    }

    fn posted() -> Vec<Posted> {
        posted_with_flags().into_iter().map(|(p, _)| p).collect()
    }

    /// [`posted`] with each event's flags.
    fn posted_with_flags() -> Vec<(Posted, CGEventFlags)> {
        let flags: Vec<CGEventFlags> = POSTED_FLAGS.with(|p| p.borrow_mut().drain(..).collect());
        POSTED.with(|p| p.borrow_mut().drain(..).zip(flags).collect())
    }

    /// The test events carry their time in nanoseconds.
    fn raw_clock(event: &CGEvent) -> Duration {
        Duration::from_nanos(CGEvent::timestamp(Some(event)))
    }

    struct Rig {
        ctx: CallbackCtx,
        reports: Arc<Mutex<Vec<TapEvent>>>,
        /// What the manager hears.
        heard: mpsc::Receiver<KeyEvent>,
    }

    impl Rig {
        fn new(tap_through: &str, blocking: &[&str]) -> Self {
            Self::with(tap_through, blocking, TapShared::default())
        }

        /// A rig whose tap-through is paused: a press is the hotkey's at
        /// once.
        fn paused(tap_through: &str) -> Self {
            Self::with(
                tap_through,
                &[],
                TapShared::with_pause(Arc::new(AtomicBool::new(true))),
            )
        }

        fn with(
            tap_through: &str,
            blocking: &[&str],
            shared: TapShared<Option<HeldEvent>>,
        ) -> Self {
            posted();
            let (tx, heard) = mpsc::channel();
            let blocking: BlockingHotkeys = Arc::new(Mutex::new(
                blocking.iter().map(|h| h.parse().unwrap()).collect(),
            ));
            let hotkeys: TapThroughHotkeys = Arc::new(Mutex::new(std::collections::HashMap::new()));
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
                reported: RefCell::new(ReportedDown::default()),
                watched: RefCell::new(HashMap::new()),
                hardware_down: RefCell::new(HashSet::new()),
                let_go_of: RefCell::new(HashSet::new()),
                timer: Cell::new(None),
                key_is_up: test_key_is_up,
                tap_through: Some(MacTap {
                    hotkeys,
                    shared: Arc::new(shared),
                    report,
                }),
                sluice: None,
                own_modifiers: RefCell::new(OwnModifiers::default()),
                post: record_post,
                clock: raw_clock,
                now: test_now,
                modifier_states: test_modifier_states,
            };
            Self {
                ctx,
                reports,
                heard,
            }
        }

        /// What the manager heard since the last look.
        fn heard(&self) -> Vec<KeyEvent> {
            self.heard.try_iter().collect()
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
            self.send_seen(source_pid, event_type, keycode, autorepeat, flags, at_ms)
                .0
        }

        /// [`Rig::send_from`], with the flags the event has once the tap
        /// let it go on: what the application gets of an event that passes.
        fn send_seen(
            &self,
            source_pid: i64,
            event_type: CGEventType,
            keycode: u16,
            autorepeat: bool,
            flags: CGEventFlags,
            at_ms: u64,
        ) -> (bool, CGEventFlags) {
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
            (returned.is_null(), CGEvent::flags(Some(&event)))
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

    /// A tap-through hold whose key-up was lost (a locked screen) ends once
    /// the timer reads its key up.
    #[test]
    fn a_tap_through_hold_whose_key_up_was_lost_ends_when_its_key_reads_up() {
        reads_up(&[]);
        let rig = Rig::new("Ctrl+Space", &[]);
        assert!(rig.send(
            CGEventType::KeyDown,
            VK_SPACE,
            false,
            CGEventFlags::MaskControl,
            10
        ));
        rig.ctx.look_at_watched();
        rig.hold_time_passes();
        assert_eq!(rig.phases(), vec![TapPhase::Pressed, TapPhase::Held]);
        reads_up(&[VK_SPACE]);
        rig.ctx.look_at_watched();
        assert_eq!(rig.phases(), vec![TapPhase::Released]);
        rig.ctx.look_at_watched();
        assert!(rig.phases().is_empty());
        reads_up(&[]);
    }

    /// A press still held back when the timer reads its key up stays
    /// watched: its hold time makes it a hold, and the next look ends that.
    #[test]
    fn a_held_back_press_found_up_ends_once_its_hold_time_made_it_a_hold() {
        reads_up(&[]);
        let rig = Rig::new("Ctrl+Space", &[]);
        assert!(rig.send(
            CGEventType::KeyDown,
            VK_SPACE,
            false,
            CGEventFlags::MaskControl,
            10
        ));
        reads_up(&[VK_SPACE]);
        rig.ctx.look_at_watched();
        assert_eq!(rig.phases(), vec![TapPhase::Pressed]);
        rig.hold_time_passes();
        assert_eq!(rig.phases(), vec![TapPhase::Held]);
        rig.ctx.look_at_watched();
        assert_eq!(rig.phases(), vec![TapPhase::Released]);
        reads_up(&[]);
    }

    /// Tap-through paused: a press is a hold at once. Its key-up lost, a
    /// fresh press on the hardware ends the old hold and is a hold of its
    /// own, which its key-up ends.
    #[test]
    fn a_fresh_press_after_a_lost_key_up_is_a_hold_of_its_own() {
        reads_up(&[]);
        let rig = Rig::paused("Ctrl+Space");
        assert!(rig.send(
            CGEventType::KeyDown,
            VK_SPACE,
            false,
            CGEventFlags::MaskControl,
            10
        ));
        assert_eq!(rig.phases(), vec![TapPhase::Pressed, TapPhase::Held]);
        assert!(rig.send(
            CGEventType::KeyDown,
            VK_SPACE,
            false,
            CGEventFlags::MaskControl,
            2_000
        ));
        assert_eq!(
            rig.phases(),
            vec![TapPhase::Released, TapPhase::Pressed, TapPhase::Held]
        );
        assert!(rig.key(VK_SPACE, Up, 2_500));
        assert_eq!(rig.phases(), vec![TapPhase::Released]);
    }

    /// Ctrl+Space as a tap-through hold: Ctrl lifted (and pressed again)
    /// before the hold time decides nothing, the hold time makes it the
    /// hotkey's, and Space's key-up ends it.
    #[test]
    fn lifting_the_modifier_of_a_held_back_combination_decides_nothing() {
        const VK_CONTROL: u16 = 0x3B;
        let rig = Rig::new("Ctrl+Space", &[]);
        let ctrl = |down: bool, at: u64| {
            let flags = if down {
                CGEventFlags::MaskControl
            } else {
                CGEventFlags::empty()
            };
            rig.send(CGEventType::FlagsChanged, VK_CONTROL, false, flags, at)
        };
        assert!(!ctrl(true, 0));
        assert!(rig.send(
            CGEventType::KeyDown,
            VK_SPACE,
            false,
            CGEventFlags::MaskControl,
            10
        ));
        assert!(!ctrl(false, 60), "Ctrl's own release passes");
        assert!(!ctrl(true, 120));
        assert!(!ctrl(false, 180));
        assert!(posted().is_empty(), "nothing went out as a tap");
        assert_eq!(rig.phases(), vec![TapPhase::Pressed]);
        rig.hold_time_passes();
        assert_eq!(rig.phases(), vec![TapPhase::Held]);
        assert!(rig.key(VK_SPACE, Up, 900), "its key-up stays ours");
        assert_eq!(rig.phases(), vec![TapPhase::Released]);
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

    /// A rig whose tap-through hotkey is Space, with a sluice closed
    /// unless `open`: a hold key on Space while a dictation is processed.
    fn sluiced_space(open: bool) -> (Rig, MacSluice) {
        let mut rig = Rig::new("Space", &[]);
        let shared: MacSluice = Arc::new(SluiceShared::new());
        if !open {
            shared.state.lock().unwrap().close(Instant::now());
        }
        rig.ctx.sluice = Some(Arc::clone(&shared));
        (rig, shared)
    }

    /// What the sluice holds, posted as its opening would post it.
    fn let_out_on_opening(rig: &Rig, shared: &MacSluice) -> Vec<Posted> {
        let out = shared.state.lock().unwrap().forget();
        rig.ctx.post_replays(std::ptr::null_mut(), out);
        posted()
    }

    #[test]
    fn a_space_tapped_while_the_sluice_holds_waits_behind_what_was_typed() {
        let (rig, shared) = sluiced_space(false);
        assert!(rig.key(VK_A, Down, 0), "A is held");
        assert!(rig.key(VK_A, Up, 10));
        assert!(rig.key(VK_SPACE, Down, 100), "Space is held back");
        assert!(rig.key(VK_SPACE, Up, 150), "its key-up waits with it");
        assert_eq!(rig.phases(), vec![TapPhase::Pressed, TapPhase::Tapped]);
        assert_eq!(posted(), vec![], "nothing reached the application yet");
        assert_eq!(
            shared.state.lock().unwrap().state(),
            SluiceState::Closed { held: 4 }
        );
        assert_eq!(
            let_out_on_opening(&rig, &shared),
            vec![
                (VK_A, true, false, true),
                (VK_A, false, false, true),
                (VK_SPACE, true, false, true),
                (VK_SPACE, false, false, true),
            ]
        );
    }

    #[test]
    fn a_space_cut_short_by_a_letter_while_the_sluice_holds_keeps_its_place() {
        let (rig, shared) = sluiced_space(false);
        assert!(rig.key(VK_SPACE, Down, 0));
        assert!(rig.key(VK_A, Down, 50), "A goes down: Space was a tap");
        assert!(rig.key(VK_SPACE, Up, 80));
        assert!(rig.key(VK_A, Up, 90));
        assert_eq!(posted(), vec![]);
        assert_eq!(
            let_out_on_opening(&rig, &shared),
            vec![
                (VK_SPACE, true, false, true),
                (VK_A, true, false, true),
                (VK_SPACE, false, false, true),
                (VK_A, false, false, true),
            ]
        );
    }

    #[test]
    fn a_space_tapped_with_its_repeats_while_the_sluice_holds_types_each() {
        let (rig, shared) = sluiced_space(false);
        assert!(rig.key(VK_SPACE, Down, 0));
        assert!(rig.key(VK_SPACE, Repeat, 225));
        assert!(rig.key(VK_SPACE, Up, 240));
        assert_eq!(posted(), vec![]);
        assert_eq!(
            let_out_on_opening(&rig, &shared),
            vec![
                (VK_SPACE, true, false, true),
                (VK_SPACE, false, false, true),
                (VK_SPACE, true, false, true),
                (VK_SPACE, false, false, true),
            ]
        );
    }

    #[test]
    fn a_space_held_while_the_sluice_holds_is_the_hotkeys_and_holds_nothing() {
        let (rig, shared) = sluiced_space(false);
        assert!(rig.key(VK_SPACE, Down, 0));
        rig.hold_time_passes();
        assert!(rig.key(VK_SPACE, Up, 900));
        assert_eq!(
            rig.phases(),
            vec![TapPhase::Pressed, TapPhase::Held, TapPhase::Released]
        );
        assert_eq!(posted(), vec![]);
        assert_eq!(
            shared.state.lock().unwrap().state(),
            SluiceState::Closed { held: 0 }
        );
    }

    #[test]
    fn a_space_tapped_while_the_sluice_is_open_goes_out_at_once() {
        let (rig, shared) = sluiced_space(true);
        assert!(rig.key(VK_SPACE, Down, 0));
        assert!(rig.key(VK_SPACE, Up, 50), "its key-up follows as a copy");
        assert_eq!(
            posted(),
            vec![
                (VK_SPACE, true, false, true),
                (VK_SPACE, false, false, true),
            ]
        );
        assert_eq!(shared.state.lock().unwrap().state(), SluiceState::Open);
    }

    #[test]
    fn a_tap_disabled_while_a_space_is_held_back_keeps_the_typed_order() {
        let (rig, _shared) = sluiced_space(false);
        assert!(rig.key(VK_A, Down, 0));
        assert!(rig.key(VK_SPACE, Down, 100));
        rig.send(
            CGEventType::TapDisabledByTimeout,
            0,
            false,
            CGEventFlags::empty(),
            120,
        );
        assert_eq!(
            posted(),
            vec![(VK_A, true, false, true), (VK_SPACE, true, false, true)],
            "A first, as typed"
        );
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
    fn a_tap_through_trigger_s_hold_closes_the_sluice_as_it_is_reported() {
        let shared: MacSluice = Arc::new(SluiceShared::new());
        let space: Hotkey = "Space".parse().unwrap();
        shared.triggers.lock().unwrap().insert(space);
        let heard = Arc::new(Mutex::new(Vec::new()));
        let report: TapReporter = {
            let heard = Arc::clone(&heard);
            let shared = Arc::clone(&shared);
            // What the manager hears comes after the close.
            Arc::new(move |e: TapEvent| {
                heard
                    .lock()
                    .unwrap()
                    .push((e.phase, shared.state.lock().unwrap().state()));
            })
        };
        let report = close_on_held(report, Arc::clone(&shared));
        report(TapEvent {
            hotkey: space,
            phase: TapPhase::Pressed,
        });
        report(TapEvent {
            hotkey: space,
            phase: TapPhase::Held,
        });
        assert_eq!(
            *heard.lock().unwrap(),
            vec![
                (TapPhase::Pressed, SluiceState::Open),
                (TapPhase::Held, SluiceState::Closed { held: 0 }),
            ],
            "a typed space closes nothing; the hold closes before it is told"
        );
    }

    #[test]
    fn a_tap_through_hotkey_that_is_no_trigger_closes_nothing_at_its_hold() {
        let shared: MacSluice = Arc::new(SluiceShared::new());
        shared
            .triggers
            .lock()
            .unwrap()
            .insert("F19".parse().unwrap());
        let report = close_on_held(Arc::new(|_| {}), Arc::clone(&shared));
        report(TapEvent {
            hotkey: "Space".parse().unwrap(),
            phase: TapPhase::Held,
        });
        assert_eq!(shared.state.lock().unwrap().state(), SluiceState::Open);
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

    const VK_COMMAND: u16 = 0x37;
    const VK_LEFT_SHIFT: u16 = 0x38;

    /// The caller's paste as Enigo sends it on macOS: ⌘ down, V down and
    /// up, ⌘ up, each posted by this process with the flags Enigo sets, ⌘
    /// as `modifier_as` (the tap sees a flags change; a key-down and key-up
    /// of the modifier's code where the system leaves it as posted). Around
    /// it, `during` runs while ⌘ is down, as a key typed in that moment.
    fn own_paste(rig: &Rig, modifier_as: CGEventType, at_ms: u64, during: impl FnOnce(u64)) {
        let (down, up) = if modifier_as == CGEventType::FlagsChanged {
            (CGEventType::FlagsChanged, CGEventType::FlagsChanged)
        } else {
            (CGEventType::KeyDown, CGEventType::KeyUp)
        };
        let cmd = CGEventFlags::MaskCommand;
        rig.send_from(this_process(), down, VK_COMMAND, false, cmd, at_ms);
        rig.send_from(
            this_process(),
            CGEventType::KeyDown,
            VK_V,
            false,
            cmd,
            at_ms + 1,
        );
        during(at_ms + 2);
        rig.send_from(
            this_process(),
            CGEventType::KeyUp,
            VK_V,
            false,
            cmd,
            at_ms + 3,
        );
        rig.send_from(
            this_process(),
            up,
            VK_COMMAND,
            false,
            CGEventFlags::empty(),
            at_ms + 4,
        );
    }

    /// A closed sluice as DanyWhere sets it: a key with ⌘ or ⌃ waits in
    /// order like any other.
    fn sluiced_as_a_dictation() -> (Rig, MacSluice) {
        let (rig, shared) = sluiced(&[], false);
        shared.state.lock().unwrap().set_config(SluiceConfig {
            commands: crate::sluice::Interrupt::Hold,
            clicks: crate::sluice::Interrupt::FlushFirst,
            ..SluiceConfig::default()
        });
        (rig, shared)
    }

    /// What a closed sluice lets out, posted, with each event's flags.
    fn let_out(rig: &Rig, shared: &MacSluice) -> Vec<(Posted, CGEventFlags)> {
        posted();
        let out = shared.state.lock().unwrap().forget();
        rig.ctx.post_replays(std::ptr::null_mut(), out);
        posted_with_flags()
    }

    const PERSONS_MODIFIERS: [CGEventFlags; 4] = [
        CGEventFlags::MaskCommand,
        CGEventFlags::MaskControl,
        CGEventFlags::MaskAlternate,
        CGEventFlags::MaskShift,
    ];

    fn person_modifiers(flags: CGEventFlags) -> Vec<CGEventFlags> {
        PERSONS_MODIFIERS
            .into_iter()
            .filter(|m| flags.contains(*m))
            .collect()
    }

    #[test]
    fn a_key_typed_during_the_callers_paste_goes_out_without_its_command() {
        for modifier_as in [CGEventType::FlagsChanged, CGEventType::KeyDown] {
            let (rig, shared) = sluiced_as_a_dictation();
            own_paste(&rig, modifier_as, 0, |at| {
                // The hardware's "a" carries the ⌘ the system has down: the
                // caller's.
                assert!(
                    rig.send(
                        CGEventType::KeyDown,
                        VK_A,
                        false,
                        CGEventFlags::MaskCommand,
                        at
                    ),
                    "held"
                );
            });
            assert!(rig.send(CGEventType::KeyUp, VK_A, false, CGEventFlags::empty(), 10));
            let out = let_out(&rig, &shared);
            assert_eq!(
                out.iter().map(|(p, _)| *p).collect::<Vec<_>>(),
                vec![(VK_A, true, false, true), (VK_A, false, false, true)],
                "{modifier_as:?}"
            );
            for (p, flags) in out {
                assert_eq!(
                    person_modifiers(flags),
                    vec![],
                    "{modifier_as:?}: {p:?} goes out as typed, without the caller's ⌘"
                );
            }
        }
    }

    #[test]
    fn a_key_typed_during_the_callers_paste_keeps_the_persons_own_modifiers() {
        let (rig, shared) = sluiced_as_a_dictation();
        // The person holds Shift (the hardware's flags change)...
        rig.send(
            CGEventType::FlagsChanged,
            VK_LEFT_SHIFT,
            false,
            CGEventFlags::MaskShift,
            0,
        );
        own_paste(&rig, CGEventType::FlagsChanged, 10, |at| {
            // ...and types "A" while the caller's ⌘ is down too.
            rig.send(
                CGEventType::KeyDown,
                VK_A,
                false,
                CGEventFlags::MaskShift | CGEventFlags::MaskCommand,
                at,
            );
        });
        let out = let_out(&rig, &shared);
        assert_eq!(out.len(), 1);
        assert_eq!(person_modifiers(out[0].1), vec![CGEventFlags::MaskShift]);
    }

    #[test]
    fn a_command_the_person_holds_through_the_callers_paste_stays_theirs() {
        let (rig, shared) = sluiced_as_a_dictation();
        // The person's ⌘ goes down before the caller's paste...
        rig.send(
            CGEventType::FlagsChanged,
            VK_COMMAND,
            false,
            CGEventFlags::MaskCommand,
            0,
        );
        rig.send_from(
            this_process(),
            CGEventType::FlagsChanged,
            VK_COMMAND,
            false,
            CGEventFlags::MaskCommand,
            10,
        );
        rig.send(
            CGEventType::KeyDown,
            VK_A,
            false,
            CGEventFlags::MaskCommand,
            12,
        );
        // ...and the caller's ⌘ goes up while the person's stays down.
        rig.send_from(
            this_process(),
            CGEventType::FlagsChanged,
            VK_COMMAND,
            false,
            CGEventFlags::empty(),
            14,
        );
        rig.send(
            CGEventType::KeyDown,
            VK_C,
            false,
            CGEventFlags::MaskCommand,
            16,
        );
        let out = let_out(&rig, &shared);
        assert_eq!(out.len(), 2, "{out:?}");
        for (p, flags) in out {
            assert_eq!(
                person_modifiers(flags),
                vec![CGEventFlags::MaskCommand],
                "{p:?}: the person's ⌘ stays"
            );
        }
    }

    #[test]
    fn a_command_the_person_presses_after_the_callers_paste_is_theirs() {
        let (rig, shared) = sluiced_as_a_dictation();
        own_paste(&rig, CGEventType::FlagsChanged, 0, |_| {});
        rig.send(
            CGEventType::FlagsChanged,
            VK_COMMAND,
            false,
            CGEventFlags::MaskCommand,
            10,
        );
        rig.send(
            CGEventType::KeyDown,
            VK_C,
            false,
            CGEventFlags::MaskCommand,
            12,
        );
        let out = let_out(&rig, &shared);
        assert_eq!(out.len(), 1);
        assert_eq!(person_modifiers(out[0].1), vec![CGEventFlags::MaskCommand]);
    }

    /// [`Rig::send_from`] for an event carrying [`REPLAY_MARKER`].
    fn send_marked(
        rig: &Rig,
        pid: i64,
        event_type: CGEventType,
        keycode: u16,
        flags: CGEventFlags,
    ) {
        let event = CGEvent::new_keyboard_event(None, keycode, event_type != CGEventType::KeyUp)
            .expect("keyboard event");
        CGEvent::set_type(Some(&event), event_type);
        CGEvent::set_flags(Some(&event), flags);
        CGEvent::set_integer_value_field(Some(&event), CGEventField::EventSourceUnixProcessID, pid);
        CGEvent::set_integer_value_field(
            Some(&event),
            CGEventField::EventSourceUserData,
            REPLAY_MARKER,
        );
        let returned = unsafe {
            event_tap_callback(
                std::ptr::null_mut(),
                event_type,
                NonNull::from(&*event),
                &rig.ctx as *const CallbackCtx as *mut c_void,
            )
        };
        assert!(!returned.is_null(), "a marked event passes");
    }

    #[test]
    fn a_key_typed_during_the_callers_own_marked_keys_goes_out_without_their_command() {
        // The caller's ⌘↩ after its text, with the marker that lets it pass.
        let (rig, shared) = sluiced_as_a_dictation();
        let cmd = CGEventFlags::MaskCommand;
        send_marked(
            &rig,
            this_process(),
            CGEventType::FlagsChanged,
            VK_COMMAND,
            cmd,
        );
        assert!(rig.send(CGEventType::KeyDown, VK_A, false, cmd, 10), "held");
        send_marked(
            &rig,
            this_process(),
            CGEventType::FlagsChanged,
            VK_COMMAND,
            CGEventFlags::empty(),
        );
        let out = let_out(&rig, &shared);
        assert_eq!(out.len(), 1);
        assert_eq!(person_modifiers(out[0].1), vec![]);
    }

    #[test]
    fn the_taps_own_copy_of_the_persons_command_stays_theirs() {
        let (rig, shared) = sluiced_as_a_dictation();
        let cmd = CGEventFlags::MaskCommand;
        rig.send(CGEventType::FlagsChanged, VK_COMMAND, false, cmd, 0);
        // A marked copy of it, whichever process it names (the tap's own
        // go on behind it and never come back), takes nothing from it.
        for pid in [0, this_process()] {
            send_marked(&rig, pid, CGEventType::FlagsChanged, VK_COMMAND, cmd);
        }
        rig.send(CGEventType::KeyDown, VK_C, false, cmd, 10);
        let out = let_out(&rig, &shared);
        assert_eq!(out.len(), 1);
        assert_eq!(person_modifiers(out[0].1), vec![CGEventFlags::MaskCommand]);
    }

    const VK_Z: u16 = 0x06;

    /// Deliver an event the process `pid` posted with `user_data` in its
    /// `EventSourceUserData`; returns whether the original was stopped.
    fn send_with_data(
        rig: &Rig,
        pid: i64,
        user_data: i64,
        event_type: CGEventType,
        keycode: u16,
        flags: CGEventFlags,
    ) -> bool {
        let event = CGEvent::new_keyboard_event(None, keycode, event_type != CGEventType::KeyUp)
            .expect("keyboard event");
        CGEvent::set_type(Some(&event), event_type);
        CGEvent::set_flags(Some(&event), flags);
        CGEvent::set_integer_value_field(Some(&event), CGEventField::EventSourceUnixProcessID, pid);
        CGEvent::set_integer_value_field(
            Some(&event),
            CGEventField::EventSourceUserData,
            user_data,
        );
        let returned = unsafe {
            event_tap_callback(
                std::ptr::null_mut(),
                event_type,
                NonNull::from(&*event),
                &rig.ctx as *const CallbackCtx as *mut c_void,
            )
        };
        returned.is_null()
    }

    /// The flags of each `keycode` among `out`.
    fn flags_of(out: &[(Posted, CGEventFlags)], keycode: u16) -> Vec<Vec<CGEventFlags>> {
        out.iter()
            .filter(|(p, _)| p.0 == keycode)
            .map(|(_, flags)| person_modifiers(*flags))
            .collect()
    }

    #[test]
    fn a_command_the_person_let_go_of_before_the_callers_paste_is_not_theirs() {
        // ⌘Tab into the window, ⌘ let go of, then the caller pastes and the
        // person types "a".
        let (rig, shared) = sluiced_as_a_dictation();
        let cmd = CGEventFlags::MaskCommand;
        rig.send(CGEventType::FlagsChanged, VK_COMMAND, false, cmd, 0);
        rig.send(
            CGEventType::FlagsChanged,
            VK_COMMAND,
            false,
            CGEventFlags::empty(),
            5,
        );
        own_paste(&rig, CGEventType::FlagsChanged, 10, |at| {
            assert!(rig.send(CGEventType::KeyDown, VK_A, false, cmd, at), "held");
        });
        let out = let_out(&rig, &shared);
        assert_eq!(flags_of(&out, VK_A), vec![Vec::<CGEventFlags>::new()]);
    }

    #[test]
    fn a_shift_the_person_let_go_of_before_the_callers_marked_shift_is_not_theirs() {
        // The dictation ended with ⇧↩: the person's ⇧ goes up, then the
        // caller sends its own ⇧↩ after the text, marked.
        let (rig, shared) = sluiced_as_a_dictation();
        let shift = CGEventFlags::MaskShift;
        rig.send(CGEventType::FlagsChanged, VK_LEFT_SHIFT, false, shift, 0);
        rig.send(
            CGEventType::FlagsChanged,
            VK_LEFT_SHIFT,
            false,
            CGEventFlags::empty(),
            5,
        );
        send_marked(
            &rig,
            this_process(),
            CGEventType::FlagsChanged,
            VK_LEFT_SHIFT,
            shift,
        );
        assert!(
            rig.send(CGEventType::KeyDown, VK_A, false, shift, 10),
            "held"
        );
        send_marked(
            &rig,
            this_process(),
            CGEventType::FlagsChanged,
            VK_LEFT_SHIFT,
            CGEventFlags::empty(),
        );
        let out = let_out(&rig, &shared);
        assert_eq!(flags_of(&out, VK_A), vec![Vec::<CGEventFlags>::new()]);
    }

    #[test]
    fn a_command_the_person_presses_again_during_the_callers_paste_is_theirs() {
        // ⌘C, ⌘ let go of, then ⌘ held for ⌘Z while the caller pastes.
        let (rig, shared) = sluiced_as_a_dictation();
        let cmd = CGEventFlags::MaskCommand;
        rig.send(CGEventType::FlagsChanged, VK_COMMAND, false, cmd, 0);
        rig.send(
            CGEventType::FlagsChanged,
            VK_COMMAND,
            false,
            CGEventFlags::empty(),
            5,
        );
        own_paste(&rig, CGEventType::FlagsChanged, 10, |at| {
            rig.send(CGEventType::FlagsChanged, VK_COMMAND, false, cmd, at);
            assert!(rig.send(CGEventType::KeyDown, VK_Z, false, cmd, at), "held");
        });
        rig.send(CGEventType::KeyDown, VK_C, false, cmd, 20);
        let out = let_out(&rig, &shared);
        assert_eq!(
            flags_of(&out, VK_Z),
            vec![vec![CGEventFlags::MaskCommand]],
            "the ⌘ of ⌘Z is the person's"
        );
        assert_eq!(
            flags_of(&out, VK_C),
            vec![vec![CGEventFlags::MaskCommand]],
            "and stays theirs after the paste"
        );
    }

    #[test]
    fn a_shift_the_person_lets_go_of_during_the_callers_marked_shift_is_not_theirs() {
        // The person holds ⇧ while the caller's marked ⇧↩ goes down, and
        // lets go of it before the caller's: the ⇧ left is the caller's.
        let (rig, shared) = sluiced_as_a_dictation();
        let shift = CGEventFlags::MaskShift;
        rig.send(CGEventType::FlagsChanged, VK_LEFT_SHIFT, false, shift, 0);
        send_marked(
            &rig,
            this_process(),
            CGEventType::FlagsChanged,
            VK_LEFT_SHIFT,
            shift,
        );
        // The system still has the caller's ⇧ down.
        rig.send(CGEventType::FlagsChanged, VK_LEFT_SHIFT, false, shift, 5);
        assert!(
            rig.send(CGEventType::KeyDown, VK_A, false, shift, 10),
            "held"
        );
        send_marked(
            &rig,
            this_process(),
            CGEventType::FlagsChanged,
            VK_LEFT_SHIFT,
            CGEventFlags::empty(),
        );
        let out = let_out(&rig, &shared);
        assert_eq!(flags_of(&out, VK_A), vec![Vec::<CGEventFlags>::new()]);
    }

    #[test]
    fn events_the_sluice_or_another_program_sent_never_say_whose_command_is_down() {
        // During the caller's paste the sluice lets out a key it held (its
        // flags are those of the moment it was held), and another program
        // posts a key without ⌘: neither says the caller's ⌘ went up.
        // A replay posted from this process may carry its process id or
        // none: both say nothing.
        for replay_pid in [0, this_process()] {
            let (rig, shared) = sluiced_as_a_dictation();
            let cmd = CGEventFlags::MaskCommand;
            own_paste(&rig, CGEventType::FlagsChanged, 0, |at| {
                send_with_data(
                    &rig,
                    replay_pid,
                    (SLUICE_TAG << 32) | 7,
                    CGEventType::KeyDown,
                    VK_C,
                    CGEventFlags::empty(),
                );
                send_with_data(
                    &rig,
                    4242,
                    0,
                    CGEventType::KeyUp,
                    VK_C,
                    CGEventFlags::empty(),
                );
                assert!(rig.send(CGEventType::KeyDown, VK_A, false, cmd, at), "held");
            });
            let out = let_out(&rig, &shared);
            assert_eq!(
                flags_of(&out, VK_A),
                vec![Vec::<CGEventFlags>::new()],
                "replay from {replay_pid}"
            );
        }
    }

    #[test]
    fn escape_during_the_callers_paste_goes_on_without_its_command() {
        let (rig, shared) = sluiced_as_a_dictation();
        let cmd = CGEventFlags::MaskCommand;
        posted();
        own_paste(&rig, CGEventType::FlagsChanged, 0, |at| {
            assert!(rig.send(CGEventType::KeyDown, VK_A, false, cmd, at), "held");
            assert!(
                rig.send(CGEventType::KeyDown, VK_ESCAPE, false, cmd, at),
                "escape goes on as a copy behind them"
            );
        });
        let out = posted_with_flags();
        assert_eq!(flags_of(&out, VK_A), vec![Vec::<CGEventFlags>::new()]);
        assert_eq!(
            flags_of(&out, VK_ESCAPE),
            vec![Vec::<CGEventFlags>::new()],
            "escape, not ⌘Esc: {out:?}"
        );
        drop(shared);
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

    // --- The caller's own keys are neither the person's input nor their
    // modifiers, for the hotkeys, the hold keys and the sluice ---

    /// A closed sluice as DanyWhere sets it, with `tap_through` as the
    /// hold key and `blocking` as hotkeys.
    fn held_back_rig(tap_through: &str, blocking: &[&str]) -> (Rig, MacSluice) {
        let mut rig = Rig::new(tap_through, blocking);
        let shared: MacSluice = Arc::new(SluiceShared::new());
        {
            let mut s = shared.state.lock().unwrap();
            s.set_config(SluiceConfig {
                commands: crate::sluice::Interrupt::Hold,
                clicks: crate::sluice::Interrupt::FlushFirst,
                ..SluiceConfig::default()
            });
            s.close(Instant::now());
        }
        rig.ctx.sluice = Some(Arc::clone(&shared));
        (rig, shared)
    }

    const BOTH_WAYS: [CGEventType; 2] = [CGEventType::FlagsChanged, CGEventType::KeyDown];

    // The seam, ruled out for a hold key without modifiers: a Space that
    // goes down while the caller's ⌘ is down matches no hotkey on Space
    // alone, so it takes the key path, which takes the caller's ⌘ off.
    #[test]
    fn a_space_typed_during_the_callers_paste_goes_out_without_its_command() {
        for modifier_as in BOTH_WAYS {
            let (rig, shared) = held_back_rig("Space", &[]);
            let cmd = CGEventFlags::MaskCommand;
            own_paste(&rig, modifier_as, 0, |at| {
                assert!(rig.send(CGEventType::KeyDown, VK_SPACE, false, cmd, at));
                assert!(rig.send(CGEventType::KeyUp, VK_SPACE, false, cmd, at));
            });
            assert_eq!(posted(), vec![], "{modifier_as:?}");
            let out = let_out(&rig, &shared);
            assert_eq!(
                flags_of(&out, VK_SPACE),
                vec![Vec::<CGEventFlags>::new(), Vec::new()],
                "{modifier_as:?}: {out:?}"
            );
        }
    }

    // The seam, ruled out: a Space that went down before the paste and
    // goes up while the caller's ⌘ is down.
    #[test]
    fn a_space_tapped_across_the_callers_paste_goes_out_without_its_command() {
        for modifier_as in BOTH_WAYS {
            let (rig, shared) = held_back_rig("Space", &[]);
            let cmd = CGEventFlags::MaskCommand;
            assert!(rig.key(VK_SPACE, Down, 0));
            own_paste(&rig, modifier_as, 50, |at| {
                assert!(rig.send(CGEventType::KeyUp, VK_SPACE, false, cmd, at));
            });
            assert_eq!(posted(), vec![], "{modifier_as:?}");
            let out = let_out(&rig, &shared);
            assert_eq!(
                flags_of(&out, VK_SPACE),
                vec![Vec::<CGEventFlags>::new(), Vec::new()],
                "{modifier_as:?}: {out:?}"
            );
        }
    }

    // The seam, where it leaks: a repeat held back with the press carries
    // the flags of its own moment, and nothing takes the caller's ⌘ off it
    // (only where the caller's ⌘ reaches the tap as a key-down, which
    // sends no held-back press out).
    #[test]
    fn a_repeat_held_back_during_the_callers_paste_goes_out_without_its_command() {
        let (rig, shared) = held_back_rig("Space", &[]);
        let cmd = CGEventFlags::MaskCommand;
        let own = this_process();
        assert!(rig.key(VK_SPACE, Down, 0));
        rig.send_from(own, CGEventType::KeyDown, VK_COMMAND, false, cmd, 220);
        assert!(rig.send(CGEventType::KeyDown, VK_SPACE, true, cmd, 225));
        rig.send_from(own, CGEventType::KeyDown, VK_V, false, cmd, 230);
        rig.send_from(own, CGEventType::KeyUp, VK_V, false, cmd, 231);
        rig.send_from(
            own,
            CGEventType::KeyUp,
            VK_COMMAND,
            false,
            CGEventFlags::empty(),
            232,
        );
        assert!(rig.key(VK_SPACE, Up, 240));
        let out = let_out(&rig, &shared);
        for (p, flags) in &out {
            assert_eq!(
                person_modifiers(*flags),
                vec![],
                "{p:?} goes out with the caller's ⌘: {out:?}"
            );
        }
    }

    // The caller's paste is no input of the person's: a hold key that went
    // down just before it is still undecided after it, and a hold once its
    // time passed.
    #[test]
    fn the_callers_paste_leaves_the_persons_hold_key_a_hold() {
        for modifier_as in BOTH_WAYS {
            let (rig, shared) = held_back_rig("Space", &[]);
            assert!(rig.key(VK_SPACE, Down, 0));
            own_paste(&rig, modifier_as, 50, |_| {});
            rig.hold_time_passes();
            assert_eq!(
                rig.phases(),
                vec![TapPhase::Pressed, TapPhase::Held],
                "{modifier_as:?}: the caller's own paste made the person's hold a tap"
            );
            assert_eq!(
                shared.state.lock().unwrap().state(),
                SluiceState::Closed { held: 0 }
            );
        }
    }

    // The person presses the hold key while the caller's ⌘ is down: their
    // keyboard holds no modifier, so it is the hotkey's press.
    #[test]
    fn the_persons_hold_key_pressed_during_the_callers_paste_is_its_hotkeys() {
        for modifier_as in BOTH_WAYS {
            let (rig, _shared) = held_back_rig("Space", &[]);
            let cmd = CGEventFlags::MaskCommand;
            own_paste(&rig, modifier_as, 0, |at| {
                rig.send(CGEventType::KeyDown, VK_SPACE, false, cmd, at);
            });
            assert_eq!(rig.phases(), vec![TapPhase::Pressed], "{modifier_as:?}");
        }
    }

    // A hotkey on ⌘A, and the person types "a" while the caller's ⌘ is
    // down: it is their "a", held like any typed key, not the hotkey's.
    #[test]
    fn a_letter_typed_during_the_callers_paste_fires_no_hotkey_on_command() {
        for modifier_as in BOTH_WAYS {
            let (rig, shared) = held_back_rig("F18", &["Cmd+A"]);
            let cmd = CGEventFlags::MaskCommand;
            own_paste(&rig, modifier_as, 0, |at| {
                rig.send(CGEventType::KeyDown, VK_A, false, cmd, at);
                rig.send(CGEventType::KeyUp, VK_A, false, cmd, at);
            });
            assert_eq!(
                shared.state.lock().unwrap().state(),
                SluiceState::Closed { held: 2 },
                "{modifier_as:?}: the hotkey took the person's plain a"
            );
        }
    }

    // A hold key on ⇧Space, and the person taps a plain Space while the
    // caller's own marked ⇧ is down (its ⇧↩ after the text): no press of
    // the hotkey, and no ⇧ on the Space that goes out.
    #[test]
    fn a_plain_space_during_the_callers_marked_shift_is_no_shift_space() {
        let (rig, shared) = held_back_rig("Shift+Space", &[]);
        let shift = CGEventFlags::MaskShift;
        send_marked(
            &rig,
            this_process(),
            CGEventType::FlagsChanged,
            VK_LEFT_SHIFT,
            shift,
        );
        rig.send(CGEventType::KeyDown, VK_SPACE, false, shift, 10);
        rig.send(CGEventType::KeyUp, VK_SPACE, false, shift, 50);
        send_marked(
            &rig,
            this_process(),
            CGEventType::FlagsChanged,
            VK_LEFT_SHIFT,
            CGEventFlags::empty(),
        );
        let phases = rig.phases();
        let out = let_out(&rig, &shared);
        assert_eq!(
            (phases, flags_of(&out, VK_SPACE)),
            (vec![], vec![Vec::<CGEventFlags>::new(), Vec::new()]),
            "{out:?}"
        );
    }

    // A ⌘ the person pressed while the tap heard nothing (Secure Input, a
    // disabled tap) and still holds: the hardware's ⌘C before the paste
    // says it is down, so a key typed during the paste keeps it.
    #[test]
    fn a_command_the_person_pressed_unheard_stays_theirs_during_the_paste() {
        let (rig, shared) = held_back_rig("F18", &[]);
        let cmd = CGEventFlags::MaskCommand;
        assert!(rig.send(CGEventType::KeyDown, VK_C, false, cmd, 0));
        assert!(rig.send(CGEventType::KeyUp, VK_C, false, cmd, 5));
        own_paste(&rig, CGEventType::FlagsChanged, 10, |at| {
            assert!(rig.send(CGEventType::KeyDown, VK_Z, false, cmd, at));
        });
        let out = let_out(&rig, &shared);
        assert_eq!(
            flags_of(&out, VK_Z),
            vec![vec![CGEventFlags::MaskCommand]],
            "{out:?}"
        );
    }

    // The tap is disabled while the sluice drains: what was typed during
    // the draining may not be posted through the tap ahead of the replay
    // still on its way from the HID level.
    #[test]
    fn a_tap_disabled_while_the_sluice_drains_keeps_the_typed_order() {
        let (rig, shared) = held_back_rig("F18", &[]);
        assert!(rig.key(VK_A, Down, 0));
        // Opened: "a" is on its way at the HID level (not posted here).
        let on_its_way = shared
            .state
            .lock()
            .unwrap()
            .open(Release::Replay, Instant::now());
        assert_eq!(on_its_way.len(), 1);
        assert!(rig.key(VK_C, Down, 10), "typed while draining: held");
        rig.send(
            CGEventType::TapDisabledByTimeout,
            0,
            false,
            CGEventFlags::empty(),
            20,
        );
        assert_eq!(
            posted(),
            vec![],
            "c went out through the tap while the a before it has not come back"
        );
        // The a comes back: the c follows it.
        assert!(!send_with_data(
            &rig,
            0,
            (SLUICE_TAG << 32) | i64::from(on_its_way[0].seq),
            CGEventType::KeyDown,
            VK_A,
            CGEventFlags::empty(),
        ));
        assert_eq!(posted(), vec![(VK_C, true, false, true)]);
    }

    #[test]
    fn a_hotkey_the_person_presses_during_the_callers_paste_fires() {
        // A hotkey on ⌃⇧C, and the person presses it while the caller's ⌘
        // is down: their hotkey, not a ⌘⌃⇧C nobody pressed.
        for modifier_as in BOTH_WAYS {
            let (rig, shared) = held_back_rig("F18", &["Ctrl+Shift+C"]);
            let ctrl = CGEventFlags::MaskControl;
            let shift = CGEventFlags::MaskShift;
            let cmd = CGEventFlags::MaskCommand;
            rig.send(CGEventType::FlagsChanged, 0x3B, false, ctrl, 0);
            rig.send(
                CGEventType::FlagsChanged,
                VK_LEFT_SHIFT,
                false,
                ctrl | shift,
                1,
            );
            own_paste(&rig, modifier_as, 10, |at| {
                assert!(rig.send(CGEventType::KeyDown, VK_C, false, ctrl | shift | cmd, at));
                assert!(rig.send(CGEventType::KeyUp, VK_C, false, ctrl | shift | cmd, at));
            });
            assert_eq!(
                shared.state.lock().unwrap().state(),
                SluiceState::Closed { held: 0 },
                "{modifier_as:?}: the person's ⌃⇧C was held as a key, not taken by its hotkey"
            );
            // The manager hears ⌃⇧C, once, as the person pressed it.
            let presses: Vec<Modifiers> = rig
                .heard()
                .iter()
                .filter(|e| e.key == Some(Key::C) && e.is_key_down)
                .map(|e| e.modifiers)
                .collect();
            assert_eq!(
                presses,
                vec![Modifiers::CTRL_LEFT | Modifiers::SHIFT_LEFT],
                "{modifier_as:?}"
            );
        }
    }

    #[test]
    fn a_disabled_tap_reads_again_whose_modifiers_are_down() {
        let cmd = CGEventFlags::MaskCommand;
        // The person's ⌘ and the caller's, then the tap was off while the
        // person let go of theirs: the hardware's state has no ⌘, the
        // system's has the caller's.
        let mut own = OwnModifiers::default();
        own.note(
            CGEventType::FlagsChanged,
            VK_COMMAND,
            cmd,
            KeySender::Hardware,
        );
        own.note(CGEventType::FlagsChanged, VK_COMMAND, cmd, KeySender::Us);
        own.reconcile(CGEventFlags::empty(), cmd);
        assert_eq!(own.persons_flags(cmd), CGEventFlags::empty());
        // A ⌘ the person pressed while the tap was off: the hardware's state
        // has it, and the caller's ⌘ after it leaves it theirs.
        let mut own = OwnModifiers::default();
        own.reconcile(cmd, cmd);
        own.note(CGEventType::FlagsChanged, VK_COMMAND, cmd, KeySender::Us);
        assert_eq!(own.persons_flags(cmd), cmd);
    }

    /// What the sluice holds, let out as its opening lets it out: each
    /// event numbered at the HID level and back through the tap, with what
    /// the tap posts behind it; `during` runs while the replay is on its
    /// way. The keycode of each event the application gets, and whether it
    /// is a key-down, in order.
    fn let_out_through_the_hid_level(
        rig: &Rig,
        shared: &MacSluice,
        during: impl FnOnce(),
    ) -> Vec<(u16, bool)> {
        posted();
        let numbered = shared
            .state
            .lock()
            .unwrap()
            .open(Release::Replay, Instant::now());
        during();
        let mut seen: Vec<(u16, bool)> = posted().into_iter().map(|p| (p.0, p.1)).collect();
        for n in numbered {
            let (event, ups_first) = match n.replay {
                Replay::Down(Some(e)) | Replay::Up(Some(e)) => (e, false),
                Replay::RepeatAsPress(Some(e)) => (e, true),
                _ => continue,
            };
            let keycode =
                CGEvent::integer_value_field(Some(&event.0), CGEventField::KeyboardEventKeycode)
                    as u16;
            let flags = CGEvent::flags(Some(&event.0));
            let mut back = Vec::new();
            if ups_first {
                back.push((CGEventType::KeyUp, 0));
                back.push((CGEventType::KeyDown, n.seq));
            } else {
                back.push((CGEvent::r#type(Some(&event.0)), n.seq));
            }
            for (event_type, seq) in back {
                let data = (SLUICE_TAG << 32) | i64::from(seq);
                if !send_with_data(rig, 0, data, event_type, keycode, flags) {
                    seen.push((keycode, event_type != CGEventType::KeyUp));
                }
                seen.extend(posted().into_iter().map(|p| (p.0, p.1)));
            }
        }
        seen
    }

    #[test]
    fn a_press_tapped_while_the_sluice_drains_comes_behind_the_replay() {
        let (rig, shared) = sluiced_space(false);
        assert!(rig.key(VK_A, Down, 0));
        assert!(rig.key(VK_A, Up, 10));
        let out = let_out_through_the_hid_level(&rig, &shared, || {
            assert!(rig.key(VK_SPACE, Down, 100), "held back");
            assert!(
                rig.key(VK_SPACE, Up, 150),
                "tapped while draining: it waits"
            );
            assert!(rig.key(VK_C, Down, 160), "typed while draining: held");
        });
        assert_eq!(rig.phases(), vec![TapPhase::Pressed, TapPhase::Tapped]);
        assert_eq!(
            out,
            vec![
                (VK_A, true),
                (VK_A, false),
                (VK_SPACE, true),
                (VK_SPACE, false),
                (VK_C, true),
            ]
        );
    }

    // The person holds ⌘ and the caller's paste presses its own (Enigo's,
    // unmarked, the same keycode) and lets it go again: the person's ⌘
    // stays down for the hotkeys, and the manager hears nothing of the
    // caller's.
    #[test]
    fn the_callers_command_never_toggles_the_persons() {
        let (rig, _shared) = held_back_rig("F18", &[]);
        let cmd = CGEventFlags::MaskCommand;
        rig.send(CGEventType::FlagsChanged, VK_COMMAND, false, cmd, 0);
        assert_eq!(rig.heard().len(), 1, "the person's ⌘ down");
        // Enigo's events carry the flags it holds itself.
        for (flags, at) in [(cmd, 1), (CGEventFlags::empty(), 3)] {
            rig.send_from(
                this_process(),
                CGEventType::FlagsChanged,
                VK_COMMAND,
                false,
                flags,
                at,
            );
            assert_eq!(
                rig.ctx.state.lock().unwrap().current_modifiers,
                Modifiers::CMD_LEFT,
                "at {at}: the caller's ⌘ toggled the person's"
            );
        }
        let heard: Vec<(Option<Modifiers>, bool)> = rig
            .heard()
            .iter()
            .map(|e| (e.changed_modifier, e.is_key_down))
            .collect();
        assert_eq!(heard, vec![], "the manager heard the caller's ⌘");
    }

    // A key let go of while the caller's marked ⇧ is down (its ⇧↩ after the
    // text) leaves no ⇧ of the caller's tracked, and the person's own ⇧
    // pressed next is a press, not a release: a hotkey on a modifier alone
    // hears it the right way up.
    #[test]
    fn the_callers_marked_shift_never_turns_the_persons_shift_upside_down() {
        let (rig, _shared) = held_back_rig("F18", &[]);
        let shift = CGEventFlags::MaskShift;
        rig.key(VK_A, Down, 0);
        send_marked(
            &rig,
            this_process(),
            CGEventType::FlagsChanged,
            VK_LEFT_SHIFT,
            shift,
        );
        rig.send(CGEventType::KeyUp, VK_A, false, shift, 10);
        assert_eq!(
            rig.ctx.state.lock().unwrap().current_modifiers,
            Modifiers::empty(),
            "a key of the person's tracked the caller's ⇧"
        );
        send_marked(
            &rig,
            this_process(),
            CGEventType::FlagsChanged,
            VK_LEFT_SHIFT,
            CGEventFlags::empty(),
        );
        rig.heard();
        // The person presses ⇧.
        rig.send(CGEventType::FlagsChanged, VK_LEFT_SHIFT, false, shift, 20);
        assert_eq!(
            rig.ctx.state.lock().unwrap().current_modifiers,
            Modifiers::SHIFT_LEFT,
            "the person's ⇧ went down and is tracked as up"
        );
        let heard: Vec<(Option<Modifiers>, bool)> = rig
            .heard()
            .iter()
            .map(|e| (e.changed_modifier, e.is_key_down))
            .collect();
        assert_eq!(heard, vec![(Some(Modifiers::SHIFT_LEFT), true)]);
    }

    // A key of the person's typed while the caller's ⌘ is down tracks no
    // ⌘: the tracked modifiers are the person's alone.
    #[test]
    fn a_key_of_the_persons_during_the_callers_paste_tracks_no_command() {
        for modifier_as in BOTH_WAYS {
            let (rig, _shared) = held_back_rig("F18", &[]);
            let cmd = CGEventFlags::MaskCommand;
            own_paste(&rig, modifier_as, 0, |at| {
                rig.send(CGEventType::KeyDown, VK_A, false, cmd, at);
                assert_eq!(
                    rig.ctx.state.lock().unwrap().current_modifiers,
                    Modifiers::empty(),
                    "{modifier_as:?}: the person's key tracked the caller's ⌘"
                );
            });
        }
    }

    // A key the person holds since before the sluice closed repeats while
    // the caller's ⌘ is down: the repeat the sluice lets pass goes on
    // without the caller's ⌘ (⌘⌫ deletes the line, ⌘← jumps).
    #[test]
    fn a_repeat_that_passes_during_the_callers_paste_goes_without_its_command() {
        for modifier_as in BOTH_WAYS {
            let (rig, shared) = held_back_rig("F18", &[]);
            let cmd = CGEventFlags::MaskCommand;
            shared
                .state
                .lock()
                .unwrap()
                .open(Release::Drop, Instant::now());
            assert!(!rig.key(VK_A, Down, 0), "typed while open: it passes");
            shared.state.lock().unwrap().close(Instant::now());
            posted();
            own_paste(&rig, modifier_as, 10, |at| {
                let (stopped, flags) = rig.send_seen(0, CGEventType::KeyDown, VK_A, true, cmd, at);
                let mut out: Vec<CGEventFlags> = posted_with_flags()
                    .into_iter()
                    .filter(|((code, ..), _)| *code == VK_A)
                    .map(|(_, f)| f)
                    .collect();
                if !stopped {
                    out.push(flags);
                }
                assert_eq!(
                    out.iter().map(|f| person_modifiers(*f)).collect::<Vec<_>>(),
                    vec![Vec::<CGEventFlags>::new()],
                    "{modifier_as:?}: the repeat went on with the caller's ⌘"
                );
            });
        }
    }

    // Escape while nothing is held and the caller's ⌘ is down goes on as
    // Escape, not ⌘Escape.
    #[test]
    fn escape_with_nothing_held_during_the_callers_paste_goes_without_its_command() {
        for modifier_as in BOTH_WAYS {
            let (rig, _shared) = held_back_rig("F18", &[]);
            let cmd = CGEventFlags::MaskCommand;
            own_paste(&rig, modifier_as, 0, |at| {
                let (stopped, flags) =
                    rig.send_seen(0, CGEventType::KeyDown, VK_ESCAPE, false, cmd, at);
                let mut out: Vec<CGEventFlags> = posted_with_flags()
                    .into_iter()
                    .filter(|((code, ..), _)| *code == VK_ESCAPE)
                    .map(|(_, f)| f)
                    .collect();
                if !stopped {
                    out.push(flags);
                }
                assert_eq!(
                    out.iter().map(|f| person_modifiers(*f)).collect::<Vec<_>>(),
                    vec![Vec::<CGEventFlags>::new()],
                    "{modifier_as:?}: Escape went on with the caller's ⌘"
                );
            });
        }
    }

    // The tap comes back after it was off while the caller's ⌘ was down
    // and the person's wasn't (the hardware has none, the system has the
    // caller's): through the callback, the caller's ⌘ is still the
    // caller's, so a key typed then goes out without it, and the tracked
    // modifiers stay the person's.
    #[test]
    fn a_tap_that_comes_back_during_the_callers_paste_reads_whose_command_is_down() {
        let (rig, shared) = held_back_rig("F18", &[]);
        let cmd = CGEventFlags::MaskCommand;
        rig.send_from(
            this_process(),
            CGEventType::FlagsChanged,
            VK_COMMAND,
            false,
            cmd,
            0,
        );
        modifiers_down(CGEventFlags::empty(), cmd);
        rig.send(CGEventType::TapDisabledByTimeout, 0, false, cmd, 5);
        assert_eq!(
            rig.ctx.state.lock().unwrap().current_modifiers,
            Modifiers::empty(),
            "the caller's ⌘ was tracked as the person's"
        );
        // The tap's coming back let out what the sluice held and opened it;
        // it holds again (the next dictation).
        shared.state.lock().unwrap().close(Instant::now());
        assert!(rig.send(CGEventType::KeyDown, VK_A, false, cmd, 10));
        assert!(rig.send(CGEventType::KeyUp, VK_A, false, cmd, 11));
        let out = let_out(&rig, &shared);
        assert_eq!(
            flags_of(&out, VK_A),
            vec![Vec::<CGEventFlags>::new(), Vec::new()],
            "{out:?}"
        );
    }
}
