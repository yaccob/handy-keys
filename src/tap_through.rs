//! Tap-through hotkeys: a press shorter than the hotkey's hold time reaches
//! the focused application as if this library weren't listening.
//!
//! A blocking hotkey swallows its key from the first key-down, so a hotkey on
//! a key one also types with (Space, say) takes that key away from typing.
//! A tap-through hotkey instead holds its key-down back:
//!
//! - released before its hold time, the held-back key-down and every
//!   autorepeat that came with it go to the application, followed by the
//!   key-up: the application sees what it would have seen without us, only
//!   later ([`TapPhase::Tapped`]);
//! - another key pressed, a modifier changed or a mouse button pressed while
//!   it is held back: the held-back events go out at once, ahead of that
//!   input, and the press counts as a tap, so fast typing keeps its order;
//! - held for its hold time: the held-back events are dropped, and the
//!   press is the hotkey's ([`TapPhase::Held`], later
//!   [`TapPhase::Released`]); its repeats and key-up stay blocked.
//!
//! **One decision per press.** Whichever comes first decides, once, under
//! the lock of [`TapShared`]: the key-up (by the events' own timestamps),
//! another input, or the deadline watcher ([`run_deadline_watcher`]) when
//! the hold time has passed with the key still down. The caller follows the
//! reported phases and keeps no clock of its own.
//!
//! This module holds the platform-independent part. The backends map their
//! native events onto [`TapThrough::on_key`] and
//! [`TapThrough::on_other_input`], and send what [`Flushed`] holds back to
//! the application their own way (macOS `CGEventTapPostEvent`, Windows
//! `SendInput` with a marker, Linux the uinput clone).

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::types::{Hotkey, Key, Modifiers};

/// Registered tap-through hotkeys and the hold time of each, shared between
/// the manager (which registers them) and the listener (which applies them).
pub(crate) type TapThroughHotkeys = Arc<Mutex<HashMap<Hotkey, Duration>>>;

/// Where a listener reports what its tap-through presses turned out to be.
/// Called with the tap-through state locked, so the reports of one press
/// arrive in order whichever thread decided.
pub(crate) type TapReporter = Arc<dyn Fn(TapEvent) + Send + Sync>;

/// Linux: the desktop's key repeat delay and interval, shared between the
/// manager (which learns it) and the listener (which counts taps with it).
pub(crate) type KeyRepeat = Arc<Mutex<Option<(Duration, Duration)>>>;

/// What a listener needs for tap-through hotkeys.
#[derive(Clone)]
pub(crate) struct TapConfig {
    pub hotkeys: TapThroughHotkeys,
    pub report: TapReporter,
    /// Linux only: the key repeat delay and interval the desktop applies
    /// (X server or compositor), from which a tap's repeat count is
    /// computed; `None` counts the kernel's repeats instead.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub repeat: KeyRepeat,
    /// While set, a tap-through hotkey's press is the hotkey's at once
    /// ([`crate::HotkeyManager::set_tap_through_paused`]).
    pub paused: Arc<AtomicBool>,
}

/// Spawn the deadline watcher of a listener's tap-through state.
pub(crate) fn spawn_deadline_watcher<E: Send + 'static>(
    shared: Arc<TapShared<E>>,
    running: Arc<AtomicBool>,
    report: TapReporter,
) {
    std::thread::spawn(move || run_deadline_watcher(shared, running, move |e| report(e)));
}

/// The tap-through hotkey a key event matches, judged like a blocking
/// hotkey: by its modifiers and its key.
pub(crate) fn lookup(
    hotkeys: &TapThroughHotkeys,
    modifiers: Modifiers,
    key: Option<Key>,
) -> Option<(Hotkey, Duration)> {
    let key = key?;
    let set = hotkeys.lock().ok()?;
    set.iter()
        .find(|(h, _)| h.key == Some(key) && h.modifiers.matches(modifiers))
        .map(|(h, t)| (*h, *t))
}

/// Which part of a key press an event is.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum PressPart {
    Down,
    Repeat,
    Up,
}

/// What a tap-through press turned out to be, reported to the manager.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum TapPhase {
    /// The key went down and is held back.
    Pressed,
    /// The hold time passed with the key down: the press is the hotkey's.
    Held,
    /// A held press ended.
    Released,
    /// The press ended (or was interrupted) before its hold time, and its
    /// events went to the application.
    Tapped,
}

/// One report for the manager.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct TapEvent {
    pub hotkey: Hotkey,
    pub phase: TapPhase,
}

/// A held-back press handed back for delivery to the application.
/// macOS and Windows send `events` as they are; Linux rebuilds the press
/// from `key_id`, `repeats` and `held_for`.
#[derive(Debug)]
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) struct Flushed<E> {
    /// The backend's key code of the press.
    pub key_id: u32,
    /// The key-down and every autorepeat, in the order they came.
    pub events: Vec<E>,
    /// How many of `events` are autorepeats.
    pub repeats: u32,
    /// How long the key was down when the press was flushed, on the events'
    /// own clock (Linux computes its repeat count from it).
    pub held_for: Duration,
}

/// What happens to the event at hand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Current {
    /// Not a tap-through matter: the backend decides as it always did.
    Undecided,
    /// Swallow it.
    Block,
    /// Let it through, even if a blocking hotkey would match it (the
    /// repeats and the key-up of a tapped press).
    Pass,
}

/// The result of one event.
#[derive(Debug)]
pub(crate) struct Outcome<E> {
    /// Held-back events to send to the application ahead of the event at
    /// hand.
    pub flush: Option<Flushed<E>>,
    pub current: Current,
    /// Reports for the manager, in order.
    pub events: Vec<TapEvent>,
}

impl<E> Outcome<E> {
    fn undecided() -> Self {
        Self {
            flush: None,
            current: Current::Undecided,
            events: Vec::new(),
        }
    }
}

/// A press held back, waiting for its decision.
#[derive(Debug)]
struct Pending<E> {
    key_id: u32,
    hotkey: Hotkey,
    hold_time: Duration,
    /// When the hold time is up, on the watcher's clock.
    deadline: Instant,
    /// The key-down's timestamp, on the events' own clock.
    down_ts: Duration,
    events: Vec<E>,
    repeats: u32,
}

/// The tap-through state of one listener.
#[derive(Debug)]
pub(crate) struct TapThrough<E> {
    /// Set by the caller while a press of a tap-through hotkey means
    /// something else to it: a press is then the hotkey's at once.
    paused: Arc<AtomicBool>,
    pending: Option<Pending<E>>,
    /// Presses decided as holds: their repeats and key-up are blocked.
    held: HashMap<u32, Hotkey>,
    /// Presses that went to the application: their repeats and key-up pass.
    passed: HashSet<u32>,
}

impl<E> Default for TapThrough<E> {
    fn default() -> Self {
        Self::with_pause(Arc::new(AtomicBool::new(false)))
    }
}

impl<E> TapThrough<E> {
    /// A state whose holding back `paused` switches off.
    pub(crate) fn with_pause(paused: Arc<AtomicBool>) -> Self {
        Self {
            paused,
            pending: None,
            held: HashMap::new(),
            passed: HashSet::new(),
        }
    }
}

impl<E> TapThrough<E> {
    /// A key event of the key `key_id`. `matched`: the tap-through hotkey
    /// it matches by its modifiers, if any (only looked at for a key-down).
    /// `ts`: the event's timestamp on its own clock; `now`: the watcher's
    /// clock; `event`: the event itself, kept if it is held back.
    pub(crate) fn on_key(
        &mut self,
        key_id: u32,
        part: PressPart,
        matched: Option<(Hotkey, Duration)>,
        ts: Duration,
        now: Instant,
        event: impl FnOnce() -> E,
    ) -> Outcome<E> {
        let mut out = Outcome::undecided();

        if self.pending.as_ref().is_some_and(|p| p.key_id == key_id) {
            // The held-back press itself.
            match part {
                PressPart::Repeat => {
                    if let Some(pending) = self.pending.as_mut() {
                        pending.events.push(event());
                        pending.repeats += 1;
                    }
                    out.current = Current::Block;
                    return out;
                }
                PressPart::Up => {
                    let Some(pending) = self.pending.take() else {
                        return out;
                    };
                    let held_for = ts.saturating_sub(pending.down_ts);
                    if held_for >= pending.hold_time {
                        // The watcher hasn't got to it yet; the timestamps
                        // say the hold time was reached.
                        out.events.push(TapEvent {
                            hotkey: pending.hotkey,
                            phase: TapPhase::Held,
                        });
                        out.events.push(TapEvent {
                            hotkey: pending.hotkey,
                            phase: TapPhase::Released,
                        });
                        out.current = Current::Block;
                    } else {
                        out.events.push(TapEvent {
                            hotkey: pending.hotkey,
                            phase: TapPhase::Tapped,
                        });
                        out.flush = Some(Flushed {
                            key_id,
                            events: pending.events,
                            repeats: pending.repeats,
                            held_for,
                        });
                        out.current = Current::Pass;
                    }
                    return out;
                }
                // Its key-up was lost: the old press goes out, the new one
                // is judged below.
                PressPart::Down => self.flush_pending(ts, &mut out),
            }
        } else if part != PressPart::Up {
            // Another key goes down while a press is held back: the press
            // goes out first. A key-up of a key pressed before types
            // nothing and may pass on its own.
            self.flush_pending(ts, &mut out);
        }

        // Presses decided before.
        if let Some(hotkey) = self.held.get(&key_id).copied() {
            match part {
                PressPart::Repeat => {
                    out.current = Current::Block;
                    return out;
                }
                PressPart::Up | PressPart::Down => {
                    // A key-down here means its key-up was lost; either way
                    // the hold is over.
                    self.held.remove(&key_id);
                    out.events.push(TapEvent {
                        hotkey,
                        phase: TapPhase::Released,
                    });
                    if part == PressPart::Up {
                        out.current = Current::Block;
                        return out;
                    }
                }
            }
        }
        if self.passed.contains(&key_id) {
            match part {
                PressPart::Repeat => {
                    out.current = Current::Pass;
                    return out;
                }
                PressPart::Up => {
                    self.passed.remove(&key_id);
                    out.current = Current::Pass;
                    return out;
                }
                PressPart::Down => {
                    self.passed.remove(&key_id);
                }
            }
        }

        if part == PressPart::Down {
            if let Some((hotkey, hold_time)) = matched {
                if self.paused.load(Ordering::SeqCst) {
                    // Paused: the press is the hotkey's at once, as a
                    // blocking hotkey's would be.
                    self.held.insert(key_id, hotkey);
                    out.events.push(TapEvent {
                        hotkey,
                        phase: TapPhase::Pressed,
                    });
                    out.events.push(TapEvent {
                        hotkey,
                        phase: TapPhase::Held,
                    });
                    out.current = Current::Block;
                    return out;
                }
                self.pending = Some(Pending {
                    key_id,
                    hotkey,
                    hold_time,
                    deadline: now + hold_time,
                    down_ts: ts,
                    events: vec![event()],
                    repeats: 0,
                });
                out.events.push(TapEvent {
                    hotkey,
                    phase: TapPhase::Pressed,
                });
                out.current = Current::Block;
            }
        }
        out
    }

    /// Hand a held-back press back as a tap; its later repeats and key-up
    /// then pass.
    fn flush_pending(&mut self, ts: Duration, out: &mut Outcome<E>) {
        let Some(pending) = self.pending.take() else {
            return;
        };
        self.passed.insert(pending.key_id);
        out.events.push(TapEvent {
            hotkey: pending.hotkey,
            phase: TapPhase::Tapped,
        });
        out.flush = Some(Flushed {
            key_id: pending.key_id,
            events: pending.events,
            repeats: pending.repeats,
            held_for: ts.saturating_sub(pending.down_ts),
        });
    }

    /// A modifier change or a mouse button press: a held-back press goes
    /// out at once, ahead of it, as a tap.
    pub(crate) fn on_other_input(&mut self, ts: Duration) -> Outcome<E> {
        let mut out = Outcome::undecided();
        self.flush_pending(ts, &mut out);
        out
    }

    /// A modifier key went down (`is_key_down`) or up while a press may be
    /// held back. A combination ends when its main key goes up, so lifting
    /// a modifier decides nothing, nor does pressing again one the hotkey
    /// holds; any other modifier pressed begins another combination, and
    /// the held-back press goes out ahead of it, as a tap.
    ///
    /// Only for a backend whose held-back events carry the modifiers they
    /// came with (macOS): one that sends the bare key would hand the
    /// application a key without the modifier it was typed with.
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub(crate) fn on_modifier_change(
        &mut self,
        ts: Duration,
        changed: Modifiers,
        is_key_down: bool,
    ) -> Outcome<E> {
        let decides_nothing = self
            .pending
            .as_ref()
            .is_some_and(|p| !is_key_down || p.hotkey.modifiers.intersects(changed));
        if decides_nothing {
            return Outcome::undecided();
        }
        self.on_other_input(ts)
    }

    /// The watcher's tick: a held-back press whose hold time is up is the
    /// hotkey's now.
    pub(crate) fn on_deadline(&mut self, now: Instant) -> Vec<TapEvent> {
        if self.pending.as_ref().is_none_or(|p| p.deadline > now) {
            return Vec::new();
        }
        let Some(pending) = self.pending.take() else {
            return Vec::new();
        };
        // The held-back events are dropped with it.
        self.held.insert(pending.key_id, pending.hotkey);
        vec![TapEvent {
            hotkey: pending.hotkey,
            phase: TapPhase::Held,
        }]
    }

    /// When the watcher has to look again.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        self.pending.as_ref().map(|p| p.deadline)
    }

    /// The key-up of `key_id` was lost (the macOS listener found the key
    /// up without hearing it go up): a press decided as a hold on it ends.
    /// A press still held back isn't asked about: the listener keeps
    /// watching it until its hold time made it a hold, and ends that then.
    /// Nothing to send: the key is up already.
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub(crate) fn lost_key_up(&mut self, key_id: u32) -> Vec<TapEvent> {
        self.passed.remove(&key_id);
        match self.held.remove(&key_id) {
            Some(hotkey) => vec![TapEvent {
                hotkey,
                phase: TapPhase::Released,
            }],
            None => Vec::new(),
        }
    }

    /// Whether a press of `key_id` is held back, not yet decided.
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub(crate) fn is_pending(&self, key_id: u32) -> bool {
        self.pending.as_ref().is_some_and(|p| p.key_id == key_id)
    }

    /// Whether a press of `key_id` is held back or decided as a hold.
    #[cfg(test)]
    pub(crate) fn holds(&self, key_id: u32) -> bool {
        self.held.contains_key(&key_id) || self.pending.as_ref().is_some_and(|p| p.key_id == key_id)
    }

    /// Events may have been missed (macOS: the tap was disabled): a
    /// held-back press goes out as a tap, and the tapped presses are
    /// forgotten. A press decided as a hold stays one, so its key-up still
    /// ends it; a missed key-up is settled by the key's next press, or on
    /// macOS once the key reads up ([`TapThrough::lost_key_up`]).
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub(crate) fn forget(&mut self, ts: Duration) -> Outcome<E> {
        let mut out = Outcome::undecided();
        self.flush_pending(ts, &mut out);
        self.passed.clear();
        out
    }
}

/// How many presses a tapped key stands for where the desktop, not the
/// kernel, makes the repeats the applications see (Linux: the X server, or
/// each Wayland client after the compositor's `repeat_info`): the press
/// itself plus the repeats the desktop's `(delay, interval)` would have made
/// in `held_for`. Without those values, the kernel's own repeats are counted.
#[cfg_attr(not(any(target_os = "linux", test)), allow(dead_code))]
pub(crate) fn tap_press_count(
    held_for: Duration,
    kernel_repeats: u32,
    desktop: Option<(Duration, Duration)>,
) -> u32 {
    match desktop {
        Some((delay, interval)) if !interval.is_zero() => {
            if held_for < delay {
                1
            } else {
                let more = (held_for - delay).as_nanos() / interval.as_nanos();
                2 + u32::try_from(more).unwrap_or(u32::MAX - 2)
            }
        }
        // Repeat switched off on the desktop.
        Some(_) => 1,
        None => 1 + kernel_repeats,
    }
}

/// The tap-through state shared between a listener's event callback and its
/// deadline watcher.
#[derive(Debug)]
pub(crate) struct TapShared<E> {
    pub state: Mutex<TapThrough<E>>,
    /// Woken when a press is held back, so the watcher learns its deadline.
    pub wake: Condvar,
}

impl<E> Default for TapShared<E> {
    fn default() -> Self {
        Self {
            state: Mutex::new(TapThrough::default()),
            wake: Condvar::new(),
        }
    }
}

impl<E> TapShared<E> {
    /// The shared state of a listener, paused by `paused`.
    pub(crate) fn with_pause(paused: Arc<AtomicBool>) -> Self {
        Self {
            state: Mutex::new(TapThrough::with_pause(paused)),
            wake: Condvar::new(),
        }
    }
}

/// How long the watcher sleeps while nothing is held back, before it looks
/// at `running` again.
const IDLE_WAIT: Duration = Duration::from_millis(100);

/// Commit held-back presses whose hold time is up, reporting each through
/// `report`, until `running` goes false.
pub(crate) fn run_deadline_watcher<E>(
    shared: Arc<TapShared<E>>,
    running: Arc<AtomicBool>,
    report: impl Fn(TapEvent),
) {
    let Ok(mut state) = shared.state.lock() else {
        return;
    };
    while running.load(Ordering::SeqCst) {
        let now = Instant::now();
        for event in state.on_deadline(now) {
            report(event);
        }
        let wait = match state.next_deadline() {
            Some(deadline) => deadline.saturating_duration_since(now).min(IDLE_WAIT),
            None => IDLE_WAIT,
        };
        state = match shared.wake.wait_timeout(state, wait) {
            Ok((state, _)) => state,
            Err(_) => return,
        };
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SPACE: u32 = 49;
    const A: u32 = 0;
    const HOLD: Duration = Duration::from_millis(300);

    fn space() -> Hotkey {
        Hotkey::new(Modifiers::empty(), Key::Space).unwrap()
    }

    fn ms(n: u64) -> Duration {
        Duration::from_millis(n)
    }

    /// A test clock: the events' timestamps and the watcher's instants move
    /// together, starting at `t0`.
    struct Clock {
        t0: Instant,
    }

    impl Clock {
        fn new() -> Self {
            Self { t0: Instant::now() }
        }
        fn at(&self, n: u64) -> (Duration, Instant) {
            (ms(n), self.t0 + ms(n))
        }
    }

    fn down(tt: &mut TapThrough<&'static str>, clock: &Clock, at: u64) -> Outcome<&'static str> {
        let (ts, now) = clock.at(at);
        tt.on_key(
            SPACE,
            PressPart::Down,
            Some((space(), HOLD)),
            ts,
            now,
            || "down",
        )
    }

    fn repeat(tt: &mut TapThrough<&'static str>, clock: &Clock, at: u64) -> Outcome<&'static str> {
        let (ts, now) = clock.at(at);
        tt.on_key(
            SPACE,
            PressPart::Repeat,
            Some((space(), HOLD)),
            ts,
            now,
            || "repeat",
        )
    }

    fn up(tt: &mut TapThrough<&'static str>, clock: &Clock, at: u64) -> Outcome<&'static str> {
        let (ts, now) = clock.at(at);
        tt.on_key(SPACE, PressPart::Up, Some((space(), HOLD)), ts, now, || {
            "up"
        })
    }

    fn phases(outcome: &Outcome<&'static str>) -> Vec<TapPhase> {
        outcome.events.iter().map(|e| e.phase).collect()
    }

    #[test]
    fn a_lost_key_up_ends_a_hold_once() {
        let clock = Clock::new();
        let mut tt = TapThrough::default();
        down(&mut tt, &clock, 0);
        assert!(tt.holds(SPACE));
        assert_eq!(tt.on_deadline(clock.t0 + HOLD).len(), 1);
        assert!(tt.holds(SPACE));
        let ended = tt.lost_key_up(SPACE);
        assert_eq!(ended.len(), 1);
        assert_eq!(ended[0].phase, TapPhase::Released);
        assert_eq!(ended[0].hotkey, space());
        assert!(!tt.holds(SPACE));
        assert!(tt.lost_key_up(SPACE).is_empty());
        // The key-up, should it still come, ends nothing more.
        assert!(up(&mut tt, &clock, 900).events.is_empty());
    }

    #[test]
    fn a_press_is_held_back_and_reported_pressed() {
        let clock = Clock::new();
        let mut tt = TapThrough::default();
        let outcome = down(&mut tt, &clock, 0);
        assert_eq!(outcome.current, Current::Block);
        assert!(outcome.flush.is_none());
        assert_eq!(phases(&outcome), vec![TapPhase::Pressed]);
        assert_eq!(outcome.events[0].hotkey, space());
        assert_eq!(tt.next_deadline(), Some(clock.t0 + HOLD));
    }

    #[test]
    fn a_tap_flushes_the_press_and_its_repeats_then_passes_the_release() {
        // 0.24 s on a Mac repeating after 225 ms: two spaces without us,
        // two spaces with us.
        let clock = Clock::new();
        let mut tt = TapThrough::default();
        down(&mut tt, &clock, 0);
        assert_eq!(repeat(&mut tt, &clock, 225).current, Current::Block);
        let outcome = up(&mut tt, &clock, 240);
        assert_eq!(outcome.current, Current::Pass);
        let flushed = outcome
            .flush
            .as_ref()
            .expect("the held-back press goes out");
        assert_eq!(flushed.events, vec!["down", "repeat"]);
        assert_eq!(flushed.repeats, 1);
        assert_eq!(flushed.key_id, SPACE);
        assert_eq!(flushed.held_for, ms(240));
        assert_eq!(phases(&outcome), vec![TapPhase::Tapped]);
        assert_eq!(tt.next_deadline(), None);
    }

    #[test]
    fn the_hold_time_reached_with_the_key_down_makes_it_the_hotkeys() {
        let clock = Clock::new();
        let mut tt = TapThrough::default();
        down(&mut tt, &clock, 0);
        repeat(&mut tt, &clock, 225);
        assert!(tt.on_deadline(clock.t0 + ms(299)).is_empty());
        let events = tt.on_deadline(clock.t0 + HOLD);
        assert_eq!(
            events,
            vec![TapEvent {
                hotkey: space(),
                phase: TapPhase::Held
            }]
        );
        assert_eq!(tt.next_deadline(), None);
        // Its repeats and its key-up stay ours.
        let outcome = repeat(&mut tt, &clock, 330);
        assert_eq!(outcome.current, Current::Block);
        assert!(outcome.events.is_empty());
        let outcome = up(&mut tt, &clock, 1500);
        assert_eq!(outcome.current, Current::Block);
        assert!(outcome.flush.is_none());
        assert_eq!(phases(&outcome), vec![TapPhase::Released]);
    }

    #[test]
    fn a_release_stamped_past_the_hold_time_is_a_hold_even_before_the_watcher() {
        // The watcher ran late; the key-up's own timestamp decides.
        let clock = Clock::new();
        let mut tt = TapThrough::default();
        down(&mut tt, &clock, 0);
        let outcome = up(&mut tt, &clock, 300);
        assert_eq!(outcome.current, Current::Block);
        assert!(outcome.flush.is_none());
        assert_eq!(phases(&outcome), vec![TapPhase::Held, TapPhase::Released]);
    }

    #[test]
    fn a_hold_decided_by_the_watcher_stays_one_though_the_release_comes_stamped_earlier() {
        // One decision per press: the release judged late can't undo it.
        let clock = Clock::new();
        let mut tt = TapThrough::default();
        down(&mut tt, &clock, 0);
        assert_eq!(tt.on_deadline(clock.t0 + HOLD).len(), 1);
        let outcome = up(&mut tt, &clock, 290);
        assert_eq!(outcome.current, Current::Block);
        assert!(outcome.flush.is_none());
        assert_eq!(phases(&outcome), vec![TapPhase::Released]);
    }

    #[test]
    fn another_key_down_sends_the_held_back_press_first_and_makes_it_a_tap() {
        // Fast typing, Space still down when A goes down: "␣a", not "a␣".
        let clock = Clock::new();
        let mut tt = TapThrough::default();
        down(&mut tt, &clock, 0);
        let (ts, now) = clock.at(60);
        let outcome = tt.on_key(A, PressPart::Down, None, ts, now, || "a");
        assert_eq!(outcome.current, Current::Undecided);
        let flushed = outcome.flush.as_ref().expect("Space goes out ahead of A");
        assert_eq!(flushed.events, vec!["down"]);
        assert_eq!(flushed.held_for, ms(60));
        assert_eq!(phases(&outcome), vec![TapPhase::Tapped]);
        assert_eq!(tt.next_deadline(), None);
        // Space's own repeats and key-up then pass as they come.
        assert_eq!(repeat(&mut tt, &clock, 400).current, Current::Pass);
        let outcome = up(&mut tt, &clock, 450);
        assert_eq!(outcome.current, Current::Pass);
        assert!(outcome.flush.is_none());
        assert!(outcome.events.is_empty());
    }

    #[test]
    fn a_modifier_change_sends_the_held_back_press_first() {
        let clock = Clock::new();
        let mut tt = TapThrough::default();
        down(&mut tt, &clock, 0);
        let outcome = tt.on_other_input(ms(80));
        assert_eq!(outcome.current, Current::Undecided);
        assert_eq!(
            outcome.flush.as_ref().expect("flushed").events,
            vec!["down"]
        );
        assert_eq!(phases(&outcome), vec![TapPhase::Tapped]);
    }

    fn ctrl_space() -> Hotkey {
        Hotkey::new(Modifiers::CTRL, Key::Space).unwrap()
    }

    fn ctrl_space_down(tt: &mut TapThrough<&'static str>, clock: &Clock) {
        let (ts, now) = clock.at(0);
        tt.on_key(
            SPACE,
            PressPart::Down,
            Some((ctrl_space(), HOLD)),
            ts,
            now,
            || "down",
        );
    }

    /// A combination ends when its main key goes up: Ctrl lifted (and
    /// pressed again) while Ctrl+Space is held back decides nothing; the
    /// hold time still makes it the hotkey's, and Space's key-up ends it.
    #[test]
    fn a_hotkeys_own_modifier_lifted_and_pressed_again_decides_nothing() {
        let clock = Clock::new();
        let mut tt = TapThrough::default();
        ctrl_space_down(&mut tt, &clock);
        let outcome = tt.on_modifier_change(ms(60), Modifiers::CTRL_LEFT, false);
        assert!(outcome.flush.is_none());
        assert!(outcome.events.is_empty());
        let outcome = tt.on_modifier_change(ms(120), Modifiers::CTRL_LEFT, true);
        assert!(outcome.flush.is_none());
        assert!(outcome.events.is_empty());
        let outcome = tt.on_modifier_change(ms(180), Modifiers::CTRL_LEFT, false);
        assert!(outcome.flush.is_none());
        assert_eq!(
            phases(&up(&mut tt, &clock, 900)),
            vec![TapPhase::Held, TapPhase::Released]
        );
    }

    /// Lifted before its hold time and released before it as well: still a
    /// tap, whose held-back events go out then.
    #[test]
    fn a_modifier_lifted_first_then_a_short_press_is_a_tap() {
        let clock = Clock::new();
        let mut tt = TapThrough::default();
        ctrl_space_down(&mut tt, &clock);
        assert!(tt
            .on_modifier_change(ms(40), Modifiers::CTRL_LEFT, false)
            .flush
            .is_none());
        let outcome = up(&mut tt, &clock, 80);
        assert_eq!(phases(&outcome), vec![TapPhase::Tapped]);
        assert_eq!(outcome.flush.expect("flushed").events, vec!["down"]);
    }

    /// A modifier the hotkey doesn't hold, pressed while it is held back,
    /// begins another combination: the press goes out first, as before.
    #[test]
    fn another_modifier_pressed_sends_the_held_back_press_first() {
        let clock = Clock::new();
        let mut tt = TapThrough::default();
        ctrl_space_down(&mut tt, &clock);
        let outcome = tt.on_modifier_change(ms(40), Modifiers::SHIFT_LEFT, true);
        assert_eq!(phases(&outcome), vec![TapPhase::Tapped]);
        assert!(outcome.flush.is_some());
    }

    #[test]
    fn the_release_of_a_key_pressed_before_leaves_the_held_back_press_alone() {
        // A went down before Space: its key-up types nothing, so it may pass
        // without making the Space press a tap.
        let clock = Clock::new();
        let mut tt = TapThrough::default();
        down(&mut tt, &clock, 0);
        let (ts, now) = clock.at(40);
        let outcome = tt.on_key(A, PressPart::Up, None, ts, now, || "a up");
        assert_eq!(outcome.current, Current::Undecided);
        assert!(outcome.flush.is_none());
        assert!(outcome.events.is_empty());
        assert_eq!(tt.next_deadline(), Some(clock.t0 + HOLD));
    }

    #[test]
    fn a_second_tap_through_press_flushes_the_first_and_is_held_back_itself() {
        let clock = Clock::new();
        let mut tt = TapThrough::default();
        down(&mut tt, &clock, 0);
        let other = Hotkey::new(Modifiers::empty(), Key::F5).unwrap();
        let (ts, now) = clock.at(50);
        let outcome = tt.on_key(7, PressPart::Down, Some((other, HOLD)), ts, now, || "f5");
        assert_eq!(outcome.current, Current::Block);
        assert_eq!(
            outcome.flush.as_ref().expect("Space first").events,
            vec!["down"]
        );
        assert_eq!(
            outcome.events,
            vec![
                TapEvent {
                    hotkey: space(),
                    phase: TapPhase::Tapped
                },
                TapEvent {
                    hotkey: other,
                    phase: TapPhase::Pressed
                },
            ]
        );
        assert_eq!(tt.next_deadline(), Some(clock.t0 + ms(50) + HOLD));
    }

    #[test]
    fn keys_of_no_tap_through_hotkey_are_left_to_the_backend() {
        let clock = Clock::new();
        let mut tt: TapThrough<&'static str> = TapThrough::default();
        let (ts, now) = clock.at(0);
        for part in [PressPart::Down, PressPart::Repeat, PressPart::Up] {
            let outcome = tt.on_key(A, part, None, ts, now, || "a");
            assert_eq!(outcome.current, Current::Undecided);
            assert!(outcome.flush.is_none());
            assert!(outcome.events.is_empty());
        }
        let outcome = tt.on_other_input(ms(0));
        assert_eq!(outcome.current, Current::Undecided);
        assert!(outcome.flush.is_none());
    }

    #[test]
    fn a_fresh_key_down_of_a_held_key_is_judged_anew() {
        // The key-up was missed; the next press must not inherit the hold.
        let clock = Clock::new();
        let mut tt = TapThrough::default();
        down(&mut tt, &clock, 0);
        tt.on_deadline(clock.t0 + HOLD);
        let outcome = down(&mut tt, &clock, 2000);
        assert_eq!(outcome.current, Current::Block);
        assert_eq!(
            phases(&outcome),
            vec![TapPhase::Released, TapPhase::Pressed]
        );
        let outcome = up(&mut tt, &clock, 2100);
        assert_eq!(outcome.current, Current::Pass);
        assert_eq!(phases(&outcome), vec![TapPhase::Tapped]);
    }

    #[test]
    fn a_key_down_of_the_held_back_key_itself_flushes_it_and_starts_afresh() {
        // Its key-up was lost: the old press goes out, the new one waits.
        let clock = Clock::new();
        let mut tt = TapThrough::default();
        down(&mut tt, &clock, 0);
        let outcome = down(&mut tt, &clock, 100);
        assert_eq!(outcome.current, Current::Block);
        assert_eq!(
            outcome.flush.as_ref().expect("old press").events,
            vec!["down"]
        );
        assert_eq!(phases(&outcome), vec![TapPhase::Tapped, TapPhase::Pressed]);
    }

    #[test]
    fn forget_sends_a_held_back_press_out_as_a_tap_and_drops_every_decision() {
        let clock = Clock::new();
        let mut tt = TapThrough::default();
        down(&mut tt, &clock, 0);
        let outcome = tt.forget(ms(100));
        assert_eq!(
            outcome.flush.as_ref().expect("flushed").events,
            vec!["down"]
        );
        assert_eq!(phases(&outcome), vec![TapPhase::Tapped]);
        assert_eq!(tt.next_deadline(), None);
        // A key-up nobody decided is the backend's again.
        let outcome = up(&mut tt, &clock, 150);
        assert_eq!(outcome.current, Current::Undecided);
    }

    #[test]
    fn a_release_without_its_press_is_left_to_the_backend() {
        // The listener started while Space was down.
        let clock = Clock::new();
        let mut tt = TapThrough::default();
        let outcome = up(&mut tt, &clock, 10);
        assert_eq!(outcome.current, Current::Undecided);
        assert!(outcome.events.is_empty());
    }

    #[test]
    fn while_paused_a_press_is_the_hotkeys_at_once() {
        // The caller pauses tap-through while the hotkey's press means
        // something else (a recording runs): nothing is held back.
        let clock = Clock::new();
        let paused = Arc::new(AtomicBool::new(true));
        let mut tt = TapThrough::with_pause(Arc::clone(&paused));
        let outcome = down(&mut tt, &clock, 0);
        assert_eq!(outcome.current, Current::Block);
        assert_eq!(phases(&outcome), vec![TapPhase::Pressed, TapPhase::Held]);
        assert_eq!(tt.next_deadline(), None);
        assert_eq!(repeat(&mut tt, &clock, 225).current, Current::Block);
        let outcome = up(&mut tt, &clock, 100);
        assert_eq!(outcome.current, Current::Block);
        assert!(outcome.flush.is_none());
        assert_eq!(phases(&outcome), vec![TapPhase::Released]);
        // Resumed, the next press is held back again.
        paused.store(false, Ordering::SeqCst);
        let outcome = down(&mut tt, &clock, 1000);
        assert_eq!(phases(&outcome), vec![TapPhase::Pressed]);
    }

    #[test]
    fn a_tap_stands_for_as_many_presses_as_the_desktop_would_have_typed() {
        // X's default: 660 ms delay, 25 repeats a second.
        let x = Some((ms(660), ms(40)));
        assert_eq!(tap_press_count(ms(100), 0, x), 1);
        assert_eq!(tap_press_count(ms(659), 0, x), 1);
        assert_eq!(tap_press_count(ms(660), 0, x), 2);
        assert_eq!(tap_press_count(ms(699), 0, x), 2);
        assert_eq!(tap_press_count(ms(700), 0, x), 3);
        assert_eq!(tap_press_count(ms(1500), 9, x), 2 + 21);
        // Repeat off on the desktop: one press, whatever the kernel did.
        assert_eq!(
            tap_press_count(ms(1500), 9, Some((ms(500), Duration::ZERO))),
            1
        );
        // Desktop values unknown: the kernel's repeats.
        assert_eq!(tap_press_count(ms(1500), 9, None), 10);
    }

    #[test]
    fn lookup_matches_like_a_blocking_hotkey() {
        let hotkeys: TapThroughHotkeys = Arc::new(Mutex::new(HashMap::new()));
        let ctrl_space = Hotkey::new(Modifiers::CTRL, Key::Space).unwrap();
        hotkeys.lock().unwrap().insert(ctrl_space, HOLD);
        assert_eq!(
            lookup(&hotkeys, Modifiers::CTRL_LEFT, Some(Key::Space)),
            Some((ctrl_space, HOLD))
        );
        assert_eq!(lookup(&hotkeys, Modifiers::empty(), Some(Key::Space)), None);
        assert_eq!(
            lookup(
                &hotkeys,
                Modifiers::CTRL_LEFT | Modifiers::SHIFT_LEFT,
                Some(Key::Space)
            ),
            None
        );
        assert_eq!(lookup(&hotkeys, Modifiers::CTRL_LEFT, None), None);
    }

    #[test]
    fn the_watcher_reports_the_hold_once_the_hold_time_is_up() {
        let shared: Arc<TapShared<&'static str>> = Arc::new(TapShared::default());
        let running = Arc::new(AtomicBool::new(true));
        let (tx, rx) = std::sync::mpsc::channel();
        let watcher = {
            let shared = Arc::clone(&shared);
            let running = Arc::clone(&running);
            std::thread::spawn(move || {
                run_deadline_watcher(shared, running, move |e| {
                    let _ = tx.send(e);
                })
            })
        };
        let hold = ms(40);
        let start = Instant::now();
        {
            let mut state = shared.state.lock().unwrap();
            let outcome = state.on_key(
                SPACE,
                PressPart::Down,
                Some((space(), hold)),
                Duration::ZERO,
                start,
                || "down",
            );
            assert_eq!(phases(&outcome), vec![TapPhase::Pressed]);
        }
        shared.wake.notify_all();
        let event = rx
            .recv_timeout(Duration::from_secs(2))
            .expect("the watcher reports the hold");
        assert_eq!(event.phase, TapPhase::Held);
        assert!(start.elapsed() >= hold);
        running.store(false, Ordering::SeqCst);
        shared.wake.notify_all();
        watcher.join().unwrap();
    }
}
