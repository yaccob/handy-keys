//! The sluice: from a trigger on, it holds back the keys no hotkey claims,
//! and lets them out later, in the order they were typed.
//!
//! macOS, Windows, and Linux with the grab (see `platform::linux::sluice`): a caller that pastes text it is still
//! working on (a dictation) closes the sluice when it starts, so what the
//! user types meanwhile lands behind the text instead of in front of it, and
//! a letter typed right after a start key never slips through to the
//! application before the caller has registered its keys.
//!
//! - **Closing:** [`Sluice::close`], from the caller, or from the tap
//!   callback itself when a trigger hotkey goes down (no gap at all).
//! - **What is held:** every key press no blocking or tap-through hotkey
//!   claimed, with its autorepeats and its key-up. A tap-through press that
//!   turned out a tap is such a press, typed where its tap was decided
//!   ([`Sluice::on_tapped`]). A key-up or repeat of a press that went to
//!   the application stays with it and passes. Modifier changes always
//!   pass; a held key-down carries its own flags.
//! - **Commands** (a key with ⌘ or ⌃) and **mouse clicks** follow
//!   [`Interrupt`]: act at once while the held keys keep waiting, send the
//!   held keys first, or (commands) wait in order like any other key.
//! - **Window switches** (keys the caller names, such as ⌘Tab) send the held
//!   keys first, to the window they were typed in, and pass; the sluice stays
//!   closed for the window they switch to.
//! - **The mark:** the caller, or a mark hotkey's key-down in the tap (an end
//!   key), marks the queue; [`Sluice::open_to_mark`] lets out what came
//!   before it and keeps holding the rest, so what the caller inserts for the
//!   end key goes between the two.
//! - **The caller's own events** (its paste, its Enter) pass unless
//!   [`SluiceConfig::hold_own_events`] says otherwise.
//! - **Opening:** [`Sluice::open`] with [`Release::Replay`] hands back the
//!   held events, numbered; the backend posts them marked, and the sluice
//!   stays draining until the last one has come back through the tap
//!   ([`Sluice::on_replayed`]), holding whatever is typed meanwhile so it
//!   follows them. [`Release::Drop`] discards them.
//! - **By itself:** the release key (Escape) opens at once, itself behind
//!   the held keys; the sluice also opens after [`SluiceConfig::max_hold`]
//!   and once [`SluiceConfig::max_events`] are held; a caller still at work
//!   refreshes the hold time ([`Sluice::refresh`]).
//! - **Windows:** modifier keys are events of their own there, so the hook
//!   holds them too, in order, or a held key would come out without its
//!   Shift; it holds a fresh press only while the caller's [`SluiceGate`]
//!   is open for the window in front (no password field there) and a replay
//!   can reach that window (no window of higher rights, no other desktop);
//!   events another program injected always pass.

use std::collections::HashSet;
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

use crate::tap_through::PressPart;
use crate::types::{Hotkey, Key, Modifiers};

/// A listener's sluice, shared by its tap callback, its watcher and the
/// manager's [`SluiceControl`].
pub(crate) struct SluiceShared<E> {
    pub state: Mutex<Sluice<E>>,
    /// Wakes the watcher when the sluice's deadlines may have changed
    /// (macOS; Linux's listener looks at them at each wakeup).
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub wake: Condvar,
    /// Hotkeys that close the sluice: a blocking one's key-down in the tap
    /// callback, a tap-through one's hold as it is reported (macOS).
    pub triggers: Mutex<HashSet<Hotkey>>,
    /// Blocking hotkeys whose key-down sets the mark in the tap callback.
    pub marks: Mutex<HashSet<Hotkey>>,
    /// Keys that switch the window in front ([`KeyKind::Switch`]).
    pub switches: Mutex<HashSet<Hotkey>>,
    /// Where the caller allows holding (read by the Windows hook).
    pub gate: Arc<SluiceGate>,
}

impl<E> SluiceShared<E> {
    pub(crate) fn new() -> Self {
        Self {
            state: Mutex::new(Sluice::new(SluiceConfig::default())),
            wake: Condvar::new(),
            triggers: Mutex::new(HashSet::new()),
            marks: Mutex::new(HashSet::new()),
            switches: Mutex::new(HashSet::new()),
            gate: Arc::new(SluiceGate::default()),
        }
    }

    /// Whether a key-down with these modifiers and this key switches the
    /// window in front.
    pub(crate) fn is_switch(&self, modifiers: Modifiers, key: Option<Key>) -> bool {
        Self::any_matches(&self.switches, modifiers, key)
    }

    /// Whether a key-down with these modifiers and this key sets the mark.
    // Windows has no mark: what is typed follows all the caller inserts.
    #[cfg_attr(target_os = "windows", allow(dead_code))]
    pub(crate) fn is_mark(&self, modifiers: Modifiers, key: Option<Key>) -> bool {
        Self::any_matches(&self.marks, modifiers, key)
    }

    fn any_matches(set: &Mutex<HashSet<Hotkey>>, modifiers: Modifiers, key: Option<Key>) -> bool {
        key.is_some()
            && set.lock().is_ok_and(|t| {
                t.iter()
                    .any(|h| h.key == key && h.modifiers.matches(modifiers))
            })
    }

    /// Whether `hotkey` is a trigger, as registered.
    #[cfg_attr(not(target_os = "macos"), allow(dead_code))]
    pub(crate) fn is_trigger_hotkey(&self, hotkey: Hotkey) -> bool {
        self.triggers.lock().is_ok_and(|t| t.contains(&hotkey))
    }

    /// Whether a key-down with these modifiers and this key is a trigger's.
    pub(crate) fn is_trigger(&self, modifiers: Modifiers, key: Option<Key>) -> bool {
        key.is_some()
            && self.triggers.lock().is_ok_and(|t| {
                t.iter()
                    .any(|h| h.key == key && h.modifiers.matches(modifiers))
            })
    }
}

/// What the manager may do with a listener's sluice (macOS, Windows and Linux).
pub(crate) trait SluiceControl: Send + Sync {
    fn close(&self);
    fn open(&self, release: Release);
    fn state(&self) -> SluiceState;
    fn set_config(&self, config: SluiceConfig);
    fn set_trigger(&self, hotkey: Hotkey, on: bool);
    fn mark(&self);
    fn held_before_mark(&self) -> usize;
    fn open_to_mark(&self);
    fn refresh(&self);
    fn set_mark_key(&self, hotkey: Hotkey, on: bool);
    fn set_switch_keys(&self, hotkeys: &[Hotkey]);
    /// The caller's gate ([`SluiceGate`]).
    fn gate(&self) -> Arc<SluiceGate>;
    /// Linux: the names (prefixes) of the input devices whose keys are the
    /// caller's own, such as dotool's keyboard: they pass a closed sluice.
    /// Elsewhere the caller's own events are known otherwise.
    fn set_own_sources(&self, _names: &[String]) {}
    /// How many held key events were dropped since the last call, since
    /// they could no longer go where they were typed (Windows); taken.
    fn take_dropped(&self) -> usize {
        0
    }
    /// Windows: the `dwExtraInfo` the caller's own injected events (its
    /// paste) carry, in place of Enigo's default mark.
    fn set_own_mark(&self, _mark: usize) {}
}

/// Where the caller allows the sluice to hold a fresh key press: one window
/// (by its handle's value) until a moment. The caller, which knows whether
/// the field with the focus takes a password, keeps it open while it is
/// sure; a gate that ran out, or that names another window than the one in
/// front, holds nothing. Read by the Windows hook, and by the Linux listener
/// with the one window [`LINUX_WINDOW`] (evdev knows no window); macOS
/// protects secure fields itself.
#[derive(Debug, Default)]
pub struct SluiceGate {
    open: Mutex<GateOpen>,
}

/// A gate's state: the window it is open for and until when (`None`:
/// shut), the window whose focus moved and until when a press there waits
/// for the next look ([`SluiceGate::pend`]), how often it was shut or let
/// run out ([`SluiceGate::ticket`]), and how many password fields the
/// looks found ([`SluiceGate::secrets`]).
#[derive(Debug, Default)]
struct GateOpen {
    open: Option<(isize, Instant)>,
    pending: Option<(isize, Instant)>,
    closings: u64,
    secrets: u64,
}

/// How long a press typed after the focus moved waits for the caller's
/// next look at the field ([`SluiceGate::pend`]); past it nothing known
/// holds it any more. A look begins at most a tenth of a second after the
/// focus moved and takes a quarter of a second at most (DanyWhere's
/// `LOOK_EVERY` and `LOOK_WITHIN`). It counts from the first of focus
/// events in a row (Chromium sends many), never from each.
pub const PENDING_FOR: Duration = Duration::from_millis(500);

/// The window a Linux caller opens the gate for: the listener under the grab
/// can't tell windows apart, so the caller's look at the focused field
/// stands for whatever is in front.
pub const LINUX_WINDOW: isize = 0;

impl SluiceGate {
    fn state(&self) -> std::sync::MutexGuard<'_, GateOpen> {
        self.open
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Allow holding for keys typed while `window` is in front, until
    /// `until`.
    pub fn allow_until(&self, window: isize, until: Instant) {
        let mut state = self.state();
        state.open = Some((window, until));
        state.pending = None;
    }

    /// Where a look begins: [`SluiceGate::allow_since`] with it opens the
    /// gate only where nothing shut it or let it run out since.
    pub fn ticket(&self) -> u64 {
        self.state().closings
    }

    /// [`SluiceGate::allow_until`] for a look that began at `ticket`;
    /// whether it opened.
    pub fn allow_since(&self, ticket: u64, window: isize, until: Instant) -> bool {
        let mut state = self.state();
        if state.closings != ticket {
            return false;
        }
        state.open = Some((window, until));
        state.pending = None;
        true
    }

    /// Hold nothing new from now on, for a known reason (a password field,
    /// the focus moved): a fresh press goes on at once and what is held
    /// keeps waiting ([`GateVerdict::Pass`]).
    pub fn shut(&self) {
        let mut state = self.state();
        state.open = None;
        state.pending = None;
        state.closings += 1;
    }

    /// A look found a password field: as [`SluiceGate::shut`], and what was
    /// held before it never goes out ([`SluiceGate::secrets`]): it was
    /// typed for another field, and the password field may have the focus
    /// when it would go out.
    pub fn secret_field(&self) {
        let mut state = self.state();
        state.open = None;
        state.pending = None;
        state.closings += 1;
        state.secrets += 1;
    }

    /// How many password fields the looks found so far
    /// ([`SluiceGate::secret_field`]): a key held while it was lower was
    /// typed for another field than one a look found to take a password.
    pub fn secrets(&self) -> u64 {
        self.state().secrets
    }

    /// The focus moved in `window` (the application moved it, or another
    /// window came to the front): nothing known says what the field with
    /// the focus takes, so a fresh press there is held behind what is held
    /// until the caller's next look ([`SluiceGate::allow_since`] keeps
    /// it, [`SluiceGate::shut`] lets it go there alone), for
    /// [`PENDING_FOR`] at most, counted from the first focus event of those
    /// in a row in that window: a focus event while a press there still
    /// waits keeps its end. A look begun before opens nothing.
    pub fn pend(&self, window: isize, now: Instant) {
        let mut state = self.state();
        state.open = None;
        let until = match state.pending {
            Some((w, until)) if w == window && now < until => until,
            _ => now + PENDING_FOR,
        };
        state.pending = Some((window, until));
        state.closings += 1;
    }

    /// Whether a press typed in `front` at `now` waits for the next look
    /// ([`SluiceGate::pend`]).
    pub fn pending_for(&self, front: Option<isize>, now: Instant) -> bool {
        matches!(
            (self.state().pending, front),
            (Some((window, until)), Some(front)) if window == front && now < until
        )
    }

    /// The gate runs out now for the window it is open for: a fresh press
    /// there lets out what is held first ([`GateVerdict::LetOutFirst`]).
    pub fn expire(&self) {
        let mut state = self.state();
        if let Some((_, until)) = &mut state.open {
            *until = Instant::now().min(*until);
        }
        state.pending = None;
        state.closings += 1;
    }

    /// What becomes of a fresh press typed while `front` is in front at
    /// `now`: held while the gate is open for it; once it ran out for that
    /// window without a word why (a look that came late), what is held goes
    /// out first, then the press; shut, or another window, it goes on at
    /// once. In doubt (no window), it goes on. After the focus moved in
    /// `front`, it is held until the next look ([`SluiceGate::pend`]).
    pub fn verdict(&self, front: Option<isize>, now: Instant) -> GateVerdict {
        let Some(front) = front else {
            return GateVerdict::Pass;
        };
        let state = self.state();
        if matches!(state.pending, Some((window, until)) if window == front && now < until) {
            return GateVerdict::Hold;
        }
        match state.open {
            Some((window, until)) if window == front => {
                if now < until {
                    GateVerdict::Hold
                } else {
                    GateVerdict::LetOutFirst
                }
            }
            _ => GateVerdict::Pass,
        }
    }

    /// Whether a fresh press typed while `front` is in front may be held at
    /// `now`. In doubt (no window), no.
    pub fn allows(&self, front: Option<isize>, now: Instant) -> bool {
        self.verdict(front, now) == GateVerdict::Hold
    }
}

/// What a gate says of a fresh press ([`SluiceGate::verdict`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GateVerdict {
    /// Hold it.
    Hold,
    /// It goes on at once; what is held keeps waiting.
    Pass,
    /// What is held goes out first, then it, so nothing typed overtakes
    /// what was typed before it.
    LetOutFirst,
}

/// What a command key or a mouse click does while keys are held.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Interrupt {
    /// It acts at once; the held keys keep waiting behind it.
    PassAlongside,
    /// The held keys go out first, then it; the sluice stays closed.
    FlushFirst,
    /// It is held like any other key and goes out in the order typed.
    Hold,
}

/// What kind of key a key-down is, for the sluice. The tap decides.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum KeyKind {
    /// Any key that is none of the others.
    Plain,
    /// A key with ⌘ or ⌃: follows [`SluiceConfig::commands`].
    Command,
    /// The release key (Escape): opens the sluice at once, itself behind.
    Release,
    /// A key that switches the window in front (⌘Tab on macOS): the held
    /// keys go out first, to the window they were typed in, then it acts;
    /// the sluice stays closed for the window it switches to. While a
    /// replay is on its way it is never held: it follows the replay.
    Switch,
    /// A key the system acts on itself and that must reach it as typed
    /// (Windows: Win and every key while it is down, Win+L above all,
    /// which locks only as the person typed it): the held keys go out
    /// first, then it passes untouched; never held, not even while a
    /// replay is on its way.
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    Shell,
}

/// How the sluice behaves.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SluiceConfig {
    /// After this long closed, the sluice opens by itself and replays.
    pub max_hold: Duration,
    /// Once this many events are held, the sluice opens by itself.
    pub max_events: usize,
    /// Keys with ⌘ or ⌃.
    pub commands: Interrupt,
    /// Mouse button presses.
    pub clicks: Interrupt,
    /// How long replayed events may take to come back through the tap
    /// before the sluice stops waiting for them.
    pub drain_timeout: Duration,
    /// Whether events this process posts itself (its own paste, its own
    /// Enter) are held like typed keys. Off: they always pass, so a caller
    /// can insert its text while the sluice holds what the user typed.
    pub hold_own_events: bool,
}

impl Default for SluiceConfig {
    fn default() -> Self {
        Self {
            max_hold: Duration::from_secs(20),
            max_events: 2000,
            commands: Interrupt::PassAlongside,
            clicks: Interrupt::PassAlongside,
            drain_timeout: Duration::from_secs(1),
            hold_own_events: false,
        }
    }
}

/// How [`Sluice::open`] lets the held keys out.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Release {
    /// To the application in front, in the order they were typed.
    Replay,
    /// Nowhere: they are discarded.
    Drop,
}

/// The sluice's state, for the caller.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SluiceState {
    Open,
    Closed {
        held: usize,
    },
    /// Replayed events are on their way; keys typed meanwhile wait.
    Draining {
        held: usize,
    },
}

/// One held event, as it goes out again.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum Replay<E> {
    Down(E),
    /// An autorepeat: sent as a press of its own (a key-up of the key, then
    /// this as a key-down without the autorepeat mark), since macOS drops
    /// autorepeats that arrive after the key went up.
    RepeatAsPress(E),
    Up(E),
}

/// What happens to the event at hand.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Verdict {
    /// Not the sluice's: the backend decides as it always did.
    Untouched,
    /// Held: swallow the original.
    Hold,
    /// Let it through behind `release` (the backend reposts a copy).
    PassAfter,
}

/// The result of one event in the tap callback.
#[derive(Debug)]
pub(crate) struct SluiceOutcome<E> {
    /// Held events to post right now, through the tap, ahead of the event
    /// at hand.
    pub release: Vec<Replay<E>>,
    pub verdict: Verdict,
}

impl<E> SluiceOutcome<E> {
    fn untouched() -> Self {
        Self {
            release: Vec::new(),
            verdict: Verdict::Untouched,
        }
    }
}

/// What becomes of a tapped tap-through press ([`Sluice::on_tapped`]).
#[derive(Debug, PartialEq, Eq)]
// Windows holds a tapped press its own way (`sluice_tap`).
#[cfg_attr(target_os = "windows", allow(dead_code))]
pub(crate) enum Tapped<E> {
    /// Held like a key typed now; its repeats and key-up to come are held
    /// with it.
    Held,
    /// To the application now: `release` first, then `events`.
    Out {
        release: Vec<Replay<E>>,
        events: Vec<E>,
    },
}

/// Held events handed out by [`Sluice::open`] or [`Sluice::tick`] for
/// posting outside the tap callback. Each event is marked with its `seq`;
/// the last one's coming back through the tap ends the draining.
/// A `seq` of 0 never ends it (the synthetic key-up of a repeat).
#[derive(Debug)]
pub(crate) struct Numbered<E> {
    pub seq: u32,
    pub replay: Replay<E>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Gate {
    Open,
    Closed {
        since: Instant,
    },
    Draining {
        last_seq: u32,
        since: Instant,
        /// Closed again while draining: stay closed afterwards.
        then_closed: Option<Instant>,
    },
}

#[derive(Debug)]
struct Held<E> {
    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    /// The key it is of, as the backend counts keys.
    key: u32,
    part: PressPart,
    event: E,
}

impl<E> Held<E> {
    fn into_replay(self) -> Replay<E> {
        match self.part {
            PressPart::Down => Replay::Down(self.event),
            PressPart::Repeat => Replay::RepeatAsPress(self.event),
            PressPart::Up => Replay::Up(self.event),
        }
    }
}

/// The sluice of one listener.
#[derive(Debug)]
pub(crate) struct Sluice<E> {
    config: SluiceConfig,
    gate: Gate,
    queue: Vec<Held<E>>,
    /// Keys whose key-down was held: their repeats and key-up are held too.
    held_presses: HashSet<u32>,
    next_seq: u32,
    /// Where the caller's mark stands in the queue: what was held before it
    /// goes out with [`Sluice::open_to_mark`].
    mark: Option<usize>,
    /// Where the queue stood when the focus moved ([`Sluice::split_here`]):
    /// what was typed since waits for the caller's next look.
    split: Option<usize>,
}

impl<E> Sluice<E> {
    pub(crate) fn new(config: SluiceConfig) -> Self {
        Self {
            config,
            gate: Gate::Open,
            queue: Vec::new(),
            held_presses: HashSet::new(),
            next_seq: 1,
            mark: None,
            split: None,
        }
    }

    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    /// The focus moved while the sluice is closed: what is typed from now
    /// on may belong to another field ([`SluiceGate::pend`]). The first
    /// split of a wait wins.
    pub(crate) fn split_here(&mut self) {
        if matches!(self.gate, Gate::Closed { .. }) && self.split.is_none() {
            self.split = Some(self.queue.len());
        }
    }

    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    /// Whether what was typed since the focus moved waits for a look.
    pub(crate) fn has_split(&self) -> bool {
        self.split.is_some()
    }

    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    /// The look said the field may be held for: what was typed since the
    /// focus moved stays where it is, behind what was held before.
    pub(crate) fn keep_split(&mut self) {
        self.split = None;
    }

    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    /// The look found a password field, or said nothing: what was typed
    /// since the focus moved goes out now, in order, into the field it was
    /// typed in, and those presses count as gone out. A repeat or release
    /// of a press held before the focus moved stays with that press.
    pub(crate) fn take_after_split(&mut self) -> Vec<Replay<E>> {
        let Some(at) = self.split.take() else {
            return Vec::new();
        };
        let at = at.min(self.queue.len());
        let tail: Vec<Held<E>> = self.queue.drain(at..).collect();
        let mut going: HashSet<u32> = HashSet::new();
        let mut out = Vec::new();
        for held in tail {
            if held.part == PressPart::Down {
                going.insert(held.key);
                self.held_presses.remove(&held.key);
                out.push(held.into_replay());
            } else if going.contains(&held.key) {
                out.push(held.into_replay());
            } else {
                self.queue.push(held);
            }
        }
        out
    }

    /// Mark the queue's end: what is held now goes out first with
    /// [`Sluice::open_to_mark`], what is typed from now on stays. The first
    /// mark of a closing wins; a mark while open is ignored.
    // Windows has no mark: what is typed follows all the caller inserts.
    #[cfg_attr(target_os = "windows", allow(dead_code))]
    pub(crate) fn mark(&mut self) {
        let closed = matches!(
            self.gate,
            Gate::Closed { .. }
                | Gate::Draining {
                    then_closed: Some(_),
                    ..
                }
        );
        if closed && self.mark.is_none() {
            self.mark = Some(self.queue.len());
        }
    }

    /// Let out what was held before the mark, keep the rest, and close
    /// again once the replay has come back through the tap. Without a mark,
    /// nothing goes out.
    pub(crate) fn open_to_mark(&mut self, now: Instant) -> Vec<Numbered<E>> {
        let Gate::Closed { since } = self.gate else {
            return Vec::new();
        };
        let Some(at) = self.mark.take() else {
            return Vec::new();
        };
        let at = at.min(self.queue.len());
        if at == 0 {
            return Vec::new();
        }
        let first: Vec<Held<E>> = self.queue.drain(..at).collect();
        let mut out = Vec::with_capacity(first.len());
        for held in first {
            let seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1).max(1);
            out.push(Numbered {
                seq,
                replay: held.into_replay(),
            });
        }
        let last_seq = out.last().map_or(0, |n| n.seq);
        self.gate = Gate::Draining {
            last_seq,
            since: now,
            then_closed: Some(since),
        };
        out
    }

    /// How many held events came before the mark (none without one).
    // Windows has no mark: what is typed follows all the caller inserts.
    #[cfg_attr(target_os = "windows", allow(dead_code))]
    pub(crate) fn held_before_mark(&self) -> usize {
        Self::before_mark(self.mark, self.queue.len())
    }

    // Windows has no mark: what is typed follows all the caller inserts.
    #[cfg_attr(target_os = "windows", allow(dead_code))]
    fn before_mark(mark: Option<usize>, held: usize) -> usize {
        mark.map_or(0, |at| at.min(held))
    }

    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    /// The last press of `key_id` held, which a repeat or key-up held now
    /// belongs to.
    pub(crate) fn held_press(&self, key_id: u32) -> Option<&E> {
        self.queue
            .iter()
            .rev()
            .find(|h| h.key == key_id && h.part == PressPart::Down)
            .map(|h| &h.event)
    }

    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    /// Whether a press of `key_id` is held now (its key-up will be held).
    pub(crate) fn holds_press(&self, key_id: u32) -> bool {
        self.held_presses.contains(&key_id)
    }

    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    /// Everything held, to go out now ahead of an event at hand, whatever
    /// the policies say; the sluice stays as it is.
    pub(crate) fn take_ahead(&mut self) -> Vec<Replay<E>> {
        self.take_all()
    }

    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    /// Whether the sluice holds fresh presses now (closed, or draining).
    pub(crate) fn is_holding(&self) -> bool {
        !matches!(self.gate, Gate::Open)
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    /// A fresh press of `key_id` goes on at once although the sluice holds
    /// (the caller's gate is shut): its repeats and key-up go with it.
    pub(crate) fn let_press_pass(&mut self, key_id: u32) {
        self.held_presses.remove(&key_id);
    }

    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    /// Everything held, in order, to go out now, ahead of the event at hand;
    /// the sluice stays as it is (closed stays closed), and the presses it
    /// held count as gone out, so their repeats and key-ups pass.
    pub(crate) fn flush(&mut self) -> Vec<Replay<E>> {
        self.take_all()
    }

    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    /// Put a press and its release of the backend's own making behind what
    /// is held (a closed or draining sluice only); they go out with it.
    pub(crate) fn hold_extra(&mut self, key_id: u32, down: E, up: E) {
        if self.is_holding() {
            self.queue.push(Held {
                key: key_id,
                part: PressPart::Down,
                event: down,
            });
            self.queue.push(Held {
                key: key_id,
                part: PressPart::Up,
                event: up,
            });
        }
    }

    #[cfg_attr(not(target_os = "windows"), allow(dead_code))]
    /// The backend can no longer hear the key-ups of the presses held (the
    /// input went to another desktop): each held press gets its key-up now,
    /// made from its key-down by `up_of`, so it never comes out down
    /// without it. What is heard of those keys later passes.
    pub(crate) fn end_held_presses(&mut self, up_of: impl Fn(&E) -> E) {
        self.end_held_presses_where(|_| true, up_of);
    }

    #[cfg_attr(not(any(target_os = "windows", target_os = "linux")), allow(dead_code))]
    /// [`Sluice::end_held_presses`] for the keys `which` names only (Linux:
    /// the keys of a keyboard that went away).
    pub(crate) fn end_held_presses_where(
        &mut self,
        which: impl Fn(u32) -> bool,
        up_of: impl Fn(&E) -> E,
    ) {
        let mut ended: Vec<u32> = self
            .held_presses
            .iter()
            .copied()
            .filter(|key| which(*key))
            .collect();
        for key in &ended {
            self.held_presses.remove(key);
        }
        ended.sort_unstable();
        for key in ended {
            let down = self
                .queue
                .iter()
                .rev()
                .find(|h| h.key == key && h.part != PressPart::Up)
                .map(|h| up_of(&h.event));
            if let Some(up) = down {
                self.queue.push(Held {
                    key,
                    part: PressPart::Up,
                    event: up,
                });
            }
        }
    }

    /// The caller is still at work: a closed sluice counts its hold time
    /// from now.
    pub(crate) fn refresh(&mut self, now: Instant) {
        match &mut self.gate {
            Gate::Closed { since } => *since = now,
            Gate::Draining {
                then_closed: Some(closed),
                ..
            } => *closed = now,
            _ => {}
        }
    }

    pub(crate) fn set_config(&mut self, config: SluiceConfig) {
        self.config = config;
    }

    pub(crate) fn config(&self) -> SluiceConfig {
        self.config
    }

    pub(crate) fn state(&self) -> SluiceState {
        let held = self.queue.len();
        match self.gate {
            Gate::Open => SluiceState::Open,
            Gate::Closed { .. } => SluiceState::Closed { held },
            Gate::Draining { .. } => SluiceState::Draining { held },
        }
    }

    /// Close the sluice (no-op when closed).
    pub(crate) fn close(&mut self, now: Instant) {
        match &mut self.gate {
            Gate::Open => self.gate = Gate::Closed { since: now },
            Gate::Closed { .. } => {}
            Gate::Draining { then_closed, .. } => {
                if then_closed.is_none() {
                    *then_closed = Some(now);
                }
            }
        }
    }

    /// Everything held, in order, as it goes out; the presses it held count
    /// as gone out.
    fn take_all(&mut self) -> Vec<Replay<E>> {
        self.held_presses.clear();
        self.mark = None;
        self.split = None;
        self.queue.drain(..).map(Held::into_replay).collect()
    }

    /// Hand out everything held, numbered, and wait for the last one to come
    /// back through the tap. The presses stay held until then, so a key-up
    /// typed meanwhile follows its replayed key-down.
    fn start_draining(&mut self, now: Instant) -> Vec<Numbered<E>> {
        let presses = std::mem::take(&mut self.held_presses);
        let mut out = Vec::with_capacity(self.queue.len());
        for replay in self.take_all() {
            let seq = self.next_seq;
            self.next_seq = self.next_seq.wrapping_add(1).max(1);
            out.push(Numbered { seq, replay });
        }
        self.held_presses = presses;
        let last_seq = out.last().map_or(0, |n| n.seq);
        self.gate = Gate::Draining {
            last_seq,
            since: now,
            then_closed: None,
        };
        out
    }

    /// Release in the callback, ahead of the event at hand.
    fn release_ahead(&mut self) -> SluiceOutcome<E> {
        let release = self.take_all();
        let verdict = if release.is_empty() {
            Verdict::Untouched
        } else {
            Verdict::PassAfter
        };
        SluiceOutcome { release, verdict }
    }

    /// A key event no hotkey claimed, of the given [`KeyKind`] (only a
    /// key-down's kind matters). `copy` makes the copy that is held.
    pub(crate) fn on_key(
        &mut self,
        key_id: u32,
        part: PressPart,
        kind: KeyKind,
        _now: Instant,
        copy: impl FnOnce() -> E,
    ) -> SluiceOutcome<E> {
        let command = kind == KeyKind::Command;
        let release_key = kind == KeyKind::Release;
        let draining = match self.gate {
            Gate::Open => return SluiceOutcome::untouched(),
            Gate::Closed { .. } => false,
            Gate::Draining { .. } => true,
        };
        let hold = |s: &mut Self, event: E| {
            s.queue.push(Held {
                key: key_id,
                part,
                event,
            });
            SluiceOutcome {
                release: Vec::new(),
                verdict: Verdict::Hold,
            }
        };
        if part != PressPart::Down {
            // A repeat or key-up stays with its press.
            if !self.held_presses.contains(&key_id) {
                return SluiceOutcome::untouched();
            }
            if part == PressPart::Up {
                self.held_presses.remove(&key_id);
            }
            return hold(self, copy());
        }
        // A fresh press decides anew. While draining, nothing may overtake
        // the replay on its way: everything but a passing command, a window
        // switch and a key of the shell is held.
        self.held_presses.remove(&key_id);
        if release_key && !draining {
            self.gate = Gate::Open;
            return self.release_ahead();
        }
        if command {
            match self.config.commands {
                Interrupt::PassAlongside => return SluiceOutcome::untouched(),
                Interrupt::FlushFirst if !draining => return self.release_ahead(),
                Interrupt::FlushFirst | Interrupt::Hold => {}
            }
        }
        if kind == KeyKind::Switch {
            if draining {
                // Never held: it follows the replay on its way, as a copy.
                return SluiceOutcome {
                    release: Vec::new(),
                    verdict: Verdict::PassAfter,
                };
            }
            return self.release_ahead();
        }
        if kind == KeyKind::Shell {
            if draining {
                return SluiceOutcome::untouched();
            }
            return self.release_ahead();
        }
        if !draining && self.queue.len() >= self.config.max_events {
            self.gate = Gate::Open;
            let mut out = self.release_ahead();
            out.verdict = Verdict::PassAfter;
            return out;
        }
        self.held_presses.insert(key_id);
        hold(self, copy())
    }

    /// A tap-through press that turned out a tap: its key-down and the
    /// autorepeats held back with it, of the given [`KeyKind`]. It is a key
    /// the person typed, so the sluice treats it as one typed now.
    ///
    /// Held, its key-down waits in the queue where it stands in the order
    /// typed (where the tap was decided: its key-up, or the next key's
    /// press), the autorepeats behind it, each a press of its own, and its
    /// repeats and key-up to come are held with it, as any held press's.
    /// Not held (the sluice open, a command passing alongside, the release
    /// key, a switch), it goes out at once, behind what the sluice let out
    /// for it.
    #[cfg_attr(target_os = "windows", allow(dead_code))]
    pub(crate) fn on_tapped(
        &mut self,
        key_id: u32,
        kind: KeyKind,
        events: Vec<E>,
        now: Instant,
    ) -> Tapped<E> {
        let mut events = events.into_iter();
        let Some(down) = events.next() else {
            return Tapped::Out {
                release: Vec::new(),
                events: Vec::new(),
            };
        };
        // Its repeats count against the limit as its key-down does: past
        // it, the sluice opens as for a fresh press past it.
        if matches!(self.gate, Gate::Closed { .. })
            && self.queue.len() + 1 + events.len() > self.config.max_events
        {
            self.gate = Gate::Open;
            return Tapped::Out {
                release: self.take_all(),
                events: std::iter::once(down).chain(events).collect(),
            };
        }
        let mut down = Some(down);
        let outcome = self.on_key(key_id, PressPart::Down, kind, now, || {
            // Called once, only when the press is held.
            down.take().expect("the key-down is there until held")
        });
        match (outcome.verdict, down) {
            (Verdict::Hold, None) => {
                for repeat in events {
                    self.queue.push(Held {
                        key: key_id,
                        part: PressPart::Repeat,
                        event: repeat,
                    });
                }
                Tapped::Held
            }
            (_, down) => Tapped::Out {
                release: outcome.release,
                events: down.into_iter().chain(events).collect(),
            },
        }
    }

    /// A mouse button went down. Returns what to post through the tap ahead
    /// of it.
    pub(crate) fn on_click(&mut self) -> Vec<Replay<E>> {
        match (self.gate, self.config.clicks) {
            (Gate::Closed { .. }, Interrupt::FlushFirst) => self.take_all(),
            _ => Vec::new(),
        }
    }

    /// Open the sluice from outside the tap callback. With
    /// [`Release::Replay`], the backend posts what this returns, marked with
    /// each `seq`, while it still holds the sluice's lock.
    pub(crate) fn open(&mut self, release: Release, now: Instant) -> Vec<Numbered<E>> {
        match self.gate {
            Gate::Open => Vec::new(),
            Gate::Draining {
                last_seq, since, ..
            } => {
                if release == Release::Drop {
                    self.queue.clear();
                    self.held_presses.clear();
                }
                self.mark = None;
                self.gate = Gate::Draining {
                    last_seq,
                    since,
                    then_closed: None,
                };
                Vec::new()
            }
            Gate::Closed { .. } => {
                if release == Release::Drop || self.queue.is_empty() {
                    self.queue.clear();
                    self.held_presses.clear();
                    self.mark = None;
                    self.split = None;
                    self.gate = Gate::Open;
                    return Vec::new();
                }
                self.start_draining(now)
            }
        }
    }

    /// A replayed event marked `seq` came back through the tap. Returns what
    /// was typed while draining, to post through the tap behind it.
    pub(crate) fn on_replayed(&mut self, seq: u32) -> Vec<Replay<E>> {
        let Gate::Draining {
            last_seq,
            then_closed,
            ..
        } = self.gate
        else {
            return Vec::new();
        };
        if seq == 0 || seq != last_seq {
            return Vec::new();
        }
        match then_closed {
            Some(since) => {
                self.gate = Gate::Closed { since };
                Vec::new()
            }
            None => {
                self.gate = Gate::Open;
                self.take_all()
            }
        }
    }

    /// The watcher's clock: opens after `max_hold`, gives up waiting for
    /// replayed events after `drain_timeout`. Returns what to post (outside
    /// the tap callback); events handed out after a lost replay carry seq 0.
    pub(crate) fn tick(&mut self, now: Instant) -> Vec<Numbered<E>> {
        match self.gate {
            Gate::Closed { since } if now >= since + self.config.max_hold => {
                if self.queue.is_empty() {
                    self.held_presses.clear();
                    self.gate = Gate::Open;
                    Vec::new()
                } else {
                    self.start_draining(now)
                }
            }
            Gate::Draining {
                since, then_closed, ..
            } if now >= since + self.config.drain_timeout => match then_closed {
                Some(closed) => {
                    self.gate = Gate::Closed { since: closed };
                    Vec::new()
                }
                None => {
                    self.gate = Gate::Open;
                    self.take_all()
                        .into_iter()
                        .map(|replay| Numbered { seq: 0, replay })
                        .collect()
                }
            },
            _ => Vec::new(),
        }
    }

    /// When the watcher should look again, if at all.
    pub(crate) fn next_deadline(&self) -> Option<Instant> {
        match self.gate {
            Gate::Open => None,
            Gate::Closed { since } => Some(since + self.config.max_hold),
            Gate::Draining { since, .. } => Some(since + self.config.drain_timeout),
        }
    }

    /// The tap was disabled: events may have been missed. Everything held
    /// goes out now, through the tap, and the sluice opens.
    pub(crate) fn forget(&mut self) -> Vec<Replay<E>> {
        self.gate = Gate::Open;
        self.take_all()
    }
}

/// What a backend lets out of the sluice, in order, kept while nothing
/// it can reach is in front (Windows: a window of higher rights, another
/// desktop), so nothing is sent where it would be lost.
///
/// Events are put in under a short lock ([`Outbox::push`]) and sent by
/// [`Outbox::flush`] with no lock of the sluice's or the outbox's held:
/// Windows' `SendInput` waits for the low-level hook to judge each event,
/// and the hook takes those locks, so a send under them would keep the hook
/// waiting until Windows removes it. One sender at a time keeps the order;
/// a flush that finds another sender at work leaves its events to it.
#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
#[derive(Debug)]
pub(crate) struct Outbox<T> {
    waiting: Mutex<Vec<T>>,
    sending: Mutex<()>,
}

impl<T> Default for Outbox<T> {
    fn default() -> Self {
        Self {
            waiting: Mutex::new(Vec::new()),
            sending: Mutex::new(()),
        }
    }
}

/// What an [`Outbox`]'s sender says of its batch while it sends: once it
/// handed it to the system, a panic after that doesn't send it again.
#[derive(Debug, Default)]
pub(crate) struct Handed(std::cell::Cell<bool>);

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
impl Handed {
    /// The batch went to the system (`SendInput` returned).
    pub(crate) fn went_out(&self) {
        self.0.set(true);
    }
}

/// Takes a batch out of its outbox's line where its sender panicked after
/// it handed it over ([`Outbox::flush`]).
struct TakenIfHanded<'a, T> {
    outbox: &'a Outbox<T>,
    taken: usize,
    handed: &'a Handed,
}

impl<T> Drop for TakenIfHanded<'_, T> {
    fn drop(&mut self) {
        if self.handed.0.get() {
            let mut queue = self.outbox.queue();
            let taken = self.taken.min(queue.len());
            queue.drain(..taken);
        }
    }
}

#[cfg_attr(not(target_os = "windows"), allow(dead_code))]
impl<T> Outbox<T> {
    fn queue(&self) -> std::sync::MutexGuard<'_, Vec<T>> {
        self.waiting
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
    }

    /// Puts `events` behind what waits; sends nothing.
    pub(crate) fn push(&self, events: impl IntoIterator<Item = T>) {
        self.queue().extend(events);
    }

    /// Sends what waits, in order, where `reaches` says a replay reaches
    /// the window in front now; `send` is called with no lock held and
    /// returns what of its batch it couldn't send, which waits first in
    /// line for the next flush. Returns at once where another thread
    /// sends: that one sends these too, since a sender looks once more
    /// after it let go of its turn. A panic in `send` loses nothing and
    /// sends nothing twice: the batch leaves the line once `send` returned,
    /// or, where it panicked, once it said it handed the batch to the
    /// system ([`Handed::went_out`]); and the turn of a sender that
    /// panicked is taken over.
    pub(crate) fn flush(
        &self,
        mut reaches: impl FnMut() -> bool,
        mut send: impl FnMut(Vec<T>, &Handed) -> Vec<T>,
    ) where
        T: Clone,
    {
        loop {
            let sending = match self.sending.try_lock() {
                Ok(turn) => turn,
                Err(std::sync::TryLockError::Poisoned(turn)) => turn.into_inner(),
                Err(std::sync::TryLockError::WouldBlock) => return,
            };
            let batch = self.queue().clone();
            if batch.is_empty() {
                drop(sending);
                // What came in while this sender held the turn: its
                // sender found the turn taken and left it to this one.
                if self.queue().is_empty() {
                    return;
                }
                continue;
            }
            if !reaches() {
                return;
            }
            let taken = batch.len();
            let handed = Handed::default();
            let unsent = {
                // Where `send` panics after it handed the batch over, the
                // batch leaves the line on the way out.
                let guard = TakenIfHanded {
                    outbox: self,
                    taken,
                    handed: &handed,
                };
                let unsent = send(batch, &handed);
                std::mem::forget(guard);
                unsent
            };
            let refused = !unsent.is_empty();
            {
                let mut queue = self.queue();
                queue.drain(..taken);
                queue.splice(0..0, unsent);
            }
            drop(sending);
            if refused || self.queue().is_empty() {
                return;
            }
        }
    }

    /// Puts `events` behind what waits and flushes ([`Outbox::flush`]).
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn send(
        &self,
        events: Vec<T>,
        reaches: impl FnMut() -> bool,
        send: impl FnMut(Vec<T>, &Handed) -> Vec<T>,
    ) where
        T: Clone,
    {
        self.push(events);
        self.flush(reaches, send);
    }

    /// Changes each event that waits, in place (Windows: notes since when
    /// it waits for a window a replay reaches).
    pub(crate) fn each_waiting(&self, f: impl FnMut(&mut T)) {
        self.queue().iter_mut().for_each(f);
    }

    /// How many events wait.
    pub(crate) fn waiting(&self) -> usize {
        self.queue().len()
    }

    /// Every key whose last event waiting is a press gets its release
    /// behind what waits (`id` names an event's key, `up` makes the
    /// release of a press): the hook won't hear the release where it
    /// waits for (another desktop, a window above), and no key may go out
    /// down without it.
    pub(crate) fn end_presses<K: Eq + std::hash::Hash>(
        &self,
        id: impl Fn(&T) -> K,
        is_down: impl Fn(&T) -> bool,
        up: impl Fn(&T) -> T,
    ) {
        let mut queue = self.queue();
        let mut last: Vec<(K, usize)> = Vec::new();
        for (i, event) in queue.iter().enumerate() {
            let key = id(event);
            match last.iter_mut().find(|(k, _)| *k == key) {
                Some(entry) => entry.1 = i,
                None => last.push((key, i)),
            }
        }
        let mut ups: Vec<(usize, T)> = last
            .into_iter()
            .filter(|(_, i)| is_down(&queue[*i]))
            .map(|(_, i)| (i, up(&queue[i])))
            .collect();
        ups.sort_by_key(|(i, _)| *i);
        queue.extend(ups.into_iter().map(|(_, e)| e));
    }

    /// The last event waiting that `is_of` names.
    pub(crate) fn last_where(&self, is_of: impl Fn(&T) -> bool) -> Option<T>
    where
        T: Clone,
    {
        self.queue().iter().rev().find(|e| is_of(e)).cloned()
    }

    /// Whether the last event waiting that `is_of` names is one that
    /// `is_down` calls a press: its release must follow it in here.
    pub(crate) fn holds_press(
        &self,
        is_of: impl Fn(&T) -> bool,
        is_down: impl Fn(&T) -> bool,
    ) -> bool {
        self.queue()
            .iter()
            .rev()
            .find(|e| is_of(e))
            .is_some_and(is_down)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use PressPart::{Down, Repeat, Up};

    #[test]
    fn a_gate_tells_a_late_answer_from_a_known_reason() {
        let now = Instant::now();
        let gate = SluiceGate::default();
        assert_eq!(
            gate.verdict(Some(LINUX_WINDOW), now),
            GateVerdict::Pass,
            "never opened"
        );
        gate.allow_until(7, now + Duration::from_secs(1));
        assert_eq!(gate.verdict(Some(7), now), GateVerdict::Hold);
        assert_eq!(
            gate.verdict(Some(8), now),
            GateVerdict::Pass,
            "another window"
        );
        assert_eq!(gate.verdict(None, now), GateVerdict::Pass);
        assert_eq!(
            gate.verdict(Some(7), now + Duration::from_secs(1)),
            GateVerdict::LetOutFirst,
            "ran out without a word: the same window, only late"
        );
        assert_eq!(
            gate.verdict(Some(8), now + Duration::from_secs(1)),
            GateVerdict::Pass
        );
        gate.shut();
        assert_eq!(
            gate.verdict(Some(7), now),
            GateVerdict::Pass,
            "shut for a reason"
        );
    }

    #[test]
    fn a_look_begun_before_the_gate_was_shut_or_ran_out_opens_nothing() {
        let now = Instant::now();
        let later = now + Duration::from_secs(1);
        let gate = SluiceGate::default();
        let ticket = gate.ticket();
        assert!(gate.allow_since(ticket, 7, later));
        assert_eq!(gate.verdict(Some(7), now), GateVerdict::Hold);
        let ticket = gate.ticket();
        gate.shut();
        assert!(
            !gate.allow_since(ticket, 7, later),
            "the focus moved meanwhile"
        );
        assert_eq!(gate.verdict(Some(7), now), GateVerdict::Pass);
        assert!(gate.allow_since(gate.ticket(), 7, later));
        let ticket = gate.ticket();
        gate.expire();
        assert_eq!(
            gate.verdict(Some(7), Instant::now()),
            GateVerdict::LetOutFirst
        );
        assert!(!gate.allow_since(ticket, 7, later));
        assert_eq!(
            gate.verdict(Some(7), Instant::now()),
            GateVerdict::LetOutFirst
        );
    }

    fn sluice() -> Sluice<&'static str> {
        Sluice::new(SluiceConfig::default())
    }

    fn t0() -> Instant {
        Instant::now()
    }

    /// A key event that is neither a command nor the release key.
    fn key(
        s: &mut Sluice<&'static str>,
        id: u32,
        part: PressPart,
        name: &'static str,
        now: Instant,
    ) -> SluiceOutcome<&'static str> {
        s.on_key(id, part, KeyKind::Plain, now, || name)
    }

    fn plain(numbered: Vec<Numbered<&'static str>>) -> Vec<Replay<&'static str>> {
        numbered.into_iter().map(|n| n.replay).collect()
    }

    #[test]
    fn an_open_sluice_leaves_every_key_alone() {
        let mut s = sluice();
        let now = t0();
        assert_eq!(key(&mut s, 1, Down, "a", now).verdict, Verdict::Untouched);
        assert_eq!(key(&mut s, 1, Up, "a^", now).verdict, Verdict::Untouched);
        assert_eq!(s.state(), SluiceState::Open);
    }

    #[test]
    fn a_closed_sluice_holds_keys_and_replays_them_in_order() {
        let mut s = sluice();
        let now = t0();
        s.close(now);
        for (id, part, name) in [(1, Down, "a"), (1, Up, "a^"), (2, Down, "b"), (2, Up, "b^")] {
            assert_eq!(key(&mut s, id, part, name, now).verdict, Verdict::Hold);
        }
        assert_eq!(s.state(), SluiceState::Closed { held: 4 });
        let out = plain(s.open(Release::Replay, now));
        assert_eq!(
            out,
            vec![
                Replay::Down("a"),
                Replay::Up("a^"),
                Replay::Down("b"),
                Replay::Up("b^")
            ]
        );
    }

    #[test]
    fn an_autorepeat_goes_out_as_a_press_of_its_own() {
        let mut s = sluice();
        let now = t0();
        s.close(now);
        key(&mut s, 1, Down, "a", now);
        key(&mut s, 1, Repeat, "a+", now);
        key(&mut s, 1, Up, "a^", now);
        let out = plain(s.open(Release::Replay, now));
        assert_eq!(
            out,
            vec![
                Replay::Down("a"),
                Replay::RepeatAsPress("a+"),
                Replay::Up("a^")
            ]
        );
    }

    #[test]
    fn a_press_that_went_down_before_closing_keeps_its_repeats_and_key_up() {
        let mut s = sluice();
        let now = t0();
        assert_eq!(key(&mut s, 1, Down, "a", now).verdict, Verdict::Untouched);
        s.close(now);
        assert_eq!(
            key(&mut s, 1, Repeat, "a+", now).verdict,
            Verdict::Untouched
        );
        assert_eq!(key(&mut s, 1, Up, "a^", now).verdict, Verdict::Untouched);
        assert_eq!(s.state(), SluiceState::Closed { held: 0 });
    }

    #[test]
    fn a_command_acts_at_once_while_the_held_keys_wait() {
        let mut s = sluice();
        let now = t0();
        s.close(now);
        key(&mut s, 1, Down, "a", now);
        let c = s.on_key(8, Down, KeyKind::Command, now, || "cmd-c");
        assert_eq!(c.verdict, Verdict::Untouched);
        assert!(c.release.is_empty());
        // Its key-up stays with its press.
        let c_up = s.on_key(8, Up, KeyKind::Command, now, || "cmd-c^");
        assert_eq!(c_up.verdict, Verdict::Untouched);
        assert_eq!(s.state(), SluiceState::Closed { held: 1 });
    }

    #[test]
    fn a_command_can_send_the_held_keys_first() {
        let mut s = Sluice::new(SluiceConfig {
            commands: Interrupt::FlushFirst,
            ..SluiceConfig::default()
        });
        let now = t0();
        s.close(now);
        key(&mut s, 1, Down, "a", now);
        key(&mut s, 1, Up, "a^", now);
        let c = s.on_key(8, Down, KeyKind::Command, now, || "cmd-c");
        assert_eq!(c.verdict, Verdict::PassAfter);
        assert_eq!(c.release, vec![Replay::Down("a"), Replay::Up("a^")]);
        // Still closed: the next letter waits again.
        assert_eq!(key(&mut s, 2, Down, "b", now).verdict, Verdict::Hold);
        assert_eq!(s.state(), SluiceState::Closed { held: 1 });
    }

    #[test]
    fn a_click_follows_its_policy() {
        let now = t0();
        let mut alongside = sluice();
        alongside.close(now);
        key(&mut alongside, 1, Down, "a", now);
        assert!(alongside.on_click().is_empty());
        assert_eq!(alongside.state(), SluiceState::Closed { held: 1 });

        let mut first = Sluice::new(SluiceConfig {
            clicks: Interrupt::FlushFirst,
            ..SluiceConfig::default()
        });
        first.close(now);
        key(&mut first, 1, Down, "a", now);
        assert_eq!(first.on_click(), vec![Replay::Down("a")]);
        assert_eq!(first.state(), SluiceState::Closed { held: 0 });
    }

    #[test]
    fn escape_opens_at_once_with_itself_behind_the_held_keys() {
        let mut s = sluice();
        let now = t0();
        s.close(now);
        key(&mut s, 1, Down, "a", now);
        let esc = s.on_key(53, Down, KeyKind::Release, now, || "esc");
        assert_eq!(esc.verdict, Verdict::PassAfter);
        assert_eq!(esc.release, vec![Replay::Down("a")]);
        assert_eq!(s.state(), SluiceState::Open);
        // The key-up of a held press, after opening, passes.
        assert_eq!(key(&mut s, 1, Up, "a^", now).verdict, Verdict::Untouched);
    }

    #[test]
    fn escape_with_nothing_held_just_opens() {
        let mut s = sluice();
        let now = t0();
        s.close(now);
        let esc = s.on_key(53, Down, KeyKind::Release, now, || "esc");
        assert_eq!(esc.verdict, Verdict::Untouched);
        assert_eq!(s.state(), SluiceState::Open);
    }

    #[test]
    fn drop_discards_the_held_keys() {
        let mut s = sluice();
        let now = t0();
        s.close(now);
        key(&mut s, 1, Down, "a", now);
        assert!(s.open(Release::Drop, now).is_empty());
        assert_eq!(s.state(), SluiceState::Open);
        assert_eq!(key(&mut s, 1, Up, "a^", now).verdict, Verdict::Untouched);
    }

    #[test]
    fn opening_with_nothing_held_opens_at_once() {
        let mut s = sluice();
        let now = t0();
        s.close(now);
        assert!(s.open(Release::Replay, now).is_empty());
        assert_eq!(s.state(), SluiceState::Open);
    }

    #[test]
    fn keys_typed_while_draining_follow_the_replayed_ones() {
        let mut s = sluice();
        let now = t0();
        s.close(now);
        key(&mut s, 1, Down, "a", now);
        key(&mut s, 1, Up, "a^", now);
        let out = s.open(Release::Replay, now);
        let seqs: Vec<u32> = out.iter().map(|n| n.seq).collect();
        assert_eq!(seqs.len(), 2);
        assert!(seqs[0] > 0 && seqs[1] > seqs[0]);
        assert_eq!(s.state(), SluiceState::Draining { held: 0 });
        // Typed while the replay is on its way: held, even a command
        // that would flush.
        assert_eq!(key(&mut s, 2, Down, "b", now).verdict, Verdict::Hold);
        // The first replayed event back: still draining.
        assert!(s.on_replayed(seqs[0]).is_empty());
        assert_eq!(s.state(), SluiceState::Draining { held: 1 });
        // The last one back: what was typed meanwhile goes out behind it.
        assert_eq!(s.on_replayed(seqs[1]), vec![Replay::Down("b")]);
        assert_eq!(s.state(), SluiceState::Open);
        // b's key-up came after opening: it passes.
        assert_eq!(key(&mut s, 2, Up, "b^", now).verdict, Verdict::Untouched);
    }

    #[test]
    fn closing_while_draining_keeps_holding_afterwards() {
        let mut s = sluice();
        let now = t0();
        s.close(now);
        key(&mut s, 1, Down, "a", now);
        let out = s.open(Release::Replay, now);
        s.close(now);
        key(&mut s, 2, Down, "b", now);
        assert!(s.on_replayed(out.last().unwrap().seq).is_empty());
        assert_eq!(s.state(), SluiceState::Closed { held: 1 });
    }

    #[test]
    fn the_sluice_opens_by_itself_after_max_hold() {
        let mut s = sluice();
        let now = t0();
        s.close(now);
        key(&mut s, 1, Down, "a", now);
        assert_eq!(s.next_deadline(), Some(now + Duration::from_secs(20)));
        assert!(s.tick(now + Duration::from_secs(19)).is_empty());
        let out = plain(s.tick(now + Duration::from_secs(20)));
        assert_eq!(out, vec![Replay::Down("a")]);
        assert_eq!(s.state(), SluiceState::Draining { held: 0 });
    }

    #[test]
    fn a_lost_replay_stops_the_draining_after_its_timeout() {
        let mut s = sluice();
        let now = t0();
        s.close(now);
        key(&mut s, 1, Down, "a", now);
        s.open(Release::Replay, now);
        key(&mut s, 2, Down, "b", now);
        assert_eq!(s.next_deadline(), Some(now + Duration::from_secs(1)));
        let out = plain(s.tick(now + Duration::from_secs(1)));
        assert_eq!(out, vec![Replay::Down("b")]);
        assert_eq!(s.state(), SluiceState::Open);
    }

    #[test]
    fn too_many_held_events_open_the_sluice() {
        let mut s = Sluice::new(SluiceConfig {
            max_events: 2,
            ..SluiceConfig::default()
        });
        let now = t0();
        s.close(now);
        key(&mut s, 1, Down, "a", now);
        key(&mut s, 1, Up, "a^", now);
        let third = key(&mut s, 2, Down, "b", now);
        assert_eq!(third.verdict, Verdict::PassAfter);
        assert_eq!(third.release, vec![Replay::Down("a"), Replay::Up("a^")]);
        assert_eq!(s.state(), SluiceState::Open);
    }

    // --- For dictation (rule 280: every key in the order typed, except the
    // caller's own, clicks and window switches) ---

    fn held_commands() -> Sluice<&'static str> {
        Sluice::new(SluiceConfig {
            commands: Interrupt::Hold,
            ..SluiceConfig::default()
        })
    }

    #[test]
    fn a_held_command_waits_in_order_with_the_other_keys() {
        let mut s = held_commands();
        let now = t0();
        s.close(now);
        key(&mut s, 1, Down, "a", now);
        let c = s.on_key(8, Down, KeyKind::Command, now, || "cmd-c");
        assert_eq!(c.verdict, Verdict::Hold);
        assert_eq!(
            s.on_key(8, Up, KeyKind::Command, now, || "cmd-c^").verdict,
            Verdict::Hold
        );
        key(&mut s, 2, Down, "b", now);
        assert_eq!(
            plain(s.open(Release::Replay, now)),
            vec![
                Replay::Down("a"),
                Replay::Down("cmd-c"),
                Replay::Up("cmd-c^"),
                Replay::Down("b")
            ]
        );
    }

    #[test]
    fn a_window_switch_sends_the_held_keys_first_and_stays_closed() {
        let mut s = held_commands();
        let now = t0();
        s.close(now);
        key(&mut s, 1, Down, "a", now);
        key(&mut s, 1, Up, "a^", now);
        let tab = s.on_key(48, Down, KeyKind::Switch, now, || "cmd-tab");
        assert_eq!(tab.verdict, Verdict::PassAfter);
        assert_eq!(tab.release, vec![Replay::Down("a"), Replay::Up("a^")]);
        // Its key-up and repeats pass with it.
        assert_eq!(
            s.on_key(48, Up, KeyKind::Switch, now, || "tab^").verdict,
            Verdict::Untouched
        );
        // Typed in the window it switched to: held again.
        assert_eq!(key(&mut s, 2, Down, "b", now).verdict, Verdict::Hold);
        assert_eq!(s.state(), SluiceState::Closed { held: 1 });
    }

    #[test]
    fn a_window_switch_with_nothing_held_passes_untouched() {
        let mut s = held_commands();
        let now = t0();
        s.close(now);
        let tab = s.on_key(48, Down, KeyKind::Switch, now, || "cmd-tab");
        assert_eq!(tab.verdict, Verdict::Untouched);
        assert!(tab.release.is_empty());
        assert_eq!(s.state(), SluiceState::Closed { held: 0 });
    }

    #[test]
    fn a_mark_splits_the_release_at_the_end_key() {
        let mut s = sluice();
        let now = t0();
        s.close(now);
        key(&mut s, 1, Down, "a", now);
        key(&mut s, 1, Up, "a^", now);
        s.mark();
        key(&mut s, 2, Down, "b", now);
        key(&mut s, 2, Up, "b^", now);
        let first = s.open_to_mark(now);
        assert_eq!(
            first.iter().map(|n| n.replay.clone()).collect::<Vec<_>>(),
            vec![Replay::Down("a"), Replay::Up("a^")]
        );
        assert_eq!(s.state(), SluiceState::Draining { held: 2 });
        // Typed while the first part is on its way: held behind the rest.
        key(&mut s, 3, Down, "c", now);
        assert!(s.on_replayed(first.last().unwrap().seq).is_empty());
        assert_eq!(s.state(), SluiceState::Closed { held: 3 });
        assert_eq!(
            plain(s.open(Release::Replay, now)),
            vec![Replay::Down("b"), Replay::Up("b^"), Replay::Down("c")]
        );
    }

    #[test]
    fn the_caller_learns_how_many_events_came_before_the_mark() {
        let mut s = sluice();
        let now = t0();
        s.close(now);
        key(&mut s, 1, Down, "a", now);
        assert_eq!(s.held_before_mark(), 0, "no mark yet");
        key(&mut s, 1, Up, "a^", now);
        s.mark();
        key(&mut s, 2, Down, "b", now);
        assert_eq!(s.held_before_mark(), 2);
        s.open_to_mark(now);
        assert_eq!(s.held_before_mark(), 0, "the mark is used up");
    }

    #[test]
    fn the_first_mark_of_a_closing_wins() {
        let mut s = sluice();
        let now = t0();
        s.close(now);
        key(&mut s, 1, Down, "a", now);
        s.mark();
        key(&mut s, 2, Down, "b", now);
        s.mark();
        assert_eq!(plain(s.open_to_mark(now)), vec![Replay::Down("a")]);
    }

    #[test]
    fn without_a_mark_nothing_goes_out_to_the_mark() {
        let mut s = sluice();
        let now = t0();
        s.close(now);
        key(&mut s, 1, Down, "a", now);
        assert!(s.open_to_mark(now).is_empty());
        assert_eq!(s.state(), SluiceState::Closed { held: 1 });
    }

    #[test]
    fn a_mark_with_nothing_before_it_lets_nothing_out_and_is_used_up() {
        let mut s = sluice();
        let now = t0();
        s.close(now);
        s.mark();
        key(&mut s, 1, Down, "a", now);
        assert!(s.open_to_mark(now).is_empty());
        assert_eq!(s.state(), SluiceState::Closed { held: 1 });
        // Used up: a second call lets nothing out either.
        assert!(s.open_to_mark(now).is_empty());
        assert_eq!(plain(s.open(Release::Replay, now)), vec![Replay::Down("a")]);
    }

    #[test]
    fn a_mark_while_open_is_ignored_and_opening_clears_one() {
        let mut s = sluice();
        let now = t0();
        s.mark();
        s.close(now);
        key(&mut s, 1, Down, "a", now);
        assert!(s.open_to_mark(now).is_empty());
        s.mark();
        let out = s.open(Release::Replay, now);
        s.on_replayed(out.last().unwrap().seq);
        assert_eq!(s.state(), SluiceState::Open);
        // The next closing starts without the old mark.
        s.close(now);
        key(&mut s, 2, Down, "b", now);
        assert!(s.open_to_mark(now).is_empty());
    }

    #[test]
    fn refreshing_keeps_a_closed_sluice_from_opening_by_itself() {
        let mut s = sluice();
        let now = t0();
        s.close(now);
        key(&mut s, 1, Down, "a", now);
        s.refresh(now + Duration::from_secs(15));
        assert!(s.tick(now + Duration::from_secs(25)).is_empty());
        assert_eq!(s.state(), SluiceState::Closed { held: 1 });
        assert_eq!(
            plain(s.tick(now + Duration::from_secs(35))),
            vec![Replay::Down("a")]
        );
    }

    #[test]
    fn a_disabled_tap_lets_everything_out() {
        let mut s = sluice();
        let now = t0();
        s.close(now);
        key(&mut s, 1, Down, "a", now);
        assert_eq!(s.forget(), vec![Replay::Down("a")]);
        assert_eq!(s.state(), SluiceState::Open);
        assert_eq!(s.next_deadline(), None);
    }

    // --- Windows' parts, which run on every system ---

    #[test]
    fn a_gate_allows_only_its_window_and_only_until_its_time() {
        let gate = SluiceGate::default();
        let now = t0();
        assert!(!gate.allows(Some(7), now), "shut out of the box");
        gate.allow_until(7, now + Duration::from_millis(300));
        assert!(gate.allows(Some(7), now));
        assert!(!gate.allows(Some(8), now), "another window");
        assert!(!gate.allows(None, now), "no window in front");
        assert!(!gate.allows(Some(7), now + Duration::from_millis(300)));
        gate.allow_until(7, now + Duration::from_secs(1));
        gate.shut();
        assert!(!gate.allows(Some(7), now));
    }

    #[test]
    fn presses_whose_key_ups_cant_be_heard_get_them_now() {
        let mut s = sluice();
        let now = t0();
        s.close(now);
        key(&mut s, 1, Down, "shift", now);
        key(&mut s, 2, Down, "a", now);
        key(&mut s, 2, Up, "a^", now);
        key(&mut s, 3, Down, "b", now);
        key(&mut s, 3, Repeat, "b+", now);
        s.end_held_presses(|down| match *down {
            "shift" => "shift^",
            "b" | "b+" => "b^",
            _ => "?",
        });
        // The key-ups heard later are no longer the sluice's.
        assert_eq!(
            key(&mut s, 1, Up, "shift^", now).verdict,
            Verdict::Untouched
        );
        assert_eq!(key(&mut s, 3, Up, "b^", now).verdict, Verdict::Untouched);
        let out = plain(s.open(Release::Replay, now));
        assert_eq!(
            out,
            vec![
                Replay::Down("shift"),
                Replay::Down("a"),
                Replay::Up("a^"),
                Replay::Down("b"),
                Replay::RepeatAsPress("b+"),
                Replay::Up("shift^"),
                Replay::Up("b^"),
            ]
        );
    }

    #[test]
    fn an_extra_press_goes_behind_what_is_held_and_only_while_holding() {
        let mut s = sluice();
        let now = t0();
        s.hold_extra(9, "mask", "mask^");
        assert_eq!(s.state(), SluiceState::Open, "nothing held while open");
        s.close(now);
        key(&mut s, 1, Down, "alt", now);
        assert!(s.holds_press(1));
        assert!(!s.holds_press(9));
        s.hold_extra(9, "mask", "mask^");
        key(&mut s, 1, Up, "alt^", now);
        assert_eq!(
            plain(s.open(Release::Replay, now)),
            vec![
                Replay::Down("alt"),
                Replay::Down("mask"),
                Replay::Up("mask^"),
                Replay::Up("alt^"),
            ]
        );
    }

    #[test]
    fn the_outbox_keeps_events_while_nothing_reachable_is_in_front() {
        let outbox: Outbox<u32> = Outbox::default();
        let sent = std::cell::RefCell::new(Vec::new());
        outbox.send(
            vec![1, 2],
            || false,
            |e, _| {
                sent.borrow_mut().extend(e);
                Vec::new()
            },
        );
        assert_eq!(outbox.waiting(), 2);
        assert!(sent.borrow().is_empty());
        outbox.send(
            vec![3],
            || false,
            |e, _| {
                sent.borrow_mut().extend(e);
                Vec::new()
            },
        );
        outbox.send(
            Vec::new(),
            || true,
            |e, _| {
                sent.borrow_mut().extend(e);
                Vec::new()
            },
        );
        assert_eq!(*sent.borrow(), vec![1, 2, 3], "in order, once it reaches");
        assert_eq!(outbox.waiting(), 0);
        outbox.send(
            vec![4],
            || true,
            |e, _| {
                sent.borrow_mut().extend(e);
                Vec::new()
            },
        );
        assert_eq!(*sent.borrow(), vec![1, 2, 3, 4]);
        let mut asked = false;
        outbox.send(
            Vec::new(),
            || {
                asked = true;
                true
            },
            |_, _| panic!("nothing to send"),
        );
        assert!(!asked, "nothing waiting, nothing asked");
    }

    /// W1 (review): Windows' `SendInput` waits for the low-level hook to
    /// judge each event it sends, and the hook asks the outbox (and the
    /// sluice) first. A send under the outbox's lock keeps the hook waiting
    /// until Windows removes it.
    #[test]
    fn the_outbox_sends_with_no_lock_of_its_own_held() {
        let outbox: Outbox<u32> = Outbox::default();
        let hook_waited = std::sync::atomic::AtomicBool::new(false);
        std::thread::scope(|scope| {
            outbox.send(
                vec![1],
                || true,
                |_, _| {
                    let (tx, rx) = std::sync::mpsc::channel();
                    let outbox = &outbox;
                    scope.spawn(move || {
                        let _ = outbox.waiting();
                        let _ = tx.send(());
                    });
                    if rx.recv_timeout(Duration::from_millis(300)).is_err() {
                        hook_waited.store(true, std::sync::atomic::Ordering::SeqCst);
                    }
                    Vec::new()
                },
            );
        });
        assert!(
            !hook_waited.load(std::sync::atomic::Ordering::SeqCst),
            "the hook waited for the outbox's lock while it sent"
        );
    }

    /// Review C4/B1/R5: a panic while one sender sends leaves the outbox's
    /// turn poisoned; what comes after must still go out, and what the
    /// panicking send had taken must not be lost.
    #[test]
    fn a_panic_while_sending_leaves_nothing_behind() {
        let outbox: std::sync::Arc<Outbox<u32>> = std::sync::Arc::new(Outbox::default());
        let o = std::sync::Arc::clone(&outbox);
        let _ = std::thread::spawn(move || {
            o.send(vec![1], || true, |_, _| panic!("send failed"));
        })
        .join();
        let mut sent = Vec::new();
        outbox.send(
            vec![2],
            || true,
            |batch, _| {
                sent.extend(batch);
                Vec::new()
            },
        );
        assert_eq!(
            sent,
            vec![1, 2],
            "after a panic under the turn to send: sent {sent:?}, {} waiting",
            outbox.waiting()
        );
    }

    /// Review C5/B5: a sender that found nothing to send lets go of its
    /// turn just as another thread puts something in and finds the turn
    /// taken; neither may leave it waiting. A race, so many rounds.
    #[test]
    fn two_senders_at_once_leave_nothing_waiting() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, Barrier};
        let outbox: Arc<Outbox<u32>> = Arc::new(Outbox::default());
        let mut left = 0usize;
        let rounds = 100_000;
        for _ in 0..rounds {
            let sent = Arc::new(AtomicUsize::new(0));
            let barrier = Arc::new(Barrier::new(2));
            let (o, b, s) = (Arc::clone(&outbox), Arc::clone(&barrier), Arc::clone(&sent));
            let a = std::thread::spawn(move || {
                b.wait();
                o.flush(
                    || true,
                    |batch, _| {
                        s.fetch_add(batch.len(), Ordering::SeqCst);
                        Vec::new()
                    },
                );
            });
            barrier.wait();
            let s = Arc::clone(&sent);
            outbox.send(
                vec![1],
                || true,
                |batch, _| {
                    s.fetch_add(batch.len(), Ordering::SeqCst);
                    Vec::new()
                },
            );
            a.join().unwrap();
            if outbox.waiting() > 0 {
                left += 1;
                outbox.flush(|| true, |_, _| Vec::new());
            }
        }
        assert_eq!(
            left, 0,
            "rounds that left an event waiting: {left} of {rounds}"
        );
    }

    /// Review B6: what a send couldn't hand on (`SendInput` refused it:
    /// another desktop or a window above came between the look and the
    /// send) stays first in line, before anything put in after it.
    #[test]
    fn what_a_send_couldnt_hand_on_stays_first_in_line() {
        let outbox: Outbox<u32> = Outbox::default();
        let mut sent = Vec::new();
        outbox.send(
            vec![1, 2, 3],
            || true,
            |batch, _| {
                sent.extend(batch.iter().take(1).copied());
                batch[1..].to_vec()
            },
        );
        assert_eq!(outbox.waiting(), 2, "the refused events are kept");
        outbox.send(
            vec![4],
            || true,
            |batch, _| {
                sent.extend(batch);
                Vec::new()
            },
        );
        assert_eq!(sent, vec![1, 2, 3, 4], "in the order put in");
    }

    /// A tap-through press tapped while keys are held: a key the person
    /// typed, held in the order typed with its key-up behind it.
    #[test]
    fn a_tapped_press_waits_in_a_closed_sluice_behind_what_was_typed_before() {
        let mut s = sluice();
        let now = t0();
        s.close(now);
        key(&mut s, 1, Down, "a", now);
        key(&mut s, 1, Up, "a^", now);
        assert_eq!(
            s.on_tapped(2, KeyKind::Plain, vec!["sp"], now),
            Tapped::Held
        );
        assert_eq!(key(&mut s, 2, Up, "sp^", now).verdict, Verdict::Hold);
        key(&mut s, 3, Down, "b", now);
        assert_eq!(
            plain(s.open(Release::Replay, now)),
            vec![
                Replay::Down("a"),
                Replay::Up("a^"),
                Replay::Down("sp"),
                Replay::Up("sp^"),
                Replay::Down("b"),
            ]
        );
    }

    #[test]
    fn a_tapped_press_with_its_repeats_waits_as_presses_of_their_own() {
        let mut s = sluice();
        let now = t0();
        s.close(now);
        assert_eq!(
            s.on_tapped(2, KeyKind::Plain, vec!["sp", "sp+"], now),
            Tapped::Held
        );
        assert_eq!(key(&mut s, 2, Repeat, "sp++", now).verdict, Verdict::Hold);
        assert_eq!(
            plain(s.open(Release::Replay, now)),
            vec![
                Replay::Down("sp"),
                Replay::RepeatAsPress("sp+"),
                Replay::RepeatAsPress("sp++"),
            ]
        );
    }

    #[test]
    fn a_tapped_press_waits_while_the_sluice_drains() {
        let mut s = sluice();
        let now = t0();
        s.close(now);
        key(&mut s, 1, Down, "a", now);
        assert_eq!(s.open(Release::Replay, now).len(), 1);
        assert_eq!(
            s.on_tapped(2, KeyKind::Plain, vec!["sp"], now),
            Tapped::Held
        );
        assert_eq!(s.state(), SluiceState::Draining { held: 1 });
    }

    #[test]
    fn a_tapped_command_follows_the_rule_for_commands() {
        let now = t0();
        let mut s = Sluice::new(SluiceConfig {
            commands: Interrupt::Hold,
            ..SluiceConfig::default()
        });
        s.close(now);
        assert_eq!(
            s.on_tapped(2, KeyKind::Command, vec!["^sp"], now),
            Tapped::Held
        );
        let mut s = sluice();
        s.close(now);
        key(&mut s, 1, Down, "a", now);
        assert_eq!(
            s.on_tapped(2, KeyKind::Command, vec!["^sp"], now),
            Tapped::Out {
                release: Vec::new(),
                events: vec!["^sp"]
            }
        );
        assert_eq!(s.state(), SluiceState::Closed { held: 1 });
    }

    #[test]
    fn a_tapped_release_key_lets_everything_out_ahead_of_it() {
        let mut s = sluice();
        let now = t0();
        s.close(now);
        key(&mut s, 1, Down, "a", now);
        assert_eq!(
            s.on_tapped(9, KeyKind::Release, vec!["esc"], now),
            Tapped::Out {
                release: vec![Replay::Down("a")],
                events: vec!["esc"]
            }
        );
        assert_eq!(s.state(), SluiceState::Open);
    }

    #[test]
    fn a_tapped_press_whose_repeats_go_past_the_limit_opens_the_sluice() {
        // Two events held and a tapped press with a repeat: four events,
        // one past the limit of three. The sluice opens as for a fresh
        // press past it, with what it held first.
        let mut s = Sluice::new(SluiceConfig {
            max_events: 3,
            ..SluiceConfig::default()
        });
        let now = t0();
        s.close(now);
        key(&mut s, 1, Down, "a", now);
        key(&mut s, 1, Up, "a^", now);
        assert_eq!(
            s.on_tapped(2, KeyKind::Plain, vec!["sp", "sp+"], now),
            Tapped::Out {
                release: vec![Replay::Down("a"), Replay::Up("a^")],
                events: vec!["sp", "sp+"]
            }
        );
        assert_eq!(s.state(), SluiceState::Open);
        assert_eq!(key(&mut s, 2, Up, "sp^", now).verdict, Verdict::Untouched);
    }

    #[test]
    fn a_tapped_press_with_its_repeats_up_to_the_limit_waits() {
        let mut s = Sluice::new(SluiceConfig {
            max_events: 4,
            ..SluiceConfig::default()
        });
        let now = t0();
        s.close(now);
        key(&mut s, 1, Down, "a", now);
        key(&mut s, 1, Up, "a^", now);
        assert_eq!(
            s.on_tapped(2, KeyKind::Plain, vec!["sp", "sp+"], now),
            Tapped::Held
        );
        assert_eq!(s.state(), SluiceState::Closed { held: 4 });
    }

    #[test]
    fn an_open_sluice_lets_a_tapped_press_out_at_once() {
        let mut s = sluice();
        let now = t0();
        assert_eq!(
            s.on_tapped(2, KeyKind::Plain, vec!["sp", "sp+"], now),
            Tapped::Out {
                release: Vec::new(),
                events: vec!["sp", "sp+"]
            }
        );
        assert_eq!(key(&mut s, 2, Up, "sp^", now).verdict, Verdict::Untouched);
    }

    // --- Third reading: probes ---

    /// The send went out (`SendInput` returned) and the sender panicked
    /// after it: what went out must not go out a second time.
    #[test]
    fn reading3_a_panic_after_the_send_went_out_sends_nothing_twice() {
        use std::sync::{Arc, Mutex};
        let outbox: Arc<Outbox<u32>> = Arc::new(Outbox::default());
        let sent: Arc<Mutex<Vec<u32>>> = Arc::new(Mutex::new(Vec::new()));
        let (o, s) = (Arc::clone(&outbox), Arc::clone(&sent));
        let _ = std::thread::spawn(move || {
            o.send(
                vec![1],
                || true,
                |batch, handed| {
                    s.lock().unwrap().extend(batch);
                    handed.went_out();
                    panic!("after the send went out");
                },
            );
        })
        .join();
        let s = Arc::clone(&sent);
        outbox.send(
            vec![2],
            || true,
            |batch, _| {
                s.lock().unwrap().extend(batch);
                Vec::new()
            },
        );
        let sent = sent.lock().unwrap().clone();
        assert_eq!(sent, vec![1, 2], "a key went out twice: {sent:?}");
    }

    /// Windows hands a key it must not hold (nothing known of the field
    /// with the focus, or a Ctrl down that the sluice doesn't hold) to the
    /// sluice as `KeyKind::Switch`. While a replay is on its way and the
    /// next dictation closed the sluice again, it is held all the same and
    /// kept for that dictation's end.
    #[test]
    fn reading3_a_key_that_must_not_be_held_is_not_kept_while_a_replay_is_on_its_way() {
        let mut s = sluice();
        let now = t0();
        s.close(now);
        key(&mut s, 1, Down, "a", now);
        let out = s.open(Release::Replay, now);
        // The next dictation starts while the replay is on its way.
        s.close(now);
        let doubt = s.on_key(2, Down, KeyKind::Switch, now, || "p");
        s.on_replayed(out.last().unwrap().seq);
        assert!(
            doubt.verdict != Verdict::Hold && s.state() == SluiceState::Closed { held: 0 },
            "a key typed in doubt is kept: {:?}, {:?}",
            doubt.verdict,
            s.state()
        );
    }

    /// After the focus moved, a fresh press in that window waits for the
    /// next look: a look that says no password keeps holding, one that
    /// finds a password field lets it pass, and without an answer it
    /// passes once [`PENDING_FOR`] is over. A look begun before opens
    /// nothing.
    #[test]
    fn a_focus_moved_holds_until_the_next_look_and_no_longer() {
        let gate = SluiceGate::default();
        let now = Instant::now();
        let ticket = gate.ticket();
        gate.allow_until(7, now + Duration::from_secs(1));
        gate.pend(7, now);
        assert_eq!(gate.verdict(Some(7), now), GateVerdict::Hold);
        assert!(gate.pending_for(Some(7), now));
        assert!(!gate.pending_for(Some(8), now), "another window");
        assert_eq!(gate.verdict(Some(8), now), GateVerdict::Pass);
        assert!(
            !gate.allow_since(ticket, 7, now + Duration::from_secs(1)),
            "a look begun before the focus moved"
        );
        let over = now + PENDING_FOR;
        assert!(!gate.pending_for(Some(7), over));
        assert_eq!(gate.verdict(Some(7), over), GateVerdict::Pass, "no answer");
        gate.pend(7, now);
        assert!(gate.allow_since(gate.ticket(), 7, now + Duration::from_secs(1)));
        assert!(!gate.pending_for(Some(7), now), "the look answered");
        assert_eq!(gate.verdict(Some(7), now), GateVerdict::Hold);
        gate.pend(7, now);
        gate.shut();
        assert!(!gate.pending_for(Some(7), now));
        assert_eq!(gate.verdict(Some(7), now), GateVerdict::Pass, "a password");
    }

    /// What was typed after the focus moved goes out alone, in order; a
    /// release or repeat of a press held before it stays with that press,
    /// and a press of its own counts as gone out.
    #[test]
    fn what_was_typed_after_the_focus_moved_goes_out_alone() {
        let mut s = sluice();
        let now = t0();
        s.close(now);
        key(&mut s, 1, Down, "shift", now);
        key(&mut s, 2, Down, "a", now);
        s.split_here();
        key(&mut s, 2, Up, "a^", now);
        key(&mut s, 3, Down, "e", now);
        key(&mut s, 1, Up, "shift^", now);
        s.split_here();
        assert!(s.has_split());
        assert_eq!(
            s.take_after_split(),
            vec![Replay::Down("e")],
            "the first split wins, and the releases of earlier presses stay"
        );
        assert!(!s.has_split());
        assert_eq!(
            s.on_key(3, Up, KeyKind::Plain, now, || "e^").verdict,
            Verdict::Untouched,
            "the release of a press gone out passes"
        );
        assert_eq!(
            plain(s.open(Release::Replay, now)),
            vec![
                Replay::Down("shift"),
                Replay::Down("a"),
                Replay::Up("a^"),
                Replay::Up("shift^"),
            ]
        );
    }

    /// The look said the field may be held for: everything stays held, in
    /// the order typed.
    #[test]
    fn a_split_kept_holds_everything_in_order() {
        let mut s = sluice();
        let now = t0();
        s.close(now);
        key(&mut s, 1, Down, "a", now);
        s.split_here();
        key(&mut s, 2, Down, "e", now);
        s.keep_split();
        assert!(s.take_after_split().is_empty());
        assert_eq!(
            plain(s.open(Release::Replay, now)),
            vec![Replay::Down("a"), Replay::Down("e")]
        );
    }

    /// Fourth reading, finding 3: focus events in a row (Chromium sends
    /// many) keep a press waiting no longer than [`PENDING_FOR`] from the
    /// first of them; a focus event after that wait begins a wait of its
    /// own.
    #[test]
    fn reading4_focus_events_in_a_row_wait_no_longer_than_pending_for_from_the_first() {
        let gate = SluiceGate::default();
        let now = Instant::now();
        let ms = Duration::from_millis;
        gate.pend(7, now);
        gate.pend(7, now + ms(300));
        gate.pend(7, now + ms(450));
        assert_eq!(gate.verdict(Some(7), now + ms(490)), GateVerdict::Hold);
        assert_ne!(
            gate.verdict(Some(7), now + PENDING_FOR),
            GateVerdict::Hold,
            "each focus event made the wait longer"
        );
        assert!(!gate.pending_for(Some(7), now + PENDING_FOR));
        let later = now + PENDING_FOR + ms(10);
        gate.pend(7, later);
        assert!(
            gate.pending_for(Some(7), later + ms(100)),
            "a wait of its own"
        );
        assert!(!gate.pending_for(Some(7), later + PENDING_FOR));
        // Another window's focus event begins its own wait.
        gate.pend(8, later + ms(100));
        assert!(gate.pending_for(Some(8), later + ms(550)));
    }

    /// Fourth reading, finding 1: the gate counts the password fields its
    /// looks found; a shut for any other reason counts none.
    #[test]
    fn reading4_the_gate_counts_the_password_fields_found() {
        let gate = SluiceGate::default();
        assert_eq!(gate.secrets(), 0);
        gate.shut();
        assert_eq!(gate.secrets(), 0, "the caller stopped holding");
        gate.secret_field();
        assert_eq!(gate.secrets(), 1);
        assert_eq!(gate.verdict(Some(7), Instant::now()), GateVerdict::Pass);
        gate.secret_field();
        assert_eq!(gate.secrets(), 2);
    }
}
