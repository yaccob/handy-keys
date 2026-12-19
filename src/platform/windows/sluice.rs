//! The sluice on Windows: what the low-level hook holds while a caller
//! (a dictation) works, and how it goes out again through `SendInput`.
//!
//! The rules are those of [`crate::sluice`]; this file holds what only
//! Windows needs:
//!
//! - **Marks:** events let out from outside the hook carry
//!   [`SLUICE_TAG`] and their number in `dwExtraInfo`, so the hook knows
//!   them and ends the draining at the last; events let out from inside the
//!   hook, and the modifiers pressed or lifted around a key, carry the
//!   listener's own mark ([`self_mark`], made at random once per process,
//!   so no other program carries it by chance or by guess) and are never
//!   judged again. The caller's own keys after its text carry
//!   [`REPLAY_EXTRA_INFO`] and its paste the mark it names
//!   ([`WinSluice::own_mark`], Enigo's default until it names one): they
//!   pass too, and their modifiers are the caller's, never the person's.
//! - **Where it holds:** a fresh press is held only while the caller's
//!   [`SluiceGate`] is open for the window in front (no password field
//!   there) and a replay can reach that window ([`replay_reaches`]: no
//!   window of a program with higher rights, no other desktop). In doubt it
//!   is not held.
//! - **Where it lets out:** into a window a replay reaches; while none is in
//!   front, what goes out waits in an [`Outbox`] and follows once one is,
//!   so no key is sent where Windows would drop it. A press goes only into
//!   the window it was typed in ([`HeldKey::window`]) and the field it was
//!   typed for: where another window is in front by then, or none known
//!   for it, where a look found a password field since it was typed
//!   ([`HeldKey::secrets`]), or where it waited longer than [`OUTBOX_KEEP`]
//!   for a window a replay reaches ([`HeldKey::waited`]), it is dropped
//!   with its repeats and release, also where these come later; the log
//!   and the caller hear how many ([`for_window`],
//!   [`SluiceControl::take_dropped`]), never which.
//!   Nothing goes out while a modifier of the caller's is down (its paste's
//!   Ctrl, its Ctrl+Enter), so no key goes out with it.
//! - **After the focus moved:** what is typed waits behind what is held
//!   until the caller's next look ([`crate::sluice::SluiceGate::pend`]); a
//!   password field, or no answer, lets it out alone into the field it was
//!   typed in, and what was held before keeps waiting
//!   ([`super::listener::settle_split`]).
//! - **No mark:** what is typed comes after everything the caller inserts,
//!   so [`SluiceControl::mark`] does nothing here and nothing goes out
//!   before the caller's end ([`SluiceControl::open_to_mark`] finds no
//!   mark).
//! - **Never under the hook's feet:** `SendInput` waits for the hook to
//!   judge each event it sends, and the hook takes the sluice's and the
//!   outbox's locks; so nothing is sent while either is held
//!   ([`Outbox::flush`]), and the hook itself only ever waits for those
//!   short locks.
//! - **Each key with its modifiers, never one more:** a held key carries
//!   the Shift the system had down when it was typed and the modifiers the
//!   sluice held for it ([`HeldKey::mods`]); where they differ when it goes
//!   out (a Shift pressed before the sluice closed and let go of since),
//!   the missing ones are pressed around it and the extra ones lifted
//!   ([`with_modifiers`]). A Ctrl, Alt or Win the person didn't press with
//!   that key is never pressed: a key typed while one of them is down for
//!   the system and not held by the sluice isn't held at all, it goes on as
//!   typed; a modifier lifted around a key is pressed again only where it
//!   is a Shift, or one the person holds on the keyboard now
//!   ([`WinSluice::typed_mods`]; AltGr with its phantom Ctrl), and let go
//!   of again where the person let go of it meanwhile; the system's
//!   modifiers are read again at every key ([`WinSluice::sys_mods`]) and
//!   when a batch goes out, and the caller's own (Enigo's mark, its keys'
//!   [`REPLAY_EXTRA_INFO`]) count for neither ([`WinSluice::own_mods`]).
//! - **Win and the shell:** Win and every key typed with it are the
//!   shell's: what is held goes out first, and they pass as typed, since an
//!   injected Win+L doesn't lock the screen ([`KeyKind::Shell`]).
//! - **Other programs' keys:** a key another program injected (a password
//!   manager's auto-type, a remapping tool, an on-screen keyboard) is never
//!   held: it goes on at once, as without the sluice, ahead of what is held.
//!   A modifier such a program holds is the person's, as one typed is
//!   ([`WinSluice::typed_mods`]). The caller's own events pass too
//!   ([`WinSluice::is_own_injection`]).
//! - **What `SendInput` refused** (another desktop came between the look and
//!   the send) waits first in line for the next send; a modifier pressed
//!   for a key that didn't go is let go of again.

use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

use windows::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYBD_EVENT_FLAGS,
    KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, KEYEVENTF_UNICODE, MOUSEEVENTF_LEFTDOWN,
    MOUSEEVENTF_MIDDLEDOWN, MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_XDOWN, MOUSEINPUT,
    MOUSE_EVENT_FLAGS, VIRTUAL_KEY,
};

use super::keycode::is_altgr_phantom_ctrl;
use super::listener::{
    async_key_down, front_rights, front_window, on_input_desktop, refuses_our_messages, HeldKey,
    MENU_MASK_EXTRA_INFO, REPLAY_EXTRA_INFO,
};
use crate::platform::state::replay_reaches;
use crate::sluice::{
    GateVerdict, KeyKind, Numbered, Outbox, Release, Replay, Sluice, SluiceConfig, SluiceControl,
    SluiceGate, SluiceShared, SluiceState,
};
use crate::tap_through::PressPart;
use crate::types::{Hotkey, Key, Modifiers};

/// Tag in the upper half of `dwExtraInfo` of the events the sluice lets
/// out from outside the hook ("HKSL"); the lower half is the event's number
/// ([`Numbered`]).
pub(super) const SLUICE_TAG: u64 = 0x484B_534C;

/// The sluice's own key number of AltGr's phantom Left Ctrl, apart from
/// the real one's virtual key.
pub(super) const PHANTOM_CTRL_ID: u32 = 0x1_00A2;

/// The sluice's own key number of a menu mask it holds
/// ([`hold_menu_mask`]).
const MENU_MASK_ID: u32 = 0x2_0000;

/// How long the hook trusts its last look at whether a replay reaches the
/// window in front, for that same window.
pub(super) const REACH_FRESH: Duration = Duration::from_millis(250);

/// How often the watcher tries again to let out what waits for a window a
/// replay reaches.
const OUTBOX_AGAIN: Duration = Duration::from_millis(100);

/// How long what was let out may wait for a window a replay reaches before
/// it is dropped: a UAC prompt answered, a screen unlocked, and the person
/// back in the window the keys were typed in; past it they would surprise.
pub(crate) const OUTBOX_KEEP: Duration = Duration::from_secs(30);

/// How often the watcher looks whether the caller's look answered after the
/// focus moved ([`super::listener::settle_split`]).
const SPLIT_LOOK: Duration = Duration::from_millis(20);

/// The `dwExtraInfo` Enigo marks its events with by default
/// (`enigo::EVENT_MARKER`): the caller's own paste, which passes a closed
/// sluice ([`crate::SluiceConfig::hold_own_events`]), until the caller
/// names a mark of its own ([`WinSluice::own_mark`]). Any program that
/// drives Enigo carries it too.
pub(super) const ENIGO_MARK: usize = 100;

/// The fixed mark this listener's own events carried before it made one
/// per process ("HKSF"); never its own now.
const FIXED_SELF_MARK: usize = 0x484B_5346;

/// The mark this listener puts on what it sends itself (what it lets out
/// from inside the hook, the modifiers around a key, a click sent on):
/// made at random once per process, so no other program's event carries
/// it, by chance or by a guess of a fixed number. Never a mark of the
/// caller's, Enigo's, the menu mask's or the sluice's numbered events.
pub(crate) fn self_mark() -> usize {
    static MARK: OnceLock<usize> = OnceLock::new();
    *MARK.get_or_init(|| {
        use std::hash::{BuildHasher, Hasher};
        let mut attempt = 0u64;
        loop {
            // RandomState's keys are random per process.
            let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
            hasher.write_u32(std::process::id());
            hasher.write_u64(attempt);
            let mark = hasher.finish() as usize;
            let taken = [
                0,
                ENIGO_MARK,
                REPLAY_EXTRA_INFO,
                MENU_MASK_EXTRA_INFO,
                FIXED_SELF_MARK,
            ];
            if !taken.contains(&mark) && seq_of(mark).is_none() {
                return mark;
            }
            attempt += 1;
        }
    })
}

/// The outbox's clock; a test moves it ahead ([`super::listener::fakes`]).
pub(crate) fn outbox_now() -> Instant {
    #[cfg(test)]
    {
        Instant::now() + super::listener::fakes::AHEAD.with(std::cell::Cell::get)
    }
    #[cfg(not(test))]
    {
        Instant::now()
    }
}

/// The virtual key Windows' "packet" carries a Unicode character in.
const VK_PACKET: u16 = 0xE7;

/// The virtual key of a menu mask the sluice sends itself (the hook's own
/// mask key; it maps to nothing).
const MASK_VK: u16 = 0xE8;

/// The modifier keys a held key carries the state of ([`HeldKey::mods`]),
/// one bit each, in this order.
const MODIFIER_VKS: [u16; 8] = [0xA0, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0x5B, 0x5C];

/// The bit of a modifier key among [`MODIFIER_VKS`].
pub(crate) fn modifier_bit(vk: u16) -> Option<u8> {
    MODIFIER_VKS.iter().position(|m| *m == vk).map(|i| 1u8 << i)
}

/// The bits of both Shift keys: the only modifiers the sluice adds to a key
/// from the system's state, and presses again after lifting.
pub(crate) const SHIFT_BITS: u8 = 0b0000_0011;

/// The modifiers the system has down now, by the async key state, without
/// AltGr's phantom Left Ctrl (Left Ctrl reads as up while Right Alt is
/// down: in doubt, no Ctrl).
pub(crate) fn modifiers_down_now() -> u8 {
    let right_alt = async_key_down(0xA5);
    modifiers_read(right_alt)
}

/// The modifiers the async key state has down, without Left Ctrl where
/// `right_alt` says AltGr may hold it as its phantom.
fn modifiers_read(right_alt: bool) -> u8 {
    MODIFIER_VKS
        .iter()
        .filter(|vk| !(right_alt && **vk == 0xA2))
        .filter(|vk| async_key_down(**vk))
        .filter_map(|vk| modifier_bit(*vk))
        .fold(0u8, |all, bit| all | bit)
}

/// Whether a modifier's key is an extended one (the right Ctrl and Alt,
/// both Win keys).
fn modifier_extended(vk: u16) -> bool {
    matches!(vk, 0xA3 | 0xA5 | 0x5B | 0x5C)
}

/// What the screen lock does; a test counts instead of locking.
#[cfg(not(test))]
pub(crate) fn lock_screen() {
    use windows::Win32::System::Shutdown::LockWorkStation;
    // SAFETY: no arguments; it fails where locking is switched off.
    if unsafe { LockWorkStation() }.is_err() {
        let _ = writeln!(
            std::io::stderr(),
            "handy-keys: the screen couldn't be locked"
        );
    }
}

#[cfg(test)]
thread_local! {
    pub(crate) static SCREEN_LOCKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[cfg(test)]
pub(crate) fn lock_screen() {
    SCREEN_LOCKS.with(|l| l.set(l.get() + 1));
}

/// `dwExtraInfo` of an event let out with number `seq`; a number of 0
/// (an event whose return ends nothing) goes with the listener's own mark.
pub(super) fn extra_of(seq: u32) -> usize {
    if seq == 0 {
        return self_mark();
    }
    ((SLUICE_TAG << 32) | u64::from(seq)) as usize
}

/// The number of an event the sluice let out, read from its `dwExtraInfo`.
pub(super) fn seq_of(extra: usize) -> Option<u32> {
    let extra = extra as u64;
    (extra >> 32 == SLUICE_TAG).then_some(extra as u32)
}

/// Whether `dwExtraInfo` can carry the sluice's tag and a number: a 64-bit
/// build only. A 32-bit build has no sluice.
pub(super) const fn has_room_for_tag() -> bool {
    usize::BITS >= 64
}

/// A listener's sluice on Windows.
pub(crate) struct WinSluice {
    pub shared: SluiceShared<HeldKey>,
    /// What went out while no window a replay reaches was in front.
    pub outbox: Outbox<(HeldKey, usize)>,
    /// How to look at the window in front; the system's, or a test's.
    pub looks: Looks,
    /// The modifier keys the system has down now and the caller's paste
    /// didn't press ([`modifier_bit`]), as the hook saw them pass and read
    /// again from the system at every key: whether a key typed now is held
    /// at all, and which Shift it carries ([`HeldKey::mods`]).
    pub sys_mods: AtomicU8,
    /// The modifier keys the caller has down (its paste, Enigo's mark; its
    /// keys, [`REPLAY_EXTRA_INFO`]): never a key's, never pressed or lifted
    /// around one; nothing goes out while one is down.
    pub own_mods: AtomicU8,
    /// The modifier keys the person pressed on the keyboard and the system
    /// has down: one lifted around a held key is pressed again after it,
    /// so a Ctrl or AltGr the person holds is theirs again for the next key.
    pub typed_mods: AtomicU8,
    /// Whether AltGr's phantom Left Ctrl is down for the system: lifted and
    /// pressed again with its Right Alt.
    pub phantom_down: AtomicBool,
    /// The `dwExtraInfo` of the caller's paste ([`ENIGO_MARK`] until it
    /// names its own, [`crate::HotkeyManager::set_sluice_own_mark`]).
    pub own_mark: AtomicUsize,
    /// The keys (virtual key, scan code) whose press was dropped and whose
    /// release hasn't come yet ([`for_window`]): their repeats and release
    /// are dropped too, in whatever batch they come.
    pub dropped_presses: Mutex<Vec<(u16, u32)>>,
    /// How many key events were dropped since the caller last asked
    /// ([`SluiceControl::take_dropped`]).
    pub dropped: AtomicUsize,
}

/// Whether the hook may hold a fresh press for the window in front.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum MayHold {
    Yes,
    /// The caller's gate lets it pass ([`GateVerdict::Pass`]: a password
    /// field, another window): it goes to the application at once with
    /// the modifiers it was typed with; what is held keeps waiting.
    Pass,
    /// The gate ran out for this window ([`GateVerdict::LetOutFirst`]):
    /// what is held goes first, then the press.
    LetOutFirst,
    /// A replay can't reach the window in front: the press goes there as
    /// typed; what is held waits for a window it reaches.
    Unreachable,
}

/// How the sluice looks at the window in front.
#[derive(Clone, Copy)]
pub(crate) struct Looks {
    pub front: fn() -> Option<isize>,
    pub reaches: fn(Option<isize>) -> bool,
    /// Sends key events; how many of them the system took.
    pub send: fn(&[(HeldKey, usize)]) -> usize,
}

impl Looks {
    pub(crate) const SYSTEM: Looks = Looks {
        front: front_window,
        reaches: reaches_now,
        send: send_keys,
    };
}

pub(crate) type WinSluiceArc = Arc<WinSluice>;

impl WinSluice {
    pub(crate) fn new(looks: Looks) -> WinSluiceArc {
        Arc::new(Self {
            shared: SluiceShared::new(),
            outbox: Outbox::default(),
            looks,
            sys_mods: AtomicU8::new(0),
            own_mods: AtomicU8::new(0),
            typed_mods: AtomicU8::new(0),
            phantom_down: AtomicBool::new(false),
            own_mark: AtomicUsize::new(ENIGO_MARK),
            dropped_presses: Mutex::new(Vec::new()),
            dropped: AtomicUsize::new(0),
        })
    }

    /// Whether an injected event's `extra` is the caller's own (its paste,
    /// its keys) or this listener's: those pass a closed sluice; any other
    /// program's are never held.
    pub(crate) fn is_own_injection(&self, extra: usize) -> bool {
        self.is_callers(extra) || extra == self_mark()
    }

    /// Whether `extra` marks the caller's own events: its paste
    /// ([`WinSluice::own_mark`]) and its keys ([`REPLAY_EXTRA_INFO`]).
    pub(crate) fn is_callers(&self, extra: usize) -> bool {
        extra == self.own_mark.load(Ordering::SeqCst) || extra == REPLAY_EXTRA_INFO
    }

    /// The sluice's state; a panic under its lock loses nothing held.
    pub(crate) fn lock(&self) -> Option<MutexGuard<'_, Sluice<HeldKey>>> {
        Some(
            self.shared
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner),
        )
    }

    /// Lets `events` out behind what waits, into the window in front where
    /// a replay reaches it, else keeps them waiting. Never with the
    /// sluice's lock held ([`Outbox::flush`]).
    pub(crate) fn let_out(&self, events: Vec<(HeldKey, usize)>) {
        self.outbox.push(events);
        self.flush();
        if self.outbox.waiting() > 0 {
            // The watcher tries again soon, not only at its next second.
            self.shared.wake.notify_all();
        }
    }

    /// Lets out what the sluice handed out, each with its number. Never
    /// with the sluice's lock held.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn let_out_numbered(&self, events: Vec<Numbered<HeldKey>>) {
        self.push_numbered(events);
        self.flush();
    }

    /// Puts what the sluice handed out behind what waits, in the order
    /// handed out: called under the sluice's lock, sends nothing.
    pub(crate) fn push_numbered(&self, events: Vec<Numbered<HeldKey>>) {
        self.outbox.push(
            events
                .into_iter()
                .map(|n| (key_of(n.replay), extra_of(n.seq))),
        );
    }

    /// Sends what waits where a replay reaches the window in front, each
    /// key with the modifiers it was typed with ([`with_modifiers`], by the
    /// modifiers the system has down as it goes out). What the system
    /// refused waits first in line ([`unsent_of`]).
    pub(crate) fn flush(&self) {
        let looks = self.looks;
        self.outbox.flush(
            || {
                if !self.own_modifiers_up() {
                    return false;
                }
                let reaches = (looks.reaches)((looks.front)());
                if !reaches {
                    // Each event's wait for a window a replay reaches
                    // begins at the first look that found none.
                    let now = outbox_now();
                    self.outbox.each_waiting(|(key, _)| {
                        key.waited.get_or_insert(now);
                    });
                }
                reaches
            },
            |batch, handed| {
                let front = (looks.front)();
                let secrets = self.shared.gate.secrets();
                let (batch, gone) = {
                    let mut presses = self
                        .dropped_presses
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    for_window(batch, front, secrets, outbox_now(), &mut presses)
                };
                let dropped = gone.len();
                if dropped > 0 {
                    self.dropped.fetch_add(dropped, Ordering::SeqCst);
                    // Never which keys: how many only.
                    let _ = writeln!(
                        std::io::stderr(),
                        "handy-keys: the sluice dropped {dropped} key events that could no longer go where they were typed"
                    );
                }
                let now_down = modifiers_down_now() & !self.own_mods.load(Ordering::SeqCst);
                let keep = self.typed_mods.load(Ordering::SeqCst) & now_down;
                let phantom = self.phantom_down.load(Ordering::SeqCst);
                let traced = with_modifiers_traced(&batch, now_down, keep, phantom);
                let events: Vec<(HeldKey, usize)> = traced.iter().map(|(e, _)| *e).collect();
                let sent = (looks.send)(&events);
                handed.went_out();
                let (undo, unsent) = unsent_of(&batch, &traced, sent);
                if !undo.is_empty() {
                    let _ = (looks.send)(&undo);
                }
                // A modifier pressed again for the person who let go of it
                // meanwhile: let go of it for the system too.
                let gone_mods = keep
                    & !self.typed_mods.load(Ordering::SeqCst)
                    & modifiers_down_now()
                    & !SHIFT_BITS;
                if gone_mods != 0 {
                    let _ = (looks.send)(&releases_of(gone_mods, phantom));
                }
                self.replayed_without_coming_back(&gone);
                unsent
            },
        );
    }

    /// Replayed events the outbox dropped (`marks`) never come back through
    /// the hook: where the last of a replay is among them, the draining
    /// ends as if it came back, and what was typed meanwhile goes out
    /// behind it, rather than wait for the drain's timeout. Called with no
    /// lock held but the outbox's turn.
    fn replayed_without_coming_back(&self, marks: &[usize]) {
        let seqs: Vec<u32> = marks.iter().filter_map(|m| seq_of(*m)).collect();
        if seqs.is_empty() {
            return;
        }
        let rest: Vec<Replay<HeldKey>> = match self.lock() {
            Some(mut state) => seqs
                .iter()
                .flat_map(|seq| state.on_replayed(*seq))
                .collect(),
            None => return,
        };
        if !rest.is_empty() {
            self.outbox
                .push(rest.into_iter().map(|r| (key_of(r), self_mark())));
        }
    }

    /// Whether every modifier of the caller's is up: one whose release the
    /// hook didn't hear counts as up once the system reads it so.
    fn own_modifiers_up(&self) -> bool {
        let read = modifiers_read(false);
        self.own_mods.fetch_and(read, Ordering::SeqCst) & read == 0
    }

    /// A modifier the person pressed or let go of on the keyboard reached
    /// the system ([`WinSluice::typed_mods`]).
    pub(crate) fn note_typed_modifier(&self, vk: u16, down: bool) {
        if let Some(bit) = modifier_bit(vk) {
            if down {
                self.typed_mods.fetch_or(bit, Ordering::SeqCst);
            } else {
                self.typed_mods.fetch_and(!bit, Ordering::SeqCst);
            }
        }
    }

    /// The caller's paste moved one of its modifiers ([`WinSluice::own_mods`]).
    pub(crate) fn note_own_modifier(&self, vk: u16, down: bool) {
        if let Some(bit) = modifier_bit(vk) {
            if down {
                self.own_mods.fetch_or(bit, Ordering::SeqCst);
            } else {
                self.own_mods.fetch_and(!bit, Ordering::SeqCst);
            }
        }
    }

    /// The hook saw a modifier event reach the system.
    pub(crate) fn note_modifier(&self, vk: u16, down: bool) {
        if let Some(bit) = modifier_bit(vk) {
            if down {
                self.sys_mods.fetch_or(bit, Ordering::SeqCst);
            } else {
                self.sys_mods.fetch_and(!bit, Ordering::SeqCst);
            }
        }
    }

    /// What the hook decides for a key event no hotkey claimed: whether a
    /// fresh press may be held for the window in front now, by the gate and
    /// by whether a replay reaches it (`reach_seen`, the hook's last look).
    pub(crate) fn may_hold(
        &self,
        reach_seen: &mut Option<(Option<isize>, Instant, bool)>,
        now: Instant,
    ) -> MayHold {
        let front = (self.looks.front)();
        let reaches = match *reach_seen {
            Some((seen, at, reaches)) if seen == front && now < at + REACH_FRESH => reaches,
            _ => {
                let reaches = (self.looks.reaches)(front);
                *reach_seen = Some((front, now, reaches));
                reaches
            }
        };
        if !reaches {
            return MayHold::Unreachable;
        }
        match self.shared.gate.verdict(front, now) {
            GateVerdict::Hold => MayHold::Yes,
            GateVerdict::Pass => MayHold::Pass,
            GateVerdict::LetOutFirst => MayHold::LetOutFirst,
        }
    }
}

/// What kind of key a key event is, for the sluice. Modifier events (no
/// `key`) are keys like any other here.
pub(crate) fn kind_of(
    shared: &SluiceShared<HeldKey>,
    part: PressPart,
    modifiers: Modifiers,
    key: Option<Key>,
) -> KeyKind {
    if key == Some(Key::Escape) {
        KeyKind::Release
    } else if part == PressPart::Down && modifiers.intersects(Modifiers::CMD) {
        // Win itself and every key typed with it: the shell's.
        KeyKind::Shell
    } else if part == PressPart::Down && shared.is_switch(modifiers, key) {
        KeyKind::Switch
    } else if modifiers.intersects(Modifiers::CMD | Modifiers::CTRL) {
        KeyKind::Command
    } else {
        KeyKind::Plain
    }
}

/// The key event a replay sends; an autorepeat goes as another key-down.
pub(crate) fn key_of(replay: Replay<HeldKey>) -> HeldKey {
    match replay {
        Replay::Down(k) | Replay::RepeatAsPress(k) | Replay::Up(k) => k,
    }
}

/// The key-up of a held key-down.
pub(crate) fn up_of(down: &HeldKey) -> HeldKey {
    HeldKey {
        is_key_down: false,
        ..*down
    }
}

/// Whether a press of Alt or Win is held: the release that follows it would
/// read as a lone tap to the application or the shell (a menu, Start).
pub(crate) fn holds_menu_modifier(sluice: &Sluice<HeldKey>) -> bool {
    [0xA4u32, 0xA5, 0x12, 0x5B, 0x5C]
        .iter()
        .any(|vk| sluice.holds_press(*vk))
}

/// A hotkey of the caller went down while the sluice holds an Alt or Win
/// press: a menu mask goes behind it in the queue, so its replayed release
/// opens no menu, as the hook's own mask does for the shell now. It belongs
/// where the keys typed now do (`window`, `secrets`), so it goes out or is
/// dropped with them.
pub(crate) fn hold_menu_mask(
    sluice: &mut Sluice<HeldKey>,
    mask_vk: u16,
    window: Option<isize>,
    secrets: u64,
) {
    if !holds_menu_modifier(sluice) {
        return;
    }
    let down = HeldKey {
        vk: mask_vk,
        scan: 0,
        extended: false,
        is_key_down: true,
        mods: None,
        window,
        secrets,
        waited: None,
    };
    sluice.hold_extra(MENU_MASK_ID, down, up_of(&down));
}

/// Whether a replay reaches the window in front now ([`replay_reaches`]).
fn reaches_now(front: Option<isize>) -> bool {
    replay_reaches(on_input_desktop(), front, front_rights(), || {
        front.is_some_and(refuses_our_messages)
    })
}

/// A modifier's key event the sluice sends itself around a key.
fn modifier_event(vk: u16, down: bool) -> (HeldKey, usize) {
    (
        HeldKey {
            vk,
            scan: 0,
            extended: modifier_extended(vk),
            is_key_down: down,
            mods: None,
            window: None,
            secrets: 0,
            waited: None,
        },
        self_mark(),
    )
}

/// AltGr's phantom Left Ctrl, which the sluice lifts and presses again
/// with its Right Alt.
fn phantom_event(down: bool) -> (HeldKey, usize) {
    (
        HeldKey {
            vk: 0xA2,
            scan: super::keycode::ALTGR_PHANTOM_CTRL_SCANCODE,
            extended: false,
            is_key_down: down,
            mods: None,
            window: None,
            secrets: 0,
            waited: None,
        },
        self_mark(),
    )
}

/// The releases of the modifiers `bits`, Right Alt's with its phantom Ctrl
/// where `phantom`.
fn releases_of(bits: u8, phantom: bool) -> Vec<(HeldKey, usize)> {
    let mut out = Vec::new();
    if phantom && bits & modifier_bit(0xA5).unwrap_or(0) != 0 {
        out.push(phantom_event(false));
    }
    out.extend(
        MODIFIER_VKS
            .iter()
            .filter(|vk| modifier_bit(**vk).is_some_and(|b| bits & b != 0))
            .map(|vk| modifier_event(*vk, false)),
    );
    out
}

/// What of `batch` goes into `front` at `now`, when the caller's looks
/// have found `secrets` password fields: a press is dropped where it was
/// typed in another window than `front`, or in none known while one is
/// ([`HeldKey::window`]), where a look found a password field since it was
/// typed ([`HeldKey::secrets`]: it was typed for another field, and the
/// password field may have the focus now), or where it waited for a window
/// a replay reaches for [`OUTBOX_KEEP`] ([`HeldKey::waited`]). Its repeats
/// and its release go with it, also in a later batch: `dropped` keeps the
/// keys whose press was dropped until their release (a press of the key
/// that goes out ends that). A release whose press went out stays, so no
/// key stays down. Returns what goes and the marks of what was dropped.
pub(crate) fn for_window(
    batch: Vec<(HeldKey, usize)>,
    front: Option<isize>,
    secrets: u64,
    now: Instant,
    dropped: &mut Vec<(u16, u32)>,
) -> (Vec<(HeldKey, usize)>, Vec<usize>) {
    let mut gone = Vec::new();
    let mut out = Vec::with_capacity(batch.len());
    for (key, extra) in batch {
        let id = (key.vk, key.scan);
        if key.is_key_down {
            let elsewhere = key.window != front
                || key.secrets < secrets
                || key.waited.is_some_and(|since| now - since >= OUTBOX_KEEP);
            if elsewhere {
                if !dropped.contains(&id) {
                    dropped.push(id);
                }
                gone.push(extra);
                continue;
            }
            dropped.retain(|d| *d != id);
        } else if let Some(at) = dropped.iter().position(|d| *d == id) {
            dropped.remove(at);
            gone.push(extra);
            continue;
        }
        out.push((key, extra));
    }
    (out, gone)
}

/// `batch` as it goes out when the system has the modifiers `now_down`
/// down: each key-down that carries the modifiers it was typed with
/// ([`HeldKey::mods`]) gets the missing ones pressed and the extra ones
/// lifted around it; of those lifted only a Shift is pressed again after
/// it, so a modifier the system may no longer have down is never pressed
/// (a Ctrl, Alt or Win lifted stays up for the system until the person
/// presses it again). Modifier events in the batch move the state along as
/// they go out. A lifted Alt or Win gets a mask key first, so its release
/// opens no menu.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn with_modifiers(batch: Vec<(HeldKey, usize)>, now_down: u8) -> Vec<(HeldKey, usize)> {
    with_modifiers_keeping(batch, now_down, 0, false)
}

/// [`with_modifiers`] where the person holds `keep` (of `now_down`) on the
/// keyboard: those are pressed again after a key they were lifted for, and
/// a Right Alt lifted with AltGr's `phantom` Ctrl down lifts and presses it
/// with it.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) fn with_modifiers_keeping(
    batch: Vec<(HeldKey, usize)>,
    now_down: u8,
    keep: u8,
    phantom: bool,
) -> Vec<(HeldKey, usize)> {
    with_modifiers_traced(&batch, now_down, keep, phantom)
        .into_iter()
        .map(|(event, _)| event)
        .collect()
}

/// What goes out of `batch` ([`with_modifiers`]), each event with the index
/// in `batch` of the event it goes out for.
pub(crate) fn with_modifiers_traced(
    batch: &[(HeldKey, usize)],
    now_down: u8,
    keep: u8,
    phantom: bool,
) -> Vec<((HeldKey, usize), usize)> {
    let right_alt = modifier_bit(0xA5).unwrap_or(0);
    let mut running = now_down;
    let mut keep = keep & now_down;
    let mut phantom_running = phantom;
    let mut out = Vec::with_capacity(batch.len());
    for (index, (key, extra)) in batch.iter().copied().enumerate() {
        let mut push = |event: (HeldKey, usize)| out.push((event, index));
        // AltGr's phantom Ctrl comes and goes with its Right Alt: no
        // modifier of its own.
        if is_altgr_phantom_ctrl(key.vk, key.scan) {
            phantom_running = key.is_key_down;
            push((key, extra));
            continue;
        }
        if let Some(bit) = modifier_bit(key.vk) {
            if key.is_key_down {
                running |= bit;
            } else {
                running &= !bit;
                // Its press is in the batch: the person's own goes with it.
                keep &= !bit;
            }
            push((key, extra));
            continue;
        }
        let Some(want) = key.mods.filter(|want| key.is_key_down && *want != running) else {
            push((key, extra));
            continue;
        };
        let add = want & !running;
        let lift = running & !want;
        let again = lift & (SHIFT_BITS | keep);
        // Right Alt lifted while AltGr's phantom Ctrl is down: the phantom
        // goes up with it and down again with it, or the key goes out with
        // Ctrl.
        let phantom_too = phantom_running && lift & right_alt != 0;
        let bits = |set: u8| {
            MODIFIER_VKS
                .iter()
                .copied()
                .filter(move |vk| modifier_bit(*vk).is_some_and(|b| set & b != 0))
        };
        // Alt and Win lifted with nothing between: a mask key keeps their
        // release from reading as a lone tap.
        let menu = lift
            & (modifier_bit(0xA4).unwrap_or(0)
                | modifier_bit(0xA5).unwrap_or(0)
                | modifier_bit(0x5B).unwrap_or(0)
                | modifier_bit(0x5C).unwrap_or(0));
        if menu != 0 {
            push(modifier_event(MASK_VK, true));
            push(modifier_event(MASK_VK, false));
        }
        if phantom_too {
            push(phantom_event(false));
        }
        bits(lift).for_each(|vk| push(modifier_event(vk, false)));
        bits(add).for_each(|vk| push(modifier_event(vk, true)));
        push((key, extra));
        bits(add).for_each(|vk| push(modifier_event(vk, false)));
        if phantom_too && again & right_alt != 0 {
            push(phantom_event(true));
        } else if phantom_too {
            phantom_running = false;
        }
        bits(again).for_each(|vk| push(modifier_event(vk, true)));
        running = (running & !lift) | again;
        keep &= running;
    }
    out
}

/// Key events as they go out, each with its `dwExtraInfo`.
pub(crate) type KeyEvents = Vec<(HeldKey, usize)>;

/// Where the system took only the first `sent` events of what went out for
/// `batch` (`traced`, [`with_modifiers_traced`]): the releases of the
/// modifiers pressed for a key that didn't go, to send now, and what of
/// `batch` waits first in line again: from the first event not wholly
/// sent, or, where its key went and only its modifiers' releases didn't,
/// those releases and what follows it.
pub(crate) fn unsent_of(
    batch: &[(HeldKey, usize)],
    traced: &[((HeldKey, usize), usize)],
    sent: usize,
) -> (KeyEvents, KeyEvents) {
    let Some(&(_, first)) = traced.get(sent) else {
        return (Vec::new(), Vec::new());
    };
    let own = &batch[first];
    let went: Vec<&(HeldKey, usize)> = traced[..sent]
        .iter()
        .filter(|(_, i)| *i == first)
        .map(|(e, _)| e)
        .collect();
    let key_went = went.contains(&own);
    if key_went {
        // Only what follows its key is left of it: its modifiers' releases
        // and presses again, which go out first next time.
        let rest = traced[sent..]
            .iter()
            .filter(|(_, i)| *i == first)
            .map(|(e, _)| *e);
        let unsent = rest.chain(batch[first + 1..].iter().copied()).collect();
        return (Vec::new(), unsent);
    }
    // Its key didn't go: a modifier pressed for it is let go of again, and
    // it goes out whole next time.
    let undo = went
        .iter()
        .filter(|(k, extra)| k.is_key_down && *extra == self_mark() && k.vk != MASK_VK)
        .filter(|(k, _)| modifier_bit(k.vk).is_some())
        .map(|(k, _)| modifier_event(k.vk, false))
        .collect();
    (undo, batch[first..].to_vec())
}

/// The inputs that send `keys`, each with its `dwExtraInfo`. A Unicode
/// character another program sent as a "packet" goes out as that
/// character.
pub(crate) fn key_inputs(keys: &[(HeldKey, usize)]) -> Vec<INPUT> {
    keys.iter()
        .map(|(k, extra)| {
            let mut flags = KEYBD_EVENT_FLAGS(0);
            if k.extended {
                flags |= KEYEVENTF_EXTENDEDKEY;
            }
            if !k.is_key_down {
                flags |= KEYEVENTF_KEYUP;
            }
            let packet = k.vk == VK_PACKET;
            if packet {
                flags |= KEYEVENTF_UNICODE;
            }
            INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VIRTUAL_KEY(if packet { 0 } else { k.vk }),
                        wScan: k.scan as u16,
                        dwFlags: flags,
                        time: 0,
                        dwExtraInfo: *extra,
                    },
                },
            }
        })
        .collect()
}

/// Sends key events; how many the system took. Never logs which key.
fn send_keys(keys: &[(HeldKey, usize)]) -> usize {
    if keys.is_empty() {
        return 0;
    }
    let inputs = key_inputs(keys);
    // SAFETY: the inputs are fully initialised keyboard inputs.
    let sent = unsafe { SendInput(&inputs, std::mem::size_of::<INPUT>() as i32) };
    if sent != inputs.len() as u32 {
        // Never a panic here (a closed stderr): the outbox's turn is held.
        let _ = writeln!(
            std::io::stderr(),
            "handy-keys: the sluice sent {sent} of {} key events",
            inputs.len()
        );
    }
    sent as usize
}

/// The input that presses `button` again where the pointer is, marked as
/// ours: a click the sluice let the held keys out ahead of follows them.
pub(crate) fn click_input(button: Key, x_button: u32) -> Option<INPUT> {
    let (flags, data) = match button {
        Key::MouseLeft => (MOUSEEVENTF_LEFTDOWN, 0),
        Key::MouseRight => (MOUSEEVENTF_RIGHTDOWN, 0),
        Key::MouseMiddle => (MOUSEEVENTF_MIDDLEDOWN, 0),
        Key::MouseX1 | Key::MouseX2 => (MOUSEEVENTF_XDOWN, x_button),
        _ => return None,
    };
    Some(INPUT {
        r#type: INPUT_MOUSE,
        Anonymous: INPUT_0 {
            mi: MOUSEINPUT {
                dx: 0,
                dy: 0,
                mouseData: data,
                dwFlags: MOUSE_EVENT_FLAGS(flags.0),
                time: 0,
                dwExtraInfo: self_mark(),
            },
        },
    })
}

/// Presses a mouse button again ([`click_input`]).
pub(crate) fn send_click(input: INPUT) {
    // SAFETY: a fully initialised mouse input.
    let sent = unsafe { SendInput(&[input], std::mem::size_of::<INPUT>() as i32) };
    if sent != 1 {
        let _ = writeln!(
            std::io::stderr(),
            "handy-keys: the sluice couldn't send a click on"
        );
    }
}

/// The manager's handle on the sluice.
pub(crate) struct WinSluiceControl(pub WinSluiceArc);

impl SluiceControl for WinSluiceControl {
    fn close(&self) {
        if let Some(mut s) = self.0.lock() {
            s.close(Instant::now());
        }
        self.0.shared.wake.notify_all();
    }

    fn open(&self, release: Release) {
        // Handed to the outbox under the lock, so the order stays the one
        // handed out; sent after it, since the hook judges each event sent
        // and takes this lock to do so.
        if let Some(mut s) = self.0.lock() {
            let out = s.open(release, Instant::now());
            self.0.push_numbered(out);
        }
        self.0.flush();
        self.0.shared.wake.notify_all();
    }

    fn state(&self) -> SluiceState {
        self.0.lock().map_or(SluiceState::Open, |s| s.state())
    }

    fn set_config(&self, config: SluiceConfig) {
        if let Some(mut s) = self.0.lock() {
            s.set_config(config);
        }
        self.0.shared.wake.notify_all();
    }

    fn set_trigger(&self, hotkey: Hotkey, on: bool) {
        if let Ok(mut t) = self.0.shared.triggers.lock() {
            if on {
                t.insert(hotkey);
            } else {
                t.remove(&hotkey);
            }
        }
    }

    /// No mark on Windows: everything typed comes after all the caller
    /// inserts (its text and what its end key appends). A mark would also
    /// split a modifier's press from its release around that insertion.
    fn mark(&self) {}

    fn held_before_mark(&self) -> usize {
        0
    }

    fn open_to_mark(&self) {
        if let Some(mut s) = self.0.lock() {
            let out = s.open_to_mark(Instant::now());
            self.0.push_numbered(out);
        }
        self.0.flush();
        self.0.shared.wake.notify_all();
    }

    fn refresh(&self) {
        if let Some(mut s) = self.0.lock() {
            s.refresh(Instant::now());
        }
        self.0.shared.wake.notify_all();
    }

    fn set_mark_key(&self, hotkey: Hotkey, on: bool) {
        if let Ok(mut m) = self.0.shared.marks.lock() {
            if on {
                m.insert(hotkey);
            } else {
                m.remove(&hotkey);
            }
        }
    }

    fn set_switch_keys(&self, hotkeys: &[Hotkey]) {
        if let Ok(mut s) = self.0.shared.switches.lock() {
            s.clear();
            s.extend(hotkeys.iter().copied());
        }
    }

    fn gate(&self) -> Arc<SluiceGate> {
        Arc::clone(&self.0.shared.gate)
    }

    fn take_dropped(&self) -> usize {
        self.0.dropped.swap(0, Ordering::SeqCst)
    }

    fn set_own_mark(&self, mark: usize) {
        self.0.own_mark.store(mark, Ordering::SeqCst);
    }
}

/// The sluice's watcher: opens it after its hold time (the dead man's
/// switch: a caller that stopped refreshing lets everything out), stops
/// waiting for a lost replay, and lets out what waits for a window a
/// replay reaches once one is in front. At the listener's end, whatever is
/// still held goes out.
pub(crate) fn run_watcher(sluice: WinSluiceArc, running: Arc<AtomicBool>) {
    let Some(mut s) = sluice.lock() else {
        return;
    };
    while running.load(Ordering::SeqCst) {
        let now = Instant::now();
        // What was typed since the focus moved, once the look answered.
        let settled = super::listener::settle_split(&sluice, &mut s, now);
        if !settled.is_empty() {
            sluice.push_numbered(
                settled
                    .into_iter()
                    .map(|replay| Numbered { seq: 0, replay })
                    .collect(),
            );
            drop(s);
            sluice.flush();
            let Some(again) = sluice.lock() else {
                return;
            };
            s = again;
            continue;
        }
        let mut wait = match s.next_deadline() {
            Some(due) if due <= now => {
                let out = s.tick(now);
                sluice.push_numbered(out);
                // Sent with the lock let go of ([`Outbox::flush`]).
                drop(s);
                sluice.flush();
                let Some(again) = sluice.lock() else {
                    return;
                };
                s = again;
                continue;
            }
            Some(due) => (due - now).min(Duration::from_secs(1)),
            None => Duration::from_secs(1),
        };
        if s.has_split() {
            wait = wait.min(SPLIT_LOOK);
        }
        if sluice.outbox.waiting() > 0 {
            drop(s);
            sluice.flush();
            let Some(again) = sluice.lock() else {
                return;
            };
            s = again;
            wait = wait.min(OUTBOX_AGAIN);
        }
        s = match sluice.shared.wake.wait_timeout(s, wait) {
            Ok((guard, _)) => guard,
            Err(poisoned) => poisoned.into_inner().0,
        };
    }
    let out = s.forget();
    drop(s);
    sluice.let_out(out.into_iter().map(|r| (key_of(r), self_mark())).collect());
}
