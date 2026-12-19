//! The sluice on Windows: what the low-level hook holds while a caller
//! (a dictation) works, and how it goes out again through `SendInput`.
//!
//! The rules are those of [`crate::sluice`]; this file holds what only
//! Windows needs:
//!
//! - **Marks:** events let out from outside the hook carry
//!   [`SLUICE_TAG`] and their number in `dwExtraInfo`, so the hook knows
//!   them and ends the draining at the last; events let out from inside the
//!   hook carry the tap-through replay marker and are never judged again.
//! - **Where it holds:** a fresh press is held only while the caller's
//!   [`SluiceGate`] is open for the window in front (no password field
//!   there) and a replay can reach that window ([`replay_reaches`]: no
//!   window of a program with higher rights, no other desktop). In doubt it
//!   is not held.
//! - **Where it lets out:** into a window a replay reaches; while none is in
//!   front, what goes out waits in an [`Outbox`] and follows once one is,
//!   so no key is sent where Windows would drop it.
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
//!   is a Shift; the system's modifiers are read again at every key
//!   ([`WinSluice::sys_mods`]) and when a batch goes out, and DanyWhere's
//!   own paste (Enigo's mark) counts for neither ([`WinSluice::own_mods`]).
//! - **Win and the shell:** Win and every key typed with it are the
//!   shell's: what is held goes out first, and they pass as typed, since an
//!   injected Win+L doesn't lock the screen ([`KeyKind::Shell`]).
//! - **Other programs' keys:** a key another program injected (a password
//!   manager's auto-type, a remapping tool, an on-screen keyboard) is never
//!   held: it goes on at once, as without the sluice, ahead of what is held.
//!   The caller's own events pass too ([`is_own_injection`]).
//! - **What `SendInput` refused** (another desktop came between the look and
//!   the send) waits first in line for the next send; a modifier pressed
//!   for a key that didn't go is let go of again.

use std::io::Write;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{Arc, MutexGuard};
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
    REPLAY_EXTRA_INFO,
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

/// The `dwExtraInfo` Enigo marks its events with by default
/// (`enigo::EVENT_MARKER`): the caller's own paste, which passes a closed
/// sluice ([`crate::SluiceConfig::hold_own_events`]).
pub(super) const ENIGO_MARK: usize = 100;

/// Whether an injected event is the caller's own (its paste, its keys):
/// those pass a closed sluice; any other program's are typed keys.
pub(super) fn is_own_injection(extra: usize) -> bool {
    extra == ENIGO_MARK || extra == REPLAY_EXTRA_INFO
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
/// (an event whose return ends nothing) goes as a tap-through replay.
pub(super) fn extra_of(seq: u32) -> usize {
    if seq == 0 {
        return REPLAY_EXTRA_INFO;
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
    /// The modifier keys the caller's own paste has down (Enigo's mark):
    /// never a key's, never pressed or lifted around one.
    pub own_mods: AtomicU8,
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
        })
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
            || (looks.reaches)((looks.front)()),
            |batch| {
                let now_down = modifiers_down_now() & !self.own_mods.load(Ordering::SeqCst);
                let traced = with_modifiers_traced(&batch, now_down);
                let events: Vec<(HeldKey, usize)> = traced.iter().map(|(e, _)| *e).collect();
                let sent = (looks.send)(&events);
                let (undo, unsent) = unsent_of(&batch, &traced, sent);
                if !undo.is_empty() {
                    let _ = (looks.send)(&undo);
                }
                unsent
            },
        );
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
/// opens no menu, as the hook's own mask does for the shell now.
pub(crate) fn hold_menu_mask(sluice: &mut Sluice<HeldKey>, mask_vk: u16) {
    if !holds_menu_modifier(sluice) {
        return;
    }
    let down = HeldKey {
        vk: mask_vk,
        scan: 0,
        extended: false,
        is_key_down: true,
        mods: None,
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
        },
        REPLAY_EXTRA_INFO,
    )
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
    with_modifiers_traced(&batch, now_down)
        .into_iter()
        .map(|(event, _)| event)
        .collect()
}

/// What goes out of `batch` ([`with_modifiers`]), each event with the index
/// in `batch` of the event it goes out for.
pub(crate) fn with_modifiers_traced(
    batch: &[(HeldKey, usize)],
    now_down: u8,
) -> Vec<((HeldKey, usize), usize)> {
    let mut running = now_down;
    let mut out = Vec::with_capacity(batch.len());
    for (index, (key, extra)) in batch.iter().copied().enumerate() {
        let mut push = |event: (HeldKey, usize)| out.push((event, index));
        // AltGr's phantom Ctrl comes and goes with its Right Alt: no
        // modifier of its own.
        if is_altgr_phantom_ctrl(key.vk, key.scan) {
            push((key, extra));
            continue;
        }
        if let Some(bit) = modifier_bit(key.vk) {
            if key.is_key_down {
                running |= bit;
            } else {
                running &= !bit;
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
        let again = lift & SHIFT_BITS;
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
        bits(lift).for_each(|vk| push(modifier_event(vk, false)));
        bits(add).for_each(|vk| push(modifier_event(vk, true)));
        push((key, extra));
        bits(add).for_each(|vk| push(modifier_event(vk, false)));
        bits(again).for_each(|vk| push(modifier_event(vk, true)));
        running = (running & !lift) | again;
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
        .filter(|(k, extra)| k.is_key_down && *extra == REPLAY_EXTRA_INFO && k.vk != MASK_VK)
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
                dwExtraInfo: REPLAY_EXTRA_INFO,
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
    sluice.let_out(
        out.into_iter()
            .map(|r| (key_of(r), REPLAY_EXTRA_INFO))
            .collect(),
    );
}
