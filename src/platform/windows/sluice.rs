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
//! - **Never under the hook's feet:** nothing here waits for anything but
//!   the sluice's short locks, so the hook returns at once.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, MutexGuard};
use std::time::{Duration, Instant};

use windows::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, INPUT_MOUSE, KEYBDINPUT, KEYBD_EVENT_FLAGS,
    KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, MOUSEEVENTF_LEFTDOWN, MOUSEEVENTF_MIDDLEDOWN,
    MOUSEEVENTF_RIGHTDOWN, MOUSEEVENTF_XDOWN, MOUSEINPUT, MOUSE_EVENT_FLAGS, VIRTUAL_KEY,
};

use super::listener::{
    front_rights, front_window, on_input_desktop, refuses_our_messages, HeldKey, REPLAY_EXTRA_INFO,
};
use crate::platform::state::replay_reaches;
use crate::sluice::{
    KeyKind, Numbered, Outbox, Release, Replay, Sluice, SluiceConfig, SluiceControl, SluiceGate,
    SluiceShared, SluiceState,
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
}

/// How the sluice looks at the window in front.
#[derive(Clone, Copy)]
pub(crate) struct Looks {
    pub front: fn() -> Option<isize>,
    pub reaches: fn(Option<isize>) -> bool,
    pub send: fn(&[(HeldKey, usize)]),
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
        })
    }

    pub(crate) fn lock(&self) -> Option<MutexGuard<'_, Sluice<HeldKey>>> {
        self.shared.state.lock().ok()
    }

    /// Lets `events` out behind what waits, into the window in front where
    /// a replay reaches it, else keeps them waiting.
    pub(crate) fn let_out(&self, events: Vec<(HeldKey, usize)>) {
        let looks = self.looks;
        self.outbox.send(
            events,
            || (looks.reaches)((looks.front)()),
            |all| (looks.send)(&all),
        );
    }

    /// Lets out what the sluice handed out, each with its number.
    pub(crate) fn let_out_numbered(&self, events: Vec<Numbered<HeldKey>>) {
        self.let_out(
            events
                .into_iter()
                .map(|n| (key_of(n.replay), extra_of(n.seq)))
                .collect(),
        );
    }

    /// What the hook decides for a key event no hotkey claimed: whether a
    /// fresh press may be held for the window in front now, by the gate and
    /// by whether a replay reaches it (`reach_seen`, the hook's last look).
    pub(crate) fn may_hold(
        &self,
        reach_seen: &mut Option<(Option<isize>, Instant, bool)>,
        now: Instant,
    ) -> bool {
        let front = (self.looks.front)();
        if !self.shared.gate.allows(front, now) {
            return false;
        }
        match *reach_seen {
            Some((seen, at, reaches)) if seen == front && now < at + REACH_FRESH => reaches,
            _ => {
                let reaches = (self.looks.reaches)(front);
                *reach_seen = Some((front, now, reaches));
                reaches
            }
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
    };
    sluice.hold_extra(MENU_MASK_ID, down, up_of(&down));
}

/// Whether a replay reaches the window in front now ([`replay_reaches`]).
fn reaches_now(front: Option<isize>) -> bool {
    replay_reaches(on_input_desktop(), front, front_rights(), || {
        front.is_some_and(refuses_our_messages)
    })
}

/// The inputs that send `keys`, each with its `dwExtraInfo`.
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
            INPUT {
                r#type: INPUT_KEYBOARD,
                Anonymous: INPUT_0 {
                    ki: KEYBDINPUT {
                        wVk: VIRTUAL_KEY(k.vk),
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

/// Sends key events. Never logs which key.
fn send_keys(keys: &[(HeldKey, usize)]) {
    if keys.is_empty() {
        return;
    }
    let inputs = key_inputs(keys);
    // SAFETY: the inputs are fully initialised keyboard inputs.
    let sent = unsafe { SendInput(&inputs, std::mem::size_of::<INPUT>() as i32) };
    if sent != inputs.len() as u32 {
        eprintln!(
            "handy-keys: the sluice sent {sent} of {} key events",
            inputs.len()
        );
    }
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
        eprintln!("handy-keys: the sluice couldn't send a click on");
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
        // Let out under the lock: a key the hook judges meanwhile waits for
        // it and then finds the sluice draining.
        if let Some(mut s) = self.0.lock() {
            let out = s.open(release, Instant::now());
            self.0.let_out_numbered(out);
        }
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
            self.0.let_out_numbered(out);
        }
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
                sluice.let_out_numbered(out);
                continue;
            }
            Some(due) => (due - now).min(Duration::from_secs(1)),
            None => Duration::from_secs(1),
        };
        if sluice.outbox.waiting() > 0 {
            sluice.let_out(Vec::new());
            wait = wait.min(OUTBOX_AGAIN);
        }
        s = match sluice.shared.wake.wait_timeout(s, wait) {
            Ok((guard, _)) => guard,
            Err(poisoned) => poisoned.into_inner().0,
        };
    }
    let out = s.forget();
    sluice.let_out(
        out.into_iter()
            .map(|r| (key_of(r), REPLAY_EXTRA_INFO))
            .collect(),
    );
}
