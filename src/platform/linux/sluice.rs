//! The sluice on Linux (see [`crate::sluice`]): the keys no hotkey claims,
//! held back while it is closed, and sent on later through the clone of the
//! keyboard they were typed on, in the order typed.
//!
//! It needs the blocking listener's grab: a key of a keyboard that isn't
//! grabbed has already reached the desktop, so only grabbed keyboards' keys
//! are held. That holds on X11, on Wayland and on a console alike, since the
//! listener reads evdev beneath all of them.
//!
//! - **Who sends:** only the listener's thread writes to the clones. What the
//!   manager lets out ([`SluiceControl::open`], [`SluiceControl::open_to_mark`])
//!   goes into an outbox and wakes that thread through an eventfd; the sluice
//!   drains until the thread has sent it, holding whatever is typed
//!   meanwhile, so nothing overtakes it. The hold time runs out on the
//!   listener's own clock ([`Sluice::tick`] at each wakeup, at least every
//!   100 ms): a caller that hangs never keeps a key.
//! - **Modifiers** always pass, as on macOS, but a key-down sent on later
//!   doesn't carry them on Linux: each held key keeps the modifiers that were
//!   down at its press, and goes out with exactly those, pressed and released
//!   around it on the clones ([`held_frames`]); a modifier held now that
//!   wasn't then goes up for the moment, on the clone that holds it, since
//!   the desktop drops a key-up of another device.
//! - **Autorepeats** come from the kernel as key-downs of value 2 (X11 and
//!   Wayland make their own repeats from the key held); a held one goes out
//!   as a press of its own, key-up then key-down, so it types once each.
//! - **The caller's own keys** (its paste, its Enter, sent through dotool's
//!   or ydotool's uinput keyboard) pass: those two by default, others the
//!   caller names ([`SluiceControl::set_own_sources`]). Keys sent through Wayland's
//!   virtual keyboard or XTest never come by here.
//! - **A window switch** with modifiers only ("Super", whose tap opens
//!   GNOME's overview) sends what is held first, as a switch key does.
//! - **Leaving:** when the listener ends, everything held goes out before
//!   the grabs are let go of. A process that is killed or crashes loses what
//!   it held, but the kernel lets go of its grabs and its clones with it, and
//!   releases every key still down on a clone, so the keyboard is free at
//!   once and nothing stays pressed.

use std::collections::HashMap;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Instant;

use evdev::{EventType, InputEvent, KeyCode};

use crate::sluice::{
    KeyKind, Numbered, Release, Replay, SluiceConfig, SluiceControl, SluiceGate, SluiceShared,
    SluiceState,
};
use crate::types::{Hotkey, Key, Modifiers};

/// A lock that a panic elsewhere left poisoned still holds what the sluice
/// keeps: taking it over loses nothing held (a poisoned lock read as "open"
/// would never let those keys out).
pub(crate) fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(PoisonError::into_inner)
}

/// The key DanyWhere puts between a modifier going down and up again where
/// nothing else would come between (see [`held_frames`]): `KEY_UNKNOWN`, to
/// which no keymap of xkeyboard-config gives a symbol. Alt pressed and
/// released alone puts the focus into the menu bar (Firefox, KDE's
/// applications), Super alone opens GNOME's overview; any other key between
/// them makes them a combination, which does nothing here. The clones are
/// made with it among their keys.
pub(crate) const MASK_KEY: u16 = KeyCode::KEY_UNKNOWN.0;

/// The modifiers whose tap alone does something (Alt, Super): lifted or put
/// back down only with the mask key beside them.
const TAPPABLE: Modifiers = Modifiers::OPT.union(Modifiers::CMD);

const KEY_RELEASED: i32 = 0;
const KEY_PRESSED: i32 = 1;

/// The side-specific modifier keys, in the order they are pressed around a
/// held key (and released in reverse).
const MODIFIER_CODES: [(Modifiers, u16); 8] = [
    (Modifiers::CTRL_LEFT, KeyCode::KEY_LEFTCTRL.0),
    (Modifiers::CTRL_RIGHT, KeyCode::KEY_RIGHTCTRL.0),
    (Modifiers::OPT_LEFT, KeyCode::KEY_LEFTALT.0),
    (Modifiers::OPT_RIGHT, KeyCode::KEY_RIGHTALT.0),
    (Modifiers::SHIFT_LEFT, KeyCode::KEY_LEFTSHIFT.0),
    (Modifiers::SHIFT_RIGHT, KeyCode::KEY_RIGHTSHIFT.0),
    (Modifiers::CMD_LEFT, KeyCode::KEY_LEFTMETA.0),
    (Modifiers::CMD_RIGHT, KeyCode::KEY_RIGHTMETA.0),
];

/// The uinput keyboards of the usual typing tools, dotool's ("dotool
/// keyboard") and ydotoold's ("ydotoold virtual device"): a caller that
/// types through them passes the sluice unless it names others.
const DEFAULT_OWN_SOURCES: [&str; 2] = ["dotool", "ydotoold"];

/// One held key event: the keyboard it came from, its code, and the
/// modifiers the desktop saw down at its press.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct HeldKey {
    pub device: PathBuf,
    pub code: u16,
    pub modifiers: Modifiers,
}

/// A listener's sluice on Linux, with what the manager let out and the
/// devices whose keys are the caller's own.
pub(crate) struct LinuxSluice {
    pub shared: SluiceShared<HeldKey>,
    outbox: Mutex<Vec<Numbered<HeldKey>>>,
    wake: OwnedFd,
    own_sources: Mutex<Vec<String>>,
}

impl LinuxSluice {
    pub(crate) fn new() -> io::Result<Arc<Self>> {
        let fd = unsafe { libc::eventfd(0, libc::EFD_NONBLOCK | libc::EFD_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Arc::new(Self {
            shared: SluiceShared::new(),
            outbox: Mutex::new(Vec::new()),
            wake: unsafe { OwnedFd::from_raw_fd(fd) },
            own_sources: Mutex::new(DEFAULT_OWN_SOURCES.iter().map(|n| n.to_string()).collect()),
        }))
    }

    /// The fd the listener polls to hear of the outbox.
    pub(crate) fn wake_fd(&self) -> RawFd {
        self.wake.as_raw_fd()
    }

    fn wake_listener(&self) {
        let one: u64 = 1;
        unsafe {
            libc::write(
                self.wake.as_raw_fd(),
                (&one as *const u64).cast(),
                std::mem::size_of::<u64>(),
            );
        }
    }

    /// What the manager let out, taken by the listener's thread; clears the
    /// wakeup.
    pub(crate) fn take_outbox(&self) -> Vec<Numbered<HeldKey>> {
        let mut count: u64 = 0;
        unsafe {
            libc::read(
                self.wake.as_raw_fd(),
                (&mut count as *mut u64).cast(),
                std::mem::size_of::<u64>(),
            );
        }
        std::mem::take(&mut *lock(&self.outbox))
    }

    fn post(&self, events: Vec<Numbered<HeldKey>>) {
        if events.is_empty() {
            return;
        }
        lock(&self.outbox).extend(events);
        self.wake_listener();
    }

    /// Whether a device's keys are the caller's own (by its name).
    pub(crate) fn is_own_source(&self, name: &str) -> bool {
        lock(&self.own_sources)
            .iter()
            .any(|n| !n.is_empty() && name.starts_with(n.as_str()))
    }

    /// Whether Super alone is a window switch: then every key with Super is
    /// one too.
    pub(crate) fn super_switches(&self) -> bool {
        lock(&self.shared.switches)
            .iter()
            .any(|h| h.key.is_none() && h.modifiers.intersects(Modifiers::CMD))
    }

    /// Whether a modifier's key-down, with these modifiers down now, is a
    /// window switch of modifiers only ("Super").
    pub(crate) fn is_modifier_switch(&self, modifiers: Modifiers) -> bool {
        lock(&self.shared.switches)
            .iter()
            .any(|h| h.key.is_none() && !h.modifiers.is_empty() && h.modifiers.matches(modifiers))
    }
}

/// What kind of key a key-down is, for the sluice on Linux. A switch comes
/// first, so that Alt+Escape (GNOME's switch of windows) isn't the release
/// key, and every key with Super is one where "Super" alone is a switch
/// ([`LinuxSluice::is_modifier_switch`]): Super+L locks the screen, Super
/// with a digit, an arrow or Tab switches, and none of them may wait for the
/// dictation's end; then Escape; then a key with Ctrl is a command.
pub(crate) fn kind_of(sluice: &LinuxSluice, modifiers: Modifiers, key: Option<Key>) -> KeyKind {
    if sluice.shared.is_switch(modifiers, key)
        || (modifiers.intersects(Modifiers::CMD) && sluice.super_switches())
    {
        KeyKind::Switch
    } else if key == Some(Key::Escape) {
        KeyKind::Release
    } else if modifiers.intersects(Modifiers::CMD | Modifiers::CTRL) {
        KeyKind::Command
    } else {
        KeyKind::Plain
    }
}

/// The manager's handle on the sluice.
pub(crate) struct LinuxSluiceControl(pub Arc<LinuxSluice>);

impl SluiceControl for LinuxSluiceControl {
    fn close(&self) {
        let mut s = lock(&self.0.shared.state);
        s.close(Instant::now());
    }

    fn open(&self, release: Release) {
        // Handed out under the lock: a key the listener judges meanwhile
        // finds the sluice draining and waits behind them.
        let mut s = lock(&self.0.shared.state);
        let out = s.open(release, Instant::now());
        self.0.post(out);
    }

    fn state(&self) -> SluiceState {
        lock(&self.0.shared.state).state()
    }

    fn set_config(&self, config: SluiceConfig) {
        let mut s = lock(&self.0.shared.state);
        s.set_config(config);
    }

    fn set_trigger(&self, hotkey: Hotkey, on: bool) {
        let mut t = lock(&self.0.shared.triggers);
        if on {
            t.insert(hotkey);
        } else {
            t.remove(&hotkey);
        }
    }

    fn mark(&self) {
        let mut s = lock(&self.0.shared.state);
        s.mark();
    }

    fn held_before_mark(&self) -> usize {
        lock(&self.0.shared.state).held_before_mark()
    }

    fn open_to_mark(&self) {
        let mut s = lock(&self.0.shared.state);
        let out = s.open_to_mark(Instant::now());
        self.0.post(out);
    }

    fn refresh(&self) {
        let mut s = lock(&self.0.shared.state);
        s.refresh(Instant::now());
    }

    fn set_mark_key(&self, hotkey: Hotkey, on: bool) {
        let mut m = lock(&self.0.shared.marks);
        if on {
            m.insert(hotkey);
        } else {
            m.remove(&hotkey);
        }
    }

    fn set_switch_keys(&self, hotkeys: &[Hotkey]) {
        let mut s = lock(&self.0.shared.switches);
        s.clear();
        s.extend(hotkeys.iter().copied());
    }

    fn gate(&self) -> Arc<SluiceGate> {
        Arc::clone(&self.0.shared.gate)
    }

    fn set_own_sources(&self, names: &[String]) {
        let mut own = lock(&self.0.own_sources);
        own.clear();
        own.extend(names.iter().cloned());
    }
}

fn key(code: u16, value: i32) -> InputEvent {
    InputEvent::new(EventType::KEY.0, code, value)
}

/// The events, each with the clone it goes through, that send `replays` on.
///
/// `forwarded` says which modifiers each clone holds down now; `live` names
/// the keyboards that have a clone. A key whose keyboard went away goes
/// through the first live one instead, as a whole press (its key-down with
/// its key-up right behind it), since the key-up its keyboard would have
/// sent never comes, and its own key-up is left out there; with no clone
/// left, it is gone with its keyboard. Either way nothing stays down.
///
/// Alt and Super are never seen alone: a key that goes out without them
/// while they are held lifts them for the moment, and the mask key
/// ([`MASK_KEY`]) goes down and up before each is lifted and after each is
/// put back, so the desktop sees a combination (which does nothing) rather
/// than a tap (the menu bar, the overview).
pub(crate) fn held_frames(
    replays: Vec<Replay<HeldKey>>,
    forwarded: &HashMap<PathBuf, Modifiers>,
    live: &[PathBuf],
) -> Vec<(PathBuf, InputEvent)> {
    let mut frames = Vec::new();
    let now: Modifiers = forwarded
        .values()
        .fold(Modifiers::empty(), |all, m| all | *m);
    let mask = |frames: &mut Vec<(PathBuf, InputEvent)>, on: &PathBuf| {
        frames.push((on.clone(), key(MASK_KEY, KEY_PRESSED)));
        frames.push((on.clone(), key(MASK_KEY, KEY_RELEASED)));
    };
    for replay in replays {
        let (held, part) = match replay {
            Replay::Down(h) => (h, KEY_PRESSED),
            Replay::RepeatAsPress(h) => (h, 2),
            Replay::Up(h) => (h, KEY_RELEASED),
        };
        let own = live.contains(&held.device);
        let target = if own {
            held.device.clone()
        } else if let Some(first) = live.first() {
            first.clone()
        } else {
            continue;
        };
        if part == KEY_RELEASED {
            if own {
                frames.push((target, key(held.code, KEY_RELEASED)));
            }
            continue;
        }
        if part == 2 && own {
            frames.push((target.clone(), key(held.code, KEY_RELEASED)));
        }
        let to_press = held.modifiers - now;
        let to_lift = now - held.modifiers;
        // Up for the moment, each on the clones that hold it.
        let mut lifted: Vec<(PathBuf, u16, bool)> = Vec::new();
        for (bit, code) in MODIFIER_CODES {
            if !to_lift.contains(bit) {
                continue;
            }
            let mut holders: Vec<&PathBuf> = forwarded
                .iter()
                .filter(|(_, m)| m.contains(bit))
                .map(|(p, _)| p)
                .collect();
            holders.sort();
            let tappable = TAPPABLE.contains(bit);
            for holder in holders {
                if tappable {
                    mask(&mut frames, holder);
                }
                frames.push((holder.clone(), key(code, KEY_RELEASED)));
                lifted.push((holder.clone(), code, tappable));
            }
        }
        let pressed: Vec<u16> = MODIFIER_CODES
            .iter()
            .filter(|(bit, _)| to_press.contains(*bit))
            .map(|(_, code)| *code)
            .collect();
        for code in &pressed {
            frames.push((target.clone(), key(*code, KEY_PRESSED)));
        }
        frames.push((target.clone(), key(held.code, KEY_PRESSED)));
        if !own {
            frames.push((target.clone(), key(held.code, KEY_RELEASED)));
        }
        for code in pressed.iter().rev() {
            frames.push((target.clone(), key(*code, KEY_RELEASED)));
        }
        for (holder, code, tappable) in lifted.into_iter().rev() {
            frames.push((holder.clone(), key(code, KEY_PRESSED)));
            if tappable {
                mask(&mut frames, &holder);
            }
        }
    }
    frames
}

#[cfg(test)]
mod tests {
    use super::*;

    const A: u16 = KeyCode::KEY_A.0;
    const B: u16 = KeyCode::KEY_B.0;
    const LSHIFT: u16 = KeyCode::KEY_LEFTSHIFT.0;
    const LCTRL: u16 = KeyCode::KEY_LEFTCTRL.0;

    fn kb(n: u8) -> PathBuf {
        PathBuf::from(format!("/dev/input/event{n}"))
    }

    fn held(device: u8, code: u16, modifiers: Modifiers) -> HeldKey {
        HeldKey {
            device: kb(device),
            code,
            modifiers,
        }
    }

    fn seen(frames: &[(PathBuf, InputEvent)]) -> Vec<(PathBuf, u16, i32)> {
        frames
            .iter()
            .map(|(p, e)| (p.clone(), e.code(), e.value()))
            .collect()
    }

    #[test]
    fn a_held_key_goes_through_its_own_keyboards_clone_in_order() {
        let frames = held_frames(
            vec![
                Replay::Down(held(1, A, Modifiers::empty())),
                Replay::Up(held(1, A, Modifiers::empty())),
                Replay::Down(held(2, B, Modifiers::empty())),
                Replay::Up(held(2, B, Modifiers::empty())),
            ],
            &HashMap::new(),
            &[kb(1), kb(2)],
        );
        assert_eq!(
            seen(&frames),
            vec![(kb(1), A, 1), (kb(1), A, 0), (kb(2), B, 1), (kb(2), B, 0),]
        );
    }

    #[test]
    fn a_key_typed_with_shift_goes_out_with_shift_although_it_is_up_now() {
        let frames = held_frames(
            vec![
                Replay::Down(held(1, A, Modifiers::SHIFT_LEFT)),
                Replay::Up(held(1, A, Modifiers::SHIFT_LEFT)),
            ],
            &HashMap::new(),
            &[kb(1)],
        );
        assert_eq!(
            seen(&frames),
            vec![
                (kb(1), LSHIFT, 1),
                (kb(1), A, 1),
                (kb(1), LSHIFT, 0),
                (kb(1), A, 0),
            ]
        );
    }

    #[test]
    fn a_modifier_held_now_goes_up_for_the_key_on_the_clone_that_holds_it() {
        let forwarded = HashMap::from([(kb(2), Modifiers::CTRL_LEFT)]);
        let frames = held_frames(
            vec![Replay::Down(held(1, A, Modifiers::empty()))],
            &forwarded,
            &[kb(1), kb(2)],
        );
        assert_eq!(
            seen(&frames),
            vec![(kb(2), LCTRL, 0), (kb(1), A, 1), (kb(2), LCTRL, 1)]
        );
    }

    #[test]
    fn a_modifier_down_then_and_now_is_left_alone() {
        let forwarded = HashMap::from([(kb(1), Modifiers::SHIFT_LEFT)]);
        let frames = held_frames(
            vec![Replay::Down(held(1, A, Modifiers::SHIFT_LEFT))],
            &forwarded,
            &[kb(1)],
        );
        assert_eq!(seen(&frames), vec![(kb(1), A, 1)]);
    }

    #[test]
    fn an_autorepeat_goes_out_as_a_press_of_its_own() {
        let frames = held_frames(
            vec![
                Replay::Down(held(1, A, Modifiers::empty())),
                Replay::RepeatAsPress(held(1, A, Modifiers::empty())),
                Replay::Up(held(1, A, Modifiers::empty())),
            ],
            &HashMap::new(),
            &[kb(1)],
        );
        assert_eq!(
            seen(&frames),
            vec![(kb(1), A, 1), (kb(1), A, 0), (kb(1), A, 1), (kb(1), A, 0)]
        );
    }

    #[test]
    fn a_key_of_a_keyboard_that_went_away_goes_through_another_clone() {
        let frames = held_frames(
            vec![
                Replay::Down(held(1, A, Modifiers::empty())),
                Replay::Up(held(1, A, Modifiers::empty())),
            ],
            &HashMap::new(),
            &[kb(3)],
        );
        assert_eq!(seen(&frames), vec![(kb(3), A, 1), (kb(3), A, 0)]);
        assert!(held_frames(
            vec![Replay::Down(held(1, A, Modifiers::empty()))],
            &HashMap::new(),
            &[]
        )
        .is_empty());
    }

    #[test]
    fn presses_and_releases_stay_paired_on_every_clone() {
        // Whatever the modifiers then and now, every key a frame presses on
        // a clone is released on that clone again, but the held key's own
        // release, which comes as its own event.
        let all = [
            Modifiers::empty(),
            Modifiers::SHIFT_LEFT,
            Modifiers::CTRL_LEFT | Modifiers::OPT_RIGHT,
            Modifiers::CMD_LEFT | Modifiers::SHIFT_RIGHT,
        ];
        for then in all {
            for now in all {
                let forwarded = HashMap::from([(kb(2), now)]);
                let frames = held_frames(
                    vec![Replay::Down(held(1, A, then)), Replay::Up(held(1, A, then))],
                    &forwarded,
                    &[kb(1), kb(2)],
                );
                let mut down: HashMap<(PathBuf, u16), i32> = HashMap::new();
                for (p, e) in &frames {
                    *down.entry((p.clone(), e.code())).or_default() +=
                        if e.value() == 1 { 1 } else { -1 };
                }
                for ((p, code), n) in down {
                    assert_eq!(n, 0, "{then:?} then, {now:?} now: {code} on {p:?}");
                }
            }
        }
    }

    fn sluice() -> Arc<LinuxSluice> {
        LinuxSluice::new().expect("eventfd")
    }

    #[test]
    fn alt_escape_switches_rather_than_releases() {
        let s = sluice();
        LinuxSluiceControl(Arc::clone(&s)).set_switch_keys(&["Alt+Escape".parse().unwrap()]);
        assert_eq!(
            kind_of(&s, Modifiers::OPT_LEFT, Some(Key::Escape)),
            KeyKind::Switch
        );
        assert_eq!(
            kind_of(&s, Modifiers::empty(), Some(Key::Escape)),
            KeyKind::Release
        );
        assert_eq!(
            kind_of(&s, Modifiers::CTRL_LEFT, Some(Key::C)),
            KeyKind::Command
        );
        assert_eq!(
            kind_of(&s, Modifiers::CMD_LEFT, Some(Key::C)),
            KeyKind::Command
        );
        assert_eq!(
            kind_of(&s, Modifiers::OPT_RIGHT, Some(Key::Q)),
            KeyKind::Plain,
            "AltGr types a character"
        );
    }

    #[test]
    fn super_alone_is_a_switch_of_modifiers_only() {
        let s = sluice();
        LinuxSluiceControl(Arc::clone(&s))
            .set_switch_keys(&["Super".parse().unwrap(), "Alt+Tab".parse().unwrap()]);
        assert!(s.is_modifier_switch(Modifiers::CMD_LEFT));
        assert!(s.is_modifier_switch(Modifiers::CMD_RIGHT));
        assert!(!s.is_modifier_switch(Modifiers::SHIFT_LEFT));
        assert!(!s.is_modifier_switch(Modifiers::OPT_LEFT));
    }

    #[test]
    fn the_typing_tools_keyboards_pass_by_default() {
        let s = sluice();
        assert!(s.is_own_source("dotool keyboard"));
        assert!(s.is_own_source("ydotoold virtual device"));
        assert!(!s.is_own_source("Logitech K120"));
    }

    #[test]
    fn the_callers_own_devices_are_known_by_name() {
        let s = sluice();
        LinuxSluiceControl(Arc::clone(&s)).set_own_sources(&[
            "dotool".to_string(),
            "ydotoold virtual device".to_string(),
            String::new(),
        ]);
        assert!(s.is_own_source("dotool keyboard"));
        assert!(s.is_own_source("ydotoold virtual device"));
        assert!(!s.is_own_source("AT Translated Set 2 keyboard"));
    }

    #[test]
    fn what_the_manager_lets_out_waits_in_the_outbox_and_wakes_the_listener() {
        let s = sluice();
        let control = LinuxSluiceControl(Arc::clone(&s));
        control.close();
        let ev = held(1, A, Modifiers::empty());
        s.shared.state.lock().unwrap().on_key(
            u32::from(A),
            crate::tap_through::PressPart::Down,
            KeyKind::Plain,
            Instant::now(),
            || ev.clone(),
        );
        let mut fds = [libc::pollfd {
            fd: s.wake_fd(),
            events: libc::POLLIN,
            revents: 0,
        }];
        assert_eq!(unsafe { libc::poll(fds.as_mut_ptr(), 1, 0) }, 0);
        control.open(Release::Replay);
        assert_eq!(control.state(), SluiceState::Draining { held: 0 });
        assert_eq!(unsafe { libc::poll(fds.as_mut_ptr(), 1, 0) }, 1);
        let out = s.take_outbox();
        assert_eq!(out.len(), 1);
        assert_eq!(unsafe { libc::poll(fds.as_mut_ptr(), 1, 0) }, 0);
    }

    const LALT: u16 = KeyCode::KEY_LEFTALT.0;
    const LMETA: u16 = KeyCode::KEY_LEFTMETA.0;

    #[test]
    fn alt_and_super_lifted_for_a_key_are_never_seen_alone() {
        for (bit, code) in [(Modifiers::OPT_LEFT, LALT), (Modifiers::CMD_LEFT, LMETA)] {
            let forwarded = HashMap::from([(kb(1), bit)]);
            let frames = held_frames(
                vec![Replay::Down(held(1, A, Modifiers::empty()))],
                &forwarded,
                &[kb(1)],
            );
            assert_eq!(
                seen(&frames),
                vec![
                    (kb(1), MASK_KEY, 1),
                    (kb(1), MASK_KEY, 0),
                    (kb(1), code, 0),
                    (kb(1), A, 1),
                    (kb(1), code, 1),
                    (kb(1), MASK_KEY, 1),
                    (kb(1), MASK_KEY, 0),
                ]
            );
        }
    }

    #[test]
    fn a_held_press_whose_keyboard_went_away_goes_out_whole_on_another() {
        let frames = held_frames(
            vec![
                Replay::Down(held(1, A, Modifiers::empty())),
                Replay::RepeatAsPress(held(1, A, Modifiers::empty())),
            ],
            &HashMap::new(),
            &[kb(2)],
        );
        assert_eq!(
            seen(&frames),
            vec![(kb(2), A, 1), (kb(2), A, 0), (kb(2), A, 1), (kb(2), A, 0)]
        );
    }

    #[test]
    fn with_super_a_switch_every_key_with_super_is_one() {
        let s = sluice();
        let control = LinuxSluiceControl(Arc::clone(&s));
        assert_eq!(
            kind_of(&s, Modifiers::CMD_LEFT, Some(Key::L)),
            KeyKind::Command,
            "not while Super isn't a switch"
        );
        control.set_switch_keys(&["Super".parse().unwrap()]);
        for modifiers in [
            Modifiers::CMD_LEFT,
            Modifiers::CMD_RIGHT | Modifiers::SHIFT_LEFT,
            Modifiers::CMD_LEFT | Modifiers::CTRL_LEFT,
        ] {
            for key in [Key::L, Key::Num1, Key::Tab, Key::LeftArrow, Key::Escape] {
                assert_eq!(kind_of(&s, modifiers, Some(key)), KeyKind::Switch);
            }
        }
        assert_eq!(
            kind_of(&s, Modifiers::CTRL_LEFT, Some(Key::L)),
            KeyKind::Command
        );
    }
}
