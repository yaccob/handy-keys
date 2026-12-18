//! Shared state for platform-specific keyboard listeners

use std::collections::{HashMap, HashSet};
#[cfg(any(target_os = "macos", target_os = "linux"))]
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};

use crate::types::Hotkey;
use crate::types::Key;
use crate::types::{KeyEvent, Modifiers};

/// Hotkeys that should be blocked when triggered
pub type BlockingHotkeys = Arc<Mutex<HashSet<Hotkey>>>;

/// Internal state shared with platform-specific event callbacks
///
/// Used by the macOS and Linux backends; the Windows backend keeps its
/// state in a thread-local `HookContext` instead.
#[cfg(any(target_os = "macos", target_os = "linux"))]
pub struct ListenerState {
    pub event_sender: Sender<KeyEvent>,
    /// Track which modifiers are currently held
    pub current_modifiers: Modifiers,
    /// Hotkeys to block (if any)
    pub blocking_hotkeys: Option<BlockingHotkeys>,
}

#[cfg(any(target_os = "macos", target_os = "linux"))]
impl ListenerState {
    pub fn new(event_sender: Sender<KeyEvent>, blocking_hotkeys: Option<BlockingHotkeys>) -> Self {
        Self {
            event_sender,
            current_modifiers: Modifiers::empty(),
            blocking_hotkeys,
        }
    }

    /// Check if an event matches a blocking hotkey
    pub fn should_block(&self, modifiers: Modifiers, key: Option<Key>) -> bool {
        if let Some(ref hotkeys) = self.blocking_hotkeys {
            if let Ok(set) = hotkeys.lock() {
                return set
                    .iter()
                    .any(|h| h.modifiers.matches(modifiers) && h.key == key);
            }
        }
        false
    }
}

/// Which part of a key press a key event is, for [`PressBlocking`].
#[cfg(any(target_os = "macos", target_os = "windows", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PressPhase {
    /// The initial key-down.
    Down,
    /// An autorepeat key-down.
    Repeat,
    /// The key-up.
    Up,
}

/// Blocking decisions per key press. A key-down blocked as a hotkey keeps its
/// autorepeats and key-up blocked, whatever the modifiers are by then. A
/// press whose key-down passed keeps its key-up passing; its repeats pass
/// until one of them matches a blocking hotkey, and from then on they are
/// blocked, while its key-up still passes.
///
/// The repeats of a press whose key-down passed are judged on their own
/// modifiers until then: pressing Space just before Opt and holding fires
/// Opt+Space from the repeats, and those repeats must not also type into
/// the app, nor may any repeat after them once Opt is lifted again (the
/// hotkey ends only with Space's key-up). The key-up passes, since the app
/// got the key-down.
///
/// Judging every event on its own modifiers splits a press between us and the
/// focused app as soon as the modifiers change mid-press: releasing Cmd before
/// Space leaked an orphan Space key-up, and a modifier dropped while the key
/// was held let its autorepeats through, typing spaces while the hotkey was
/// still pressed (cjpais/Handy#2228). The reverse also happened: a press that
/// passed could have its key-up blocked, leaving the key stuck down in the app
/// (on Windows, where the async key state then kept it down for good).
///
/// A press whose key-down we never saw (the listener started mid-press, or
/// events were missed) has no decision; its events are judged on their own
/// modifiers, exactly as before.
///
/// Keyed by the backend's key code (macOS keycode, Windows virtual key).
#[cfg(any(target_os = "macos", target_os = "windows", test))]
#[derive(Debug, Default)]
pub struct PressBlocking {
    /// Key code of each press in progress -> what was decided for it.
    pub decided: HashMap<u16, Decision>,
}

/// What [`PressBlocking`] decided for a press.
#[cfg(any(target_os = "macos", target_os = "windows", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Decision {
    /// Blocked as a hotkey: its repeats and key-up are blocked too.
    Blocked,
    /// Its key-down passed; its repeats pass while they match no hotkey.
    Passed,
    /// Its key-down passed and a repeat matched a hotkey: its repeats are
    /// blocked from then on, its key-up passes.
    PassedThenBlocked,
}

#[cfg(any(target_os = "macos", target_os = "windows", test))]
impl PressBlocking {
    /// Whether to block this event. `matches_hotkey`: whether the event, judged
    /// on its own modifiers, matches a blocking hotkey.
    pub fn decide(&mut self, keycode: u16, phase: PressPhase, matches_hotkey: bool) -> bool {
        match phase {
            PressPhase::Down => {
                // A fresh press always decides anew, which also replaces a
                // stale decision left by a key-up we missed.
                let decision = if matches_hotkey {
                    Decision::Blocked
                } else {
                    Decision::Passed
                };
                self.decided.insert(keycode, decision);
                matches_hotkey
            }
            PressPhase::Repeat => match self.decided.get_mut(&keycode) {
                Some(Decision::Blocked | Decision::PassedThenBlocked) => true,
                Some(decision) => {
                    if matches_hotkey {
                        *decision = Decision::PassedThenBlocked;
                    }
                    matches_hotkey
                }
                // A press we never saw: judged on its own, as before.
                None => matches_hotkey,
            },
            PressPhase::Up => match self.decided.remove(&keycode) {
                Some(decision) => decision == Decision::Blocked,
                None => matches_hotkey,
            },
        }
    }

    /// Forget the decision of each press for which `is_up` holds: used when
    /// key events may have been missed, so a decision of a key let go of
    /// meanwhile can't apply to a later, unrelated press. A key still held
    /// keeps its decision, so its repeats and key-up stay with it.
    #[cfg_attr(not(any(target_os = "macos", test)), allow(dead_code))]
    pub fn forget_where(&mut self, mut is_up: impl FnMut(u16) -> bool) {
        self.decided.retain(|&code, _| !is_up(code));
    }
}

/// The non-modifier keys and mouse buttons a listener reported down to the
/// manager and not yet up, so that a key-up the listener never sees (a
/// secure desktop, sleep, a keyboard unplugged, a disabled event tap) can be
/// reported in its place, and so that a button's release is reported
/// whenever its press was ([`reports_click`]).
///
/// The manager ends a hotkey only when its main key goes up, so a lost
/// key-up would otherwise keep the hotkey pressed until that key's next
/// key-up. Each backend reports a key up by its own means: Linux the keys
/// the kernel reads up ([`ReportedDown::release_where`]); Windows every key
/// at once where its hook can't hear their key-ups any more
/// ([`ReportedDown::release_all`]); macOS a hotkey's main key its timer
/// reads up ([`ReportedDown::release`]). On macOS and Windows a fresh press
/// of a mouse button reported down, and on macOS one of a key pressed on the
/// hardware, reports its lost key-up first. On macOS a tap-through hold
/// ends with the key-up so found too; elsewhere a lost one leaves its hold
/// on until the key's next key-up, as before.
///
/// Keyed by the backend's key code (macOS keycode, Windows virtual key,
/// Linux evdev code; for mouse buttons the backend's own code: Windows'
/// `VK_LBUTTON` and its like, Linux's `BTN_LEFT` and its like, macOS
/// [`MOUSE_BUTTON_CODES`] and up).
#[derive(Debug)]
pub struct ReportedDown<C> {
    keys: HashMap<C, Key>,
}

impl<C> Default for ReportedDown<C> {
    fn default() -> Self {
        Self {
            keys: HashMap::new(),
        }
    }
}

impl<C: Copy + Eq + std::hash::Hash + Ord> ReportedDown<C> {
    /// A key event about to be reported.
    pub fn note(&mut self, code: C, key: Key, is_key_down: bool) {
        if is_key_down {
            self.keys.insert(code, key);
        } else {
            self.keys.remove(&code);
        }
    }

    /// Whether the key of `code` is reported down.
    pub fn contains(&self, code: C) -> bool {
        self.keys.contains_key(&code)
    }

    /// The key-up of the key of `code`, with `modifiers` as the modifiers
    /// held, where it is reported down: its key-up was lost (a fresh press
    /// of it came, or it was found up). The key is no longer reported down.
    #[cfg_attr(
        not(any(target_os = "macos", target_os = "windows", test)),
        allow(dead_code)
    )]
    pub fn release(&mut self, code: C, modifiers: Modifiers) -> Option<KeyEvent> {
        self.keys.remove(&code).map(|key| KeyEvent {
            modifiers,
            key: Some(key),
            is_key_down: false,
            changed_modifier: None,
        })
    }

    /// Whether any key is reported down.
    #[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
    pub fn any(&self) -> bool {
        !self.keys.is_empty()
    }

    /// The key-ups of every key reported down for which `is_up` holds, with
    /// `modifiers` as the modifiers held, in key code order; those keys are
    /// no longer reported down.
    #[cfg_attr(not(target_os = "linux"), allow(dead_code))]
    pub fn release_where(
        &mut self,
        modifiers: Modifiers,
        mut is_up: impl FnMut(C) -> bool,
    ) -> Vec<KeyEvent> {
        let mut up: Vec<(C, Key)> = self
            .keys
            .iter()
            .filter(|(code, _)| is_up(**code))
            .map(|(code, key)| (*code, *key))
            .collect();
        up.sort_by_key(|(code, _)| *code);
        up.into_iter()
            .map(|(code, key)| {
                self.keys.remove(&code);
                KeyEvent {
                    modifiers,
                    key: Some(key),
                    is_key_down: false,
                    changed_modifier: None,
                }
            })
            .collect()
    }

    /// The key-ups of every key reported down, each with its code (nothing
    /// can vouch for any of them being held any more), in key code order;
    /// no key is reported down then.
    #[cfg_attr(not(any(target_os = "windows", test)), allow(dead_code))]
    pub fn release_all(&mut self, modifiers: Modifiers) -> Vec<(C, KeyEvent)> {
        let mut all: Vec<(C, Key)> = self.keys.drain().collect();
        all.sort_by_key(|(code, _)| *code);
        all.into_iter()
            .map(|(code, key)| {
                (
                    code,
                    KeyEvent {
                        modifiers,
                        key: Some(key),
                        is_key_down: false,
                        changed_modifier: None,
                    },
                )
            })
            .collect()
    }
}

/// Whether an event of the left or right mouse button is reported: with a
/// modifier held, as before (a click alone is noise), and a release whose
/// press was reported, whatever the modifiers are by then, so that a
/// hotkey on Ctrl+click whose Ctrl was lifted first still ends with the
/// button. The other buttons are always reported.
pub fn reports_click<C: Copy + Eq + std::hash::Hash + Ord>(
    reported: &ReportedDown<C>,
    code: C,
    is_down: bool,
    modifiers: Modifiers,
) -> bool {
    !modifiers.is_empty() || (!is_down && reported.contains(code))
}

/// The first of the codes the macOS listener keeps mouse buttons by in
/// [`ReportedDown`], above every keycode: the button number is added.
#[cfg(target_os = "macos")]
pub const MOUSE_BUTTON_CODES: u16 = 0x1000;

/// Where a Windows hook hears the keyboard now ([`hearing`]).
#[cfg(any(target_os = "windows", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Hearing {
    /// It hears every key.
    Yes,
    /// Another desktop has the input: UAC's secure desktop, the lock screen.
    OtherDesktop,
    /// A window of a program at a higher integrity level than ours is in
    /// front (run as administrator): Windows hands its keys to no hook of
    /// ours.
    WindowAbove,
}

/// What a program in front says of its rights, against ours
/// ([`hearing`]).
#[cfg(any(target_os = "windows", test))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FrontRights {
    /// Both integrity levels were read.
    Levels { ours: u32, theirs: u32 },
    /// Its process or token refused to be read.
    Refused,
    /// Nothing could be read (no window in front, a failure that isn't a
    /// refusal).
    Unknown,
}

/// Whether a Windows hook hears the keys now.
///
/// It hears nothing where another desktop has the input
/// (`on_input_desktop`: UAC's secure desktop, the lock screen), nor where
/// the window in front (`front`) belongs to a program above ours: Windows
/// hands its keys to no hook of a lower integrity level (UIPI). What counts
/// is whether it hears there, so a window a key or button event of the hook
/// came in (`heard_in`: the window in front at the hook's last event) is
/// heard, whatever its program says. Else the integrity levels decide where
/// both can be read (`rights`); where its program refuses to be read (run
/// as another user, an antivirus, a game with protection) or nothing can be
/// read, the window is above us only if it refuses our messages as well
/// (`messages_refused`: UIPI's own answer), never by the refusal alone.
#[cfg(any(target_os = "windows", test))]
pub fn hearing(
    on_input_desktop: bool,
    front: Option<isize>,
    heard_in: Option<isize>,
    rights: FrontRights,
    messages_refused: impl FnOnce() -> bool,
) -> Hearing {
    if !on_input_desktop {
        return Hearing::OtherDesktop;
    }
    if front.is_none() || front == heard_in {
        return Hearing::Yes;
    }
    let above = match rights {
        FrontRights::Levels { ours, theirs } => theirs > ours,
        FrontRights::Refused | FrontRights::Unknown => messages_refused(),
    };
    if above {
        Hearing::WindowAbove
    } else {
        Hearing::Yes
    }
}

/// Back on our desktop after another one had the input: every key held then
/// and not reported up meanwhile was let go of there, so its press is
/// forgotten and its next key-down is a fresh one. A key reported up
/// meanwhile (`ended`) keeps its press only while it still reads as held
/// (`held`): its repeats would read as a fresh press, type into the
/// application or start a hotkey of their own. One that reads up was let
/// go of over there ([`forget_ended_keys_read_up`]).
#[cfg(any(target_os = "windows", test))]
pub fn forget_presses_back_on_our_desktop(
    down_keys: &mut HashSet<u16>,
    presses: &mut PressBlocking,
    ended: &mut HashSet<u16>,
    held: impl FnMut(u16) -> bool,
) {
    forget_ended_keys_read_up(down_keys, presses, ended, held);
    down_keys.retain(|vk| ended.contains(vk));
    presses.decided.retain(|vk, _| ended.contains(vk));
}

/// The keys reported up while the hook couldn't hear them (`ended`) that
/// read up now (`held` false): their key-up came where the hook couldn't
/// hear it, so their press is over, and their next key-down is the
/// person's fresh press, not a repeat that goes to nobody. A key that
/// still reads as held keeps its press until its key-up.
#[cfg(any(target_os = "windows", test))]
pub fn forget_ended_keys_read_up(
    down_keys: &mut HashSet<u16>,
    presses: &mut PressBlocking,
    ended: &mut HashSet<u16>,
    mut held: impl FnMut(u16) -> bool,
) {
    ended.retain(|&vk| {
        if held(vk) {
            return true;
        }
        down_keys.remove(&vk);
        presses.decided.remove(&vk);
        false
    });
}

/// Whether a key the sluice holds now can be sent on later to the window in
/// front (Windows): `SendInput` reaches no other desktop (UAC's secure
/// desktop, the lock screen) and no window of a program above ours (UIPI
/// drops it without a word), so the sluice holds nothing there and lets
/// nothing out into it. Where the levels can't be read, the window's
/// answer to our message decides; no window in front, no.
#[cfg(any(target_os = "windows", test))]
pub fn replay_reaches(
    on_input_desktop: bool,
    front: Option<isize>,
    rights: FrontRights,
    messages_refused: impl FnOnce() -> bool,
) -> bool {
    if !on_input_desktop || front.is_none() {
        return false;
    }
    match rights {
        FrontRights::Levels { ours, theirs } => theirs <= ours,
        FrontRights::Refused | FrontRights::Unknown => !messages_refused(),
    }
}

#[cfg(test)]
mod hearing_tests {
    use super::*;

    const FRONT: Option<isize> = Some(0x1234);
    const OTHER: Option<isize> = Some(0x5678);
    const ORDINARY: FrontRights = FrontRights::Levels {
        ours: 0x2000,
        theirs: 0x2000,
    };
    const ADMIN: FrontRights = FrontRights::Levels {
        ours: 0x2000,
        theirs: 0x3000,
    };

    fn never_asked() -> bool {
        panic!("the window's messages need not be asked")
    }

    // --- Where the sluice's replay reaches (Windows) ---

    #[test]
    fn a_replay_reaches_an_ordinary_window_on_our_desktop() {
        assert!(replay_reaches(true, FRONT, ORDINARY, never_asked));
        let lower = FrontRights::Levels {
            ours: 0x2000,
            theirs: 0x1000,
        };
        assert!(replay_reaches(true, FRONT, lower, never_asked));
    }

    #[test]
    fn a_replay_never_reaches_an_administrators_window() {
        assert!(!replay_reaches(true, FRONT, ADMIN, never_asked));
    }

    #[test]
    fn a_replay_never_reaches_another_desktop_or_no_window() {
        assert!(!replay_reaches(false, FRONT, ORDINARY, never_asked));
        assert!(!replay_reaches(true, None, ORDINARY, never_asked));
    }

    #[test]
    fn where_rights_cant_be_read_the_windows_answer_decides() {
        for rights in [FrontRights::Refused, FrontRights::Unknown] {
            assert!(replay_reaches(true, FRONT, rights, || false), "{rights:?}");
            assert!(!replay_reaches(true, FRONT, rights, || true), "{rights:?}");
        }
    }

    #[test]
    fn another_desktop_hears_nothing() {
        assert_eq!(
            hearing(false, FRONT, FRONT, ORDINARY, never_asked),
            Hearing::OtherDesktop
        );
    }

    #[test]
    fn a_window_at_our_level_or_below_is_heard() {
        assert_eq!(
            hearing(true, FRONT, OTHER, ORDINARY, never_asked),
            Hearing::Yes
        );
    }

    #[test]
    fn an_administrators_window_is_not_heard() {
        assert_eq!(
            hearing(true, FRONT, OTHER, ADMIN, never_asked),
            Hearing::WindowAbove
        );
    }

    /// A key or button event came while this very window was in front: the
    /// hook hears there, whatever its program says or refuses to say.
    #[test]
    fn a_window_a_key_was_heard_in_is_heard() {
        for rights in [ADMIN, FrontRights::Refused, FrontRights::Unknown] {
            assert_eq!(
                hearing(true, FRONT, FRONT, rights, never_asked),
                Hearing::Yes,
                "{rights:?}"
            );
        }
    }

    /// A program that refuses to be read (run as another user, an
    /// antivirus, a game with protection) is above us only where Windows
    /// refuses it our messages too, as it refuses our hook its keys.
    #[test]
    fn a_refusal_counts_only_where_the_window_refuses_our_messages() {
        for rights in [FrontRights::Refused, FrontRights::Unknown] {
            assert_eq!(hearing(true, FRONT, OTHER, rights, || false), Hearing::Yes);
            assert_eq!(
                hearing(true, FRONT, OTHER, rights, || true),
                Hearing::WindowAbove
            );
        }
    }

    #[test]
    fn no_window_in_front_is_heard() {
        assert_eq!(
            hearing(true, None, OTHER, FrontRights::Unknown, never_asked),
            Hearing::Yes
        );
    }

    /// Back on our desktop: a key reported up meanwhile and still held keeps
    /// its press, so its repeats aren't a fresh press and its key-up keeps
    /// its blocking; every other press is forgotten.
    #[test]
    fn back_on_our_desktop_a_key_ended_keeps_its_press() {
        const SPACE: u16 = 0x20;
        const A: u16 = 0x41;
        let mut down_keys: HashSet<u16> = [SPACE, A].into();
        let mut presses = PressBlocking::default();
        presses.decide(SPACE, PressPhase::Down, true);
        presses.decide(A, PressPhase::Down, false);
        let mut ended: HashSet<u16> = [SPACE].into();
        // Space is still held.
        forget_presses_back_on_our_desktop(&mut down_keys, &mut presses, &mut ended, |vk| {
            vk == SPACE
        });
        assert_eq!(down_keys, [SPACE].into());
        assert_eq!(ended, [SPACE].into());
        assert!(presses.decide(SPACE, PressPhase::Repeat, false));
        assert!(presses.decide(SPACE, PressPhase::Up, false));
        assert!(!presses.decided.contains_key(&A));
    }

    /// Ctrl+Return held when the screen locks, Return let go of on the
    /// lock screen: back on our desktop it reads up, so its next press is
    /// a fresh one, the person's, not a repeat of the blocked press that
    /// goes to nobody.
    #[test]
    fn back_on_our_desktop_a_key_ended_and_let_go_of_meanwhile_is_forgotten() {
        const RETURN: u16 = 0x0D;
        let mut down_keys: HashSet<u16> = [RETURN].into();
        let mut presses = PressBlocking::default();
        presses.decide(RETURN, PressPhase::Down, true);
        let mut ended: HashSet<u16> = [RETURN].into();
        forget_presses_back_on_our_desktop(&mut down_keys, &mut presses, &mut ended, |_| false);
        assert!(ended.is_empty());
        assert!(down_keys.is_empty());
        assert!(presses.decided.is_empty());
        // Its next key-down is decided afresh: it passes where it matches
        // no hotkey.
        assert!(!presses.decide(RETURN, PressPhase::Down, false));
    }

    /// A key ended while a window above us was in front and let go of
    /// there: once the hook hears again and the key reads up, its press is
    /// forgotten; one still held keeps it.
    #[test]
    fn a_key_ended_behind_a_window_above_us_is_forgotten_once_it_reads_up() {
        const RETURN: u16 = 0x0D;
        const TAB: u16 = 0x09;
        let mut down_keys: HashSet<u16> = [RETURN, TAB].into();
        let mut presses = PressBlocking::default();
        presses.decide(RETURN, PressPhase::Down, true);
        presses.decide(TAB, PressPhase::Down, true);
        let mut ended: HashSet<u16> = [RETURN, TAB].into();
        forget_ended_keys_read_up(&mut down_keys, &mut presses, &mut ended, |vk| vk == TAB);
        assert_eq!(ended, [TAB].into());
        assert_eq!(down_keys, [TAB].into());
        assert!(!presses.decided.contains_key(&RETURN));
        assert!(presses.decide(TAB, PressPhase::Repeat, false));
    }
}

#[cfg(test)]
mod lost_up_tests {
    use super::*;

    #[test]
    fn a_click_with_its_modifier_lifted_first_still_reports_its_release() {
        let mut reported = ReportedDown::default();
        // A click alone is noise, also its release.
        assert!(!reports_click(&reported, 1u16, true, Modifiers::empty()));
        assert!(!reports_click(&reported, 1u16, false, Modifiers::empty()));
        // Ctrl+click: the press is reported ...
        assert!(reports_click(&reported, 1u16, true, Modifiers::CTRL_LEFT));
        reported.note(1u16, Key::MouseLeft, true);
        // ... and so is its release after Ctrl went up.
        assert!(reports_click(&reported, 1u16, false, Modifiers::empty()));
        reported.note(1u16, Key::MouseLeft, false);
        assert!(!reports_click(&reported, 1u16, false, Modifiers::empty()));
        // Another button's release isn't.
        reported.note(1u16, Key::MouseLeft, true);
        assert!(!reports_click(&reported, 2u16, false, Modifiers::empty()));
    }

    #[test]
    fn a_fresh_press_of_a_key_reported_down_reports_its_lost_key_up_once() {
        let mut reported = ReportedDown::default();
        reported.note(36u16, Key::Return, true);
        let up = reported
            .release(36, Modifiers::CTRL_LEFT)
            .expect("lost key-up");
        assert_eq!(up.key, Some(Key::Return));
        assert!(!up.is_key_down);
        assert_eq!(up.modifiers, Modifiers::CTRL_LEFT);
        assert!(reported.release(36, Modifiers::CTRL_LEFT).is_none());
    }
}

#[cfg(test)]
mod reported_down_tests {
    use super::*;

    #[test]
    fn a_key_reported_down_and_found_up_gets_its_key_up() {
        let mut down = ReportedDown::default();
        down.note(36u16, Key::Return, true);
        down.note(48u16, Key::Tab, true);
        assert!(down.any());
        let ups = down.release_where(Modifiers::CTRL_LEFT, |code| code == 36);
        assert_eq!(ups.len(), 1);
        assert_eq!(ups[0].key, Some(Key::Return));
        assert!(!ups[0].is_key_down);
        assert_eq!(ups[0].modifiers, Modifiers::CTRL_LEFT);
        assert_eq!(ups[0].changed_modifier, None);
        // Reported once only.
        assert!(down
            .release_where(Modifiers::empty(), |code| code == 36)
            .is_empty());
        let rest = down.release_all(Modifiers::empty());
        assert_eq!(rest.len(), 1);
        assert_eq!(rest[0].0, 48);
        assert_eq!(rest[0].1.key, Some(Key::Tab));
        assert!(!down.any());
    }

    #[test]
    fn a_key_that_went_up_by_itself_is_not_reported_again() {
        let mut down = ReportedDown::default();
        down.note(1u16, Key::Space, true);
        down.note(1u16, Key::Space, true);
        down.note(1u16, Key::Space, false);
        assert!(!down.any());
        assert!(down.release_all(Modifiers::empty()).is_empty());
    }

    #[test]
    fn press_blocking_decision_table() {
        use PressPhase::{Down, Repeat, Up};
        let mut p = PressBlocking::default();
        // Blocked press: repeats and key-up follow it.
        assert!(p.decide(1, Down, true));
        assert!(p.decide(1, Repeat, false));
        assert!(p.decide(1, Up, false));
        // Passed press: repeats are judged on their own until one matches;
        // key-up follows the key-down.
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
    }

    #[test]
    fn a_passed_press_whose_repeat_fired_a_hotkey_keeps_its_repeats_blocked() {
        // Space down (passes), Ctrl down, Space's repeat fires Ctrl+Space,
        // Ctrl up: Space's later repeats must not type spaces into the app
        // while the hotkey is held; Space's key-up passes, as its key-down
        // did.
        use PressPhase::{Down, Repeat, Up};
        let mut p = PressBlocking::default();
        assert!(!p.decide(0x31, Down, false));
        assert!(p.decide(0x31, Repeat, true));
        assert!(p.decide(0x31, Repeat, false));
        assert!(p.decide(0x31, Repeat, false));
        assert!(!p.decide(0x31, Up, false));
        // The next press is decided afresh.
        assert!(!p.decide(0x31, Down, false));
        assert!(!p.decide(0x31, Repeat, false));
    }

    #[test]
    fn only_the_decisions_of_keys_found_up_are_forgotten() {
        // A disabled tap: Space, blocked as Ctrl+Space and still held,
        // keeps its decision; Return, let go of meanwhile, is forgotten.
        use PressPhase::{Down, Repeat, Up};
        let mut p = PressBlocking::default();
        assert!(p.decide(0x31, Down, true));
        assert!(p.decide(0x24, Down, true));
        p.forget_where(|code| code == 0x24);
        assert!(p.decide(0x31, Repeat, false));
        assert!(p.decide(0x31, Up, false));
        assert!(!p.decide(0x24, Repeat, false));
    }
}

/// Canonical order in which synthetic modifier release events are emitted
/// by reconciliation, shared by the Windows and Linux listeners so both
/// backends recover from a stuck modifier with the same event sequence.
#[cfg(any(target_os = "windows", target_os = "linux"))]
pub const MODIFIER_RELEASE_ORDER: [Modifiers; 8] = [
    Modifiers::CMD_LEFT,
    Modifiers::CMD_RIGHT,
    Modifiers::SHIFT_LEFT,
    Modifiers::SHIFT_RIGHT,
    Modifiers::CTRL_LEFT,
    Modifiers::CTRL_RIGHT,
    Modifiers::OPT_LEFT,
    Modifiers::OPT_RIGHT,
];

/// Every modifier bit reconciliation may touch. FN is excluded: neither
/// Windows nor Linux evdev ever reports the laptop Fn key (it is handled
/// in firmware), so reconciliation must not clear it.
#[cfg(any(target_os = "windows", target_os = "linux"))]
pub const RECONCILABLE: Modifiers = Modifiers::CMD
    .union(Modifiers::SHIFT)
    .union(Modifiers::CTRL)
    .union(Modifiers::OPT);

/// Modifiers we track as held that are no longer physically held.
#[cfg(any(target_os = "windows", target_os = "linux"))]
pub fn stale_modifiers(tracked: Modifiers, physical: Modifiers) -> Modifiers {
    (tracked & RECONCILABLE) & !physical
}

/// Build the synthetic release events that clear `stale` from `tracked`, in
/// MODIFIER_RELEASE_ORDER. Each event carries the modifier set as it
/// shrinks, exactly as if the keys had been released one by one.
#[cfg(any(target_os = "windows", target_os = "linux"))]
pub fn release_events(tracked: Modifiers, stale: Modifiers) -> Vec<KeyEvent> {
    let mut modifiers = tracked;
    let mut events = Vec::new();
    for modifier in MODIFIER_RELEASE_ORDER {
        if stale.contains(modifier) {
            modifiers &= !modifier;
            events.push(KeyEvent {
                modifiers,
                key: None,
                is_key_down: false,
                changed_modifier: Some(modifier),
            });
        }
    }
    events
}

/// Decide whether a modifier key event is hidden from other applications,
/// updating the set of swallowed modifiers.
///
/// The decision is made once, on the press: a press that completes a blocked
/// modifier-only hotkey is swallowed. It then holds for the whole lifetime
/// of that press, so its auto-repeats and its release are swallowed too, and
/// nothing else is. Other applications therefore see either the complete
/// down/repeat/up sequence of a key or none of it: never a release without a
/// press (harmless) or, worse, a press without a release (a modifier stuck
/// down system-wide).
///
/// `completes_hotkey` must be false for auto-repeats: a repeat inherits the
/// decision made for its press.
#[cfg(any(target_os = "windows", test))]
pub fn swallow_modifier_event(
    swallowed: &mut Modifiers,
    modifier: Modifiers,
    is_key_down: bool,
    completes_hotkey: bool,
) -> bool {
    if !is_key_down {
        let was_swallowed = swallowed.contains(modifier);
        swallowed.remove(modifier);
        return was_swallowed;
    }
    if completes_hotkey {
        swallowed.insert(modifier);
    }
    swallowed.contains(modifier)
}

#[cfg(test)]
mod swallow_tests {
    use super::*;

    const ALT: Modifiers = Modifiers::OPT_RIGHT;
    const SHIFT: Modifiers = Modifiers::SHIFT_LEFT;

    #[test]
    fn swallowed_press_takes_its_repeats_and_release_with_it() {
        // cjpais/Handy#2319: Right Alt alone is the hotkey. Letting the
        // repeats and the release through hands the app a lone Alt tap.
        let mut swallowed = Modifiers::empty();
        assert!(swallow_modifier_event(&mut swallowed, ALT, true, true));
        assert!(swallow_modifier_event(&mut swallowed, ALT, true, false));
        assert!(swallow_modifier_event(&mut swallowed, ALT, true, false));
        assert!(swallow_modifier_event(&mut swallowed, ALT, false, false));
        assert_eq!(swallowed, Modifiers::empty());
    }

    #[test]
    fn passed_press_is_never_swallowed_later() {
        let mut swallowed = Modifiers::empty();
        assert!(!swallow_modifier_event(&mut swallowed, SHIFT, true, false));
        assert!(!swallow_modifier_event(&mut swallowed, SHIFT, true, false));
        assert!(!swallow_modifier_event(&mut swallowed, SHIFT, false, false));
        assert_eq!(swallowed, Modifiers::empty());
    }

    #[test]
    fn release_follows_its_own_press_not_the_other_keys() {
        // Shift passed, Alt swallowed: each release follows its own press,
        // whatever combination the remaining keys happen to form.
        let mut swallowed = Modifiers::empty();
        assert!(!swallow_modifier_event(&mut swallowed, SHIFT, true, false));
        assert!(swallow_modifier_event(&mut swallowed, ALT, true, true));
        assert!(!swallow_modifier_event(&mut swallowed, SHIFT, false, false));
        assert_eq!(swallowed, ALT);
        assert!(swallow_modifier_event(&mut swallowed, ALT, false, false));
    }

    #[test]
    fn next_press_after_a_swallowed_one_is_decided_afresh() {
        let mut swallowed = Modifiers::empty();
        assert!(swallow_modifier_event(&mut swallowed, ALT, true, true));
        assert!(swallow_modifier_event(&mut swallowed, ALT, false, false));
        assert!(!swallow_modifier_event(&mut swallowed, ALT, true, false));
        assert!(!swallow_modifier_event(&mut swallowed, ALT, false, false));
    }
}

#[cfg(all(test, any(target_os = "windows", target_os = "linux")))]
mod tests {
    use super::*;

    #[test]
    fn stale_modifiers_flags_released_keys() {
        // Tracked Cmd+Ctrl, but only Ctrl still physically held: Cmd is stale.
        let stale = stale_modifiers(
            Modifiers::CMD_LEFT | Modifiers::CTRL_LEFT,
            Modifiers::CTRL_LEFT,
        );
        assert_eq!(stale, Modifiers::CMD_LEFT);
    }

    #[test]
    fn stale_modifiers_empty_when_state_matches() {
        let tracked = Modifiers::SHIFT_LEFT | Modifiers::OPT_RIGHT;
        assert_eq!(stale_modifiers(tracked, tracked), Modifiers::empty());
        assert_eq!(
            stale_modifiers(Modifiers::empty(), Modifiers::CTRL_LEFT),
            Modifiers::empty()
        );
    }

    #[test]
    fn stale_modifiers_never_touches_fn() {
        // FN is not reconcilable: never reported stale.
        let stale = stale_modifiers(Modifiers::FN | Modifiers::CMD_LEFT, Modifiers::empty());
        assert_eq!(stale, Modifiers::CMD_LEFT);
    }

    #[test]
    fn release_events_shrink_modifiers_one_key_at_a_time() {
        let tracked = Modifiers::CMD_LEFT | Modifiers::CTRL_LEFT | Modifiers::FN;
        let stale = Modifiers::CMD_LEFT | Modifiers::CTRL_LEFT;
        let events = release_events(tracked, stale);

        assert_eq!(events.len(), 2);
        // MODIFIER_RELEASE_ORDER: CMD_LEFT before CTRL_LEFT.
        assert_eq!(events[0].changed_modifier, Some(Modifiers::CMD_LEFT));
        assert_eq!(events[0].modifiers, Modifiers::CTRL_LEFT | Modifiers::FN);
        assert!(!events[0].is_key_down);
        assert_eq!(events[0].key, None);
        assert_eq!(events[1].changed_modifier, Some(Modifiers::CTRL_LEFT));
        assert_eq!(events[1].modifiers, Modifiers::FN);
        assert!(!events[1].is_key_down);
    }

    #[test]
    fn release_events_empty_when_nothing_stale() {
        assert!(release_events(Modifiers::CMD_LEFT, Modifiers::empty()).is_empty());
    }
}
