//! The sluice in Windows' keyboard hook, played through the hook's own
//! callback with made-up key events: what it holds, in which order it lets
//! it out, where it holds nothing. Nothing here is sent to the system:
//! the sluice's sends go to a recorder ([`Looks`]), and no event played
//! here makes the hook send one of its own (no tap-through key, no menu
//! mask but the one asserted).

use std::cell::{Cell, RefCell};
use std::time::{Duration, Instant};

use windows::Win32::Foundation::{LPARAM, WPARAM};
use windows::Win32::UI::WindowsAndMessaging::{
    KBDLLHOOKSTRUCT, KBDLLHOOKSTRUCT_FLAGS, LLKHF_EXTENDED, LLKHF_INJECTED, WM_KEYDOWN, WM_KEYUP,
    WM_SYSKEYDOWN, WM_SYSKEYUP,
};

use super::*;
use crate::sluice::{Release, SluiceConfig, SluiceState};
use crate::types::Hotkey;

const FRONT: isize = 0x4242;

const VK_SHIFT_L: u16 = 0xA0;
const VK_CTRL_L: u16 = 0xA2;
const VK_ALT_L: u16 = 0xA4;
const VK_ALT_R: u16 = 0xA5;
const VK_WIN_L: u16 = 0x5B;
const VK_TAB: u16 = 0x09;
const VK_ESCAPE: u16 = 0x1B;
const VK_SPACE: u16 = 0x20;
const VK_A: u16 = 0x41;
const VK_E: u16 = 0x45;
const VK_Q: u16 = 0x51;
const VK_1: u16 = 0x31;
/// German layout's dead circumflex.
const VK_OEM_5: u16 = 0xDC;
/// An IME's key, which handy-keys has no name for.
const VK_PROCESSKEY: u16 = 0xE5;

thread_local! {
    static SENT: RefCell<Vec<(HeldKey, usize)>> = const { RefCell::new(Vec::new()) };
    static REACHES: Cell<bool> = const { Cell::new(true) };
    /// The window in front now ([`FRONT`] unless a test moves it).
    static FRONT_NOW: Cell<isize> = const { Cell::new(FRONT) };
    /// `SendInput` refuses what it is handed (another desktop came between
    /// the look and the send).
    static REFUSED: Cell<bool> = const { Cell::new(false) };
}

fn front() -> Option<isize> {
    Some(FRONT_NOW.with(Cell::get))
}

fn reaches(_front: Option<isize>) -> bool {
    REACHES.with(Cell::get)
}

/// What `SendInput` takes reaches the system: the async key state moves
/// with each event sent, as it does on Windows.
fn record(keys: &[(HeldKey, usize)]) -> usize {
    if REFUSED.with(Cell::get) {
        return 0;
    }
    SENT.with(|sent| sent.borrow_mut().extend_from_slice(keys));
    fakes::ASYNC_DOWN.with(|d| {
        let mut d = d.borrow_mut();
        for (key, _) in keys {
            if key.is_key_down {
                d.insert(key.vk);
            } else {
                d.remove(&key.vk);
            }
        }
    });
    keys.len()
}

const FAKE: Looks = Looks {
    front,
    reaches,
    send: record,
};

/// One key event as it was sent: its virtual key and whether it went down.
type Sent = (u16, bool);

fn sent() -> Vec<Sent> {
    SENT.with(|s| {
        s.borrow()
            .iter()
            .map(|(k, _)| (k.vk, k.is_key_down))
            .collect()
    })
}

fn take_sent() -> Vec<(HeldKey, usize)> {
    SENT.with(|s| std::mem::take(&mut *s.borrow_mut()))
}

/// A hook on this thread with a sluice, its gate open for [`FRONT`],
/// commands held (as DanyWhere configures it) and `blocking` registered.
fn rig(blocking: &[&str]) -> WinSluiceArc {
    SENT.with(|s| s.borrow_mut().clear());
    REACHES.with(|r| r.set(true));
    REFUSED.with(|r| r.set(false));
    FRONT_NOW.with(|f| f.set(FRONT));
    fakes::reset();
    let sluice = WinSluice::new(FAKE);
    sluice.lock().unwrap().set_config(SluiceConfig {
        commands: crate::sluice::Interrupt::Hold,
        clicks: crate::sluice::Interrupt::FlushFirst,
        ..SluiceConfig::default()
    });
    open_gate(&sluice);
    let hotkeys: Vec<Hotkey> = blocking.iter().map(|h| h.parse().unwrap()).collect();
    let (tx, _rx) = mpsc::channel();
    // The receiver goes: reports to the manager fail quietly.
    let ctx = HookContext {
        event_sender: tx,
        current_modifiers: Modifiers::empty(),
        blocking_hotkeys: Some(std::sync::Arc::new(std::sync::Mutex::new(
            hotkeys.into_iter().collect(),
        ))),
        altgr_phantom_ctrl: false,
        menu_mask_sent: false,
        swallowed_modifiers: Modifiers::empty(),
        tap_through: None,
        down_keys: HashSet::new(),
        presses: PressBlocking::default(),
        reported: ReportedDown::default(),
        ended: HashSet::new(),
        desktop_away: false,
        heard_in: None,
        replay: Vec::new(),
        sluice: Some(Arc::clone(&sluice)),
        sluiced_modifiers: Modifiers::empty(),
        down_mods: HashSet::new(),
        sluice_out: Vec::new(),
        reach_seen: None,
        win_copied: false,
        lock_screen: false,
    };
    HOOK_CONTEXT.with(|cell| *cell.borrow_mut() = Some(ctx));
    sluice
}

fn open_gate(sluice: &WinSluice) {
    sluice
        .shared
        .gate
        .allow_until(FRONT, Instant::now() + Duration::from_secs(60));
}

fn close(sluice: &WinSluice) {
    sluice.lock().unwrap().close(Instant::now());
}

/// Plays one key event through the hook; whether the hook blocked it.
/// What the hook lets past reaches the system's async key state, as it
/// does on Windows.
fn event(vk: u16, scan: u32, down: bool, flags: u32, extra: usize) -> bool {
    let alt = matches!(vk, VK_ALT_L | VK_ALT_R);
    let message = match (down, alt) {
        (true, false) => WM_KEYDOWN,
        (true, true) => WM_SYSKEYDOWN,
        (false, false) => WM_KEYUP,
        (false, true) => WM_SYSKEYUP,
    };
    let info = KBDLLHOOKSTRUCT {
        vkCode: u32::from(vk),
        scanCode: scan,
        flags: KBDLLHOOKSTRUCT_FLAGS(flags),
        time: 0,
        dwExtraInfo: extra,
    };
    // SAFETY: the hook reads the structure during the call only.
    let result = unsafe {
        keyboard_hook_proc(
            0,
            WPARAM(message as usize),
            LPARAM(&info as *const KBDLLHOOKSTRUCT as isize),
        )
    };
    let blocked = result.0 == 1;
    if !blocked {
        fakes::ASYNC_DOWN.with(|d| {
            let mut d = d.borrow_mut();
            if down {
                d.insert(vk);
            } else {
                d.remove(&vk);
            }
        });
    }
    blocked
}

/// A key let go of where the hook doesn't hear it (on another desktop,
/// in a window of a program with higher rights).
fn released_unheard(vk: u16) {
    fakes::ASYNC_DOWN.with(|d| d.borrow_mut().remove(&vk));
}

/// The message loop's look at whether the hook hears, as it hears now.
fn look(hearing: crate::platform::state::Hearing) {
    fakes::HEARING.with(|h| h.set(Some(hearing)));
    look_at_hearing();
}

fn down(vk: u16) -> bool {
    event(vk, 0, true, 0, 0)
}

fn up(vk: u16) -> bool {
    event(vk, 0, false, 0, 0)
}

/// Presses and lets go of `vk`; whether both were blocked.
fn tap(vk: u16) -> bool {
    let d = down(vk);
    let u = up(vk);
    d && u
}

/// Opens the sluice as the manager does and returns what went out.
fn open_all(sluice: &WinSluiceArc) -> Vec<(HeldKey, usize)> {
    WinSluiceControl(Arc::clone(sluice)).open(Release::Replay);
    take_sent()
}

fn keys(events: &[(HeldKey, usize)]) -> Vec<Sent> {
    events.iter().map(|(k, _)| (k.vk, k.is_key_down)).collect()
}

/// Lets each event that went out come back through the hook, as Windows
/// does with what was sent.
fn come_back(events: &[(HeldKey, usize)]) {
    for (key, extra) in events {
        event(key.vk, key.scan, key.is_key_down, LLKHF_INJECTED.0, *extra);
    }
}

fn state(sluice: &WinSluiceArc) -> SluiceState {
    sluice.lock().unwrap().state()
}

#[test]
fn an_open_sluice_holds_nothing() {
    let sluice = rig(&[]);
    assert!(!tap(VK_A));
    assert_eq!(state(&sluice), SluiceState::Open);
    assert!(sent().is_empty());
}

#[test]
fn a_closed_sluice_holds_keys_with_their_shift_and_lets_them_out_in_order() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(down(VK_SHIFT_L));
    assert!(tap(VK_A));
    assert!(up(VK_SHIFT_L));
    assert!(tap(VK_E));
    assert!(sent().is_empty(), "nothing goes out while it holds");
    let out = open_all(&sluice);
    assert_eq!(
        keys(&out),
        vec![
            (VK_SHIFT_L, true),
            (VK_A, true),
            (VK_A, false),
            (VK_SHIFT_L, false),
            (VK_E, true),
            (VK_E, false),
        ]
    );
    // Each carries the sluice's tag; the last coming back ends the drain.
    assert!(out
        .iter()
        .all(|(_, extra)| win_sluice::seq_of(*extra).is_some()));
    assert!(matches!(state(&sluice), SluiceState::Draining { .. }));
    // A key typed while the replay is on its way waits behind it.
    assert!(tap(VK_Q));
    come_back(&out);
    assert_eq!(state(&sluice), SluiceState::Open);
    assert_eq!(sent(), vec![(VK_Q, true), (VK_Q, false)]);
}

#[test]
fn an_autorepeat_goes_out_as_another_key_down() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(down(VK_A));
    assert!(down(VK_A));
    assert!(up(VK_A));
    assert_eq!(
        keys(&open_all(&sluice)),
        vec![(VK_A, true), (VK_A, true), (VK_A, false)]
    );
}

#[test]
fn a_shut_gate_holds_no_fresh_press_but_keeps_pairs_together() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(down(VK_A), "held while the gate is open");
    // The focus went to a password field: the look shut the gate.
    sluice.shared.gate.shut();
    assert!(!tap(VK_E), "a fresh press passes at once");
    assert!(up(VK_A), "the release of a held press stays with it");
    assert_eq!(keys(&open_all(&sluice)), vec![(VK_A, true), (VK_A, false)]);
}

#[test]
fn a_gate_for_another_window_or_run_out_holds_nothing() {
    let sluice = rig(&[]);
    close(&sluice);
    sluice
        .shared
        .gate
        .allow_until(FRONT + 1, Instant::now() + Duration::from_secs(60));
    assert!(!tap(VK_A));
    sluice.shared.gate.allow_until(FRONT, Instant::now());
    assert!(!tap(VK_A));
    assert_eq!(state(&sluice), SluiceState::Closed { held: 0 });
}

#[test]
fn where_a_replay_cant_reach_nothing_is_held_and_nothing_is_sent() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_A));
    // An administrator's window comes to the front by itself.
    REACHES.with(|r| r.set(false));
    HOOK_CONTEXT.with(|c| c.borrow_mut().as_mut().unwrap().reach_seen = None);
    assert!(!tap(VK_E), "typed into it, it goes there at once");
    assert!(
        open_all(&sluice).is_empty(),
        "nothing is sent where it is lost"
    );
    assert_eq!(sluice.outbox.waiting(), 2);
    // An ordinary window is in front again: what waited goes out.
    REACHES.with(|r| r.set(true));
    sluice.let_out(Vec::new());
    assert_eq!(sent(), vec![(VK_A, true), (VK_A, false)]);
}

#[test]
fn injected_events_pass_a_closed_sluice() {
    let sluice = rig(&[]);
    close(&sluice);
    // DanyWhere's own paste, Ctrl+V, with Enigo's mark; its own keys with
    // the tap-through replay's.
    for extra in [win_sluice::ENIGO_MARK, REPLAY_EXTRA_INFO] {
        assert!(!event(VK_CTRL_L, 0, true, LLKHF_INJECTED.0, extra));
        assert!(!event(0x56, 0, true, LLKHF_INJECTED.0, extra));
        assert!(!event(0x56, 0, false, LLKHF_INJECTED.0, extra));
        assert!(!event(VK_CTRL_L, 0, false, LLKHF_INJECTED.0, extra));
    }
    assert_eq!(state(&sluice), SluiceState::Closed { held: 0 });
}

#[test]
fn alt_tab_sends_what_is_held_first_and_switches_at_once() {
    let sluice = rig(&[]);
    WinSluiceControl(Arc::clone(&sluice)).set_switch_keys(&["Alt+Tab".parse().unwrap()]);
    close(&sluice);
    assert!(tap(VK_A));
    assert!(down(VK_ALT_L), "Alt alone is held like any key");
    assert!(down(VK_TAB), "Tab is sent again behind what was held");
    assert_eq!(
        sent(),
        vec![
            (VK_A, true),
            (VK_A, false),
            (VK_ALT_L, true),
            (VK_TAB, true)
        ]
    );
    assert!(!up(VK_TAB), "its release passes");
    assert!(!down(VK_TAB), "Tab again: the switcher moves on");
    assert!(!up(VK_TAB));
    assert!(!up(VK_ALT_L), "Alt's release passes, the switch is made");
    assert_eq!(state(&sluice), SluiceState::Closed { held: 0 });
    assert!(tap(VK_E), "the sluice holds on for the new window");
}

#[test]
fn win_and_a_number_switch_and_win_tab_too() {
    let sluice = rig(&[]);
    WinSluiceControl(Arc::clone(&sluice))
        .set_switch_keys(&["Super+Tab".parse().unwrap(), "Super+1".parse().unwrap()]);
    close(&sluice);
    // Nothing held: Win and its keys reach the shell as typed.
    assert!(!down(VK_WIN_L));
    assert!(!down(VK_1));
    assert!(!up(VK_1));
    assert!(!up(VK_WIN_L));
    assert!(sent().is_empty());
    // Something held: it goes out first, Win follows it as a copy, and its
    // keys pass as typed.
    assert!(tap(VK_A));
    assert!(down(VK_WIN_L));
    assert!(!down(VK_TAB));
    assert_eq!(sent(), vec![(VK_A, true), (VK_A, false), (VK_WIN_L, true)]);
    assert!(!up(VK_TAB));
    assert!(!up(VK_WIN_L));
    assert_eq!(state(&sluice), SluiceState::Closed { held: 0 });
}

#[test]
fn altgr_comes_out_whole_with_its_phantom_ctrl() {
    let sluice = rig(&[]);
    close(&sluice);
    // AltGr+Q on a German layout: '@'.
    assert!(
        event(VK_CTRL_L, 0x21D, true, 0, 0),
        "the phantom Ctrl is held"
    );
    assert!(event(VK_ALT_R, 0x38, true, LLKHF_EXTENDED.0, 0));
    assert!(tap(VK_Q));
    assert!(event(VK_CTRL_L, 0x21D, false, 0, 0));
    assert!(event(VK_ALT_R, 0x38, false, LLKHF_EXTENDED.0, 0));
    let out = open_all(&sluice);
    assert_eq!(
        keys(&out),
        vec![
            (VK_CTRL_L, true),
            (VK_ALT_R, true),
            (VK_Q, true),
            (VK_Q, false),
            (VK_CTRL_L, false),
            (VK_ALT_R, false),
        ]
    );
    assert_eq!(out[0].0.scan, 0x21D, "the phantom keeps its scan code");
    assert!(out[1].0.extended, "Right Alt keeps its extension");
}

#[test]
fn a_dead_key_and_its_letter_come_out_in_order() {
    let sluice = rig(&[]);
    close(&sluice);
    // ^ then e: 'ê', made by the application from the keys in order.
    assert!(tap(VK_OEM_5));
    assert!(tap(VK_E));
    assert_eq!(
        keys(&open_all(&sluice)),
        vec![
            (VK_OEM_5, true),
            (VK_OEM_5, false),
            (VK_E, true),
            (VK_E, false)
        ]
    );
}

#[test]
fn an_imes_keys_keep_their_place_though_unnamed() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_A));
    assert!(tap(VK_PROCESSKEY));
    assert!(tap(VK_E));
    assert_eq!(
        keys(&open_all(&sluice)),
        vec![
            (VK_A, true),
            (VK_A, false),
            (VK_PROCESSKEY, true),
            (VK_PROCESSKEY, false),
            (VK_E, true),
            (VK_E, false),
        ]
    );
}

#[test]
fn danywheres_own_key_acts_with_a_held_modifier_and_its_alt_opens_no_menu() {
    let sluice = rig(&["Alt+Space"]);
    close(&sluice);
    assert!(down(VK_ALT_L), "held");
    assert!(down(VK_SPACE), "DanyWhere's key, blocked as a hotkey");
    assert!(up(VK_SPACE));
    assert!(up(VK_ALT_L));
    let out = open_all(&sluice);
    assert_eq!(
        keys(&out),
        vec![
            (VK_ALT_L, true),
            (MENU_MASK_VK, true),
            (MENU_MASK_VK, false),
            (VK_ALT_L, false),
        ],
        "no key of the hotkey is held, and a mask keeps Alt from the menu"
    );
}

#[test]
fn a_held_modifier_stays_a_modifier_for_danywheres_keys() {
    let sluice = rig(&["Ctrl+Space"]);
    close(&sluice);
    assert!(down(VK_CTRL_L));
    // The async key state reads Ctrl as up: its press never got there.
    assert!(down(VK_SPACE), "Ctrl+Space is DanyWhere's, blocked");
    assert!(up(VK_SPACE));
    assert!(up(VK_CTRL_L));
    assert_eq!(
        keys(&open_all(&sluice)),
        vec![(VK_CTRL_L, true), (VK_CTRL_L, false)],
        "Space never reached the sluice"
    );
}

#[test]
fn escape_lets_everything_out_at_once_and_itself_behind() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_A));
    assert!(down(VK_ESCAPE), "blocked and sent again behind");
    assert_eq!(sent(), vec![(VK_A, true), (VK_A, false), (VK_ESCAPE, true)]);
    assert_eq!(state(&sluice), SluiceState::Open);
    assert!(!up(VK_ESCAPE));
}

#[test]
fn another_desktop_gives_every_held_press_its_release() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(down(VK_SHIFT_L));
    assert!(down(VK_A));
    // UAC's secure desktop takes the input: the hook won't hear the ups.
    HOOK_CONTEXT.with(|c| end_unheard_presses(c.borrow_mut().as_mut().unwrap()));
    let out = keys(&open_all(&sluice));
    assert_eq!(out.len(), 4, "{out:?}");
    assert_eq!(&out[..2], &[(VK_SHIFT_L, true), (VK_A, true)]);
    assert!(out[2..].contains(&(VK_SHIFT_L, false)));
    assert!(out[2..].contains(&(VK_A, false)));
}

#[test]
fn windows_has_no_mark_so_everything_follows_the_callers_text() {
    let sluice = rig(&[]);
    let control = WinSluiceControl(Arc::clone(&sluice));
    close(&sluice);
    assert!(tap(VK_A));
    control.mark();
    assert!(tap(VK_E));
    assert_eq!(control.held_before_mark(), 0);
    control.open_to_mark();
    assert!(
        sent().is_empty(),
        "nothing goes out before the caller's end"
    );
    assert_eq!(state(&sluice), SluiceState::Closed { held: 4 });
}

#[test]
fn a_click_sends_what_is_held_first() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_A));
    let click =
        HOOK_CONTEXT.with(|c| sluice_click(c.borrow_mut().as_mut().unwrap(), Key::MouseLeft, 0));
    assert!(click.is_some(), "the click is sent again behind the keys");
    let_sluice_out();
    assert_eq!(sent(), vec![(VK_A, true), (VK_A, false)]);
    // Where nothing reachable is in front, the click goes as it is and the
    // keys keep waiting.
    assert!(tap(VK_E));
    REACHES.with(|r| r.set(false));
    let click =
        HOOK_CONTEXT.with(|c| sluice_click(c.borrow_mut().as_mut().unwrap(), Key::MouseLeft, 0));
    assert!(click.is_none());
    assert_eq!(state(&sluice), SluiceState::Closed { held: 2 });
}

#[test]
fn the_marks_of_what_goes_out_are_told_apart() {
    let own = win_sluice::self_mark();
    assert_eq!(win_sluice::seq_of(win_sluice::extra_of(7)), Some(7));
    assert_eq!(
        win_sluice::seq_of(win_sluice::extra_of(u32::MAX)),
        Some(u32::MAX)
    );
    assert_eq!(win_sluice::extra_of(0), own, "a number of 0 ends nothing");
    for mark in [own, REPLAY_EXTRA_INFO, MENU_MASK_EXTRA_INFO, 0, 100] {
        assert_eq!(win_sluice::seq_of(mark), None, "{mark:#x} is no replay");
    }
    let marks = [
        own,
        REPLAY_EXTRA_INFO,
        MENU_MASK_EXTRA_INFO,
        win_sluice::ENIGO_MARK,
    ];
    for (i, a) in marks.iter().enumerate() {
        for b in &marks[i + 1..] {
            assert_ne!(a, b, "two marks told apart");
        }
    }
}

// --- Review #340: red tests for the findings ---

const VK_CTRL_L_REVIEW: u16 = 0xA2;
const VK_L: u16 = 0x4C;

thread_local! {
    static SENDING: RefCell<Option<WinSluiceArc>> = const { RefCell::new(None) };
    static HOOK_HUNG: Cell<bool> = const { Cell::new(false) };
}

/// `SendInput` hands each event to the low-level hook synchronously, on the
/// hook's thread, and waits for it up to `LowLevelHooksTimeout` (Windows 7
/// and later then remove the hook). This send asks, from another thread,
/// what the hook asks first for a replayed event: the sluice's lock, then
/// the outbox's.
fn send_as_windows_does(keys: &[(HeldKey, usize)]) -> usize {
    let sluice = SENDING.with(|s| s.borrow().clone()).expect("a sluice");
    for _ in keys {
        let (tx, rx) = mpsc::channel();
        let hook = Arc::clone(&sluice);
        std::thread::spawn(move || {
            let _state = hook.lock();
            let _ = hook.outbox.waiting();
            let _ = tx.send(());
        });
        if rx.recv_timeout(Duration::from_millis(300)).is_err() {
            HOOK_HUNG.with(|h| h.set(true));
            return 0;
        }
    }
    keys.len()
}

#[test]
fn review_the_hook_never_waits_for_a_lock_the_sluice_holds_while_it_sends() {
    let looks = Looks {
        front,
        reaches,
        send: send_as_windows_does,
    };
    REACHES.with(|r| r.set(true));
    let sluice = WinSluice::new(looks);
    SENDING.with(|s| *s.borrow_mut() = Some(Arc::clone(&sluice)));
    let now = Instant::now();
    let a = HeldKey {
        vk: VK_A,
        scan: 0,
        extended: false,
        is_key_down: true,
        mods: None,
        window: front(),
        secrets: 0,
        waited: None,
    };
    {
        let mut s = sluice.lock().unwrap();
        s.close(now);
        s.on_key(u32::from(VK_A), PressPart::Down, KeyKind::Plain, now, || a);
    }
    WinSluiceControl(Arc::clone(&sluice)).open(Release::Replay);
    assert!(
        !HOOK_HUNG.with(Cell::get),
        "the hook waited for the sluice's lock longer than LowLevelHooksTimeout"
    );
}

/// Win+L, nothing held: Win and L reach the system as typed, so the
/// screen locks (an injected Win+L never locks; only the physical one or
/// `LockWorkStation` does).
#[test]
fn review_win_l_locks_the_screen_at_once() {
    let sluice = rig(&[]);
    WinSluiceControl(Arc::clone(&sluice)).set_switch_keys(&[
        "Alt+Tab".parse().unwrap(),
        "Super+Tab".parse().unwrap(),
        "Super+D".parse().unwrap(),
    ]);
    close(&sluice);
    let win_blocked = down(VK_WIN_L);
    let l_blocked = down(VK_L);
    assert!(
        !win_blocked && !l_blocked,
        "Win+L waits in the sluice: Win held {win_blocked}, L held {l_blocked}"
    );
    assert!(!up(VK_L) && !up(VK_WIN_L), "their releases pass too");
    assert_eq!(state(&sluice), SluiceState::Closed { held: 0 });
}

/// Win+L with keys held: they go out first, to the window they were typed
/// in, Win follows them as a copy, L goes nowhere, and the screen is locked
/// as Win+L would have (an injected Win+L never locks).
#[test]
fn review_win_l_with_keys_held_sends_them_first_and_types_no_l() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_A), "held");
    assert!(down(VK_WIN_L), "Win follows what is held as a copy");
    assert!(down(VK_L), "L goes nowhere");
    assert_eq!(sent(), vec![(VK_A, true), (VK_A, false), (VK_WIN_L, true)]);
    assert_eq!(
        win_sluice::SCREEN_LOCKS.with(Cell::get),
        1,
        "the screen is locked as Win+L would have"
    );
}

/// W5, on the way it happens (C3, R1): Ctrl+Alt+Del or a UAC prompt with
/// only modifiers down; no session message comes, only the message loop's
/// look at where the hook hears.
#[test]
fn review_a_modifier_whose_release_the_secure_desktop_swallowed_is_held_next_time() {
    use crate::platform::state::Hearing;
    let sluice = rig(&[]);
    // Ctrl+Alt+Del while nothing is held: Del and both releases happen on
    // the secure desktop, out of the hook's sight.
    assert!(!down(VK_CTRL_L_REVIEW));
    assert!(!down(VK_ALT_L));
    look(Hearing::OtherDesktop);
    released_unheard(VK_CTRL_L_REVIEW);
    released_unheard(VK_ALT_L);
    look(Hearing::Yes);
    // Back, a dictation runs: Ctrl+Z typed during it.
    close(&sluice);
    let ctrl_held = down(VK_CTRL_L_REVIEW);
    let z_held = down(0x5A);
    assert!(
        ctrl_held && z_held,
        "Ctrl and Z part ways: Ctrl held {ctrl_held}, Z held {z_held}"
    );
}

#[test]
fn review_a_key_the_gate_wont_hold_keeps_the_shift_the_sluice_holds() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(down(VK_SHIFT_L), "Shift held");
    // The focus moved to a password field: the look shut the gate.
    sluice.shared.gate.shut();
    assert!(down(VK_A), "A goes on as a copy, with its Shift");
    assert_eq!(
        sent(),
        vec![(VK_SHIFT_L, true), (VK_A, true), (VK_SHIFT_L, false)],
        "'A' reaches the password field with the Shift the sluice holds, and nothing held goes along"
    );
    assert_eq!(state(&sluice), SluiceState::Closed { held: 1 });
}

/// The gate ran out for the window the keys were held for (a look came
/// late): what is held goes first, then the key, as a copy behind it.
#[test]
fn review_a_key_the_gate_wont_hold_never_overtakes_what_is_held() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_A));
    sluice.shared.gate.allow_until(FRONT, Instant::now());
    assert!(down(VK_E), "E follows what is held as a copy");
    assert_eq!(sent(), vec![(VK_A, true), (VK_A, false), (VK_E, true)]);
    assert!(!up(VK_E), "its release follows its copy");
}

/// After a focus event nothing typed overtakes what was typed before it:
/// a key typed until the next look answers waits with the others.
#[test]
fn a_key_typed_after_a_focus_event_waits_behind_what_is_held() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_A));
    focus_event(FRONT);
    assert!(tap(VK_E), "E waits until the look answers");
    assert!(
        sent().is_empty(),
        "nothing goes into the field that has the focus now"
    );
    // The look: no password field.
    open_gate(&sluice);
    assert!(tap(VK_Q));
    assert_eq!(
        keys(&open_all(&sluice)),
        vec![
            (VK_A, true),
            (VK_A, false),
            (VK_E, true),
            (VK_E, false),
            (VK_Q, true),
            (VK_Q, false)
        ]
    );
}

#[test]
fn review_a_shift_pressed_before_the_close_comes_out_with_its_key() {
    let sluice = rig(&[]);
    assert!(!down(VK_SHIFT_L), "open: Shift reaches the system");
    close(&sluice);
    assert!(tap(VK_A), "held");
    assert!(!up(VK_SHIFT_L));
    let out = keys(&open_all(&sluice));
    let a = out.iter().position(|k| *k == (VK_A, true)).unwrap();
    assert!(
        out[..a].contains(&(VK_SHIFT_L, true)),
        "'A' comes out as 'a': {out:?}"
    );
}

/// W6, on the way it happens (C3): what waits in the outbox waits because
/// a window above us is in front, where the hook doesn't hear the release.
#[test]
fn review_what_waits_in_the_outbox_leaves_nothing_pressed() {
    use crate::platform::state::Hearing;
    let sluice = rig(&[]);
    close(&sluice);
    assert!(down(VK_SHIFT_L), "held");
    // An administrator's window is in front when the dictation ends.
    REACHES.with(|r| r.set(false));
    assert!(open_all(&sluice).is_empty());
    // The replay never comes back: the watcher stops waiting for it.
    let out = sluice
        .lock()
        .unwrap()
        .tick(Instant::now() + Duration::from_secs(5));
    sluice.let_out_numbered(out);
    // Shift let go of there, unheard; then an ordinary window in front.
    released_unheard(VK_SHIFT_L);
    look(Hearing::WindowAbove);
    REACHES.with(|r| r.set(true));
    look(Hearing::Yes);
    sluice.let_out(Vec::new());
    let out = sent();
    let downs = out.iter().filter(|k| **k == (VK_SHIFT_L, true)).count();
    let ups = out.iter().filter(|k| **k == (VK_SHIFT_L, false)).count();
    assert_eq!(downs, ups, "Shift stays down for the system: {out:?}");
}

// --- Red tests for the findings the review left without one ---

/// W7: a click of the person's may move the focus into a password field
/// within the same window: what is held goes out ahead of it, and the gate
/// runs out until the next look says so, so a key typed after it goes
/// first behind what is held and is never held itself.
#[test]
fn review_a_persons_click_lets_the_gate_run_out_until_the_next_look() {
    use windows::Win32::UI::WindowsAndMessaging::{MSLLHOOKSTRUCT, WM_LBUTTONDOWN};
    let sluice = rig(&[]);
    close(&sluice);
    assert!(sluice.shared.gate.allows(Some(FRONT), Instant::now()));
    let info = MSLLHOOKSTRUCT::default();
    // SAFETY: the hook reads the structure during the call only.
    unsafe {
        mouse_hook_proc(
            0,
            WPARAM(WM_LBUTTONDOWN as usize),
            LPARAM(&info as *const MSLLHOOKSTRUCT as isize),
        );
    }
    assert_eq!(
        sluice.shared.gate.verdict(Some(FRONT), Instant::now()),
        crate::sluice::GateVerdict::LetOutFirst,
        "after a click the gate holds on, or names no reason"
    );
}

/// R4, C8: a key another program injected (a password manager's
/// auto-type, a remapping tool, an on-screen keyboard) is never held: it
/// goes on at once, as without the sluice, and what is held keeps waiting.
#[test]
fn review_another_programs_injected_key_passes_and_is_never_held() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_A));
    let e_blocked = event(VK_E, 0, true, LLKHF_INJECTED.0, 0);
    let e_up_blocked = event(VK_E, 0, false, LLKHF_INJECTED.0, 0);
    assert!(
        !e_blocked && !e_up_blocked,
        "another program's injected E is held: down {e_blocked}, up {e_up_blocked}"
    );
    assert!(sent().is_empty(), "nothing held goes out ahead of it");
    assert_eq!(keys(&open_all(&sluice)), vec![(VK_A, true), (VK_A, false)]);
}

/// W10: DanyWhere's own paste (Enigo's mark) passes a closed sluice.
#[test]
fn review_danywheres_own_paste_passes() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(!event(VK_CTRL_L, 0, true, LLKHF_INJECTED.0, 100));
    assert!(!event(0x56, 0, true, LLKHF_INJECTED.0, 100));
    assert!(!event(0x56, 0, false, LLKHF_INJECTED.0, 100));
    assert!(!event(VK_CTRL_L, 0, false, LLKHF_INJECTED.0, 100));
    assert_eq!(state(&sluice), SluiceState::Closed { held: 0 });
}

/// A Unicode character another program sent (VK_PACKET) goes out again as
/// that character.
#[test]
fn review_a_unicode_packet_goes_out_as_its_character() {
    use windows::Win32::UI::Input::KeyboardAndMouse::KEYEVENTF_UNICODE;
    let packet = HeldKey {
        vk: 0xE7,
        scan: 0x00E9,
        extended: false,
        is_key_down: true,
        mods: None,
        window: None,
        secrets: 0,
        waited: None,
    };
    let inputs = win_sluice::key_inputs(&[(packet, REPLAY_EXTRA_INFO)]);
    // SAFETY: a keyboard input.
    let ki = unsafe { inputs[0].Anonymous.ki };
    assert_eq!(ki.wVk.0, 0, "VK_PACKET is sent as a Unicode input");
    assert_eq!(ki.wScan, 0x00E9);
    assert!(ki.dwFlags.contains(KEYEVENTF_UNICODE));
}

/// W11: a tap-through key tapped while the sluice holds is typed like any
/// other key: it waits behind what is held instead of going out at once.
#[test]
fn review_a_tapped_tap_through_key_waits_in_the_sluice() {
    let sluice = rig(&[]);
    let hotkeys: crate::tap_through::TapThroughHotkeys = Default::default();
    hotkeys
        .lock()
        .unwrap()
        .insert("Space".parse().unwrap(), Duration::from_millis(300));
    HOOK_CONTEXT.with(|cell| {
        cell.borrow_mut().as_mut().unwrap().tap_through = Some(WinTap {
            hotkeys,
            shared: Arc::new(crate::tap_through::TapShared::with_pause(Arc::new(
                std::sync::atomic::AtomicBool::new(false),
            ))),
            report: Arc::new(|_| {}),
        });
    });
    close(&sluice);
    assert!(tap(VK_A));
    down(VK_SPACE);
    up(VK_SPACE);
    assert!(sent().is_empty(), "nothing goes out while held");
    let out = keys(&open_all(&sluice));
    assert_eq!(
        out,
        vec![
            (VK_A, true),
            (VK_A, false),
            (VK_SPACE, true),
            (VK_SPACE, false)
        ],
        "the tapped Space waits behind the A"
    );
}

/// W12: a panic under the sluice's lock loses nothing it held.
#[test]
fn review_a_poisoned_sluice_still_lets_out_what_it_held() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_A));
    let poisoner = Arc::clone(&sluice);
    let _ = std::thread::spawn(move || {
        let _held = poisoner.shared.state.lock();
        panic!("poison the sluice's lock");
    })
    .join();
    let out = keys(&open_all(&sluice));
    assert_eq!(out, vec![(VK_A, true), (VK_A, false)]);
}

// --- Red tests for the second reading ---

/// C1: a key typed while DanyWhere pastes (its Ctrl, Enigo's mark, is
/// down for the paste) goes out as typed, never as Ctrl+key.
#[test]
fn review_a_key_typed_during_danywheres_paste_gets_no_ctrl() {
    let sluice = rig(&[]);
    close(&sluice);
    let own = win_sluice::ENIGO_MARK;
    assert!(!event(VK_CTRL_L, 0, true, LLKHF_INJECTED.0, own));
    assert!(tap(VK_A), "held");
    assert!(!event(0x56, 0, true, LLKHF_INJECTED.0, own));
    assert!(!event(0x56, 0, false, LLKHF_INJECTED.0, own));
    assert!(!event(VK_CTRL_L, 0, false, LLKHF_INJECTED.0, own));
    assert_eq!(
        keys(&open_all(&sluice)),
        vec![(VK_A, true), (VK_A, false)],
        "an 'a' typed during the paste comes out as Ctrl+A"
    );
}

/// R1, C2, B2: modifiers let go of where the hook didn't hear it (the
/// secure desktop, a window above) are up for the system; a key typed
/// later never comes out with them.
#[test]
fn review_modifiers_let_go_of_unheard_are_never_pressed_around_a_key() {
    use crate::platform::state::Hearing;
    let sluice = rig(&[]);
    const VK_DELETE: u16 = 0x2E;
    const VK_BACK: u16 = 0x08;
    const VK_X: u16 = 0x58;
    // Ctrl+Alt+Del: the prompt comes, everything is let go of there.
    assert!(!down(VK_CTRL_L));
    assert!(!down(VK_ALT_L));
    assert!(!down(VK_DELETE));
    look(Hearing::OtherDesktop);
    for vk in [VK_CTRL_L, VK_ALT_L, VK_DELETE] {
        released_unheard(vk);
    }
    look(Hearing::Yes);
    // A dictation: Ctrl+Backspace, then "x".
    close(&sluice);
    assert!(down(VK_CTRL_L));
    assert!(tap(VK_BACK));
    assert!(up(VK_CTRL_L));
    assert!(tap(VK_X));
    assert_eq!(
        keys(&open_all(&sluice)),
        vec![
            (VK_CTRL_L, true),
            (VK_BACK, true),
            (VK_BACK, false),
            (VK_CTRL_L, false),
            (VK_X, true),
            (VK_X, false)
        ],
        "the 'x' comes out as Ctrl+X"
    );
}

/// The rule of the second reading: a key whose Ctrl, Alt or Win reached
/// the system before the sluice closed is not held, so no replay ever
/// presses them for it: it goes on as typed.
#[test]
fn review_a_key_with_a_ctrl_from_before_the_close_goes_on_as_typed() {
    let sluice = rig(&[]);
    assert!(!down(VK_CTRL_L), "open: Ctrl reaches the system");
    close(&sluice);
    assert!(!down(VK_E), "Ctrl+E is held");
    assert!(!up(VK_E));
    assert!(!up(VK_CTRL_L));
    assert!(sent().is_empty());
    assert_eq!(state(&sluice), SluiceState::Closed { held: 0 });
}

/// A focus event for the window in front.
fn focus_event(window: isize) {
    use windows::Win32::UI::Accessibility::HWINEVENTHOOK;
    use windows::Win32::UI::WindowsAndMessaging::EVENT_OBJECT_FOCUS;
    // SAFETY: the callback reads its arguments only.
    unsafe {
        focus_moved(
            HWINEVENTHOOK::default(),
            EVENT_OBJECT_FOCUS,
            windows::Win32::Foundation::HWND(window as _),
            0,
            0,
            0,
            0,
        );
    }
}

/// R2: the application moved the focus itself (a dialog of the same page,
/// an autofocus), maybe into a password field: nothing held goes into the
/// field that has the focus now, and a key typed then waits behind what is
/// held until the next look answers.
#[test]
fn review_a_focus_moved_by_the_application_sends_nothing_held_into_the_new_field() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_A), "held");
    focus_event(FRONT);
    assert!(down(VK_E), "E waits for the look");
    assert!(up(VK_E));
    assert!(sent().is_empty(), "{:?}", sent());
    assert_eq!(state(&sluice), SluiceState::Closed { held: 4 });
}

/// R3, C6: only the focus of the window in front counts; not that of a
/// window behind it, nor that of a window of ours (the overlay's
/// WebView2).
#[test]
fn review_focus_events_of_other_windows_change_nothing() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_A), "held");
    focus_event(0x9999);
    assert!(down(VK_E), "a window behind the front's focus let E go");
    assert!(up(VK_E));
    fakes::OUR_WINDOWS.with(|w| w.borrow_mut().insert(FRONT));
    focus_event(FRONT);
    assert!(tap(VK_Q), "a window of ours let Q go");
    assert!(sent().is_empty(), "nothing goes out: {:?}", sent());
}

/// B6: what `SendInput` refused (another desktop came between the look
/// and the send) waits and goes out once it can, never lost.
#[test]
fn review_what_sendinput_refused_goes_out_later() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_A), "held");
    REFUSED.with(|r| r.set(true));
    assert!(open_all(&sluice).is_empty());
    REFUSED.with(|r| r.set(false));
    sluice.let_out(Vec::new());
    assert_eq!(sent(), vec![(VK_A, true), (VK_A, false)]);
}

/// C9: Win right after a tap-through key still undecided is the shell's,
/// as Win is anywhere: what is held goes out first, then Win.
#[test]
fn review_win_after_an_undecided_tap_through_key_is_not_held() {
    let sluice = rig(&[]);
    let hotkeys: crate::tap_through::TapThroughHotkeys = Default::default();
    hotkeys
        .lock()
        .unwrap()
        .insert("Space".parse().unwrap(), Duration::from_millis(300));
    HOOK_CONTEXT.with(|cell| {
        cell.borrow_mut().as_mut().unwrap().tap_through = Some(WinTap {
            hotkeys,
            shared: Arc::new(crate::tap_through::TapShared::with_pause(Arc::new(
                std::sync::atomic::AtomicBool::new(false),
            ))),
            report: Arc::new(|_| {}),
        });
    });
    close(&sluice);
    assert!(tap(VK_A));
    down(VK_SPACE);
    down(VK_WIN_L);
    let out = sent();
    assert!(
        out.contains(&(VK_WIN_L, true)),
        "Win waits in the sluice: {out:?}"
    );
    assert_eq!(out.first(), Some(&(VK_A, true)), "{out:?}");
}

// --- Each key with the modifiers it was typed with ---

fn typed(vk: u16, down: bool, mods: Option<u8>) -> (HeldKey, usize) {
    (
        HeldKey {
            vk,
            scan: 0,
            extended: false,
            is_key_down: down,
            mods,
            window: None,
            secrets: 0,
            waited: None,
        },
        0,
    )
}

fn bit(vk: u16) -> u8 {
    win_sluice::modifier_bit(vk).unwrap()
}

#[test]
fn a_key_typed_with_the_modifiers_down_now_goes_out_as_it_is() {
    let batch = vec![
        typed(VK_A, true, Some(bit(VK_SHIFT_L))),
        typed(VK_A, false, Some(bit(VK_SHIFT_L))),
    ];
    let out = win_sluice::with_modifiers(batch, bit(VK_SHIFT_L));
    assert_eq!(keys(&out), vec![(VK_A, true), (VK_A, false)]);
}

#[test]
fn a_ctrl_down_now_but_not_when_typed_is_lifted_around_the_key() {
    let out = win_sluice::with_modifiers(vec![typed(VK_A, true, Some(0))], bit(VK_CTRL_L));
    assert_eq!(
        keys(&out),
        vec![(VK_CTRL_L, false), (VK_A, true)],
        "no Ctrl+A where an 'a' was typed, and no Ctrl pressed again after it"
    );
}

#[test]
fn a_lifted_alt_gets_a_mask_first_so_no_menu_opens() {
    let out = win_sluice::with_modifiers(vec![typed(VK_A, true, Some(0))], bit(VK_ALT_L));
    assert_eq!(
        keys(&out),
        vec![
            (MENU_MASK_VK, true),
            (MENU_MASK_VK, false),
            (VK_ALT_L, false),
            (VK_A, true)
        ],
        "no Alt pressed again after it"
    );
}

#[test]
fn a_held_shift_going_out_ahead_counts_for_the_keys_behind_it() {
    let batch = vec![
        typed(VK_SHIFT_L, true, Some(0)),
        typed(VK_A, true, Some(bit(VK_SHIFT_L))),
        typed(VK_A, false, Some(bit(VK_SHIFT_L))),
        typed(VK_SHIFT_L, false, Some(bit(VK_SHIFT_L))),
        typed(VK_E, true, Some(0)),
    ];
    let out = win_sluice::with_modifiers(batch, 0);
    assert_eq!(
        keys(&out),
        vec![
            (VK_SHIFT_L, true),
            (VK_A, true),
            (VK_A, false),
            (VK_SHIFT_L, false),
            (VK_E, true)
        ],
        "nothing added where the replay itself carries the modifiers"
    );
}

#[test]
fn altgrs_phantom_ctrl_is_no_modifier_of_its_own() {
    let phantom = HeldKey {
        vk: VK_CTRL_L,
        scan: 0x21D,
        extended: false,
        is_key_down: true,
        mods: None,
        window: None,
        secrets: 0,
        waited: None,
    };
    let batch = vec![
        (phantom, 0),
        typed(VK_ALT_R, true, Some(0)),
        typed(VK_Q, true, Some(bit(VK_ALT_R))),
    ];
    let out = win_sluice::with_modifiers(batch, 0);
    assert_eq!(
        keys(&out),
        vec![(VK_CTRL_L, true), (VK_ALT_R, true), (VK_Q, true)]
    );
}

#[test]
fn modifiers_the_sluice_sends_itself_never_carry_a_mark_that_holds_them() {
    let out = win_sluice::with_modifiers(vec![typed(VK_A, true, Some(bit(VK_SHIFT_L)))], 0);
    let own = win_sluice::self_mark();
    assert_eq!(
        out.iter()
            .map(|(k, extra)| (k.vk, k.is_key_down, *extra))
            .collect::<Vec<_>>(),
        vec![
            (VK_SHIFT_L, true, own),
            (VK_A, true, 0),
            (VK_SHIFT_L, false, own)
        ],
        "the Shift pressed around 'A' carries the listener's own mark, the key its own"
    );
}

// --- Third reading (#358): red tests ---

const VK_V: u16 = 0x56;
const VK_RETURN: u16 = 0x0D;
const ALTGR_PHANTOM_SCAN: u32 = 0x21D;

/// Finding 1: a Ctrl the person pressed while the gate was shut (a look
/// found a password field for a moment) reached the system as typed. Ctrl+V
/// after the next look: what is held goes out first, and the sluice lifts
/// that Ctrl around it; it must press it again, or the V arrives as a
/// plain "v".
#[test]
fn reading3_a_ctrl_the_person_holds_is_not_taken_away_from_its_key() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_A), "held");
    sluice.shared.gate.shut();
    assert!(!down(VK_CTRL_L), "the gate is shut: Ctrl goes on at once");
    open_gate(&sluice);
    down(VK_V);
    let out = sent();
    let v = out
        .iter()
        .position(|k| *k == (VK_V, true))
        .unwrap_or_else(|| panic!("V never went out: {out:?}"));
    let lifted = out[..v].iter().rposition(|k| *k == (VK_CTRL_L, false));
    let pressed_again = out[..v].iter().rposition(|k| *k == (VK_CTRL_L, true));
    assert!(
        lifted.is_none() || pressed_again > lifted,
        "Ctrl+V reaches the application as a plain v: {out:?}"
    );
}

/// Finding 1 with AltGr: the person holds AltGr (its phantom Left Ctrl and
/// Right Alt reached the system while the gate was shut) and types Q ('@'
/// on a German layout). The 'a' held before goes out first without AltGr,
/// and without its phantom Ctrl, which would make it Ctrl+A; AltGr is down
/// again for the Q.
#[test]
fn reading3_a_persons_altgr_is_down_again_for_its_key() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_A), "held");
    sluice.shared.gate.shut();
    assert!(!event(VK_CTRL_L, ALTGR_PHANTOM_SCAN, true, 0, 0));
    assert!(!event(VK_ALT_R, 0x38, true, LLKHF_EXTENDED.0, 0));
    open_gate(&sluice);
    down(VK_Q);
    let out = take_sent();
    let at = |want: (u16, bool), from: usize| {
        out[from..]
            .iter()
            .position(|(k, _)| (k.vk, k.is_key_down) == want)
            .map(|i| i + from)
    };
    let a = at((VK_A, true), 0).expect("the 'a' went out");
    let q = at((VK_Q, true), a).expect("the Q went out after it");
    let phantom = |down: bool, range: std::ops::Range<usize>| {
        out[range].iter().any(|(k, _)| {
            k.vk == VK_CTRL_L && k.scan == ALTGR_PHANTOM_SCAN && k.is_key_down == down
        })
    };
    let all = keys(&out);
    assert!(all[..a].contains(&(VK_ALT_R, false)), "{all:?}");
    assert!(
        phantom(false, 0..a),
        "the 'a' goes out with Ctrl down: {all:?}"
    );
    assert!(
        all[a..q].contains(&(VK_ALT_R, true)),
        "Q without AltGr: {all:?}"
    );
    assert!(phantom(true, a..q), "Q without its phantom Ctrl: {all:?}");
}

/// Finding 2: what was typed stays in order around a focus event: the
/// letters typed after it wait with those before until the look answers.
#[test]
fn reading3_letters_typed_around_a_focus_event_stay_in_order() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_A), "held");
    focus_event(FRONT);
    assert!(tap(VK_E), "e waits for the look");
    open_gate(&sluice);
    assert!(tap(VK_Q), "held again after the next look");
    assert!(sent().is_empty(), "{:?}", sent());
    assert_eq!(
        keys(&open_all(&sluice)),
        vec![
            (VK_A, true),
            (VK_A, false),
            (VK_E, true),
            (VK_E, false),
            (VK_Q, true),
            (VK_Q, false)
        ]
    );
}

/// Finding 2, a dead key: ^ before a focus event and e after it stay
/// together, so the application still makes 'ê'.
#[test]
fn reading3_a_dead_key_and_its_letter_stay_together_around_a_focus_event() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_OEM_5), "^ held");
    focus_event(FRONT);
    assert!(tap(VK_E), "e waits with it");
    open_gate(&sluice);
    assert_eq!(
        keys(&open_all(&sluice)),
        vec![
            (VK_OEM_5, true),
            (VK_OEM_5, false),
            (VK_E, true),
            (VK_E, false)
        ]
    );
}

/// Finding 2: the look after the focus event finds a password field. What
/// was typed since the focus event was typed into it and goes there now, in
/// order, before the next key; what was held before it never goes into
/// the password field, neither ahead of the text nor after it (fourth
/// reading, finding 1).
#[test]
fn reading3_keys_typed_into_a_password_field_after_a_focus_event_go_there_alone() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_A), "held");
    focus_event(FRONT);
    assert!(tap(VK_E), "e waits for the look");
    // The look: a password field.
    sluice.shared.gate.secret_field();
    assert!(
        down(VK_Q),
        "Q follows them into the password field as a copy"
    );
    assert!(!up(VK_Q), "its release follows its copy");
    assert_eq!(
        keys(&take_sent()),
        vec![(VK_E, true), (VK_E, false), (VK_Q, true)],
        "e first, alone, then Q; nothing held before the focus event"
    );
    assert!(
        open_all(&sluice).is_empty(),
        "'a' was typed for another field than the password field in front"
    );
}

/// Finding 3: DanyWhere's own key after the text (Shift+Enter, sent with
/// the pass mark, not Enigo's) has its Shift down for a moment: a letter
/// typed then is the person's, without a Shift.
#[test]
fn reading3_a_key_typed_during_danywheres_own_shift_enter_gets_no_shift() {
    let sluice = rig(&[]);
    close(&sluice);
    let own = REPLAY_EXTRA_INFO;
    assert!(!event(VK_SHIFT_L, 0, true, LLKHF_INJECTED.0, own));
    assert!(tap(VK_A), "held");
    assert!(!event(VK_RETURN, 0, true, LLKHF_INJECTED.0, own));
    assert!(!event(VK_RETURN, 0, false, LLKHF_INJECTED.0, own));
    assert!(!event(VK_SHIFT_L, 0, false, LLKHF_INJECTED.0, own));
    assert_eq!(
        keys(&open_all(&sluice)),
        vec![(VK_A, true), (VK_A, false)],
        "an 'a' typed during DanyWhere's Shift+Enter comes out as 'A'"
    );
}

/// Finding 3: DanyWhere's own Ctrl+Enter (pass mark): a key typed while its
/// Ctrl is down is held like any other, and the sluice never lifts
/// DanyWhere's Ctrl, so the Enter that follows keeps it.
#[test]
fn reading3_danywheres_own_ctrl_enter_keeps_its_ctrl() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_A), "held");
    assert!(!event(
        VK_CTRL_L,
        0,
        true,
        LLKHF_INJECTED.0,
        REPLAY_EXTRA_INFO
    ));
    assert!(down(VK_E), "E is held like any key");
    let out = sent();
    assert!(
        !out.contains(&(VK_CTRL_L, false)),
        "the sluice lifted DanyWhere's own Ctrl, and what was held went out before the end key: {out:?}"
    );
}

/// Finding 3: nothing held goes out while DanyWhere's own modifier is down
/// (its Ctrl+Enter, its paste's Ctrl): it waits until that is up, and goes
/// out as typed.
#[test]
fn reading3_nothing_goes_out_while_danywheres_own_modifier_is_down() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_A), "held");
    assert!(!event(
        VK_CTRL_L,
        0,
        true,
        LLKHF_INJECTED.0,
        REPLAY_EXTRA_INFO
    ));
    assert!(open_all(&sluice).is_empty(), "'a' would go out as Ctrl+A");
    assert!(!event(
        VK_CTRL_L,
        0,
        false,
        LLKHF_INJECTED.0,
        REPLAY_EXTRA_INFO
    ));
    sluice.let_out(Vec::new());
    assert_eq!(sent(), vec![(VK_A, true), (VK_A, false)]);
}

/// Finding 4: what waits for a window a replay reaches belongs to the
/// window it was typed in. Another window in front by the time one is
/// reachable again (a chat, ten minutes later) gets none of it.
#[test]
fn reading3_what_waits_never_goes_into_another_window() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_A), "held");
    assert!(tap(VK_RETURN), "held");
    // A UAC prompt is in front when the dictation ends.
    REACHES.with(|r| r.set(false));
    assert!(open_all(&sluice).is_empty());
    // Later the person is in another window.
    FRONT_NOW.with(|f| f.set(FRONT + 1));
    REACHES.with(|r| r.set(true));
    sluice.let_out(Vec::new());
    assert!(sent().is_empty(), "typed into another window: {:?}", sent());
    assert_eq!(sluice.outbox.waiting(), 0, "and nothing waits any more");
}

/// Finding 4: back in the window the keys were typed in, they go there.
#[test]
fn reading3_what_waits_goes_into_its_own_window() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_A), "held");
    REACHES.with(|r| r.set(false));
    assert!(open_all(&sluice).is_empty());
    REACHES.with(|r| r.set(true));
    sluice.let_out(Vec::new());
    assert_eq!(sent(), vec![(VK_A, true), (VK_A, false)]);
}

/// Finding 9: AltGr held through the end of a dictation. Its phantom Left
/// Ctrl went out again with the replay; Left Ctrl is down for the system
/// because of AltGr, not because the person pressed Ctrl, so the next key
/// with AltGr is no Ctrl+Alt hotkey.
#[test]
fn reading3_altgr_held_across_a_replay_is_no_ctrl() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(event(VK_CTRL_L, ALTGR_PHANTOM_SCAN, true, 0, 0));
    assert!(event(VK_ALT_R, 0x38, true, LLKHF_EXTENDED.0, 0));
    assert!(tap(VK_Q));
    let out = open_all(&sluice);
    come_back(&out);
    assert_eq!(state(&sluice), SluiceState::Open);
    assert!(!down(VK_Q), "the sluice is open");
    let mods = HOOK_CONTEXT.with(|c| c.borrow().as_ref().unwrap().current_modifiers);
    assert!(
        !mods.contains(Modifiers::CTRL_LEFT),
        "AltGr reads as Ctrl+Alt after the replay: {mods:?}"
    );
}

// --- Fourth reading (#367): red tests ---

/// A key the person typed in [`FRONT`], as the hook holds it.
fn typed_in_front(vk: u16, down: bool) -> HeldKey {
    HeldKey {
        vk,
        scan: 0,
        extended: false,
        is_key_down: down,
        mods: Some(0),
        window: Some(FRONT),
        secrets: 0,
        waited: None,
    }
}

/// The outbox's clock moves on by `by`.
fn ahead(by: Duration) {
    fakes::AHEAD.with(|a| a.set(a.get() + by));
}

/// Finding 1: the application moved the focus into a password field of
/// the same window, and the look found it: what was held before was typed
/// for another field and never goes out, not into the password field at
/// the end either; only what was typed into it goes there.
#[test]
fn reading4_what_was_held_before_a_password_field_was_found_never_goes_out() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_A), "held");
    focus_event(FRONT);
    assert!(tap(VK_E), "e waits for the look");
    sluice.shared.gate.secret_field();
    assert!(down(VK_Q), "Q follows e into the password field");
    assert!(!up(VK_Q));
    assert_eq!(
        keys(&take_sent()),
        vec![(VK_E, true), (VK_E, false), (VK_Q, true)]
    );
    let out = open_all(&sluice);
    assert!(
        out.is_empty(),
        "typed into the password field: {:?}",
        keys(&out)
    );
}

/// Finding 1: a look found a password field while a key was held, and a
/// later look an ordinary field again: the key held before the password
/// field doesn't go out; what was held after the later look does.
#[test]
fn reading4_a_password_field_found_in_between_drops_what_was_held_before_it() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_A), "held");
    sluice.shared.gate.secret_field();
    open_gate(&sluice);
    assert!(tap(VK_E), "held after the next look");
    assert_eq!(keys(&open_all(&sluice)), vec![(VK_E, true), (VK_E, false)]);
}

/// Finding 1: no password field found: what was held goes out at the end,
/// all of it, in order.
#[test]
fn reading4_without_a_password_field_everything_held_goes_out() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_A), "held");
    focus_event(FRONT);
    assert!(tap(VK_E), "e waits for the look");
    open_gate(&sluice);
    assert_eq!(
        keys(&open_all(&sluice)),
        vec![(VK_A, true), (VK_A, false), (VK_E, true), (VK_E, false)]
    );
}

/// Finding 3: focus events that keep coming (Chromium sends many) keep a
/// key waiting no longer than `PENDING_FOR` from the first of them; then
/// the last look decides (here none answered: e goes out alone).
#[test]
fn reading4_focus_events_in_a_row_keep_a_key_no_longer_than_pending_for() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_A), "held");
    focus_event(FRONT);
    assert!(tap(VK_E), "e waits for the look");
    let step = crate::sluice::PENDING_FOR / 2 + Duration::from_millis(60);
    std::thread::sleep(step);
    focus_event(FRONT);
    std::thread::sleep(step);
    assert!(down(VK_Q), "Q follows e");
    assert_eq!(
        keys(&take_sent()),
        vec![(VK_E, true), (VK_E, false), (VK_Q, true)],
        "the second focus event made e wait longer"
    );
}

/// Finding 4: after the focus moved, a look opened the gate and it ran out
/// before the next key (`LetOutFirst`): what was held before the focus
/// event goes out first, then what was typed after it, then the key.
#[test]
fn reading4_a_gate_run_out_after_a_focus_event_keeps_the_order_typed() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_A), "held");
    focus_event(FRONT);
    assert!(tap(VK_E), "e waits for the look");
    sluice.shared.gate.allow_until(FRONT, Instant::now());
    assert!(down(VK_Q));
    assert_eq!(
        keys(&take_sent()),
        vec![
            (VK_A, true),
            (VK_A, false),
            (VK_E, true),
            (VK_E, false),
            (VK_Q, true)
        ]
    );
}

/// Finding 5: a press dropped in one batch (another window in front) and
/// its release in the next: the release doesn't go out alone, or a
/// modifier's release would change what the system has down.
#[test]
fn reading4_the_release_of_a_press_dropped_before_never_goes_out_alone() {
    let sluice = rig(&[]);
    let own = win_sluice::self_mark();
    let shift = HeldKey {
        vk: VK_SHIFT_L,
        ..typed_in_front(VK_SHIFT_L, true)
    };
    FRONT_NOW.with(|f| f.set(FRONT + 1));
    sluice.let_out(vec![(shift, own)]);
    sluice.let_out(vec![(up_of(&shift), own)]);
    assert!(
        sent().is_empty(),
        "an orphaned release went out: {:?}",
        sent()
    );
    // A fresh press of the same key afterwards goes out as typed.
    FRONT_NOW.with(|f| f.set(FRONT));
    let a = typed_in_front(VK_A, true);
    sluice.let_out(vec![(a, own), (up_of(&a), own)]);
    assert_eq!(sent(), vec![(VK_A, true), (VK_A, false)]);
}

/// Finding 6: a press whose window isn't known never goes into the window
/// known to be in front now, and neither does its release.
#[test]
fn reading4_a_press_of_no_known_window_goes_into_none() {
    let sluice = rig(&[]);
    let own = win_sluice::self_mark();
    let a = HeldKey {
        window: None,
        ..typed_in_front(VK_A, true)
    };
    sluice.let_out(vec![(a, own), (up_of(&a), own)]);
    assert!(sent().is_empty(), "{:?}", sent());
}

/// Finding 7: keys let out while an earlier batch already waited for a
/// window a replay reaches count their own wait, not the earlier batch's.
#[test]
fn reading4_keys_let_out_later_never_take_the_age_of_those_before_them() {
    let sluice = rig(&[]);
    let own = win_sluice::self_mark();
    let a = typed_in_front(VK_A, true);
    let e = typed_in_front(VK_E, true);
    REACHES.with(|r| r.set(false));
    sluice.let_out(vec![(a, own), (up_of(&a), own)]);
    ahead(win_sluice::OUTBOX_KEEP - Duration::from_secs(10));
    sluice.let_out(vec![(e, own), (up_of(&e), own)]);
    ahead(Duration::from_secs(11));
    REACHES.with(|r| r.set(true));
    sluice.let_out(Vec::new());
    assert_eq!(
        sent(),
        vec![(VK_E, true), (VK_E, false)],
        "'a' waited too long, 'e' didn't"
    );
}

/// Finding 7: a batch that waited too long is dropped; one let out after
/// the outbox was empty again begins its own wait.
#[test]
fn reading4_a_batch_after_an_empty_outbox_begins_its_own_wait() {
    let sluice = rig(&[]);
    let own = win_sluice::self_mark();
    let a = typed_in_front(VK_A, true);
    let e = typed_in_front(VK_E, true);
    REACHES.with(|r| r.set(false));
    sluice.let_out(vec![(a, own), (up_of(&a), own)]);
    ahead(win_sluice::OUTBOX_KEEP + Duration::from_secs(1));
    REACHES.with(|r| r.set(true));
    sluice.let_out(Vec::new());
    assert!(sent().is_empty(), "{:?}", sent());
    ahead(Duration::from_secs(60));
    REACHES.with(|r| r.set(false));
    sluice.let_out(vec![(e, own), (up_of(&e), own)]);
    ahead(Duration::from_secs(1));
    REACHES.with(|r| r.set(true));
    sluice.let_out(Vec::new());
    assert_eq!(sent(), vec![(VK_E, true), (VK_E, false)]);
}

/// Finding 8: the caller learns how many key events were dropped, so it
/// can say so; never which.
#[test]
fn reading4_the_caller_learns_how_many_key_events_were_dropped() {
    let sluice = rig(&[]);
    let control = WinSluiceControl(Arc::clone(&sluice));
    close(&sluice);
    assert!(tap(VK_A), "held");
    REACHES.with(|r| r.set(false));
    assert!(open_all(&sluice).is_empty());
    FRONT_NOW.with(|f| f.set(FRONT + 1));
    REACHES.with(|r| r.set(true));
    sluice.let_out(Vec::new());
    assert!(sent().is_empty());
    assert_eq!(control.take_dropped(), 2, "a's press and release");
    assert_eq!(control.take_dropped(), 0, "told once");
}

/// The mark the caller's paste carries in these tests.
const CALLERS_MARK: usize = 0x5EED_0001;

/// Finding 9: once the caller names its own mark, another program's event
/// with Enigo's default mark is that program's: its Ctrl is no Ctrl of the
/// caller's paste for which what is held would wait.
#[test]
fn reading4_enigos_default_mark_is_not_the_callers_once_it_names_its_own() {
    let sluice = rig(&[]);
    WinSluiceControl(Arc::clone(&sluice)).set_own_mark(CALLERS_MARK);
    close(&sluice);
    assert!(tap(VK_A), "held");
    assert!(!event(
        VK_CTRL_L,
        0,
        true,
        LLKHF_INJECTED.0,
        win_sluice::ENIGO_MARK
    ));
    let out = keys(&open_all(&sluice));
    assert!(
        out.contains(&(VK_A, true)),
        "what is held waited for another program's Ctrl as for the caller's: {out:?}"
    );
}

/// Finding 9: the caller's own mark is its own: nothing held goes out
/// while its paste's Ctrl is down, and its paste passes the sluice.
#[test]
fn reading4_the_callers_own_mark_is_its_own() {
    let sluice = rig(&[]);
    WinSluiceControl(Arc::clone(&sluice)).set_own_mark(CALLERS_MARK);
    close(&sluice);
    assert!(tap(VK_A), "held");
    assert!(!event(VK_CTRL_L, 0, true, LLKHF_INJECTED.0, CALLERS_MARK));
    assert!(!event(VK_V, 0, true, LLKHF_INJECTED.0, CALLERS_MARK));
    assert!(!event(VK_V, 0, false, LLKHF_INJECTED.0, CALLERS_MARK));
    assert!(open_all(&sluice).is_empty(), "'a' would go out as Ctrl+A");
    assert!(!event(VK_CTRL_L, 0, false, LLKHF_INJECTED.0, CALLERS_MARK));
    sluice.let_out(Vec::new());
    assert_eq!(sent(), vec![(VK_A, true), (VK_A, false)]);
}

/// Finding 9: the listener's own mark isn't a fixed number another
/// program could put on its events to pass the sluice.
#[test]
fn reading4_the_listeners_own_mark_is_its_processs_own() {
    let mark = win_sluice::self_mark();
    assert_ne!(mark, 0x484B_5346, "a fixed mark, known to anyone");
    assert_eq!(mark, win_sluice::self_mark(), "one mark for the whole run");
    assert_eq!(win_sluice::seq_of(mark), None);
    for other in [
        0,
        win_sluice::ENIGO_MARK,
        REPLAY_EXTRA_INFO,
        MENU_MASK_EXTRA_INFO,
    ] {
        assert_ne!(mark, other);
    }
}

/// Finding 10: a Ctrl another program injects and holds (an assistive
/// program, a remote control) is down for the system; lifted around a key
/// typed without it, it is down again afterwards.
#[test]
fn reading4_a_ctrl_another_program_holds_is_down_again_after_a_held_key() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_A), "held");
    assert!(
        !event(VK_CTRL_L, 0, true, LLKHF_INJECTED.0, 0),
        "another program's Ctrl passes"
    );
    assert_eq!(
        keys(&open_all(&sluice)),
        vec![
            (VK_CTRL_L, false),
            (VK_A, true),
            (VK_CTRL_L, true),
            (VK_A, false)
        ]
    );
}

/// Findings 1 and 4: where everything a replay let out was dropped, none
/// of it comes back through the hook; the draining ends at once, so a key
/// typed then isn't kept waiting for the drain's timeout.
#[test]
fn reading4_a_replay_dropped_whole_ends_its_draining() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(tap(VK_A), "held");
    FRONT_NOW.with(|f| f.set(FRONT + 1));
    assert!(open_all(&sluice).is_empty());
    assert_eq!(state(&sluice), SluiceState::Open);
}

/// Finding 1: a key held down while a look finds a password field: its
/// repeats and its release, which come after that, belong to its press
/// and are dropped with it, never one of them alone.
#[test]
fn reading4_a_press_held_across_a_password_field_found_is_dropped_whole() {
    let sluice = rig(&[]);
    close(&sluice);
    assert!(down(VK_A), "held");
    sluice.shared.gate.secret_field();
    assert!(down(VK_A), "its repeat is held with it");
    assert!(up(VK_A), "and its release");
    let out = open_all(&sluice);
    assert!(out.is_empty(), "{:?}", keys(&out));
}
