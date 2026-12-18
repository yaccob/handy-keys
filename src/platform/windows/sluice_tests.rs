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
}

fn front() -> Option<isize> {
    Some(FRONT)
}

fn reaches(_front: Option<isize>) -> bool {
    REACHES.with(Cell::get)
}

fn record(keys: &[(HeldKey, usize)]) {
    SENT.with(|sent| sent.borrow_mut().extend_from_slice(keys));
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
    result.0 == 1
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
    // DanyWhere's own paste, Ctrl+V.
    assert!(!event(VK_CTRL_L, 0, true, LLKHF_INJECTED.0, 0));
    assert!(!event(0x56, 0, true, LLKHF_INJECTED.0, 0));
    assert!(!event(0x56, 0, false, LLKHF_INJECTED.0, 0));
    assert!(!event(VK_CTRL_L, 0, false, LLKHF_INJECTED.0, 0));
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
    assert!(down(VK_WIN_L));
    assert!(down(VK_1));
    assert_eq!(sent(), vec![(VK_WIN_L, true), (VK_1, true)]);
    assert!(!up(VK_1));
    assert!(!up(VK_WIN_L));
    take_sent();
    assert!(down(VK_WIN_L));
    assert!(down(VK_TAB));
    assert_eq!(sent(), vec![(VK_WIN_L, true), (VK_TAB, true)]);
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
    assert_eq!(win_sluice::seq_of(win_sluice::extra_of(7)), Some(7));
    assert_eq!(win_sluice::extra_of(0), REPLAY_EXTRA_INFO);
    assert_eq!(win_sluice::seq_of(REPLAY_EXTRA_INFO), None);
    assert_eq!(win_sluice::seq_of(MENU_MASK_EXTRA_INFO), None);
    assert_eq!(win_sluice::seq_of(0), None);
}
