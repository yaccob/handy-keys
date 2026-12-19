//! Windows low-level keyboard hook implementation

use std::collections::HashSet;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use windows::core::PCWSTR;
use windows::Win32::Foundation::{HANDLE, HWND, LPARAM, LRESULT, WPARAM};
use windows::Win32::System::RemoteDesktop::{
    WTSRegisterSessionNotification, WTSUnRegisterSessionNotification,
};
use windows::Win32::UI::Input::KeyboardAndMouse::{
    SendInput, INPUT, INPUT_0, INPUT_KEYBOARD, KEYBDINPUT, KEYBD_EVENT_FLAGS,
    KEYEVENTF_EXTENDEDKEY, KEYEVENTF_KEYUP, VIRTUAL_KEY, VK_LBUTTON, VK_LCONTROL, VK_LMENU,
    VK_LSHIFT, VK_LWIN, VK_MBUTTON, VK_RBUTTON, VK_RCONTROL, VK_RMENU, VK_RSHIFT, VK_RWIN,
    VK_XBUTTON1, VK_XBUTTON2,
};
use windows::Win32::UI::WindowsAndMessaging::{
    CallNextHookEx, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
    MsgWaitForMultipleObjects, PeekMessageW, RegisterClassW, SetWindowsHookExW, TranslateMessage,
    UnhookWindowsHookEx, HHOOK, KBDLLHOOKSTRUCT, LLKHF_EXTENDED, LLKHF_INJECTED, MSG,
    MSLLHOOKSTRUCT, PM_REMOVE, QS_ALLINPUT, WH_KEYBOARD_LL, WH_MOUSE_LL, WINDOW_EX_STYLE,
    WINDOW_STYLE, WM_KEYDOWN, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MBUTTONDOWN, WM_MBUTTONUP,
    WM_POWERBROADCAST, WM_QUIT, WM_RBUTTONDOWN, WM_RBUTTONUP, WM_SYSKEYDOWN, WM_XBUTTONDOWN,
    WM_XBUTTONUP, WNDCLASSW,
};

use crate::error::Result;
use crate::platform::state::{
    forget_ended_keys_read_up, forget_presses_back_on_our_desktop, hearing, release_events,
    reports_click, stale_modifiers, swallow_modifier_event, BlockingHotkeys, FrontRights, Hearing,
    PressBlocking, PressPhase, ReportedDown, RECONCILABLE,
};
use crate::tap_through::{
    self, Current, Flushed, Outcome, PressPart, TapConfig, TapPhase, TapReporter, TapShared,
    TapThroughHotkeys,
};
use crate::types::{Key, KeyEvent, Modifiers};

use super::keycode::{is_altgr_phantom_ctrl, map_key, vk_to_modifier};
use super::sluice::{
    self as win_sluice, click_input, hold_menu_mask, key_of, kind_of, send_click, up_of, Looks,
    MayHold, WinSluice, WinSluiceArc, WinSluiceControl, PHANTOM_CTRL_ID,
};
use crate::sluice::{KeyKind, SluiceControl, Verdict};

/// dwExtraInfo marker the caller stamps on its own keys (DanyWhere's keys
/// after a dictation's text): the keyboard hook passes them through
/// untouched, and the sluice counts their modifiers as the caller's, never
/// as the person's ("HKTT" in ASCII).
pub(super) const REPLAY_EXTRA_INFO: usize = 0x484B_5454;

// What this listener sends itself (the key events sent on for a tapped
// tap-through key, what the sluice lets out from inside the hook, the
// modifiers it presses or lifts around a key) carries its own mark,
// `win_sluice::self_mark`, made at random once per process; the hook
// passes it through untouched.

/// A held-back key event, as needed to send it again.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HeldKey {
    pub vk: u16,
    pub scan: u32,
    pub extended: bool,
    pub is_key_down: bool,
    /// The sluice's: the modifier keys the system had down when this key
    /// was typed (one bit each, `sluice::modifier_bit`), with those the
    /// sluice held then; `None` for an event sent as it is.
    pub mods: Option<u8>,
    /// The sluice's: the window in front when this key was typed, the only
    /// one a press of it goes into later; `None` for an event of the
    /// listener's own making.
    pub window: Option<isize>,
    /// The sluice's: how many password fields the caller's looks had found
    /// when this key was typed ([`crate::sluice::SluiceGate::secrets`]).
    pub secrets: u64,
    /// The sluice's: since when it waits in the outbox for a window a
    /// replay reaches; `None` while it never had to.
    pub waited: Option<Instant>,
}

/// The hook's part of tap-through hotkeys.
struct WinTap {
    hotkeys: TapThroughHotkeys,
    shared: Arc<TapShared<HeldKey>>,
    report: TapReporter,
}

/// Which part of a press a key event is. Windows marks no autorepeat, so a
/// key-down of a key already down is one.
fn press_part(down_keys: &mut HashSet<u16>, vk: u16, is_key_down: bool) -> PressPart {
    if !is_key_down {
        down_keys.remove(&vk);
        PressPart::Up
    } else if down_keys.insert(vk) {
        PressPart::Down
    } else {
        PressPart::Repeat
    }
}

/// [`PressBlocking`]'s name for a part of a press.
fn press_phase(part: PressPart) -> PressPhase {
    match part {
        PressPart::Down => PressPhase::Down,
        PressPart::Repeat => PressPhase::Repeat,
        PressPart::Up => PressPhase::Up,
    }
}

/// The inputs that send `keys` on, marked as ours.
fn replay_inputs(keys: &[HeldKey]) -> Vec<INPUT> {
    keys.iter()
        .map(|k| {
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
                        dwExtraInfo: win_sluice::self_mark(),
                    },
                },
            }
        })
        .collect()
}

/// Send key events on. Must be called outside the HOOK_CONTEXT borrow: the
/// injected events re-enter the hook (where the marker passes them).
fn send_replay(keys: &[HeldKey]) {
    if keys.is_empty() {
        return;
    }
    let inputs = replay_inputs(keys);
    let sent = unsafe { SendInput(&inputs, std::mem::size_of::<INPUT>() as i32) };
    if sent != inputs.len() as u32 {
        // UIPI: the window in front runs with higher rights. The tapped key
        // is lost; nothing better can be done from here.
        eprintln!(
            "handy-keys: sending a tapped key on failed ({sent} of {})",
            inputs.len()
        );
    }
}

impl WinTap {
    /// Apply one key event; reports go out under the lock, in order.
    fn on_key(
        &self,
        key_id: u16,
        part: PressPart,
        matched: Option<(crate::types::Hotkey, Duration)>,
        ts: Duration,
        held: HeldKey,
    ) -> Outcome<HeldKey> {
        let Ok(mut state) = self.shared.state.lock() else {
            return Outcome {
                flush: None,
                current: Current::Undecided,
                events: Vec::new(),
            };
        };
        let outcome = state.on_key(u32::from(key_id), part, matched, ts, Instant::now(), || {
            held
        });
        for e in &outcome.events {
            (self.report)(*e);
        }
        drop(state);
        if outcome.events.iter().any(|e| e.phase == TapPhase::Pressed) {
            self.shared.wake.notify_all();
        }
        outcome
    }

    /// A modifier change or a mouse button: a held-back press goes first.
    fn on_other_input(&self, ts: Duration) -> Option<Flushed<HeldKey>> {
        let mut state = self.shared.state.lock().ok()?;
        let outcome = state.on_other_input(ts);
        for e in &outcome.events {
            (self.report)(*e);
        }
        outcome.flush
    }
}

const HOOK_LOOP_TIMEOUT_MS: u32 = 10;

/// Modifiers whose lone press-and-release makes the shell activate a menu:
/// Win opens the Start menu, Alt focuses the active window's menu bar.
const MENU_MODIFIERS: Modifiers = Modifiers::CMD.union(Modifiers::OPT);

/// Unassigned virtual key injected as the "menu mask" (AutoHotkey's default
/// mask key). The shell arms its menu when a Win/Alt down→up pair passes
/// with no other key in between; when we swallow the real key of a Win/Alt
/// hotkey, this inert keystroke is substituted so the modifier release no
/// longer reads as a lone tap (cjpais/Handy#917). The VK maps to nothing in
/// this crate (`vk_to_modifier` and `map_key` both return None), so even
/// without the dwExtraInfo marker it could never be blocked on its way to
/// the shell.
const MENU_MASK_VK: u16 = 0xE8;

/// dwExtraInfo marker stamped on injected mask events so the keyboard hook
/// recognizes its own injections and passes them through untouched
/// ("HKMM" in ASCII).
pub(super) const MENU_MASK_EXTRA_INFO: usize = 0x484B_4D4D;

// WTS session notification plumbing not exposed by the `windows` crate bindings.
const NOTIFY_FOR_THIS_SESSION: u32 = 0;
const WM_WTSSESSION_CHANGE: u32 = 0x02B1;
// WM_WTSSESSION_CHANGE wParam values (wtsapi32.h).
const WTS_CONSOLE_CONNECT: usize = 0x1;
const WTS_REMOTE_CONNECT: usize = 0x3;
const WTS_SESSION_LOCK: usize = 0x7;
const WTS_SESSION_UNLOCK: usize = 0x8;
// WM_POWERBROADCAST wParam values (winuser.h) -- the PBT_* constants live
// behind the Win32_System_Power feature, not worth enabling for two values.
// RESUMEAUTOMATIC fires on every wake; RESUMESUSPEND follows it only when the
// wake was user-initiated.
const PBT_APMRESUMESUSPEND: usize = 0x7;
const PBT_APMRESUMEAUTOMATIC: usize = 0x12;

/// The side-specific modifier keys we track, paired with their virtual-key
/// codes. Ordered to match `state::MODIFIER_RELEASE_ORDER`.
const MODIFIER_KEYS: [(VIRTUAL_KEY, Modifiers); 8] = [
    (VK_LWIN, Modifiers::CMD_LEFT),
    (VK_RWIN, Modifiers::CMD_RIGHT),
    (VK_LSHIFT, Modifiers::SHIFT_LEFT),
    (VK_RSHIFT, Modifiers::SHIFT_RIGHT),
    (VK_LCONTROL, Modifiers::CTRL_LEFT),
    (VK_RCONTROL, Modifiers::CTRL_RIGHT),
    (VK_LMENU, Modifiers::OPT_LEFT),
    (VK_RMENU, Modifiers::OPT_RIGHT),
];

/// Thread-local state for the keyboard hook callback.
///
/// Windows low-level hooks require a callback function with a specific signature,
/// so we use thread-local storage to access our state from within the callback.
struct HookContext {
    event_sender: Sender<KeyEvent>,
    current_modifiers: Modifiers,
    blocking_hotkeys: Option<BlockingHotkeys>,
    /// AltGr's phantom Left Ctrl is currently held. The hook drops the
    /// phantom's own events, but GetAsyncKeyState still reports LCtrl as
    /// down while AltGr is held, so reconciliation must not adopt it.
    altgr_phantom_ctrl: bool,
    /// A menu mask has been injected for the current Win/Alt hold. One per
    /// hold defuses the shell's menu heuristic for the whole hold; cleared
    /// once no Win/Alt modifier remains held.
    menu_mask_sent: bool,
    /// Modifier keys whose press was blocked as (part of) a modifier-only
    /// hotkey. Their autorepeat presses and their release are blocked too:
    /// letting repeats through hands the app an Alt down→up pair with nothing
    /// in between, which reads as a lone Alt tap and activates the menu bar
    /// (cjpais/Handy#2319).
    ///
    /// A blocked press never reaches the system's async key state, so
    /// GetAsyncKeyState reports these keys as up for as long as they are
    /// held. Reconciliation counts them as held instead (cjpais/Handy#2398).
    swallowed_modifiers: Modifiers,
    /// Tap-through hotkeys, when the listener applies them.
    tap_through: Option<WinTap>,
    /// Non-modifier keys down, to tell an autorepeat from a fresh press.
    down_keys: HashSet<u16>,
    /// Blocking decisions per press of a non-modifier key: a press blocked
    /// as a hotkey keeps its repeats and key-up blocked, and a press that
    /// passed keeps its key-up passing, whatever the modifiers are by then.
    /// Judged per event, the key-up of a hotkey's main key lifted after its
    /// modifier reached the application alone, and the key-up of a key
    /// pressed just before the modifier was swallowed, leaving it down in
    /// the async key state.
    presses: PressBlocking,
    /// Keys and mouse buttons (by their virtual keys) reported down to the
    /// manager, so that each is reported up where the hook can no longer
    /// hear its key-up ([`end_unheard_presses`]), and a button's release is
    /// reported whenever its press was. A key-up lost otherwise ends the
    /// hotkey at the key's next key-up, a button's at its next press.
    reported: ReportedDown<u16>,
    /// Keys and buttons reported up while the hook couldn't hear them: what
    /// comes of them until their key-up is reported to nobody, and blocked
    /// or passed by its press as before, as long as the key still reads as
    /// held once the hook hears again ([`forget_ended_keys_read_up`]).
    ended: HashSet<u16>,
    /// The hook heard nothing at the last look because another desktop
    /// had the input (UAC, the lock screen): back on ours, every key not
    /// ended was let go of meanwhile.
    desktop_away: bool,
    /// The window in front when the hook last heard a key or button event:
    /// the hook hears there, whatever its program says ([`hearing`]).
    heard_in: Option<isize>,
    /// Key events to send on after the hook returns (outside the borrow).
    replay: Vec<HeldKey>,
    /// The sluice, when the listener applies tap-through hotkeys.
    sluice: Option<WinSluiceArc>,
    /// Modifier keys whose press the sluice holds: like a swallowed one,
    /// it never reached the async key state, so reconciliation counts it as
    /// held, or a hotkey of the caller pressed with it wouldn't match.
    sluiced_modifiers: Modifiers,
    /// Modifier keys (and AltGr's phantom Ctrl) down, to tell an
    /// autorepeat from a fresh press for the sluice.
    down_mods: HashSet<u16>,
    /// What the sluice lets out, to send after the hook returns, each with
    /// its `dwExtraInfo`.
    sluice_out: Vec<(HeldKey, usize)>,
    /// The hook's last look at whether a replay reaches the window in
    /// front: that window, when, and the answer.
    reach_seen: Option<(Option<isize>, Instant, bool)>,
    /// A Win press went out as a copy behind what was held: the system's
    /// Win is an injected one now, with which a typed L doesn't lock.
    win_copied: bool,
    /// The screen is to be locked once the hook's borrow is over.
    lock_screen: bool,
}

thread_local! {
    static HOOK_CONTEXT: std::cell::RefCell<Option<HookContext>> = const { std::cell::RefCell::new(None) };

    /// Set by `watcher_wndproc` when a message delivered via SendMessage
    /// (bypassing the queue) asks for a hook re-install. The message loop
    /// owns the hook handles, so the wndproc can only request the re-install,
    /// not perform it. Thread-local: the wndproc runs on the hook thread, and
    /// a second listener in the same process must not see this one's requests.
    static REINSTALL_REQUESTED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// Take (and clear) a pending hook re-install request from the wndproc.
fn take_reinstall_request() -> bool {
    REINSTALL_REQUESTED.with(|flag| flag.replace(false))
}

/// What draining the thread message queue observed.
#[derive(Default)]
struct DrainOutcome {
    /// WM_QUIT received -- exit the message loop.
    quit: bool,
    /// A session change (lock/unlock/connect) or a resume from sleep
    /// occurred -- reconcile modifier state, since key-ups on the secure
    /// desktop (or from before a suspend) never reach the hook.
    reconcile: bool,
    /// The interactive desktop came back (unlock, console/remote connect, or
    /// resume from sleep) -- re-install hooks in case Windows silently
    /// removed them.
    reinstall_hooks: bool,
}

/// Drain all pending thread messages.
fn drain_thread_messages(msg: &mut MSG) -> DrainOutcome {
    let mut outcome = DrainOutcome::default();
    unsafe {
        while PeekMessageW(msg, None, 0, 0, PM_REMOVE).as_bool() {
            if msg.message == WM_QUIT {
                outcome.quit = true;
                return outcome;
            }
            if msg.message == WM_WTSSESSION_CHANGE {
                match msg.wParam.0 {
                    WTS_SESSION_LOCK => outcome.reconcile = true,
                    WTS_SESSION_UNLOCK | WTS_CONSOLE_CONNECT | WTS_REMOTE_CONNECT => {
                        outcome.reconcile = true;
                        outcome.reinstall_hooks = true;
                    }
                    _ => {}
                }
            }
            // WM_POWERBROADCAST is documented as sent, not posted, so the
            // wndproc is the expected delivery path; this arm is a cheap
            // safety net in case some Windows build posts it instead.
            if msg.message == WM_POWERBROADCAST
                && matches!(msg.wParam.0, PBT_APMRESUMESUSPEND | PBT_APMRESUMEAUTOMATIC)
            {
                outcome.reconcile = true;
                outcome.reinstall_hooks = true;
            }
            let _ = TranslateMessage(msg);
            DispatchMessageW(msg);
        }
    }
    outcome
}

/// Wait for new input/messages or until timeout expires.
fn wait_for_message_or_timeout(timeout_ms: u32) {
    unsafe {
        let _ = MsgWaitForMultipleObjects(None, false, timeout_ms, QS_ALLINPUT);
    }
}

/// Snapshot which tracked modifier keys are physically held right now.
///
/// Note: if the calling thread's desktop is not active (e.g. the lock screen's
/// secure desktop is up), GetAsyncKeyState reports every key as up -- which is
/// the correct answer for our purposes: treat everything as released.
fn physical_modifiers() -> Modifiers {
    let mut held = Modifiers::empty();
    for (vk, modifier) in MODIFIER_KEYS {
        // High bit set = key currently down.
        if async_key_down(vk.0) {
            held |= modifier;
        }
    }
    held
}

/// Physically-held modifiers we missed the press of and should adopt.
/// (`stale_modifiers`/`release_events`, the other half of reconciliation,
/// live in crate::platform::state, shared with the Linux listener.)
///
/// While AltGr's phantom Left Ctrl is held, CTRL_LEFT is excluded: it is
/// physically down per GetAsyncKeyState, but the user only pressed Right
/// Alt. A real Left Ctrl press during that window still sets CTRL_LEFT
/// through its own hook event (which carries a non-phantom scancode).
fn adoptable_modifiers(
    tracked: Modifiers,
    physical: Modifiers,
    altgr_phantom_ctrl: bool,
) -> Modifiers {
    let mut adopt = physical & RECONCILABLE & !tracked;
    if altgr_phantom_ctrl {
        adopt &= !Modifiers::CTRL_LEFT;
    }
    adopt
}

/// Reconcile tracked modifiers against the physical keyboard state.
///
/// Corrects drift from missed events: secure desktop transitions swallow
/// key-ups (Win+L delivers the Win key DOWN but its UP happens on the secure
/// desktop), leaving modifiers stuck on until the user happens to press them
/// again. Mirrors `reconcile_modifiers` in the macOS listener.
///
/// Stale modifiers are cleared with synthetic release events so consumers
/// tracking press/release state recover; missed presses are adopted silently
/// and ride along on the next real event.
///
/// Known micro-race: GetAsyncKeyState reads the state *now*, not at the time
/// the event being processed was generated, so a modifier pressed in the
/// sub-millisecond window between a keystroke entering the queue and its hook
/// callback running gets adopted onto that earlier keystroke's event. It is
/// self-correcting (the modifier's own event arrives right after) and
/// unavoidable with this API — macOS avoids it because CGEvent flags are
/// stamped per event.
fn reconcile_modifiers(ctx: &mut HookContext) {
    let physical = physical_modifiers();
    // Phantom Ctrl only exists while AltGr is held; if LCtrl reads as up,
    // the phantom is gone (covers a phantom key-up swallowed by a secure
    // desktop transition, which would otherwise suppress CTRL_LEFT adoption
    // forever).
    if ctx.altgr_phantom_ctrl && !physical.contains(Modifiers::CTRL_LEFT) {
        ctx.altgr_phantom_ctrl = false;
    }
    // A swallowed modifier reads as up in the async key state while the
    // user still holds it; that is our own doing, not a missed release.
    for event in release_events(
        ctx.current_modifiers,
        stale_modifiers(
            ctx.current_modifiers,
            physical | ctx.swallowed_modifiers | ctx.sluiced_modifiers,
        ),
    ) {
        ctx.current_modifiers = event.modifiers;
        let _ = ctx.event_sender.send(event);
    }
    ctx.current_modifiers |=
        adoptable_modifiers(ctx.current_modifiers, physical, ctx.altgr_phantom_ctrl);
    // A Win/Alt-up swallowed by a secure desktop transition ends the hold
    // without the modifier branch observing it; clear the mask flag here so
    // the next hold gets its own mask.
    if !ctx.current_modifiers.intersects(MENU_MODIFIERS) {
        ctx.menu_mask_sent = false;
    }
    resync_sys_mods(ctx, None);
}

/// Reads again which modifiers the system has down for the sluice
/// ([`WinSluice::sys_mods`]): the async key state, without AltGr's phantom
/// Ctrl and without the caller's own paste's ([`WinSluice::own_mods`]). A
/// release the hook never heard (another desktop, a window above) is so
/// never taken for a modifier still down. Inside the hook the async state
/// lacks only the event at hand, `except`: its own state says nothing of
/// whether it is held, so its bit is left out until it reaches the system
/// ([`WinSluice::note_modifier`]).
fn resync_sys_mods(ctx: &HookContext, except: Option<u16>) {
    let Some(sluice) = &ctx.sluice else {
        return;
    };
    let read = [0xA0u16, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0x5B, 0x5C]
        .iter()
        .filter(|vk| Some(**vk) != except)
        .filter(|vk| !(ctx.altgr_phantom_ctrl && **vk == 0xA2))
        .filter(|vk| async_key_down(**vk))
        .filter_map(|vk| win_sluice::modifier_bit(*vk))
        .fold(0u8, |all, bit| all | bit);
    // The modifier at hand counts as read: its own event says where it goes.
    let at_hand = except.and_then(win_sluice::modifier_bit).unwrap_or(0);
    // A modifier of the caller's or the person's that reads up is up.
    let own = sluice.own_mods.fetch_and(read | at_hand, Ordering::SeqCst) & (read | at_hand);
    sluice
        .typed_mods
        .fetch_and(read | at_hand, Ordering::SeqCst);
    sluice.sys_mods.store(read & !own, Ordering::SeqCst);
    if except != Some(0xA2) && !async_key_down(0xA2) {
        sluice.phantom_down.store(false, Ordering::SeqCst);
    }
}

/// Reconcile modifier state from the hook thread's message loop (used on
/// session change and resume from sleep, where no input event accompanies
/// the state change).
fn reconcile_modifiers_in_context() {
    HOOK_CONTEXT.with(|ctx_cell| {
        if let Some(ctx) = ctx_cell.borrow_mut().as_mut() {
            // The release of a swallowed modifier may have happened out of
            // the hook's sight (secure desktop, suspend). Nothing vouches
            // for it being held any more, so trust the system alone here.
            ctx.swallowed_modifiers = Modifiers::empty();
            ctx.sluiced_modifiers = Modifiers::empty();
            reconcile_modifiers(ctx);
            end_unheard_presses(ctx);
            ctx.desktop_away = true;
        }
    });
}

/// The hook can no longer hear the key-ups of what is held (another
/// desktop has the input, or a window of a program at a higher integrity
/// level is in front, [`hook_hears`]): each key and button reported down is
/// reported up now, at once, whether it is still held or not, so no hotkey
/// stays pressed behind a UAC prompt or an administrator's window. Until its
/// key-up, what the hook still hears of it goes to nobody and keeps its
/// press's blocking ([`HookContext::ended`]).
fn end_unheard_presses(ctx: &mut HookContext) {
    for (vk, event) in ctx.reported.release_all(ctx.current_modifiers) {
        ctx.ended.insert(vk);
        let _ = ctx.event_sender.send(event);
    }
    // What the sluice holds gets its key-ups now: the hook may never hear
    // them, and a key must not come out down without its release.
    if let Some(mut state) = ctx.sluice.as_ref().and_then(|s| s.lock()) {
        state.end_held_presses(up_of);
    }
    // And what waits in the outbox for a window a replay reaches.
    if let Some(sluice) = &ctx.sluice {
        sluice.outbox.end_presses(
            |(k, _)| (k.vk, k.scan),
            |(k, _)| k.is_key_down,
            |(k, _)| (up_of(k), win_sluice::self_mark()),
        );
        // Nothing vouches for a modifier the person held any more.
        sluice.typed_mods.store(0, Ordering::SeqCst);
    }
    ctx.sluiced_modifiers = Modifiers::empty();
    // Their releases may never be heard either: the next press of a
    // modifier is a fresh one, not an autorepeat.
    ctx.down_mods.clear();
}

/// The hook hears our desktop again after another one had the input: every
/// key held then and not ended was let go of there (a password typed, a
/// prompt answered), so its press is forgotten; a key ended keeps its press
/// until its key-up only while it reads as held (`held`,
/// [`forget_presses_back_on_our_desktop`]).
fn back_on_our_desktop(ctx: &mut HookContext, held: impl FnMut(u16) -> bool) {
    ctx.desktop_away = false;
    forget_presses_back_on_our_desktop(&mut ctx.down_keys, &mut ctx.presses, &mut ctx.ended, held);
}

/// Whether the key of `vk` is held now, as the system's async key state
/// says, for a key ended while the hook couldn't hear it
/// ([`HookContext::ended`]). Read only once the hook hears again, on our
/// desktop, where the reading is the keyboard's. A mouse button counts as
/// held: the async state reads the physical buttons, not the logical ones
/// the hook names where the buttons are swapped, so its press waits for
/// its release as before.
fn ended_key_held(vk: u16) -> bool {
    if matches!(
        VIRTUAL_KEY(vk),
        VK_LBUTTON | VK_RBUTTON | VK_MBUTTON | VK_XBUTTON1 | VK_XBUTTON2
    ) {
        return true;
    }
    async_key_down(vk)
}

/// Whether the system's async key state has the key of `vk` down: what
/// went past every hook, from the keyboard or injected.
#[cfg(not(test))]
pub(super) fn async_key_down(vk: u16) -> bool {
    use windows::Win32::UI::Input::KeyboardAndMouse::GetAsyncKeyState;
    // SAFETY: a plain query of a key's state.
    let state = unsafe { GetAsyncKeyState(i32::from(vk)) };
    state as u16 & 0x8000 != 0
}

/// A test's async key state: what its events let past the hook.
#[cfg(test)]
pub(super) fn async_key_down(vk: u16) -> bool {
    fakes::ASYNC_DOWN.with(|d| d.borrow().contains(&vk))
}

/// What a test makes the system say: the async key state, whether the
/// hook hears, which windows are this process's.
#[cfg(test)]
pub(super) mod fakes {
    use std::cell::{Cell, RefCell};
    use std::collections::HashSet;

    use crate::platform::state::Hearing;

    thread_local! {
        pub(crate) static ASYNC_DOWN: RefCell<HashSet<u16>> = RefCell::new(HashSet::new());
        pub(crate) static HEARING: Cell<Option<Hearing>> = const { Cell::new(None) };
        pub(crate) static OUR_WINDOWS: RefCell<HashSet<isize>> = RefCell::new(HashSet::new());
        /// How far the outbox's clock runs ahead of the real one.
        pub(crate) static AHEAD: Cell<std::time::Duration> = const { Cell::new(std::time::Duration::ZERO) };
    }

    /// Back to a keyboard with nothing down, a hook that hears and no
    /// window of ours.
    pub(crate) fn reset() {
        ASYNC_DOWN.with(|d| d.borrow_mut().clear());
        HEARING.with(|h| h.set(None));
        OUR_WINDOWS.with(|w| w.borrow_mut().clear());
        AHEAD.with(|a| a.set(std::time::Duration::ZERO));
    }
}

/// How often the message loop asks whether the hook still hears the keys,
/// while something is reported down.
const HEARING_LOOK_EVERY: Duration = Duration::from_millis(100);

/// The message loop's look: where something is reported down and the hook
/// can't hear its key-up any more, it is reported up now; back on our
/// desktop, the presses of before are forgotten, and once the hook hears
/// again, so is that of a key ended meanwhile that reads up. Taking this one
/// call out of the loop leaves a lost key-up to the key's next key-up, as
/// before.
fn look_at_hearing() {
    HOOK_CONTEXT.with(|cell| {
        if let Some(ctx) = cell.borrow_mut().as_mut() {
            // A modifier down counts too: no key reports it, and its
            // release may go where the hook doesn't hear it.
            if !ctx.reported.any()
                && !ctx.desktop_away
                && ctx.ended.is_empty()
                && ctx.down_mods.is_empty()
            {
                return;
            }
            let heard_in = ctx.heard_in;
            settle_hearing(ctx, hook_hears(heard_in), ended_key_held);
        }
    });
}

/// What follows from `hearing` for what is reported down; `held` reads
/// whether a key ended meanwhile is still held.
fn settle_hearing(ctx: &mut HookContext, hearing: Hearing, held: impl FnMut(u16) -> bool) {
    match hearing {
        Hearing::Yes => {
            if ctx.desktop_away {
                back_on_our_desktop(ctx, held);
            } else {
                forget_ended_keys_read_up(
                    &mut ctx.down_keys,
                    &mut ctx.presses,
                    &mut ctx.ended,
                    held,
                );
            }
        }
        Hearing::OtherDesktop => {
            end_unheard_presses(ctx);
            ctx.desktop_away = true;
        }
        Hearing::WindowAbove => end_unheard_presses(ctx),
    }
}

/// Whether the hook hears the keys now ([`hearing`]), its last event having
/// come while `heard_in` was in front.
fn hook_hears(heard_in: Option<isize>) -> Hearing {
    #[cfg(test)]
    if let Some(hearing) = fakes::HEARING.with(std::cell::Cell::get) {
        return hearing;
    }
    if !on_input_desktop() {
        return Hearing::OtherDesktop;
    }
    let front = front_window();
    hearing(true, front, heard_in, front_rights(), || {
        front.is_some_and(refuses_our_messages)
    })
}

/// The window in front, by its handle's value; `None` where there is none.
pub(super) fn front_window() -> Option<isize> {
    use windows::Win32::UI::WindowsAndMessaging::GetForegroundWindow;
    // SAFETY: no arguments; a null handle means no window in front.
    let window = unsafe { GetForegroundWindow() };
    (!window.is_invalid()).then_some(window.0 as isize)
}

/// Whether Windows refuses `window` a message from us (UIPI: its program is
/// at a higher integrity level, as UIPI judges it): our own registered
/// message ([`hearing_probe`]) posted to it fails with access denied. It
/// refuses our hook its keys by the same rule. Any other failure (a window
/// gone since) and a probe that couldn't be registered say nothing.
pub(super) fn refuses_our_messages(window: isize) -> bool {
    use windows::Win32::Foundation::{E_ACCESSDENIED, LPARAM, WPARAM};
    use windows::Win32::UI::WindowsAndMessaging::PostMessageW;
    let Some(probe) = hearing_probe() else {
        return false;
    };
    // SAFETY: the probe carries nothing; no window but one of this listener
    // knows it, so any other ignores it.
    let posted = unsafe {
        PostMessageW(
            HWND(window as *mut std::ffi::c_void),
            probe,
            WPARAM(0),
            LPARAM(0),
        )
    };
    // E_ACCESSDENIED is ERROR_ACCESS_DENIED as the windows crate gives it.
    posted.is_err_and(|e| e.code() == E_ACCESSDENIED)
}

/// The message [`refuses_our_messages`] posts, registered once; `None`
/// where it can't be registered. A registered message, unlike `WM_NULL`
/// and the other messages below `WM_USER` that UIPI always lets through,
/// is refused to a window above us unless its program allowed it.
fn hearing_probe() -> Option<u32> {
    use std::sync::OnceLock;
    use windows::Win32::UI::WindowsAndMessaging::RegisterWindowMessageW;
    static PROBE: OnceLock<u32> = OnceLock::new();
    // SAFETY: a constant, NUL-terminated name.
    let probe = *PROBE.get_or_init(|| unsafe {
        RegisterWindowMessageW(windows::core::w!("handy-keys.hearing-probe"))
    });
    (probe != 0).then_some(probe)
}

/// Whether the desktop that gets the input is this thread's. One that can't
/// be opened (the secure desktop) isn't.
pub(super) fn on_input_desktop() -> bool {
    use windows::Win32::System::StationsAndDesktops::{
        CloseDesktop, GetThreadDesktop, GetUserObjectInformationW, OpenInputDesktop,
        DESKTOP_CONTROL_FLAGS, DESKTOP_READOBJECTS, UOI_NAME,
    };
    use windows::Win32::System::Threading::GetCurrentThreadId;

    fn name_of(desktop: windows::Win32::System::StationsAndDesktops::HDESK) -> Option<Vec<u16>> {
        let mut name = [0u16; 128];
        let mut needed = 0u32;
        // SAFETY: the buffer is as long as said; the handle is valid.
        unsafe {
            GetUserObjectInformationW(
                HANDLE(desktop.0),
                UOI_NAME,
                Some(name.as_mut_ptr().cast()),
                std::mem::size_of_val(&name) as u32,
                Some(&mut needed),
            )
        }
        .ok()?;
        let len = name.iter().position(|&c| c == 0).unwrap_or(name.len());
        Some(name[..len].to_vec())
    }

    // SAFETY: the input desktop's handle is closed before returning; the
    // thread's own needs no closing.
    unsafe {
        let Ok(input) = OpenInputDesktop(DESKTOP_CONTROL_FLAGS(0), false, DESKTOP_READOBJECTS)
        else {
            return false;
        };
        let input_name = name_of(input);
        let _ = CloseDesktop(input);
        let ours = GetThreadDesktop(GetCurrentThreadId())
            .ok()
            .and_then(name_of);
        match (input_name, ours) {
            (Some(input), Some(ours)) => input == ours,
            // Named neither: nothing says it isn't ours.
            _ => true,
        }
    }
}

/// What the process of the window in front says of its integrity level,
/// against ours.
pub(super) fn front_rights() -> FrontRights {
    use windows::Win32::Foundation::{CloseHandle, E_ACCESSDENIED};
    use windows::Win32::System::Threading::{
        GetCurrentProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION,
    };
    use windows::Win32::UI::WindowsAndMessaging::{GetForegroundWindow, GetWindowThreadProcessId};

    // SAFETY: every handle is checked before use and closed before returning;
    // the pseudo-handle of GetCurrentProcess needs no closing.
    unsafe {
        let Ok(ours) = integrity_level(GetCurrentProcess()) else {
            return FrontRights::Unknown;
        };
        let window = GetForegroundWindow();
        if window.is_invalid() {
            return FrontRights::Unknown;
        }
        let mut process_id = 0u32;
        if GetWindowThreadProcessId(window, Some(&mut process_id)) == 0 {
            return FrontRights::Unknown;
        }
        let theirs =
            OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, false, process_id).and_then(|process| {
                let level = integrity_level(process);
                let _ = CloseHandle(process);
                level
            });
        match theirs {
            Ok(theirs) => FrontRights::Levels { ours, theirs },
            Err(e) if e.code() == E_ACCESSDENIED => FrontRights::Refused,
            Err(_) => FrontRights::Unknown,
        }
    }
}

/// The integrity level of `process` (`0x2000` for an ordinary program,
/// `0x3000` for one run as administrator).
///
/// # Safety
/// `process` must be a valid handle with `PROCESS_QUERY_LIMITED_INFORMATION`.
unsafe fn integrity_level(process: HANDLE) -> windows::core::Result<u32> {
    use windows::Win32::Foundation::CloseHandle;
    use windows::Win32::Security::{
        GetSidSubAuthority, GetSidSubAuthorityCount, GetTokenInformation, TokenIntegrityLevel,
        TOKEN_MANDATORY_LABEL, TOKEN_QUERY,
    };
    use windows::Win32::System::Threading::OpenProcessToken;

    let mut token = HANDLE::default();
    OpenProcessToken(process, TOKEN_QUERY, &mut token)?;
    // A TOKEN_MANDATORY_LABEL followed by the SID it points to; a SID is at
    // most 68 bytes. u64 elements keep the buffer aligned for the struct.
    let mut buffer = [0u64; 16];
    let mut written = 0u32;
    let queried = GetTokenInformation(
        token,
        TokenIntegrityLevel,
        Some(buffer.as_mut_ptr().cast()),
        std::mem::size_of_val(&buffer) as u32,
        &mut written,
    );
    let _ = CloseHandle(token);
    queried?;
    let sid = (*buffer.as_ptr().cast::<TOKEN_MANDATORY_LABEL>()).Label.Sid;
    let count = u32::from(*GetSidSubAuthorityCount(sid));
    Ok(*GetSidSubAuthority(sid, count.saturating_sub(1)))
}

/// Wndproc for the watcher window. (The `windows` crate's DefWindowProcW is
/// a generic Rust wrapper, so it cannot be used as lpfnWndProc directly.)
///
/// Handles both delivery modes together with the drain loop: the drain loop
/// covers posted delivery of WM_WTSSESSION_CHANGE (what Windows 11 26200
/// does, verified live), while this path covers builds that deliver it via
/// SendMessage, which bypasses the message queue — and WM_POWERBROADCAST,
/// which is documented as always sent. Double handling on the posted path is
/// harmless: the second reconcile finds nothing stale, and re-install
/// requests coalesce through REINSTALL_REQUESTED. The re-install itself
/// stays on the message loop, which owns the hook handles; this wndproc only
/// requests it.
unsafe extern "system" fn watcher_wndproc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    match msg {
        WM_WTSSESSION_CHANGE => match wparam.0 {
            WTS_SESSION_LOCK => reconcile_modifiers_in_context(),
            WTS_SESSION_UNLOCK | WTS_CONSOLE_CONNECT | WTS_REMOTE_CONNECT => {
                reconcile_modifiers_in_context();
                REINSTALL_REQUESTED.with(|flag| flag.set(true));
            }
            _ => {}
        },
        // Resume from sleep/hibernate: Windows can silently drop LL hooks
        // across a suspend (Handy #1620), and key-ups from before the
        // suspend are long gone -- re-arm the hooks and reconcile.
        WM_POWERBROADCAST => {
            if matches!(wparam.0, PBT_APMRESUMESUSPEND | PBT_APMRESUMEAUTOMATIC) {
                reconcile_modifiers_in_context();
                REINSTALL_REQUESTED.with(|flag| flag.set(true));
            }
        }
        _ => {}
    }
    DefWindowProcW(hwnd, msg, wparam, lparam)
}

/// Create a hidden top-level window that watches WTS session changes and
/// power (suspend/resume) broadcasts. Top-level, not message-only, is load-
/// bearing: broadcast messages such as WM_POWERBROADCAST are never delivered
/// to message-only windows. Without WS_VISIBLE it has no taskbar or Alt-Tab
/// presence. WM_WTSSESSION_CHANGE is posted to it and picked out of the
/// queue by `drain_thread_messages` (verified live: lock 0x7 and unlock 0x8
/// both arrive); WM_POWERBROADCAST is sent and lands in `watcher_wndproc`.
///
/// Returns None on failure. Non-fatal: hooks still work, and stale modifiers
/// are still corrected lazily by `reconcile_modifiers` on the next key event.
unsafe fn create_watcher_window() -> Option<HWND> {
    let class_name: Vec<u16> = "HandyKeysSystemWatcher\0".encode_utf16().collect();
    let wnd_class = WNDCLASSW {
        lpfnWndProc: Some(watcher_wndproc),
        lpszClassName: PCWSTR(class_name.as_ptr()),
        ..Default::default()
    };
    // May fail with ERROR_CLASS_ALREADY_EXISTS (e.g. a second listener in the
    // same process); CreateWindowExW below still succeeds against the
    // existing class, so the result is deliberately ignored.
    RegisterClassW(&wnd_class);

    let hwnd = CreateWindowExW(
        WINDOW_EX_STYLE::default(),
        PCWSTR(class_name.as_ptr()),
        PCWSTR::null(),
        WINDOW_STYLE::default(),
        0,
        0,
        0,
        0,
        None,
        None,
        None,
        None,
    )
    .ok()?;

    if WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION).is_err() {
        let _ = DestroyWindow(hwnd);
        return None;
    }

    Some(hwnd)
}

/// Clean up the watcher window. Must run on the creating thread.
unsafe fn destroy_watcher_window(hwnd: HWND) {
    let _ = WTSUnRegisterSessionNotification(hwnd);
    let _ = DestroyWindow(hwnd);
}

/// Re-install the low-level hooks, defensively: Windows silently removes an LL
/// hook whose callback exceeds its timeout budget, and a session away from the
/// interactive desktop or a suspend/resume cycle is a common moment for that
/// to surface (Handy #1620). (Note lock/unlock does NOT inherently invalidate
/// hooks -- they survived it in live testing.)
///
/// The replacements are installed before the old hooks are removed, so a
/// failure never leaves us hook-less. No messages are pumped between install
/// and unhook, so no event is delivered twice.
unsafe fn reinstall_hooks(kb_hook: &mut HHOOK, mouse_hook: &mut HHOOK) -> bool {
    let new_kb = match SetWindowsHookExW(WH_KEYBOARD_LL, Some(keyboard_hook_proc), None, 0) {
        Ok(h) => h,
        Err(_) => return false,
    };
    let new_mouse = match SetWindowsHookExW(WH_MOUSE_LL, Some(mouse_hook_proc), None, 0) {
        Ok(h) => h,
        Err(_) => {
            let _ = UnhookWindowsHookEx(new_kb);
            return false;
        }
    };
    let _ = UnhookWindowsHookEx(*kb_hook);
    let _ = UnhookWindowsHookEx(*mouse_hook);
    *kb_hook = new_kb;
    *mouse_hook = new_mouse;
    true
}

/// Internal listener state returned to KeyboardListener
pub(crate) struct WindowsListenerState {
    pub event_receiver: mpsc::Receiver<KeyEvent>,
    pub thread_handle: Option<JoinHandle<()>>,
    pub running: Arc<AtomicBool>,
    pub blocking_hotkeys: Option<BlockingHotkeys>,
    /// The sluice, when the listener applies tap-through hotkeys.
    pub sluice: Option<Arc<dyn SluiceControl>>,
}

/// Spawn a Windows low-level keyboard hook listener
pub(crate) fn spawn(
    blocking_hotkeys: Option<BlockingHotkeys>,
    tap: Option<TapConfig>,
) -> Result<WindowsListenerState> {
    let (tx, rx) = mpsc::channel();
    let running = Arc::new(AtomicBool::new(true));
    let thread_running = Arc::clone(&running);
    let thread_blocking = blocking_hotkeys.clone();
    let tap_through = tap.map(|config| {
        let shared = Arc::new(TapShared::with_pause(Arc::clone(&config.paused)));
        tap_through::spawn_deadline_watcher(
            Arc::clone(&shared),
            Arc::clone(&running),
            Arc::clone(&config.report),
        );
        WinTap {
            hotkeys: config.hotkeys,
            shared,
            report: config.report,
        }
    });

    // The sluice comes with the tap-through state: both need a blocking
    // hook. A 32-bit build has no room for its marks and goes without.
    let sluice: Option<WinSluiceArc> = tap_through
        .as_ref()
        .filter(|_| win_sluice::has_room_for_tag())
        .map(|_| {
            let shared = WinSluice::new(Looks::SYSTEM);
            let watched = Arc::clone(&shared);
            let watching = Arc::clone(&running);
            thread::spawn(move || win_sluice::run_watcher(watched, watching));
            shared
        });
    let control: Option<Arc<dyn SluiceControl>> = sluice
        .as_ref()
        .map(|s| Arc::new(WinSluiceControl(Arc::clone(s))) as Arc<dyn SluiceControl>);

    let has_sluice = sluice.is_some();
    let handle = thread::spawn(move || {
        // Initialize thread-local hook context
        HOOK_CONTEXT.with(|ctx| {
            *ctx.borrow_mut() = Some(HookContext {
                event_sender: tx,
                current_modifiers: Modifiers::empty(),
                blocking_hotkeys: thread_blocking,
                altgr_phantom_ctrl: false,
                menu_mask_sent: false,
                swallowed_modifiers: Modifiers::empty(),
                tap_through,
                down_keys: HashSet::new(),
                presses: PressBlocking::default(),
                reported: ReportedDown::default(),
                ended: HashSet::new(),
                desktop_away: false,
                heard_in: None,
                replay: Vec::new(),
                sluice,
                sluiced_modifiers: Modifiers::empty(),
                down_mods: HashSet::new(),
                sluice_out: Vec::new(),
                reach_seen: None,
                win_copied: false,
                lock_screen: false,
            });
        });

        // Install the low-level keyboard hook
        let kb_hook =
            unsafe { SetWindowsHookExW(WH_KEYBOARD_LL, Some(keyboard_hook_proc), None, 0) };

        let mut kb_hook = match kb_hook {
            Ok(h) => h,
            Err(e) => {
                eprintln!("Failed to install keyboard hook: {:?}", e);
                return;
            }
        };

        // Install the low-level mouse hook
        let mouse_hook = unsafe { SetWindowsHookExW(WH_MOUSE_LL, Some(mouse_hook_proc), None, 0) };

        let mut mouse_hook = match mouse_hook {
            Ok(h) => h,
            Err(e) => {
                eprintln!("Failed to install mouse hook: {:?}", e);
                // Clean up keyboard hook before returning
                unsafe {
                    let _ = UnhookWindowsHookEx(kb_hook);
                }
                return;
            }
        };

        // Watch for session changes (Win+L lock/unlock, RDP connect) and
        // suspend/resume: the secure desktop swallows key-up events, so
        // modifier state must be reconciled when the session comes back, and
        // Windows can silently drop LL hooks across a sleep, so they are
        // re-armed on resume.
        let watcher_hwnd = unsafe { create_watcher_window() };

        // The sluice's gate shuts at every change of the focus, so a key
        // typed into a password field the focus just moved to is never
        // held on an answer about the field before.
        let focus_hooks = if has_sluice {
            unsafe { watch_focus() }
        } else {
            Vec::new()
        };

        // Message loop - required for low-level hooks to function.
        // Keep the short timeout so shutdown polling behavior remains unchanged.
        let mut msg = MSG::default();
        let mut last_hearing_look = std::time::Instant::now();
        loop {
            // Check if we should stop
            if !thread_running.load(Ordering::SeqCst) {
                break;
            }

            // Process all pending messages
            let outcome = drain_thread_messages(&mut msg);
            if outcome.quit {
                break;
            }
            if outcome.reconcile {
                reconcile_modifiers_in_context();
            }
            // While something is reported down: does the hook still hear
            // its key-up? (A218: this call is the one place to take out.)
            if last_hearing_look.elapsed() >= HEARING_LOOK_EVERY {
                last_hearing_look = std::time::Instant::now();
                look_at_hearing();
            }
            // The wndproc requests re-installs for messages that arrive via
            // SendMessage (dispatched inside PeekMessageW, never seen by the
            // drain loop) -- WM_POWERBROADCAST always, WM_WTSSESSION_CHANGE
            // on builds that send rather than post it.
            if outcome.reinstall_hooks || take_reinstall_request() {
                unsafe {
                    if reinstall_hooks(&mut kb_hook, &mut mouse_hook) {
                        // At most a few lines per unlock/resume, and it makes
                        // the re-arm observable in the field.
                        eprintln!("handy-keys: re-armed hooks after session/power change");
                    } else {
                        // Keep the old hooks: they usually still work (the
                        // reinstall is defensive hardening, not a repair).
                        eprintln!(
                            "handy-keys: failed to re-install hooks after session/power change"
                        );
                    }
                }
            }

            // Wait for messages or timeout — unlike thread::sleep, this returns
            // immediately when a message arrives, so hook callbacks are never delayed.
            wait_for_message_or_timeout(HOOK_LOOP_TIMEOUT_MS);
        }

        // Clean up the watcher window, then the hooks
        if let Some(hwnd) = watcher_hwnd {
            unsafe {
                destroy_watcher_window(hwnd);
            }
        }
        unsafe {
            let _ = UnhookWindowsHookEx(kb_hook);
            let _ = UnhookWindowsHookEx(mouse_hook);
            for hook in focus_hooks {
                let _ = windows::Win32::UI::Accessibility::UnhookWinEvent(hook);
            }
        }

        // Clear thread-local state
        HOOK_CONTEXT.with(|ctx| {
            *ctx.borrow_mut() = None;
        });
    });

    Ok(WindowsListenerState {
        event_receiver: rx,
        thread_handle: Some(handle),
        running,
        blocking_hotkeys,
        sluice: control,
    })
}

/// Watches the focus and the window in front (out of context: the events
/// come through this thread's message loop): each change shuts the
/// sluice's gate ([`focus_moved`]).
unsafe fn watch_focus() -> Vec<windows::Win32::UI::Accessibility::HWINEVENTHOOK> {
    use windows::Win32::UI::Accessibility::SetWinEventHook;
    use windows::Win32::UI::WindowsAndMessaging::{
        EVENT_OBJECT_FOCUS, EVENT_SYSTEM_FOREGROUND, WINEVENT_OUTOFCONTEXT, WINEVENT_SKIPOWNPROCESS,
    };
    [EVENT_OBJECT_FOCUS, EVENT_SYSTEM_FOREGROUND]
        .into_iter()
        .map(|event| {
            SetWinEventHook(
                event,
                event,
                None,
                Some(focus_moved),
                0,
                0,
                WINEVENT_OUTOFCONTEXT | WINEVENT_SKIPOWNPROCESS,
            )
        })
        .filter(|hook| !hook.is_invalid())
        .collect()
}

/// The focus moved, or another window came to the front: the application
/// may have moved the focus itself, into a password field say. What is
/// typed from now on waits behind what is held until the caller's next
/// look at the field with the focus ([`SluiceGate::pend`]), so nothing
/// typed overtakes what was typed before it and nothing held goes into the
/// field ahead of the look: where the look finds a password field, or says
/// nothing within [`crate::sluice::PENDING_FOR`], what was typed since goes
/// into it alone and what was held before keeps waiting ([`settle_split`]).
/// Only the window in front counts, and none of this process's (its
/// WebView2's windows are other processes' children of ours,
/// [`focus_counts`]). Focus events in a row wait [`crate::sluice::PENDING_FOR`]
/// from the first of them, not from each.
///
/// The person's own Tab from a user name into a password field moves no
/// focus while the sluice holds: the Tab is held like any key, and what is
/// typed after it waits behind it; replayed in order, the Tab moves the
/// focus and what was typed after it lands in the password field, the
/// field it was typed for.
unsafe extern "system" fn focus_moved(
    _hook: windows::Win32::UI::Accessibility::HWINEVENTHOOK,
    _event: u32,
    window: windows::Win32::Foundation::HWND,
    _object: i32,
    _child: i32,
    _thread: u32,
    _time: u32,
) {
    HOOK_CONTEXT.with(|cell| {
        if let Ok(ctx) = cell.try_borrow() {
            if let Some(sluice) = ctx.as_ref().and_then(|ctx| ctx.sluice.as_ref()) {
                let front = (sluice.looks.front)();
                if let Some(front) = front.filter(|f| focus_counts(window.0 as isize, Some(*f))) {
                    let now = Instant::now();
                    if let Some(mut state) = sluice.lock() {
                        // The wait of the focus events before is over: the
                        // last look decided what was typed during it,
                        // before a new wait begins.
                        if !sluice.shared.gate.pending_for(Some(front), now) {
                            let settled = settle_split(sluice, &mut state, now);
                            if !settled.is_empty() {
                                // Sent by the watcher, never under a lock.
                                sluice.push_numbered(
                                    settled
                                        .into_iter()
                                        .map(|replay| crate::sluice::Numbered { seq: 0, replay })
                                        .collect(),
                                );
                            }
                        }
                        state.split_here();
                    }
                    sluice.shared.gate.pend(front, now);
                    sluice.shared.wake.notify_all();
                }
            }
        }
    });
}

/// Whether a focus event of `window` speaks of the window in front:
/// its top-level window is `front` and none of this process's.
fn focus_counts(window: isize, front: Option<isize>) -> bool {
    if window == 0 {
        return false;
    }
    let root = root_of(window);
    Some(root) == front && !is_ours(root)
}

/// The top-level window of `window`.
#[cfg(not(test))]
fn root_of(window: isize) -> isize {
    use windows::Win32::UI::WindowsAndMessaging::{GetAncestor, GA_ROOT};
    // SAFETY: a query on a window handle; a stale one gives none.
    let root = unsafe { GetAncestor(HWND(window as *mut std::ffi::c_void), GA_ROOT) };
    if root.0.is_null() {
        window
    } else {
        root.0 as isize
    }
}

#[cfg(test)]
fn root_of(window: isize) -> isize {
    window
}

/// Whether a top-level window is this process's.
#[cfg(not(test))]
fn is_ours(window: isize) -> bool {
    use windows::Win32::UI::WindowsAndMessaging::GetWindowThreadProcessId;
    let mut pid = 0u32;
    // SAFETY: a query on a window handle into a local.
    unsafe { GetWindowThreadProcessId(HWND(window as *mut std::ffi::c_void), Some(&mut pid)) };
    pid != 0 && pid == std::process::id()
}

#[cfg(test)]
fn is_ours(window: isize) -> bool {
    fakes::OUR_WINDOWS.with(|w| w.borrow().contains(&window))
}

/// Low-level keyboard hook callback
///
/// This function is called by Windows for every keyboard event system-wide.
/// It must return quickly to avoid input lag.
unsafe extern "system" fn keyboard_hook_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    // If code < 0, we must pass to next hook without processing
    if code < 0 {
        return CallNextHookEx(None, code, wparam, lparam);
    }

    let mut should_block = false;
    let mut needs_mask = false;

    // Process the keyboard event
    HOOK_CONTEXT.with(|ctx_cell| {
        let mut ctx_ref = ctx_cell.borrow_mut();
        if let Some(ctx) = ctx_ref.as_mut() {
            // Extract key information from KBDLLHOOKSTRUCT
            let kb_struct = &*(lparam.0 as *const KBDLLHOOKSTRUCT);
            // A key event heard: the hook hears the window in front.
            ctx.heard_in = front_window();
            let vk_code = kb_struct.vkCode as u16;
            let scan_code = kb_struct.scanCode;
            let is_extended = (kb_struct.flags.0 & LLKHF_EXTENDED.0) != 0;

            let is_key_down = matches!(wparam.0 as u32, WM_KEYDOWN | WM_SYSKEYDOWN);
            // Injected by a program (DanyWhere's own paste, an on-screen
            // keyboard, a Unicode character's VK_PACKET): the sluice holds
            // it only where its config holds the caller's own events, since
            // Windows doesn't say which program sent it.
            let injected = (kb_struct.flags.0 & LLKHF_INJECTED.0) != 0;
            // Only the caller's own injected events pass the sluice as
            // such; another program's (a remapping tool, an on-screen
            // keyboard) are typed keys, held in order with the others.
            let own_injection = injected
                && ctx
                    .sluice
                    .as_ref()
                    .is_some_and(|s| s.is_own_injection(kb_struct.dwExtraInfo));
            let injection = if !injected {
                Injection::Typed
            } else if own_injection {
                Injection::Own
            } else {
                Injection::Foreign
            };

            // What the sluice let out from outside the hook: never judged
            // again; the last of a replay ends its draining.
            if let Some(seq) = win_sluice::seq_of(kb_struct.dwExtraInfo) {
                // AltGr's phantom Ctrl let out again is AltGr's, not Ctrl.
                if is_altgr_phantom_ctrl(vk_code, scan_code) {
                    ctx.altgr_phantom_ctrl = is_key_down;
                }
                sluice_replayed(ctx, seq);
                return;
            }

            // Our own injected menu mask: pass it through untouched. It
            // exists solely for the shell's benefit and must not update
            // modifier state, trigger reconciliation, or be emitted.
            if vk_code == MENU_MASK_VK && kb_struct.dwExtraInfo == MENU_MASK_EXTRA_INFO {
                return;
            }

            // What we sent on (a tapped tap-through key, what the sluice let
            // out, a modifier around a key): its original was judged already.
            // The caller's own keys pass too.
            let self_mark = win_sluice::self_mark();
            if kb_struct.dwExtraInfo == self_mark || kb_struct.dwExtraInfo == REPLAY_EXTRA_INFO {
                if kb_struct.dwExtraInfo == self_mark && is_altgr_phantom_ctrl(vk_code, scan_code) {
                    ctx.altgr_phantom_ctrl = is_key_down;
                }
                return;
            }
            let ts = Duration::from_millis(u64::from(kb_struct.time));
            let this_key = HeldKey {
                vk: vk_code,
                scan: kb_struct.scanCode,
                extended: is_extended,
                is_key_down,
                mods: None,
                window: None,
                // Typed now: for the field the looks know of now.
                secrets: ctx.sluice.as_ref().map_or(0, |s| s.shared.gate.secrets()),
                waited: None,
            };

            // On AltGr layouts Windows synthesizes a Left Ctrl press/release
            // around every Right Alt event (captured live on UK layout:
            // identical timestamps, scancode 0x21D). Drop it entirely — no
            // modifier update, no emit — so AltGr+key reads as OptRight
            // only. The event is still passed down the hook chain.
            if is_altgr_phantom_ctrl(vk_code, scan_code) {
                ctx.altgr_phantom_ctrl = is_key_down;
                // The sluice holds it with its Right Alt, in order, so the
                // two come out as AltGr together.
                let part = press_part(&mut ctx.down_mods, PHANTOM_DOWN, is_key_down);
                should_block = sluice_key(ctx, PHANTOM_CTRL_ID, part, None, this_key, injection);
                return;
            }

            // Check if this is a modifier key
            if let Some(modifier) = vk_to_modifier(vk_code) {
                // A modifier change while a tap-through key is held back:
                // the key goes out first, as a tap.
                let flushed = ctx
                    .tap_through
                    .as_ref()
                    .and_then(|tt| tt.on_other_input(ts));
                let prev_modifiers = ctx.current_modifiers;

                // Update modifier state
                if is_key_down {
                    ctx.current_modifiers |= modifier;
                } else {
                    ctx.current_modifiers &= !modifier;
                }

                // Unchanged modifiers mean an autorepeat (or a release we
                // already accounted for): nothing to decide and nothing to
                // emit.
                let changed = ctx.current_modifiers != prev_modifiers;

                // A press that completes a modifier-only hotkey is blocked,
                // and so are its autorepeats and its release. A release is
                // blocked only then: the app must see the release of every
                // press it saw, or the modifier stays down system-wide.
                let completes_hotkey = is_key_down
                    && changed
                    && should_block_hotkey(&ctx.blocking_hotkeys, ctx.current_modifiers, None);
                should_block = swallow_modifier_event(
                    &mut ctx.swallowed_modifiers,
                    modifier,
                    is_key_down,
                    completes_hotkey,
                );

                // Windows' modifiers are events of their own: the sluice
                // holds them in order with the keys, or a held key would
                // come out without its Shift.
                let part = press_part(&mut ctx.down_mods, vk_code, is_key_down);
                resync_sys_mods(ctx, Some(vk_code));
                if !should_block && flushed.is_none() {
                    should_block =
                        sluice_key(ctx, u32::from(vk_code), part, None, this_key, injection);
                    if should_block && is_key_down {
                        ctx.sluiced_modifiers |= modifier;
                    }
                }
                if !is_key_down {
                    ctx.sluiced_modifiers &= !modifier;
                    if modifier.intersects(Modifiers::CMD) {
                        ctx.win_copied = false;
                    }
                }

                if changed {
                    // A blocked modifier press (the Shift of a Win+Shift
                    // modifier-only hotkey) is as invisible to the shell as
                    // a blocked regular key, so it needs the same mask.
                    if needs_menu_mask(should_block, ctx.current_modifiers, ctx.menu_mask_sent) {
                        ctx.menu_mask_sent = true;
                        needs_mask = true;
                    }

                    let _ = ctx.event_sender.send(KeyEvent {
                        modifiers: ctx.current_modifiers,
                        key: None,
                        is_key_down,
                        changed_modifier: Some(modifier),
                    });
                }

                // The hold ends once no Win/Alt modifier remains held; the
                // next hold gets a fresh mask.
                if !ctx.current_modifiers.intersects(MENU_MODIFIERS) {
                    ctx.menu_mask_sent = false;
                }

                if let Some(flushed) = flushed {
                    let follow = (!should_block).then_some(this_key);
                    if !sluice_tap(ctx, &flushed.events, follow) {
                        ctx.replay.extend(flushed.events);
                        if follow.is_some() {
                            // It follows the held-back key as a copy.
                            ctx.replay.push(this_key);
                        }
                    }
                    should_block = should_block || follow.is_some();
                }
            } else {
                // Non-modifier key: reconcile tracked modifiers against the
                // physical keyboard first, so a key-up missed during a secure
                // desktop transition can't stick a modifier onto this event.
                // (Not done for modifier events: inside a low-level hook the
                // async key state does not yet include the in-flight change,
                // so reconciling there would fight the toggle logic above.)
                reconcile_modifiers(ctx);

                if let Some(key) = map_key(vk_code, scan_code, is_extended) {
                    let part = press_part(&mut ctx.down_keys, vk_code, is_key_down);
                    if let Some(block) = ended_key_event(ctx, vk_code, is_key_down) {
                        should_block = block;
                        return;
                    }
                    let outcome = ctx.tap_through.as_ref().map(|tt| {
                        let matched = if part == PressPart::Down {
                            tap_through::lookup(&tt.hotkeys, ctx.current_modifiers, Some(key))
                        } else {
                            None
                        };
                        tt.on_key(vk_code, part, matched, ts, this_key)
                    });
                    let (flushed, current) = match outcome {
                        Some(o) => (o.flush, o.current),
                        None => (None, Current::Undecided),
                    };
                    let tap_flushed = flushed.is_some();
                    // Regular key event: its press decides.
                    should_block = match current {
                        Current::Block => true,
                        Current::Pass => false,
                        Current::Undecided => {
                            let matches = should_block_hotkey(
                                &ctx.blocking_hotkeys,
                                ctx.current_modifiers,
                                Some(key),
                            );
                            ctx.presses.decide(vk_code, press_phase(part), matches)
                        }
                    };
                    if let Some(flushed) = flushed {
                        let follow = (!should_block).then_some(this_key);
                        if !sluice_tap(ctx, &flushed.events, follow) {
                            ctx.replay.extend(flushed.events);
                            if follow.is_some() {
                                // It follows the held-back key as a copy.
                                ctx.replay.push(this_key);
                            }
                        }
                        should_block = should_block || follow.is_some();
                    }

                    // A hotkey of the caller may close the sluice; any other
                    // key no hotkey claimed is the sluice's to judge.
                    // The release or repeat of a press the sluice holds (a
                    // tapped tap-through key's, say) stays with its press.
                    if current == Current::Pass && part != PressPart::Down && !should_block {
                        should_block = sluice_key(
                            ctx,
                            u32::from(vk_code),
                            part,
                            Some(key),
                            this_key,
                            injection,
                        );
                    }
                    if current == Current::Undecided {
                        if should_block {
                            if part == PressPart::Down && !injected {
                                close_sluice_on_trigger(ctx, key);
                            }
                        } else if !tap_flushed {
                            should_block = sluice_key(
                                ctx,
                                u32::from(vk_code),
                                part,
                                Some(key),
                                this_key,
                                injection,
                            );
                        }
                    }

                    // The shell can no longer see the key we are about to
                    // swallow; without a substitute, releasing Win/Alt would
                    // read as a lone tap and open the Start menu (#917).
                    if needs_menu_mask(should_block, ctx.current_modifiers, ctx.menu_mask_sent) {
                        ctx.menu_mask_sent = true;
                        needs_mask = true;
                    }

                    ctx.reported.note(vk_code, key, is_key_down);
                    let _ = ctx.event_sender.send(KeyEvent {
                        modifiers: ctx.current_modifiers,
                        key: Some(key),
                        is_key_down,
                        changed_modifier: None,
                    });
                } else {
                    // A key no name is known for (an IME's, a vendor's): the
                    // sluice holds it all the same, so it keeps its place.
                    let part = press_part(&mut ctx.down_keys, vk_code, is_key_down);
                    should_block =
                        sluice_key(ctx, u32::from(vk_code), part, None, this_key, injection);
                }
            }
        }
    });

    // Outside the HOOK_CONTEXT borrow: the injected events re-enter this
    // hook (where the dwExtraInfo marker passes them straight through).
    if needs_mask {
        send_menu_mask();
    }
    let replay = HOOK_CONTEXT.with(|ctx_cell| {
        ctx_cell
            .borrow_mut()
            .as_mut()
            .map(|ctx| std::mem::take(&mut ctx.replay))
            .unwrap_or_default()
    });
    send_replay(&replay);
    let_sluice_out();
    after_sluice(wparam, lparam, should_block);

    if should_block {
        // Return non-zero to block the event from propagating
        LRESULT(1)
    } else {
        // Pass to next hook in chain
        CallNextHookEx(None, code, wparam, lparam)
    }
}

/// What follows a key event for the sluice once the hook's borrow is over:
/// a modifier event that reaches the system moves the system's modifiers
/// along ([`WinSluice::note_modifier`]), whoever sent it but the caller
/// (its paste, its own mark, and its own keys, [`REPLAY_EXTRA_INFO`]:
/// [`WinSluice::note_own_modifier`]), one typed on the keyboard or
/// injected by another program (an assistive program, a remote control,
/// which may hold it) the person's too ([`WinSluice::typed_mods`]), never
/// one of this listener's own, AltGr's phantom Ctrl its own
/// state ([`WinSluice::phantom_down`]), and a Win+L the sluice kept from
/// the system locks the screen.
unsafe fn after_sluice(wparam: WPARAM, lparam: LPARAM, blocked: bool) {
    let kb_struct = &*(lparam.0 as *const KBDLLHOOKSTRUCT);
    let vk = kb_struct.vkCode as u16;
    let (sluice, lock) = HOOK_CONTEXT.with(|cell| {
        cell.borrow_mut().as_mut().map_or((None, false), |ctx| {
            (ctx.sluice.clone(), std::mem::take(&mut ctx.lock_screen))
        })
    });
    if let Some(sluice) = sluice {
        let down = matches!(wparam.0 as u32, WM_KEYDOWN | WM_SYSKEYDOWN);
        if !blocked && is_altgr_phantom_ctrl(vk, kb_struct.scanCode) {
            sluice.phantom_down.store(down, Ordering::SeqCst);
        } else if !blocked {
            let injected = (kb_struct.flags.0 & LLKHF_INJECTED.0) != 0;
            let extra = kb_struct.dwExtraInfo;
            if injected && sluice.is_callers(extra) {
                // The caller's paste and keys: never a key's modifier.
                sluice.note_own_modifier(vk, down);
            } else {
                sluice.note_modifier(vk, down);
                let ours = injected
                    && (extra == win_sluice::self_mark() || win_sluice::seq_of(extra).is_some());
                if !ours {
                    sluice.note_typed_modifier(vk, down);
                }
            }
        }
    }
    if lock {
        win_sluice::lock_screen();
    }
}

/// A tap-through key went out as a tap (`events`, and `follow`, the event
/// at hand where it is to follow them as a copy): where the sluice holds,
/// they are typed keys like any other and wait in it, in order, or go out
/// behind what it holds. Whether the sluice took them; else they go out at
/// once as before.
fn sluice_tap(ctx: &mut HookContext, events: &[HeldKey], follow: Option<HeldKey>) -> bool {
    let Some(sluice) = ctx.sluice.clone() else {
        return false;
    };
    let Some(mut state) = sluice.lock() else {
        return false;
    };
    if !state.is_holding() {
        return false;
    }
    let now = Instant::now();
    let settled = settle_split(&sluice, &mut state, now);
    ctx.sluice_out.extend(
        settled
            .into_iter()
            .map(|r| (key_of(r), win_sluice::self_mark())),
    );
    let mods = key_mods(&sluice, &state);
    let window = (sluice.looks.front)();
    let secrets = sluice.shared.gate.secrets();
    // Win, or a key with it, after the tap: the shell's, as anywhere.
    let shell = follow.is_some_and(|f| {
        f.is_key_down
            && (matches!(f.vk, 0x5B | 0x5C) || ctx.current_modifiers.intersects(Modifiers::CMD))
    });
    let held =
        !shell && mods.is_some() && sluice.may_hold(&mut ctx.reach_seen, now) == MayHold::Yes;
    let all = events.iter().copied().chain(follow);
    if held {
        for event in all {
            let part = if event.is_key_down {
                PressPart::Down
            } else {
                PressPart::Up
            };
            let event = HeldKey {
                mods,
                window,
                secrets,
                ..event
            };
            let out = state.on_key(u32::from(event.vk), part, KeyKind::Plain, now, || event);
            ctx.sluice_out.extend(
                out.release
                    .into_iter()
                    .map(|r| (key_of(r), win_sluice::self_mark())),
            );
            if out.verdict != Verdict::Hold {
                ctx.sluice_out.push((event, win_sluice::self_mark()));
            }
        }
    } else {
        // Nothing may wait for this window: what is held goes first, then
        // the tap, in order.
        let ahead = state.take_ahead();
        ctx.sluice_out.extend(
            ahead
                .into_iter()
                .map(|r| (key_of(r), win_sluice::self_mark())),
        );
        ctx.sluice_out.extend(all.map(|e| {
            (
                HeldKey {
                    window,
                    secrets,
                    ..e
                },
                win_sluice::self_mark(),
            )
        }));
        if follow.is_some_and(|f| f.is_key_down && matches!(f.vk, 0x5B | 0x5C)) {
            ctx.win_copied = true;
        }
    }
    drop(state);
    sluice.shared.wake.notify_all();
    true
}

/// The modifiers a key typed now carries when it goes out
/// ([`HeldKey::mods`]): those the sluice holds (which reach the system
/// ahead of it) and the Shift the system has down. `None` where the system
/// has a Ctrl, Alt or Win down that the sluice doesn't hold: such a key is
/// never held, it goes on as typed, so no replay ever presses a Ctrl, Alt
/// or Win the person didn't press with it.
fn key_mods(sluice: &WinSluice, state: &crate::sluice::Sluice<HeldKey>) -> Option<u8> {
    let held = [0xA0u16, 0xA1, 0xA2, 0xA3, 0xA4, 0xA5, 0x5B, 0x5C]
        .iter()
        .filter(|vk| state.holds_press(u32::from(**vk)))
        .filter_map(|vk| win_sluice::modifier_bit(*vk))
        .fold(0u8, |all, bit| all | bit);
    let system = sluice.sys_mods.load(Ordering::SeqCst) & !held;
    if system & !win_sluice::SHIFT_BITS != 0 {
        return None;
    }
    Some(system | held)
}

/// Whether a key event was typed, or injected by the caller or by
/// another program.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Injection {
    Typed,
    /// The caller's own (Enigo's mark, a replay): passes unless the
    /// sluice's config holds the caller's events.
    Own,
    /// Another program's (a password manager's auto-type, a remapping
    /// tool, an on-screen keyboard): never held.
    Foreign,
}

/// The phantom Ctrl's own entry among [`HookContext::down_mods`].
const PHANTOM_DOWN: u16 = 0x8000 | 0xA2;

/// Sends what the sluice let out during this hook call, outside the
/// HOOK_CONTEXT borrow (the events re-enter the hook, marked).
fn let_sluice_out() {
    let out = HOOK_CONTEXT.with(|cell| {
        cell.borrow_mut().as_mut().and_then(|ctx| {
            let out = std::mem::take(&mut ctx.sluice_out);
            ctx.sluice.clone().map(|sl| (sl, out))
        })
    });
    if let Some((sluice, out)) = out {
        if !out.is_empty() {
            sluice.let_out(out);
        }
    }
}

/// A key event no hotkey claimed, judged by the sluice: whether to block
/// the original. What the sluice lets out ahead of it, and the event itself
/// where it must follow that, go to [`HookContext::sluice_out`]. A fresh
/// press is held only where the sluice may hold for the window in front
/// ([`WinSluice::may_hold`]); in doubt it passes. An `injected` event
/// passes unless [`crate::SluiceConfig::hold_own_events`] says otherwise.
/// What was typed since the focus moved goes first where the look has
/// answered ([`settle_split`]); an event that would pass then follows it
/// as a copy, so it never overtakes it.
fn sluice_key(
    ctx: &mut HookContext,
    key_id: u32,
    part: PressPart,
    key: Option<Key>,
    this_key: HeldKey,
    injection: Injection,
) -> bool {
    let Some(sluice) = ctx.sluice.clone() else {
        return false;
    };
    if injection == Injection::Foreign {
        return false;
    }
    let settled = sluice.lock().is_some_and(|mut state| {
        let out = settle_split(&sluice, &mut state, Instant::now());
        let any = !out.is_empty();
        ctx.sluice_out.extend(
            out.into_iter()
                .map(|r| (key_of(r), win_sluice::self_mark())),
        );
        any
    });
    let blocked = judge_key(ctx, &sluice, key_id, part, key, this_key, injection);
    let front = (sluice.looks.front)();
    if blocked || !settled || !(sluice.looks.reaches)(front) {
        return blocked;
    }
    // It passes, behind what was just let out: as a copy, after it.
    let copy = HeldKey {
        window: front,
        ..this_key
    };
    ctx.sluice_out.push((copy, win_sluice::self_mark()));
    true
}

/// [`sluice_key`] once what was typed since the focus moved is settled.
fn judge_key(
    ctx: &mut HookContext,
    sluice: &WinSluiceArc,
    key_id: u32,
    part: PressPart,
    key: Option<Key>,
    this_key: HeldKey,
    injection: Injection,
) -> bool {
    let sluice = Arc::clone(sluice);
    // A key-up or repeat of a press that still waits in the outbox (its
    // window wasn't reachable) follows it there, so it never goes out down
    // without its release, and belongs where its press does: it goes out,
    // or is dropped, with it ([`win_sluice::for_window`]).
    let same_key = |(k, _): &(HeldKey, usize)| k.vk == this_key.vk && k.scan == this_key.scan;
    if part != PressPart::Down
        && sluice.outbox.waiting() > 0
        && sluice.outbox.holds_press(same_key, |(k, _)| k.is_key_down)
    {
        let this_key = match sluice.outbox.last_where(same_key) {
            Some((press, _)) => with_press_place(this_key, &press),
            None => this_key,
        };
        ctx.sluice_out.push((this_key, win_sluice::self_mark()));
        return true;
    }
    let Some(mut state) = sluice.lock() else {
        return false;
    };
    if !state.is_holding() || (injection == Injection::Own && !state.config().hold_own_events) {
        return false;
    }
    let now = Instant::now();
    let mut kind = kind_of(&sluice.shared, part, ctx.current_modifiers, key);
    let mods = key_mods(&sluice, &state);
    let this_key = HeldKey {
        mods,
        window: (sluice.looks.front)(),
        ..this_key
    };
    // A repeat or key-up of a press held belongs where its press does.
    let this_key = match state.held_press(key_id) {
        Some(press) if part != PressPart::Down => with_press_place(this_key, press),
        _ => this_key,
    };
    // Win+L after a Win the sluice sent as a copy: the system's Win is an
    // injected one, with which L wouldn't lock. L goes nowhere and the
    // screen is locked as Win+L would have.
    if kind == KeyKind::Shell && key == Some(Key::L) && ctx.win_copied {
        let out = state.on_key(key_id, part, kind, now, || this_key);
        drop(state);
        ctx.sluice_out.extend(
            out.release
                .into_iter()
                .map(|r| (key_of(r), win_sluice::self_mark())),
        );
        ctx.lock_screen = true;
        return true;
    }
    if part == PressPart::Down && matches!(kind, KeyKind::Plain | KeyKind::Command) {
        match sluice.may_hold(&mut ctx.reach_seen, now) {
            // A Ctrl, Alt or Win down for the system that the sluice
            // doesn't hold: the key goes on as typed, behind what is held.
            MayHold::Yes if mods.is_none() => kind = KeyKind::Switch,
            MayHold::Yes => {}
            // No replay reaches the window in front: what is typed goes to
            // it as typed, and what is held waits for a window it reaches.
            MayHold::Unreachable => return false,
            MayHold::Pass => {
                // A password field, or another window: the key goes there
                // at once, with the modifiers it was typed with (a Shift
                // the sluice holds among them), and what is held keeps
                // waiting for the text.
                drop(state);
                if mods.is_none() || mods == Some(sluice.sys_mods.load(Ordering::SeqCst)) {
                    return false;
                }
                ctx.sluice_out.push((this_key, win_sluice::self_mark()));
                return true;
            }
            // Nothing known of the field, in the window the keys were
            // held for: what is held goes first, then the key.
            MayHold::LetOutFirst => kind = KeyKind::Switch,
        }
    }
    let out = state.on_key(key_id, part, kind, now, || this_key);
    drop(state);
    sluice.shared.wake.notify_all();
    ctx.sluice_out.extend(
        out.release
            .into_iter()
            .map(|r| (key_of(r), win_sluice::self_mark())),
    );
    match out.verdict {
        Verdict::Hold => true,
        Verdict::PassAfter => {
            // It follows what just went out, as a copy.
            ctx.sluice_out.push((this_key, win_sluice::self_mark()));
            if kind == KeyKind::Shell && key.is_none() {
                ctx.win_copied = true;
            }
            true
        }
        Verdict::Untouched => false,
    }
}

/// A repeat's or key-up's `key` as it belongs to its `press`: the window and
/// the field it was typed for, and its wait for a window a replay reaches,
/// so the two go out together or are dropped together, never one alone.
fn with_press_place(key: HeldKey, press: &HeldKey) -> HeldKey {
    HeldKey {
        window: press.window,
        secrets: press.secrets,
        waited: press.waited,
        ..key
    }
}

/// A blocking hotkey's key-down: closes the sluice if it is a trigger, and
/// where the sluice holds an Alt or Win press, puts a menu mask behind it.
fn close_sluice_on_trigger(ctx: &mut HookContext, key: Key) {
    let Some(sluice) = ctx.sluice.clone() else {
        return;
    };
    let trigger = sluice.shared.is_trigger(ctx.current_modifiers, Some(key));
    let window = (sluice.looks.front)();
    let secrets = sluice.shared.gate.secrets();
    if let Some(mut state) = sluice.lock() {
        hold_menu_mask(&mut state, MENU_MASK_VK, window, secrets);
        if trigger {
            state.close(Instant::now());
        }
    }
    if trigger {
        sluice.shared.wake.notify_all();
    }
}

/// What was typed since the focus moved ([`crate::sluice::Sluice::split_here`])
/// once the caller's look answered or [`crate::sluice::PENDING_FOR`] is over:
/// a gate open for the window in front keeps it where it is; a password
/// field, or no answer, lets it out now, alone, into the field it was typed
/// in, as typed for the field the looks know of now (so a password field
/// found keeps it), while what was held before keeps waiting. A gate that
/// opened and ran out since keeps it where it is too: the next fresh press
/// lets out everything held, in the order typed, ahead of it
/// ([`MayHold::LetOutFirst`]), so nothing typed later goes out before what
/// was typed earlier. Nothing while the look is still awaited.
pub(super) fn settle_split(
    sluice: &WinSluice,
    state: &mut crate::sluice::Sluice<HeldKey>,
    now: Instant,
) -> Vec<crate::sluice::Replay<HeldKey>> {
    use crate::sluice::{GateVerdict, Replay};
    if !state.has_split() {
        return Vec::new();
    }
    let front = (sluice.looks.front)();
    let gate = &sluice.shared.gate;
    if gate.pending_for(front, now) {
        return Vec::new();
    }
    match gate.verdict(front, now) {
        GateVerdict::Hold | GateVerdict::LetOutFirst => {
            state.keep_split();
            Vec::new()
        }
        GateVerdict::Pass => {
            let secrets = gate.secrets();
            let now_field = |key: HeldKey| HeldKey { secrets, ..key };
            state
                .take_after_split()
                .into_iter()
                .map(|replay| match replay {
                    Replay::Down(k) => Replay::Down(now_field(k)),
                    Replay::RepeatAsPress(k) => Replay::RepeatAsPress(now_field(k)),
                    Replay::Up(k) => Replay::Up(now_field(k)),
                })
                .collect()
        }
    }
}

/// A replayed event numbered `seq` came back through the hook: what was
/// typed while it was on its way follows it.
fn sluice_replayed(ctx: &mut HookContext, seq: u32) {
    let Some(sluice) = ctx.sluice.clone() else {
        return;
    };
    let rest = sluice
        .lock()
        .map(|mut s| s.on_replayed(seq))
        .unwrap_or_default();
    ctx.sluice_out.extend(
        rest.into_iter()
            .map(|r| (key_of(r), win_sluice::self_mark())),
    );
}

/// A mouse button went down while the sluice holds: where its policy says
/// so and a replay reaches the window in front, the held keys go out first
/// and the click follows them as a copy (returned); else nothing changes.
fn sluice_click(ctx: &mut HookContext, button: Key, x_button: u32) -> Option<INPUT> {
    let sluice = ctx.sluice.clone()?;
    let input = click_input(button, x_button)?;
    let mut state = sluice.lock()?;
    if !state.is_holding() {
        return None;
    }
    if !(sluice.looks.reaches)((sluice.looks.front)()) {
        // The keys keep waiting; the click goes where it goes.
        return None;
    }
    let out = state.on_click();
    drop(state);
    if out.is_empty() {
        return None;
    }
    ctx.sluice_out.extend(
        out.into_iter()
            .map(|r| (key_of(r), win_sluice::self_mark())),
    );
    Some(input)
}

/// Low-level mouse hook callback
///
/// This function is called by Windows for every mouse event system-wide.
unsafe extern "system" fn mouse_hook_proc(code: i32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    // If code < 0, we must pass to next hook without processing
    if code < 0 {
        return CallNextHookEx(None, code, wparam, lparam);
    }

    // Only button transitions matter; bail out early for moves and wheel
    // events so the hot path stays free of state access.
    if !matches!(
        wparam.0 as u32,
        WM_LBUTTONDOWN
            | WM_LBUTTONUP
            | WM_RBUTTONDOWN
            | WM_RBUTTONUP
            | WM_MBUTTONDOWN
            | WM_MBUTTONUP
            | WM_XBUTTONDOWN
            | WM_XBUTTONUP
    ) {
        return CallNextHookEx(None, code, wparam, lparam);
    }

    // A click the sluice sent on behind the keys it let out: judged already.
    let extra = (*(lparam.0 as *const MSLLHOOKSTRUCT)).dwExtraInfo;
    if extra == win_sluice::self_mark() || extra == REPLAY_EXTRA_INFO {
        return CallNextHookEx(None, code, wparam, lparam);
    }

    let mut should_block = false;
    let mut needs_mask = false;
    let mut click_copy = None;

    // Process the mouse event
    HOOK_CONTEXT.with(|ctx_cell| {
        let mut ctx_ref = ctx_cell.borrow_mut();
        if let Some(ctx) = ctx_ref.as_mut() {
            let mouse_struct = &*(lparam.0 as *const MSLLHOOKSTRUCT);
            // A button event heard: the hook hears the window in front.
            ctx.heard_in = front_window();

            // Stale modifiers must not gate button reporting (or decorate the
            // event), so reconcile before reading them.
            reconcile_modifiers(ctx);

            let (key, is_down) = match wparam.0 as u32 {
                WM_LBUTTONDOWN => (Some(Key::MouseLeft), true),
                WM_LBUTTONUP => (Some(Key::MouseLeft), false),
                WM_RBUTTONDOWN => (Some(Key::MouseRight), true),
                WM_RBUTTONUP => (Some(Key::MouseRight), false),
                // Middle and X buttons always reported
                WM_MBUTTONDOWN => (Some(Key::MouseMiddle), true),
                WM_MBUTTONUP => (Some(Key::MouseMiddle), false),
                WM_XBUTTONDOWN => {
                    // High word of mouseData contains which X button (1 or 2)
                    let xbutton = (mouse_struct.mouseData >> 16) & 0xFFFF;
                    let key = if xbutton == 1 {
                        Some(Key::MouseX1)
                    } else if xbutton == 2 {
                        Some(Key::MouseX2)
                    } else {
                        None
                    };
                    (key, true)
                }
                WM_XBUTTONUP => {
                    let xbutton = (mouse_struct.mouseData >> 16) & 0xFFFF;
                    let key = if xbutton == 1 {
                        Some(Key::MouseX1)
                    } else if xbutton == 2 {
                        Some(Key::MouseX2)
                    } else {
                        None
                    };
                    (key, false)
                }
                _ => (None, false),
            };

            if let Some(key) = key {
                let (block, mask) = button_event(ctx, key, is_down);
                should_block = block;
                needs_mask = mask;
                // A click the person makes while keys are held: they go
                // out first, to the window they were typed in.
                let injected = mouse_struct.flags & 0x1 != 0;
                if is_down && !injected {
                    // The person's click may move the focus into a password
                    // field of the same window: nothing new is held until
                    // the caller's next look says what has the focus, and
                    // what is held goes first ([`SluiceGate::expire`]).
                    if let Some(sluice) = &ctx.sluice {
                        sluice.shared.gate.expire();
                    }
                }
                if is_down && !should_block && !injected {
                    let x_button = (mouse_struct.mouseData >> 16) & 0xFFFF;
                    click_copy = sluice_click(ctx, key, x_button);
                    should_block = click_copy.is_some();
                }
            }
        }
    });

    if needs_mask {
        send_menu_mask();
    }
    let_sluice_out();
    if let Some(click) = click_copy {
        send_click(click);
    }

    if should_block {
        // Return non-zero to block the event from propagating
        LRESULT(1)
    } else {
        // Pass to next hook in chain
        CallNextHookEx(None, code, wparam, lparam)
    }
}

/// A key event of `vk` that was reported up while the hook couldn't hear it
/// ([`end_unheard_presses`]): its repeats and its key-up go to nobody and
/// are blocked or passed by its press. Whether to block it; `None` for a
/// key not ended so.
fn ended_key_event(ctx: &mut HookContext, vk: u16, is_key_down: bool) -> Option<bool> {
    if !ctx.ended.contains(&vk) {
        return None;
    }
    let phase = if is_key_down {
        PressPhase::Repeat
    } else {
        ctx.ended.remove(&vk);
        PressPhase::Up
    };
    Some(ctx.presses.decide(vk, phase, false))
}

/// A mouse button's event: whether to block it, and whether the block needs
/// the menu mask. Every press decides, reported or not, and its release
/// follows it whatever the modifiers are by then: a click that passed keeps
/// its release passing, one blocked as a hotkey keeps it blocked. Left and
/// right clicks are reported only with a modifier held (to avoid noise),
/// and the release of every click reported.
fn button_event(ctx: &mut HookContext, key: Key, is_down: bool) -> (bool, bool) {
    let vk = button_vk(key);
    let phase = if is_down {
        PressPhase::Down
    } else {
        PressPhase::Up
    };
    if ctx.ended.remove(&vk) && !is_down {
        // Reported up while the hook couldn't hear it: its release goes to
        // nobody and follows its press.
        return (ctx.presses.decide(vk, phase, false), false);
    }
    let reported = !matches!(key, Key::MouseLeft | Key::MouseRight)
        || reports_click(&ctx.reported, vk, is_down, ctx.current_modifiers);
    let matches =
        reported && should_block_hotkey(&ctx.blocking_hotkeys, ctx.current_modifiers, Some(key));
    let should_block = ctx.presses.decide(vk, phase, matches);
    if !reported {
        return (should_block, false);
    }
    if is_down {
        // A press of a button reported down: its release went missing, and
        // is reported ahead of it.
        if let Some(up) = ctx.reported.release(vk, ctx.current_modifiers) {
            let _ = ctx.event_sender.send(up);
        }
    }
    ctx.reported.note(vk, key, is_down);

    // A blocked Win/Alt+click hides the click from the shell just like a
    // blocked key, so the hold needs the same mask.
    let needs_mask = needs_menu_mask(should_block, ctx.current_modifiers, ctx.menu_mask_sent);
    if needs_mask {
        ctx.menu_mask_sent = true;
    }
    let _ = ctx.event_sender.send(KeyEvent {
        modifiers: ctx.current_modifiers,
        key: Some(key),
        is_key_down: is_down,
        changed_modifier: None,
    });
    (should_block, needs_mask)
}

/// The virtual key of a mouse button, which [`ReportedDown`] and
/// [`PressBlocking`] keep it by beside the keyboard's keys.
fn button_vk(key: Key) -> u16 {
    match key {
        Key::MouseLeft => VK_LBUTTON.0,
        Key::MouseRight => VK_RBUTTON.0,
        Key::MouseMiddle => VK_MBUTTON.0,
        Key::MouseX1 => VK_XBUTTON1.0,
        _ => VK_XBUTTON2.0,
    }
}

/// Whether blocking this event must be accompanied by a menu-mask injection:
/// a real event is being swallowed while a Win/Alt modifier is held, and the
/// current hold has not been masked yet. Key-ups need masking too: a key
/// pressed *before* the modifier and released during the hold has its up
/// blocked, but its down passed to the shell before the hold began, so it
/// never disarmed the menu heuristic (verified live: without the up-mask,
/// F20↓ Win↓ F20↑ Win↑ with Win+F20 blocked opens Start). `already_sent`
/// dedupes auto-repeat, release edges, and later events within one hold.
fn needs_menu_mask(should_block: bool, modifiers: Modifiers, already_sent: bool) -> bool {
    should_block && !already_sent && modifiers.intersects(MENU_MODIFIERS)
}

/// Inject a press+release of the menu mask key via SendInput. Must be called
/// outside the HOOK_CONTEXT borrow, since the injected events re-enter the
/// keyboard hook on this thread's next message pump.
fn send_menu_mask() {
    let key = |flags: KEYBD_EVENT_FLAGS| INPUT {
        r#type: INPUT_KEYBOARD,
        Anonymous: INPUT_0 {
            ki: KEYBDINPUT {
                wVk: VIRTUAL_KEY(MENU_MASK_VK),
                wScan: 0,
                dwFlags: flags,
                time: 0,
                dwExtraInfo: MENU_MASK_EXTRA_INFO,
            },
        },
    };
    let inputs = [key(KEYBD_EVENT_FLAGS(0)), key(KEYEVENTF_KEYUP)];
    let sent = unsafe { SendInput(&inputs, std::mem::size_of::<INPUT>() as i32) };
    if sent != inputs.len() as u32 {
        // Rare (e.g. UIPI filtering); the cost is the pre-mask behavior:
        // the shell may open its menu when the modifier is released.
        eprintln!("handy-keys: menu mask injection failed");
    }
}

/// Check if a hotkey combination should be blocked
fn should_block_hotkey(
    blocking_hotkeys: &Option<BlockingHotkeys>,
    modifiers: Modifiers,
    key: Option<Key>,
) -> bool {
    if let Some(ref hotkeys) = blocking_hotkeys {
        if let Ok(set) = hotkeys.lock() {
            return set
                .iter()
                .any(|h| h.modifiers.matches(modifiers) && h.key == key);
        }
    }
    false
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, Instant};
    use windows::Win32::UI::WindowsAndMessaging::PostQuitMessage;

    fn clear_message_queue() {
        let mut msg = MSG::default();
        unsafe { while PeekMessageW(&mut msg, None, 0, 0, PM_REMOVE).as_bool() {} }
    }

    /// The probe is a registered message, which UIPI refuses to a window
    /// above us, not one below `WM_USER`, which it always lets through.
    #[test]
    fn the_hearing_probe_is_a_message_uipi_filters() {
        use windows::Win32::UI::WindowsAndMessaging::WM_USER;
        let probe = hearing_probe().expect("registered");
        assert!(
            (0xC000..=0xFFFF).contains(&probe) && probe > WM_USER,
            "{probe:#x}"
        );
        assert_eq!(hearing_probe(), Some(probe), "registered once");
    }

    #[test]
    fn wait_times_out_when_no_messages() {
        clear_message_queue();
        let start = Instant::now();
        wait_for_message_or_timeout(20);
        let elapsed = start.elapsed();
        assert!(
            elapsed >= Duration::from_millis(8),
            "expected wait to block close to timeout, elapsed={elapsed:?}"
        );
        clear_message_queue();
    }

    #[test]
    fn wait_returns_immediately_when_message_is_pending() {
        clear_message_queue();
        unsafe {
            PostQuitMessage(0);
        }
        let start = Instant::now();
        wait_for_message_or_timeout(200);
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_millis(100),
            "expected pending message to wake wait early, elapsed={elapsed:?}"
        );
        clear_message_queue();
    }

    #[test]
    fn drain_messages_stops_on_wm_quit() {
        clear_message_queue();
        unsafe {
            PostQuitMessage(0);
        }
        let mut msg = MSG::default();
        assert!(drain_thread_messages(&mut msg).quit);
        clear_message_queue();
    }

    #[test]
    fn should_block_registered_mouse_hotkey() {
        use crate::types::Hotkey;
        let mut hotkeys = std::collections::HashSet::new();
        hotkeys.insert(Hotkey::new(Modifiers::empty(), Key::MouseX1).unwrap());
        let blocking_hotkeys = Some(std::sync::Arc::new(std::sync::Mutex::new(hotkeys)));

        assert!(should_block_hotkey(
            &blocking_hotkeys,
            Modifiers::empty(),
            Some(Key::MouseX1)
        ));
        assert!(!should_block_hotkey(
            &blocking_hotkeys,
            Modifiers::empty(),
            Some(Key::MouseX2)
        ));
    }

    fn post_thread_message(message: u32, wparam: usize) {
        use windows::Win32::System::Threading::GetCurrentThreadId;
        use windows::Win32::UI::WindowsAndMessaging::PostThreadMessageW;
        unsafe {
            PostThreadMessageW(GetCurrentThreadId(), message, WPARAM(wparam), LPARAM(0)).unwrap();
        }
    }

    #[test]
    fn drain_reports_session_unlock_with_reinstall() {
        clear_message_queue();
        post_thread_message(WM_WTSSESSION_CHANGE, WTS_SESSION_UNLOCK);
        let mut msg = MSG::default();
        let outcome = drain_thread_messages(&mut msg);
        assert!(outcome.reconcile);
        assert!(outcome.reinstall_hooks);
        assert!(!outcome.quit);
        clear_message_queue();
    }

    #[test]
    fn drain_reports_session_lock_without_reinstall() {
        clear_message_queue();
        post_thread_message(WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK);
        let mut msg = MSG::default();
        let outcome = drain_thread_messages(&mut msg);
        assert!(outcome.reconcile);
        assert!(!outcome.reinstall_hooks);
        clear_message_queue();
    }

    #[test]
    fn drain_ignores_unrelated_session_events() {
        clear_message_queue();
        // WTS_SESSION_LOGOFF (0x6) is not a state we react to.
        post_thread_message(WM_WTSSESSION_CHANGE, 0x6);
        let mut msg = MSG::default();
        let outcome = drain_thread_messages(&mut msg);
        assert!(!outcome.reconcile);
        assert!(!outcome.reinstall_hooks);
        clear_message_queue();
    }

    #[test]
    fn drain_reports_resume_with_reinstall() {
        clear_message_queue();
        post_thread_message(WM_POWERBROADCAST, PBT_APMRESUMEAUTOMATIC);
        let mut msg = MSG::default();
        let outcome = drain_thread_messages(&mut msg);
        assert!(outcome.reconcile);
        assert!(outcome.reinstall_hooks);
        assert!(!outcome.quit);
        clear_message_queue();
    }

    #[test]
    fn drain_ignores_non_resume_power_events() {
        clear_message_queue();
        // PBT_APMSUSPEND (0x4): nothing to re-arm while going down.
        post_thread_message(WM_POWERBROADCAST, 0x4);
        let mut msg = MSG::default();
        let outcome = drain_thread_messages(&mut msg);
        assert!(!outcome.reconcile);
        assert!(!outcome.reinstall_hooks);
        clear_message_queue();
    }

    /// Drive the wndproc directly, as SendMessage delivery would. A null HWND
    /// is fine: DefWindowProcW ignores messages for windows it can't resolve,
    /// and our handling never touches the handle.
    fn send_to_wndproc(msg: u32, wparam: usize) {
        unsafe {
            watcher_wndproc(HWND::default(), msg, WPARAM(wparam), LPARAM(0));
        }
    }

    #[test]
    fn wndproc_requests_reinstall_on_resume() {
        let _ = take_reinstall_request();
        send_to_wndproc(WM_POWERBROADCAST, PBT_APMRESUMESUSPEND);
        assert!(take_reinstall_request());
        // The request is consumed by the take.
        assert!(!take_reinstall_request());
    }

    #[test]
    fn wndproc_requests_reinstall_on_session_unlock() {
        let _ = take_reinstall_request();
        send_to_wndproc(WM_WTSSESSION_CHANGE, WTS_SESSION_UNLOCK);
        assert!(take_reinstall_request());
    }

    #[test]
    fn wndproc_does_not_request_reinstall_on_lock_or_suspend() {
        let _ = take_reinstall_request();
        send_to_wndproc(WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK);
        send_to_wndproc(WM_POWERBROADCAST, 0x4); // PBT_APMSUSPEND
        assert!(!take_reinstall_request());
    }

    // stale_modifiers / release_events themselves are covered in
    // crate::platform::state, where they now live.

    #[test]
    fn adoption_picks_up_missed_presses() {
        let adopt = adoptable_modifiers(
            Modifiers::CTRL_LEFT,
            Modifiers::CTRL_LEFT | Modifiers::SHIFT_LEFT,
            false,
        );
        assert_eq!(adopt, Modifiers::SHIFT_LEFT);
    }

    #[test]
    fn adoption_skips_ctrl_left_while_altgr_phantom_held() {
        // AltGr held: GetAsyncKeyState reports LCtrl+RAlt down, but only
        // OptRight reflects a user keypress. CTRL_LEFT must not be adopted.
        let adopt = adoptable_modifiers(
            Modifiers::OPT_RIGHT,
            Modifiers::CTRL_LEFT | Modifiers::OPT_RIGHT,
            true,
        );
        assert_eq!(adopt, Modifiers::empty());
    }

    #[test]
    fn adoption_keeps_other_modifiers_while_altgr_phantom_held() {
        // A genuinely-held Shift missed during a secure desktop transition
        // is still adopted while the phantom flag is set.
        let adopt = adoptable_modifiers(
            Modifiers::OPT_RIGHT,
            Modifiers::CTRL_LEFT | Modifiers::OPT_RIGHT | Modifiers::SHIFT_LEFT,
            true,
        );
        assert_eq!(adopt, Modifiers::SHIFT_LEFT);
    }

    #[test]
    fn menu_mask_fires_for_blocked_key_under_win() {
        assert!(needs_menu_mask(true, Modifiers::CMD_LEFT, false));
    }

    #[test]
    fn menu_mask_fires_under_alt() {
        // Alt has the sibling heuristic: a lone Alt tap focuses the menu bar.
        assert!(needs_menu_mask(
            true,
            Modifiers::OPT_LEFT | Modifiers::SHIFT_LEFT,
            false
        ));
    }

    #[test]
    fn menu_mask_only_when_blocking() {
        assert!(!needs_menu_mask(false, Modifiers::CMD_LEFT, false));
    }

    #[test]
    fn menu_mask_once_per_hold() {
        // Covers auto-repeat and the release edge of an already-masked press.
        assert!(!needs_menu_mask(true, Modifiers::CMD_LEFT, true));
    }

    #[test]
    fn menu_mask_not_for_ctrl_shift_combos() {
        // Ctrl/Shift releases trigger no shell menu; no mask needed.
        assert!(!needs_menu_mask(
            true,
            Modifiers::CTRL_LEFT | Modifiers::SHIFT_LEFT,
            false
        ));
    }

    #[test]
    fn menu_mask_vk_is_inert_to_our_own_mapping() {
        // Load-bearing: the injected mask must fall through the hook to
        // reach the shell. The dwExtraInfo marker guarantees that for our
        // own injections; this pins the fallback property that the VK maps
        // to nothing, so even an unmarked vkE8 press stays a no-op.
        assert!(vk_to_modifier(MENU_MASK_VK).is_none());
        assert!(map_key(MENU_MASK_VK, 0, false).is_none());
    }

    #[test]
    fn reconcile_clears_mask_flag_when_hold_ends_off_desktop() {
        // Win+L: the Win-up happens on the secure desktop and never reaches
        // the hook. Reconciliation emits the stale release and must also
        // clear the mask flag so the next hold gets its own mask. (No keys
        // are physically held while tests run, so GetAsyncKeyState reports
        // everything up and CMD_LEFT reads as stale.)
        let (tx, rx) = mpsc::channel();
        let mut ctx = HookContext {
            event_sender: tx,
            current_modifiers: Modifiers::CMD_LEFT,
            blocking_hotkeys: None,
            altgr_phantom_ctrl: false,
            menu_mask_sent: true,
            swallowed_modifiers: Modifiers::empty(),
            tap_through: None,
            down_keys: HashSet::new(),
            presses: PressBlocking::default(),
            reported: ReportedDown::default(),
            ended: HashSet::new(),
            desktop_away: false,
            heard_in: None,
            replay: Vec::new(),
            sluice: None,
            sluiced_modifiers: Modifiers::empty(),
            down_mods: HashSet::new(),
            sluice_out: Vec::new(),
            reach_seen: None,
            win_copied: false,
            lock_screen: false,
        };
        reconcile_modifiers(&mut ctx);
        assert_eq!(ctx.current_modifiers, Modifiers::empty());
        assert!(!ctx.menu_mask_sent);
        // The stale CMD_LEFT was cleared via a synthetic release event.
        let release = rx.try_recv().expect("expected a synthetic release");
        assert_eq!(release.changed_modifier, Some(Modifiers::CMD_LEFT));
        assert!(!release.is_key_down);
    }

    #[test]
    fn reconcile_keeps_a_swallowed_modifier_held() {
        // cjpais/Handy#2398: the Alt of a blocked Ctrl+Alt hotkey never
        // reached the async key state, so GetAsyncKeyState reports it up
        // while it is held (as it does here, with no key held during
        // tests). A mouse click or key press must not read that as a
        // missed release.
        let (tx, rx) = mpsc::channel();
        let mut ctx = HookContext {
            event_sender: tx,
            current_modifiers: Modifiers::OPT_LEFT,
            blocking_hotkeys: None,
            altgr_phantom_ctrl: false,
            menu_mask_sent: false,
            swallowed_modifiers: Modifiers::OPT_LEFT,
            tap_through: None,
            down_keys: HashSet::new(),
            presses: PressBlocking::default(),
            reported: ReportedDown::default(),
            ended: HashSet::new(),
            desktop_away: false,
            heard_in: None,
            replay: Vec::new(),
            sluice: None,
            sluiced_modifiers: Modifiers::empty(),
            down_mods: HashSet::new(),
            sluice_out: Vec::new(),
            reach_seen: None,
            win_copied: false,
            lock_screen: false,
        };
        reconcile_modifiers(&mut ctx);
        assert_eq!(ctx.current_modifiers, Modifiers::OPT_LEFT);
        assert_eq!(ctx.swallowed_modifiers, Modifiers::OPT_LEFT);
        assert!(rx.try_recv().is_err(), "no synthetic release expected");
    }

    #[test]
    fn reconcile_still_releases_a_stale_modifier_beside_a_swallowed_one() {
        // Ctrl passed through and its release was missed; Alt is swallowed
        // and still held. Only Ctrl is stale.
        let (tx, rx) = mpsc::channel();
        let mut ctx = HookContext {
            event_sender: tx,
            current_modifiers: Modifiers::CTRL_LEFT | Modifiers::OPT_LEFT,
            blocking_hotkeys: None,
            altgr_phantom_ctrl: false,
            menu_mask_sent: false,
            swallowed_modifiers: Modifiers::OPT_LEFT,
            tap_through: None,
            down_keys: HashSet::new(),
            presses: PressBlocking::default(),
            reported: ReportedDown::default(),
            ended: HashSet::new(),
            desktop_away: false,
            heard_in: None,
            replay: Vec::new(),
            sluice: None,
            sluiced_modifiers: Modifiers::empty(),
            down_mods: HashSet::new(),
            sluice_out: Vec::new(),
            reach_seen: None,
            win_copied: false,
            lock_screen: false,
        };
        reconcile_modifiers(&mut ctx);
        assert_eq!(ctx.current_modifiers, Modifiers::OPT_LEFT);
        let release = rx.try_recv().expect("expected a synthetic release");
        assert_eq!(release.changed_modifier, Some(Modifiers::CTRL_LEFT));
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn session_reconcile_releases_a_swallowed_modifier() {
        // Lock, unlock, resume: the release of a swallowed modifier may
        // have been lost with the desktop, so it must not stay held.
        let (tx, rx) = mpsc::channel();
        HOOK_CONTEXT.with(|cell| {
            *cell.borrow_mut() = Some(HookContext {
                event_sender: tx,
                current_modifiers: Modifiers::OPT_LEFT,
                blocking_hotkeys: None,
                altgr_phantom_ctrl: false,
                menu_mask_sent: false,
                swallowed_modifiers: Modifiers::OPT_LEFT,
                tap_through: None,
                down_keys: HashSet::new(),
                presses: PressBlocking::default(),
                reported: ReportedDown::default(),
                ended: HashSet::new(),
                desktop_away: false,
                heard_in: None,
                replay: Vec::new(),
                sluice: None,
                sluiced_modifiers: Modifiers::empty(),
                down_mods: HashSet::new(),
                sluice_out: Vec::new(),
                reach_seen: None,
                win_copied: false,
                lock_screen: false,
            });
        });
        reconcile_modifiers_in_context();
        let ctx = HOOK_CONTEXT
            .with(|cell| cell.borrow_mut().take())
            .expect("context set above");
        assert_eq!(ctx.current_modifiers, Modifiers::empty());
        assert_eq!(ctx.swallowed_modifiers, Modifiers::empty());
        let release = rx.try_recv().expect("expected a synthetic release");
        assert_eq!(release.changed_modifier, Some(Modifiers::OPT_LEFT));
        assert!(!release.is_key_down);
    }

    fn blocking(hotkeys: &[crate::types::Hotkey]) -> BlockingHotkeys {
        std::sync::Arc::new(std::sync::Mutex::new(hotkeys.iter().copied().collect()))
    }

    fn context(modifiers: Modifiers) -> (HookContext, mpsc::Receiver<KeyEvent>) {
        let (tx, rx) = mpsc::channel();
        let ctx = HookContext {
            event_sender: tx,
            current_modifiers: modifiers,
            blocking_hotkeys: None,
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
            sluice: None,
            sluiced_modifiers: Modifiers::empty(),
            down_mods: HashSet::new(),
            sluice_out: Vec::new(),
            reach_seen: None,
            win_copied: false,
            lock_screen: false,
        };
        (ctx, rx)
    }

    fn keys_of(rx: &mpsc::Receiver<KeyEvent>) -> Vec<(Key, bool)> {
        rx.try_iter()
            .filter_map(|e| e.key.map(|key| (key, e.is_key_down)))
            .collect()
    }

    /// Ctrl+Return pressed and blocked, as the hook does it.
    fn hold_ctrl_return(ctx: &mut HookContext) {
        assert_eq!(press_part(&mut ctx.down_keys, 0x0D, true), PressPart::Down);
        assert!(ctx.presses.decide(0x0D, PressPhase::Down, true));
        ctx.reported.note(0x0D, Key::Return, true);
    }

    #[test]
    fn session_reconcile_reports_every_key_held_as_up() {
        // Ctrl+Return held when the screen locks: the secure desktop takes
        // Return's key-up, so the manager hears it from the reconcile and
        // ends the hotkey; back on our desktop Return's next key-down is a
        // fresh press.
        let (mut ctx, rx) = context(Modifiers::empty());
        hold_ctrl_return(&mut ctx);
        HOOK_CONTEXT.with(|cell| *cell.borrow_mut() = Some(ctx));
        reconcile_modifiers_in_context();
        let mut ctx = HOOK_CONTEXT
            .with(|cell| cell.borrow_mut().take())
            .expect("context set above");
        assert_eq!(keys_of(&rx), vec![(Key::Return, false)]);
        assert!(ctx.desktop_away);
        // Return was let go of on the lock screen: it reads up.
        settle_hearing(&mut ctx, Hearing::Yes, |_| false);
        assert!(!ctx.desktop_away);
        assert!(ctx.presses.decided.is_empty());
        assert!(ctx.ended.is_empty());
        assert_eq!(press_part(&mut ctx.down_keys, 0x0D, true), PressPart::Down);
    }

    #[test]
    fn a_window_above_us_ends_what_is_held_at_once() {
        // Ctrl+Return held when a window run as administrator comes to the
        // front: the hotkey ends now, though Return may still be down.
        let (mut ctx, rx) = context(Modifiers::CTRL_LEFT);
        hold_ctrl_return(&mut ctx);
        settle_hearing(&mut ctx, Hearing::WindowAbove, never_read);
        assert_eq!(keys_of(&rx), vec![(Key::Return, false)]);
        assert!(!ctx.reported.any());
        // Asked again while the window stays: nothing more.
        settle_hearing(&mut ctx, Hearing::WindowAbove, never_read);
        assert!(keys_of(&rx).is_empty());
        // Back in an ordinary window with Return still held: its repeats
        // stay blocked and go to nobody, and so does its key-up.
        settle_hearing(&mut ctx, Hearing::Yes, |vk| vk == 0x0D);
        assert_eq!(
            press_part(&mut ctx.down_keys, 0x0D, true),
            PressPart::Repeat
        );
        assert_eq!(ended_key_event(&mut ctx, 0x0D, true), Some(true));
        assert_eq!(ended_key_event(&mut ctx, 0x0D, true), Some(true));
        assert_eq!(press_part(&mut ctx.down_keys, 0x0D, false), PressPart::Up);
        assert_eq!(ended_key_event(&mut ctx, 0x0D, false), Some(true));
        assert!(keys_of(&rx).is_empty());
        // Its next press is the person's again.
        assert_eq!(ended_key_event(&mut ctx, 0x0D, true), None);
        assert_eq!(press_part(&mut ctx.down_keys, 0x0D, true), PressPart::Down);
    }

    /// Where the hook can't hear, nothing reads whether a key is held.
    fn never_read(vk: u16) -> bool {
        panic!("key {vk:#x} read while the hook can't hear")
    }

    #[test]
    fn a_key_let_go_of_behind_a_window_above_us_is_the_persons_again() {
        // Ctrl+Return held when a window run as administrator comes to the
        // front, Return let go of there: back in an ordinary window it reads
        // up, so its next press is a fresh one, decided anew.
        let (mut ctx, rx) = context(Modifiers::empty());
        hold_ctrl_return(&mut ctx);
        settle_hearing(&mut ctx, Hearing::WindowAbove, never_read);
        assert_eq!(keys_of(&rx), vec![(Key::Return, false)]);
        settle_hearing(&mut ctx, Hearing::Yes, |_| false);
        assert!(ctx.ended.is_empty());
        assert_eq!(ended_key_event(&mut ctx, 0x0D, true), None);
        assert_eq!(press_part(&mut ctx.down_keys, 0x0D, true), PressPart::Down);
        assert!(!ctx.presses.decide(0x0D, PressPhase::Down, false));
    }

    #[test]
    fn a_mouse_button_ended_counts_as_held_until_its_release() {
        for vk in [VK_LBUTTON, VK_RBUTTON, VK_MBUTTON, VK_XBUTTON1, VK_XBUTTON2] {
            assert!(ended_key_held(vk.0), "{vk:?}");
        }
    }

    #[test]
    fn a_click_held_when_the_hook_goes_deaf_ends_and_its_release_goes_nowhere() {
        let (mut ctx, rx) = context(Modifiers::CTRL_LEFT);
        ctx.blocking_hotkeys = Some(blocking(&[crate::types::Hotkey::new(
            Modifiers::CTRL,
            Key::MouseRight,
        )
        .expect("hotkey")]));
        assert!(button_event(&mut ctx, Key::MouseRight, true).0);
        assert_eq!(keys_of(&rx), vec![(Key::MouseRight, true)]);
        settle_hearing(&mut ctx, Hearing::OtherDesktop, never_read);
        assert_eq!(keys_of(&rx), vec![(Key::MouseRight, false)]);
        // Its release, should it still come: blocked as its press was, and
        // reported to nobody.
        assert!(button_event(&mut ctx, Key::MouseRight, false).0);
        assert!(keys_of(&rx).is_empty());
    }

    #[test]
    fn every_press_of_a_button_decides_its_release() {
        // Ctrl+right click blocked as a hotkey, its release lost; later an
        // ordinary click without Ctrl: its press and its release pass.
        let (mut ctx, rx) = context(Modifiers::CTRL_LEFT);
        ctx.blocking_hotkeys = Some(blocking(&[crate::types::Hotkey::new(
            Modifiers::CTRL,
            Key::MouseRight,
        )
        .expect("hotkey")]));
        assert!(button_event(&mut ctx, Key::MouseRight, true).0);
        ctx.current_modifiers = Modifiers::empty();
        assert!(!button_event(&mut ctx, Key::MouseRight, true).0);
        assert!(!button_event(&mut ctx, Key::MouseRight, false).0);
        // Dragging with the left button, Ctrl pressed meanwhile (copy), the
        // button let go of: its release passes, as its press did.
        ctx.blocking_hotkeys = Some(blocking(&[crate::types::Hotkey::new(
            Modifiers::CTRL,
            Key::MouseLeft,
        )
        .expect("hotkey")]));
        assert!(!button_event(&mut ctx, Key::MouseLeft, true).0);
        ctx.current_modifiers = Modifiers::CTRL_LEFT;
        assert!(!button_event(&mut ctx, Key::MouseLeft, false).0);
        let _ = keys_of(&rx);
    }

    #[test]
    fn a_main_key_lifted_after_its_modifier_follows_its_press() {
        // The press decides: Ctrl+Space blocked keeps Space's key-up after
        // Ctrl blocked; Space pressed just before Ctrl passes its key-up.
        let mut p = PressBlocking::default();
        assert!(p.decide(0x20, press_phase(PressPart::Down), true));
        assert!(p.decide(0x20, press_phase(PressPart::Repeat), false));
        assert!(p.decide(0x20, press_phase(PressPart::Up), false));
        assert!(!p.decide(0x20, press_phase(PressPart::Down), false));
        assert!(p.decide(0x20, press_phase(PressPart::Repeat), true));
        assert!(!p.decide(0x20, press_phase(PressPart::Up), true));
    }

    #[test]
    fn phantom_flag_never_releases_a_tracked_ctrl() {
        // User really holds LCtrl, then AltGr: CTRL_LEFT is tracked from its
        // own event and physically down, so it must be neither stale nor
        // re-adopted.
        let tracked = Modifiers::CTRL_LEFT | Modifiers::OPT_RIGHT;
        let physical = Modifiers::CTRL_LEFT | Modifiers::OPT_RIGHT;
        assert_eq!(stale_modifiers(tracked, physical), Modifiers::empty());
        assert_eq!(
            adoptable_modifiers(tracked, physical, true),
            Modifiers::empty()
        );
    }
}

#[cfg(test)]
mod tap_through_tests {
    use super::*;

    #[test]
    fn a_key_down_of_a_key_already_down_is_an_autorepeat() {
        let mut down = HashSet::new();
        assert_eq!(press_part(&mut down, 0x20, true), PressPart::Down);
        assert_eq!(press_part(&mut down, 0x20, true), PressPart::Repeat);
        assert_eq!(press_part(&mut down, 0x20, true), PressPart::Repeat);
        assert_eq!(press_part(&mut down, 0x20, false), PressPart::Up);
        assert_eq!(press_part(&mut down, 0x20, true), PressPart::Down);
    }

    #[test]
    fn replayed_keys_are_marked_and_keep_their_direction_and_extension() {
        let keys = [
            HeldKey {
                vk: 0x20,
                scan: 0x39,
                extended: false,
                is_key_down: true,
                mods: None,
                window: None,
                secrets: 0,
                waited: None,
            },
            HeldKey {
                vk: 0x20,
                scan: 0x39,
                extended: false,
                is_key_down: true,
                mods: None,
                window: None,
                secrets: 0,
                waited: None,
            },
            HeldKey {
                vk: 0x2E,
                scan: 0x53,
                extended: true,
                is_key_down: false,
                mods: None,
                window: None,
                secrets: 0,
                waited: None,
            },
        ];
        let inputs = replay_inputs(&keys);
        assert_eq!(inputs.len(), 3);
        for (input, key) in inputs.iter().zip(keys.iter()) {
            let ki = unsafe { input.Anonymous.ki };
            assert_eq!(ki.wVk, VIRTUAL_KEY(key.vk));
            assert_eq!(u32::from(ki.wScan), key.scan);
            assert_eq!(ki.dwExtraInfo, win_sluice::self_mark());
            assert_eq!((ki.dwFlags & KEYEVENTF_KEYUP).0 != 0, !key.is_key_down);
            assert_eq!((ki.dwFlags & KEYEVENTF_EXTENDEDKEY).0 != 0, key.extended);
        }
    }

    #[test]
    fn the_replay_marker_differs_from_the_menu_mask() {
        assert_ne!(REPLAY_EXTRA_INFO, MENU_MASK_EXTRA_INFO);
        assert_ne!(win_sluice::self_mark(), MENU_MASK_EXTRA_INFO);
        assert_ne!(
            win_sluice::self_mark(),
            REPLAY_EXTRA_INFO,
            "the caller's keys are told from ours"
        );
    }
}

#[cfg(test)]
#[path = "sluice_tests.rs"]
mod sluice_tests;
