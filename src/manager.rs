//! Platform-agnostic hotkey manager built on top of KeyboardListener

use crate::sluice::{Release, SluiceConfig, SluiceControl, SluiceState};
use std::collections::{HashMap, HashSet};
use std::sync::mpsc::{self, Receiver, Sender, TryRecvError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use crate::error::{Error, Result};
use crate::listener::{BlockingHotkeys, KeyboardListener};
use crate::tap_through::{KeyRepeat, TapConfig, TapEvent, TapPhase, TapThroughHotkeys};
use crate::types::{Hotkey, HotkeyEvent, HotkeyId, HotkeyState, Key, KeyEvent};

/// Internal state shared between the manager and the processing thread
struct ManagerState {
    hotkeys: HashMap<HotkeyId, Hotkey>,
    next_id: u32,
    /// Track which hotkeys are currently pressed
    pressed_hotkeys: HashSet<HotkeyId>,
    /// Tap-through hotkeys: reported by the listener's tap-through state
    /// ([`ManagerState::process_tap`]), not matched against key events.
    tap_through: HashSet<HotkeyId>,
}

/// Whether the listener reports `key`'s key-up when the key goes up. Not
/// Caps Lock on macOS, whose events say only whether its lock is on.
fn reports_its_key_up(key: Key) -> bool {
    !(cfg!(target_os = "macos") && key == Key::CapsLock)
}

impl ManagerState {
    fn new() -> Self {
        Self {
            hotkeys: HashMap::new(),
            next_id: 0,
            pressed_hotkeys: HashSet::new(),
            tap_through: HashSet::new(),
        }
    }

    /// Map a tap-through report onto the hotkeys registered for it.
    fn process_tap(&mut self, event: TapEvent) -> Vec<HotkeyEvent> {
        let ids: Vec<HotkeyId> = self
            .hotkeys
            .iter()
            .filter(|(id, hotkey)| **hotkey == event.hotkey && self.tap_through.contains(id))
            .map(|(&id, _)| id)
            .collect();
        let state = match event.phase {
            TapPhase::Pressed => HotkeyState::Pressed,
            TapPhase::Held => HotkeyState::Held,
            TapPhase::Released => HotkeyState::Released,
            TapPhase::Tapped => HotkeyState::Tapped,
        };
        ids.into_iter()
            .map(|id| {
                match event.phase {
                    TapPhase::Pressed => {
                        self.pressed_hotkeys.insert(id);
                    }
                    TapPhase::Released | TapPhase::Tapped => {
                        self.pressed_hotkeys.remove(&id);
                    }
                    TapPhase::Held => {}
                }
                HotkeyEvent { id, state }
            })
            .collect()
    }

    /// Process a key event and return any matching hotkey events.
    ///
    /// A hotkey with a main key ends when that key goes up, on every
    /// platform alike: lifting one of its modifiers first changes nothing,
    /// nor does pressing it again, and while the main key stays down its
    /// autorepeats press no hotkey, whatever the modifiers have become.
    /// A hotkey of modifiers alone has no main key and ends as soon as its
    /// modifiers no longer match.
    ///
    /// A main key's lost key-up (a secure desktop, a keyboard unplugged)
    /// is the listener's to settle ([`crate::platform::state::ReportedDown`]):
    /// it reports a key-up for a key it finds up or can no longer hear, and
    /// the key's next key-up ends the hotkey anyway. A tap-through hotkey's
    /// hold follows its own state's reports.
    ///
    /// On macOS Caps Lock is reported as its lock's state, so its "key-up"
    /// is its next press: a hotkey on it ends as well once its modifiers no
    /// longer match ([`reports_its_key_up`]).
    fn process_event(&mut self, event: &KeyEvent) -> Vec<HotkeyEvent> {
        let mut results = Vec::new();

        if event.is_key_down {
            // A key-down of a main key whose hotkey is pressed is its
            // autorepeat (or a press whose key-up was lost): nothing new.
            let main_key_held = event.key.is_some()
                && self.pressed_hotkeys.iter().any(|id| {
                    self.hotkeys
                        .get(id)
                        .is_some_and(|hotkey| hotkey.key == event.key)
                });
            if main_key_held {
                return results;
            }
            // Check for hotkeys that should be pressed
            let to_press: Vec<HotkeyId> = self
                .hotkeys
                .iter()
                .filter(|(&id, hotkey)| {
                    hotkey.modifiers.matches(event.modifiers)
                        && hotkey.key == event.key
                        && !self.pressed_hotkeys.contains(&id)
                        && !self.tap_through.contains(&id)
                })
                .map(|(&id, _)| id)
                .collect();

            for id in to_press {
                self.pressed_hotkeys.insert(id);
                results.push(HotkeyEvent {
                    id,
                    state: HotkeyState::Pressed,
                });
            }
        } else {
            // A hotkey with a main key is released by that key's key-up
            // alone; a modifier-only hotkey once a modifier event leaves
            // its modifiers unmatched. A modifier event whose modifiers
            // still match must not release a modifier-only hotkey (e.g.
            // tapping Shift while a Cmd-only hotkey is held).
            let to_release: Vec<HotkeyId> = self
                .hotkeys
                .iter()
                .filter(|(&id, hotkey)| {
                    self.pressed_hotkeys.contains(&id)
                        && !self.tap_through.contains(&id)
                        && match hotkey.key {
                            Some(main_key) if reports_its_key_up(main_key) => {
                                event.key == Some(main_key)
                            }
                            Some(main_key) => {
                                event.key == Some(main_key)
                                    || (event.key.is_none()
                                        && !hotkey.modifiers.matches(event.modifiers))
                            }
                            None => {
                                event.key.is_none() && !hotkey.modifiers.matches(event.modifiers)
                            }
                        }
                })
                .map(|(&id, _)| id)
                .collect();

            for id in to_release {
                self.pressed_hotkeys.remove(&id);
                results.push(HotkeyEvent {
                    id,
                    state: HotkeyState::Released,
                });
            }
        }

        results
    }
}

/// Platform-agnostic Hotkey Manager
///
/// This manager wraps a `KeyboardListener` and filters events against
/// registered hotkeys, emitting `HotkeyEvent`s when matches occur.
///
/// Registered hotkeys are blocked from reaching other applications.
/// Note: On Linux, blocking requires write access to `/dev/uinput`
/// (non-blocked keystrokes are re-injected through it).
pub struct HotkeyManager {
    state: Arc<Mutex<ManagerState>>,
    event_receiver: Receiver<HotkeyEvent>,
    _thread_handle: Option<JoinHandle<()>>,
    running: Arc<std::sync::atomic::AtomicBool>,
    /// Shared set of hotkeys to block
    blocking_hotkeys: Option<BlockingHotkeys>,
    /// Tap-through hotkeys and their hold times, shared with the listener
    /// (blocking managers only).
    tap_hotkeys: Option<TapThroughHotkeys>,
    /// Linux: the desktop's key repeat delay and interval, shared with the
    /// listener (see [`HotkeyManager::set_key_repeat`]).
    key_repeat: Option<KeyRepeat>,
    /// Shared with the listener: tap-through paused.
    tap_paused: Option<Arc<std::sync::atomic::AtomicBool>>,
    /// The listener's sluice (macOS and Linux, blocking managers only).
    sluice: Option<Arc<dyn SluiceControl>>,
}

impl HotkeyManager {
    /// Create a new HotkeyManager (non-blocking mode)
    ///
    /// On macOS, this will check for accessibility permissions and fail if not granted.
    pub fn new() -> Result<Self> {
        let listener = KeyboardListener::new()?;

        let (tx, rx) = mpsc::channel();
        let state = Arc::new(Mutex::new(ManagerState::new()));
        let running = Arc::new(std::sync::atomic::AtomicBool::new(true));

        let thread_state = Arc::clone(&state);
        let thread_running = Arc::clone(&running);

        let handle = thread::spawn(move || {
            Self::event_loop(listener, thread_state, tx, thread_running);
        });

        Ok(Self {
            state,
            event_receiver: rx,
            _thread_handle: Some(handle),
            running,
            blocking_hotkeys: None,
            tap_hotkeys: None,
            key_repeat: None,
            tap_paused: None,
            sluice: None,
        })
    }

    /// Create a new HotkeyManager with blocking support
    ///
    /// On macOS, this will check for accessibility permissions and fail if not granted.
    /// Registered hotkeys will be blocked from reaching other applications.
    ///
    /// Note: On Linux, blocking requires write access to `/dev/uinput`
    /// and this fails with an actionable error without it.
    pub fn new_with_blocking() -> Result<Self> {
        let blocking_hotkeys: BlockingHotkeys = Arc::new(Mutex::new(HashSet::new()));
        let tap_hotkeys: TapThroughHotkeys = Arc::new(Mutex::new(HashMap::new()));
        let key_repeat = Arc::new(Mutex::new(None));
        let tap_paused = Arc::new(std::sync::atomic::AtomicBool::new(false));

        let (tx, rx) = mpsc::channel();
        let state = Arc::new(Mutex::new(ManagerState::new()));
        let running = Arc::new(std::sync::atomic::AtomicBool::new(true));

        // Tap-through reports come straight from the listener's threads, in
        // order, and go out as hotkey events at once.
        let report = {
            let state = Arc::clone(&state);
            let tx = tx.clone();
            Arc::new(move |event: TapEvent| {
                if let Ok(mut state) = state.lock() {
                    for hotkey_event in state.process_tap(event) {
                        let _ = tx.send(hotkey_event);
                    }
                }
            })
        };
        let listener = KeyboardListener::new_with_tap_through(
            blocking_hotkeys.clone(),
            TapConfig {
                hotkeys: tap_hotkeys.clone(),
                report,
                repeat: Arc::clone(&key_repeat),
                paused: Arc::clone(&tap_paused),
            },
        )?;

        let sluice = listener.sluice();
        let thread_state = Arc::clone(&state);
        let thread_running = Arc::clone(&running);

        let handle = thread::spawn(move || {
            Self::event_loop(listener, thread_state, tx, thread_running);
        });

        Ok(Self {
            state,
            event_receiver: rx,
            _thread_handle: Some(handle),
            running,
            blocking_hotkeys: Some(blocking_hotkeys),
            tap_hotkeys: Some(tap_hotkeys),
            key_repeat: Some(key_repeat),
            tap_paused: Some(tap_paused),
            sluice,
        })
    }

    /// Event processing loop
    fn event_loop(
        listener: KeyboardListener,
        state: Arc<Mutex<ManagerState>>,
        sender: Sender<HotkeyEvent>,
        running: Arc<std::sync::atomic::AtomicBool>,
    ) {
        const RECV_TIMEOUT: std::time::Duration = std::time::Duration::from_millis(100);

        while running.load(std::sync::atomic::Ordering::SeqCst) {
            // Block until we receive an event or timeout (to check running flag)
            match listener.recv_timeout(RECV_TIMEOUT) {
                Ok(key_event) => {
                    if let Ok(mut state) = state.lock() {
                        let hotkey_events = state.process_event(&key_event);
                        for event in hotkey_events {
                            if sender.send(event).is_err() {
                                // Receiver dropped, exit
                                return;
                            }
                        }
                    }
                }
                Err(crate::error::Error::Timeout) => {
                    // No event received, loop continues to check running flag
                }
                Err(_) => {
                    // Listener disconnected, exit
                    return;
                }
            }
        }
    }

    /// Register a hotkey and return its unique ID
    ///
    /// Returns an error if the hotkey is already registered.
    pub fn register(&self, hotkey: Hotkey) -> Result<HotkeyId> {
        let mut state = self.state.lock().map_err(|_| Error::MutexPoisoned)?;

        // Check if already registered
        for (id, existing) in &state.hotkeys {
            if existing == &hotkey {
                return Err(Error::HotkeyAlreadyRegistered(format!(
                    "{} (id: {:?})",
                    hotkey, id
                )));
            }
        }

        let id = HotkeyId(state.next_id);
        state.next_id += 1;
        state.hotkeys.insert(id, hotkey);

        // Add to blocking set
        if let Some(blocking_hotkeys) = &self.blocking_hotkeys {
            if let Ok(mut blocking) = blocking_hotkeys.lock() {
                blocking.insert(hotkey);
            }
        }

        Ok(id)
    }

    /// Register a tap-through hotkey and return its unique ID.
    ///
    /// Unlike [`HotkeyManager::register`], its key is not taken from the
    /// focused application at once. The key-down is held back: released
    /// before `hold_time` (or interrupted by another key, a modifier change
    /// or a mouse button), the press and its autorepeats go to the
    /// application as if this manager weren't there, and the hotkey reports
    /// [`HotkeyState::Tapped`]; held for `hold_time`, the press is the
    /// hotkey's ([`HotkeyState::Held`], then [`HotkeyState::Released`]).
    /// [`HotkeyState::Pressed`] comes at the key-down either way.
    ///
    /// Needs a blocking manager ([`HotkeyManager::new_with_blocking`]) and a
    /// hotkey with a keyboard key (not modifiers alone, not a mouse button).
    pub fn register_tap_through(&self, hotkey: Hotkey, hold_time: Duration) -> Result<HotkeyId> {
        let Some(tap_hotkeys) = &self.tap_hotkeys else {
            return Err(Error::TapThroughUnavailable(
                "the manager does not block (use new_with_blocking)".to_string(),
            ));
        };
        match hotkey.key {
            None => {
                return Err(Error::TapThroughUnavailable(format!(
                    "{hotkey} has no key (modifiers alone)"
                )))
            }
            Some(
                Key::MouseLeft | Key::MouseRight | Key::MouseMiddle | Key::MouseX1 | Key::MouseX2,
            ) => {
                return Err(Error::TapThroughUnavailable(format!(
                    "{hotkey} is a mouse button"
                )))
            }
            Some(_) => {}
        }

        let mut state = self.state.lock().map_err(|_| Error::MutexPoisoned)?;
        for (id, existing) in &state.hotkeys {
            if existing == &hotkey {
                return Err(Error::HotkeyAlreadyRegistered(format!(
                    "{} (id: {:?})",
                    hotkey, id
                )));
            }
        }
        let id = HotkeyId(state.next_id);
        state.next_id += 1;
        state.hotkeys.insert(id, hotkey);
        state.tap_through.insert(id);
        tap_hotkeys
            .lock()
            .map_err(|_| Error::MutexPoisoned)?
            .insert(hotkey, hold_time);
        Ok(id)
    }

    /// Linux: the key repeat delay and interval the desktop applies (the X
    /// server's or the Wayland compositor's), so that a tapped tap-through
    /// key delivers as many characters as it would have without this
    /// manager. Without it, the kernel's own repeats are counted, which may
    /// differ from the desktop's. Has no effect on macOS and Windows, which
    /// report the system's real repeats.
    pub fn set_key_repeat(&self, delay: Duration, interval: Duration) {
        if let Some(repeat) = &self.key_repeat {
            if let Ok(mut repeat) = repeat.lock() {
                *repeat = Some((delay, interval));
            }
        }
    }

    /// Pause tap-through: while paused, a tap-through hotkey's press is the
    /// hotkey's at once (`Pressed` and `Held` together), and nothing reaches
    /// the application, as with a hotkey from [`HotkeyManager::register`].
    /// For when its press means something else to the caller for a while,
    /// such as ending what an earlier press started. A press already held
    /// back keeps its course.
    pub fn set_tap_through_paused(&self, paused: bool) {
        if let Some(flag) = &self.tap_paused {
            flag.store(paused, std::sync::atomic::Ordering::SeqCst);
        }
    }

    /// The sluice (macOS, Windows and Linux, blocking managers): from
    /// closing on, every key press no hotkey claims is held back, and
    /// [`HotkeyManager::open_sluice`] lets it out later in the order typed.
    fn sluice(&self) -> Result<&Arc<dyn SluiceControl>> {
        self.sluice.as_ref().ok_or_else(|| {
            Error::Platform(
                "the sluice needs a blocking manager on macOS, Windows or Linux".to_string(),
            )
        })
    }

    /// Close the sluice now.
    pub fn close_sluice(&self) -> Result<()> {
        self.sluice()?.close();
        Ok(())
    }

    /// Open the sluice: replay what it holds to the application in front,
    /// or drop it.
    pub fn open_sluice(&self, release: Release) -> Result<()> {
        self.sluice()?.open(release);
        Ok(())
    }

    /// The sluice's state and how many events it holds.
    pub fn sluice_state(&self) -> Result<SluiceState> {
        Ok(self.sluice()?.state())
    }

    /// How the sluice behaves (hold time, limits, commands, clicks).
    pub fn set_sluice_config(&self, config: SluiceConfig) -> Result<()> {
        self.sluice()?.set_config(config);
        Ok(())
    }

    /// Mark the sluice's queue now: what it holds so far goes out with
    /// [`HotkeyManager::open_sluice_to_mark`], what is typed from now on
    /// stays. The first mark of a closing wins.
    pub fn mark_sluice(&self) -> Result<()> {
        self.sluice()?.mark();
        Ok(())
    }

    /// How many held events came before the sluice's mark (none without
    /// one): whether the caller has to split what it inserts for them.
    pub fn sluice_held_before_mark(&self) -> Result<usize> {
        Ok(self.sluice()?.held_before_mark())
    }

    /// Let out what the sluice held before its mark, in order, and keep
    /// holding the rest; without a mark nothing goes out.
    pub fn open_sluice_to_mark(&self) -> Result<()> {
        self.sluice()?.open_to_mark();
        Ok(())
    }

    /// The caller is still at work: a closed sluice counts its hold time
    /// ([`SluiceConfig::max_hold`]) from now.
    pub fn refresh_sluice(&self) -> Result<()> {
        self.sluice()?.refresh();
        Ok(())
    }

    /// Make a registered hotkey's key-down set the sluice's mark right in
    /// the tap (an end key: what was typed before it goes out before what
    /// it appends).
    pub fn set_sluice_mark(&self, id: HotkeyId, on: bool) -> Result<()> {
        let hotkey = self.get_hotkey(id).ok_or(Error::HotkeyNotFound(id))?;
        self.sluice()?.set_mark_key(hotkey, on);
        Ok(())
    }

    /// The keys that switch the window in front: their key-down sends what
    /// the sluice holds first, to the window it was typed in, and passes;
    /// the sluice stays closed. They need not be registered.
    pub fn set_sluice_switch_keys(&self, hotkeys: &[Hotkey]) -> Result<()> {
        self.sluice()?.set_switch_keys(hotkeys);
        Ok(())
    }

    /// The sluice's gate: on Windows a fresh key press is held only while
    /// the caller keeps it open for the window in front (see
    /// [`crate::SluiceGate`]); macOS doesn't read it.
    pub fn sluice_gate(&self) -> Result<Arc<crate::SluiceGate>> {
        Ok(self.sluice()?.gate())
    }

    /// Linux: the input devices (by the beginning of their names) whose
    /// keys are the caller's own, such as the uinput keyboard of dotool or
    /// ydotool it types through: they pass a closed sluice. Ignored on macOS,
    /// where the caller's own events are told by their process.
    pub fn set_sluice_own_sources(&self, names: &[String]) -> Result<()> {
        self.sluice()?.set_own_sources(names);
        Ok(())
    }

    /// How many held key events the sluice dropped since the last call,
    /// since they could no longer go where they were typed (Windows: another
    /// window in front, a password field found since, too long a wait for a
    /// window a replay reaches). Never which keys. 0 on macOS and Linux.
    pub fn take_sluice_dropped(&self) -> Result<usize> {
        Ok(self.sluice()?.take_dropped())
    }

    /// Windows: the `dwExtraInfo` the caller's own injected events carry
    /// (its paste through Enigo, `Settings::windows_dw_extra_info`): they
    /// pass a closed sluice and their modifiers are the caller's. Until it is
    /// set, Enigo's default mark (100) counts as the caller's. Ignored on
    /// macOS and Linux.
    pub fn set_sluice_own_mark(&self, mark: usize) -> Result<()> {
        self.sluice()?.set_own_mark(mark);
        Ok(())
    }

    /// Make a registered hotkey close the sluice right in the tap, before
    /// any key after it is judged: a blocking hotkey at its key-down, a
    /// tap-through hotkey once its press turns out a hold (macOS; its
    /// key-down, most often a typed key, closes nothing). A hotkey of
    /// modifiers alone can't be one.
    pub fn set_sluice_trigger(&self, id: HotkeyId, on: bool) -> Result<()> {
        let hotkey = self.get_hotkey(id).ok_or(Error::HotkeyNotFound(id))?;
        self.sluice()?.set_trigger(hotkey, on);
        Ok(())
    }

    /// Unregister a hotkey by its ID
    ///
    /// Returns an error if the hotkey ID is not found.
    pub fn unregister(&self, id: HotkeyId) -> Result<()> {
        let mut state = self.state.lock().map_err(|_| Error::MutexPoisoned)?;

        let hotkey = state.hotkeys.remove(&id);
        if hotkey.is_none() {
            return Err(Error::HotkeyNotFound(id));
        }
        if state.tap_through.remove(&id) {
            state.pressed_hotkeys.remove(&id);
            if let (Some(tap_hotkeys), Some(hotkey)) = (&self.tap_hotkeys, hotkey) {
                if let Ok(mut tap) = tap_hotkeys.lock() {
                    tap.remove(&hotkey);
                }
            }
            return Ok(());
        }

        // Remove from blocking set
        if let Some(blocking_hotkeys) = &self.blocking_hotkeys {
            if let Some(hotkey) = hotkey {
                if let Ok(mut blocking) = blocking_hotkeys.lock() {
                    blocking.remove(&hotkey);
                }
            }
        }

        Ok(())
    }

    /// Get the hotkey definition associated with an ID
    ///
    /// Returns `None` if the ID is not found.
    pub fn get_hotkey(&self, id: HotkeyId) -> Option<Hotkey> {
        let state = self.state.lock().ok()?;
        state.hotkeys.get(&id).copied()
    }

    /// Blocking receive for hotkey events
    ///
    /// Blocks until a hotkey event is received or the event loop stops.
    pub fn recv(&self) -> Result<HotkeyEvent> {
        self.event_receiver
            .recv()
            .map_err(|_| Error::EventLoopNotRunning)
    }

    /// Non-blocking receive for hotkey events
    ///
    /// Returns `Some(event)` if an event is available, `None` otherwise.
    pub fn try_recv(&self) -> Option<HotkeyEvent> {
        match self.event_receiver.try_recv() {
            Ok(event) => Some(event),
            Err(TryRecvError::Empty) => None,
            Err(TryRecvError::Disconnected) => None,
        }
    }

    /// Get the number of currently registered hotkeys
    pub fn hotkey_count(&self) -> usize {
        let state = if let Ok(s) = self.state.lock() {
            s
        } else {
            return 0;
        };
        state.hotkeys.len()
    }
}

impl Drop for HotkeyManager {
    fn drop(&mut self) {
        self.running
            .store(false, std::sync::atomic::Ordering::SeqCst);
        // Join the thread to ensure clean shutdown
        if let Some(handle) = self._thread_handle.take() {
            let _ = handle.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::{Key, Modifiers};

    fn make_key_event(modifiers: Modifiers, key: Option<Key>, is_key_down: bool) -> KeyEvent {
        KeyEvent {
            modifiers,
            key,
            is_key_down,
            changed_modifier: None,
        }
    }

    fn make_modifier_event(
        modifiers: Modifiers,
        is_key_down: bool,
        changed: Modifiers,
    ) -> KeyEvent {
        KeyEvent {
            modifiers,
            key: None,
            is_key_down,
            changed_modifier: Some(changed),
        }
    }

    mod tap_through_reports {
        use super::*;

        fn space_state() -> (ManagerState, HotkeyId, Hotkey) {
            let mut state = ManagerState::new();
            let hotkey = Hotkey::new(Modifiers::empty(), Key::Space).unwrap();
            let id = HotkeyId(0);
            state.hotkeys.insert(id, hotkey);
            state.tap_through.insert(id);
            (state, id, hotkey)
        }

        fn report(state: &mut ManagerState, hotkey: Hotkey, phase: TapPhase) -> Vec<HotkeyEvent> {
            state.process_tap(TapEvent { hotkey, phase })
        }

        #[test]
        fn key_events_never_fire_a_tap_through_hotkey() {
            let (mut state, _, _) = space_state();
            let down = make_key_event(Modifiers::empty(), Some(Key::Space), true);
            let up = make_key_event(Modifiers::empty(), Some(Key::Space), false);
            assert!(state.process_event(&down).is_empty());
            assert!(state.process_event(&up).is_empty());
        }

        #[test]
        fn a_held_press_reports_pressed_held_released() {
            let (mut state, id, hotkey) = space_state();
            let states: Vec<HotkeyState> = [TapPhase::Pressed, TapPhase::Held, TapPhase::Released]
                .into_iter()
                .flat_map(|phase| report(&mut state, hotkey, phase))
                .inspect(|event| assert_eq!(event.id, id))
                .map(|event| event.state)
                .collect();
            assert_eq!(
                states,
                vec![
                    HotkeyState::Pressed,
                    HotkeyState::Held,
                    HotkeyState::Released
                ]
            );
            assert!(!state.pressed_hotkeys.contains(&id));
        }

        #[test]
        fn a_tapped_press_reports_pressed_then_tapped() {
            let (mut state, id, hotkey) = space_state();
            let pressed = report(&mut state, hotkey, TapPhase::Pressed);
            assert_eq!(pressed.len(), 1);
            assert_eq!(pressed[0].state, HotkeyState::Pressed);
            assert!(state.pressed_hotkeys.contains(&id));
            let tapped = report(&mut state, hotkey, TapPhase::Tapped);
            assert_eq!(tapped.len(), 1);
            assert_eq!(tapped[0].state, HotkeyState::Tapped);
            assert!(!state.pressed_hotkeys.contains(&id));
        }

        #[test]
        fn reports_for_a_hotkey_registered_plainly_or_not_at_all_are_dropped() {
            let mut state = ManagerState::new();
            let hotkey = Hotkey::new(Modifiers::empty(), Key::Space).unwrap();
            assert!(report(&mut state, hotkey, TapPhase::Pressed).is_empty());
            state.hotkeys.insert(HotkeyId(0), hotkey);
            assert!(report(&mut state, hotkey, TapPhase::Pressed).is_empty());
        }
    }

    mod manager_state {
        use super::*;

        #[test]
        fn register_and_lookup_hotkey() {
            let mut state = ManagerState::new();
            let hotkey = Hotkey::new(Modifiers::CMD, Key::K).unwrap();

            let id = HotkeyId(state.next_id);
            state.next_id += 1;
            state.hotkeys.insert(id, hotkey);

            assert_eq!(state.hotkeys.get(&id), Some(&hotkey));
            assert_eq!(state.hotkeys.len(), 1);
        }

        #[test]
        fn hotkey_press_generates_event() {
            let mut state = ManagerState::new();
            let hotkey = Hotkey::new(Modifiers::CMD, Key::K).unwrap();
            let id = HotkeyId(0);
            state.hotkeys.insert(id, hotkey);

            // Simulate Cmd+K key down (event uses side-specific modifier)
            let event = make_key_event(Modifiers::CMD_LEFT, Some(Key::K), true);
            let results = state.process_event(&event);

            assert_eq!(results.len(), 1);
            assert_eq!(results[0].id, id);
            assert_eq!(results[0].state, HotkeyState::Pressed);
            assert!(state.pressed_hotkeys.contains(&id));
        }

        #[test]
        fn hotkey_release_generates_event() {
            let mut state = ManagerState::new();
            let hotkey = Hotkey::new(Modifiers::CMD, Key::K).unwrap();
            let id = HotkeyId(0);
            state.hotkeys.insert(id, hotkey);

            // Press first
            let event = make_key_event(Modifiers::CMD_LEFT, Some(Key::K), true);
            state.process_event(&event);

            // Then release the key
            let event = make_key_event(Modifiers::CMD_LEFT, Some(Key::K), false);
            let results = state.process_event(&event);

            assert_eq!(results.len(), 1);
            assert_eq!(results[0].id, id);
            assert_eq!(results[0].state, HotkeyState::Released);
            assert!(!state.pressed_hotkeys.contains(&id));
        }

        #[test]
        fn no_duplicate_press_events() {
            let mut state = ManagerState::new();
            let hotkey = Hotkey::new(Modifiers::CMD, Key::K).unwrap();
            let id = HotkeyId(0);
            state.hotkeys.insert(id, hotkey);

            // Press once
            let event = make_key_event(Modifiers::CMD_LEFT, Some(Key::K), true);
            let results = state.process_event(&event);
            assert_eq!(results.len(), 1);

            // Press again (key repeat) - should not generate another event
            let results = state.process_event(&event);
            assert_eq!(results.len(), 0);
        }

        #[test]
        fn a_modifier_released_first_ends_nothing_until_the_main_key_goes_up() {
            let mut state = ManagerState::new();
            let hotkey = Hotkey::new(Modifiers::CMD, Key::K).unwrap();
            let id = HotkeyId(0);
            state.hotkeys.insert(id, hotkey);

            // Press Cmd+K
            let event = make_key_event(Modifiers::CMD_LEFT, Some(Key::K), true);
            state.process_event(&event);
            assert!(state.pressed_hotkeys.contains(&id));

            // Release Cmd (while K is still held): the combination goes on.
            let event = make_modifier_event(Modifiers::empty(), false, Modifiers::CMD_LEFT);
            assert!(state.process_event(&event).is_empty());
            assert!(state.pressed_hotkeys.contains(&id));

            // K's autorepeat without Cmd presses nothing.
            let event = make_key_event(Modifiers::empty(), Some(Key::K), true);
            assert!(state.process_event(&event).is_empty());

            // K goes up: now it ends.
            let event = make_key_event(Modifiers::empty(), Some(Key::K), false);
            let results = state.process_event(&event);
            assert_eq!(results.len(), 1);
            assert_eq!(results[0].state, HotkeyState::Released);
            assert!(!state.pressed_hotkeys.contains(&id));
        }

        /// Both orders of lifting Ctrl+Enter end it in the same way: with
        /// Enter's key-up, and with nothing before it.
        #[test]
        fn both_orders_of_lifting_end_at_the_main_key() {
            for ctrl_first in [true, false] {
                let mut state = ManagerState::new();
                let hotkey = Hotkey::new(Modifiers::CTRL, Key::Return).unwrap();
                let id = HotkeyId(0);
                state.hotkeys.insert(id, hotkey);
                let mut seen = Vec::new();
                let mut feed = |state: &mut ManagerState, e: KeyEvent| {
                    seen.push(
                        state
                            .process_event(&e)
                            .into_iter()
                            .map(|h| (h.id, h.state))
                            .collect::<Vec<_>>(),
                    );
                };
                feed(
                    &mut state,
                    make_modifier_event(Modifiers::CTRL_LEFT, true, Modifiers::CTRL_LEFT),
                );
                feed(
                    &mut state,
                    make_key_event(Modifiers::CTRL_LEFT, Some(Key::Return), true),
                );
                if ctrl_first {
                    feed(
                        &mut state,
                        make_modifier_event(Modifiers::empty(), false, Modifiers::CTRL_LEFT),
                    );
                    feed(
                        &mut state,
                        make_key_event(Modifiers::empty(), Some(Key::Return), false),
                    );
                } else {
                    feed(
                        &mut state,
                        make_key_event(Modifiers::CTRL_LEFT, Some(Key::Return), false),
                    );
                    feed(
                        &mut state,
                        make_modifier_event(Modifiers::empty(), false, Modifiers::CTRL_LEFT),
                    );
                }
                let ends: Vec<_> = seen.concat();
                assert_eq!(
                    ends,
                    vec![(id, HotkeyState::Pressed), (id, HotkeyState::Released)],
                    "ctrl first: {ctrl_first}"
                );
                // The release came with Enter's key-up in both orders.
                let at = if ctrl_first { 3 } else { 2 };
                assert_eq!(seen[at], vec![(id, HotkeyState::Released)]);
            }
        }

        /// Ctrl+Caps Lock: on macOS Caps Lock's "key-up" is its next press,
        /// so the hotkey ends with Ctrl too; elsewhere with Caps Lock alone.
        #[test]
        fn caps_lock_ends_with_its_modifier_where_its_key_up_is_a_toggle() {
            let mut state = ManagerState::new();
            let hotkey = Hotkey::new(Modifiers::CTRL, Key::CapsLock).unwrap();
            let id = HotkeyId(0);
            state.hotkeys.insert(id, hotkey);
            let down = make_key_event(Modifiers::CTRL_LEFT, Some(Key::CapsLock), true);
            assert_eq!(state.process_event(&down).len(), 1);
            let ctrl_up = make_modifier_event(Modifiers::empty(), false, Modifiers::CTRL_LEFT);
            let ended = state.process_event(&ctrl_up);
            if cfg!(target_os = "macos") {
                assert_eq!(ended.len(), 1);
                assert_eq!(ended[0].state, HotkeyState::Released);
            } else {
                assert!(ended.is_empty());
                let up = make_key_event(Modifiers::empty(), Some(Key::CapsLock), false);
                assert_eq!(state.process_event(&up)[0].state, HotkeyState::Released);
            }
            assert!(state.pressed_hotkeys.is_empty());
        }

        /// Lifting the modifier and pressing it again while the main key
        /// stays down neither ends the hotkey nor presses it again.
        #[test]
        fn a_modifier_lifted_and_pressed_again_changes_nothing() {
            let mut state = ManagerState::new();
            let hotkey = Hotkey::new(Modifiers::CTRL, Key::Return).unwrap();
            let id = HotkeyId(0);
            state.hotkeys.insert(id, hotkey);
            let down = make_key_event(Modifiers::CTRL_LEFT, Some(Key::Return), true);
            assert_eq!(state.process_event(&down).len(), 1);
            for _ in 0..3 {
                let up = make_modifier_event(Modifiers::empty(), false, Modifiers::CTRL_LEFT);
                assert!(state.process_event(&up).is_empty());
                let again = make_modifier_event(Modifiers::CTRL_LEFT, true, Modifiers::CTRL_LEFT);
                assert!(state.process_event(&again).is_empty());
                // The autorepeat that matches again presses nothing new.
                assert!(state.process_event(&down).is_empty());
            }
            let up = make_key_event(Modifiers::CTRL_LEFT, Some(Key::Return), false);
            assert_eq!(state.process_event(&up).len(), 1);
            assert!(state.pressed_hotkeys.is_empty());
        }

        /// While Ctrl+Space is held with Ctrl lifted, Space's autorepeat is
        /// no press of a hotkey on Space alone.
        #[test]
        fn the_main_keys_repeat_presses_no_other_hotkey_on_it() {
            let mut state = ManagerState::new();
            let ctrl_space = Hotkey::new(Modifiers::CTRL, Key::Space).unwrap();
            let space = Hotkey::new(Modifiers::empty(), Key::Space).unwrap();
            state.hotkeys.insert(HotkeyId(0), ctrl_space);
            state.hotkeys.insert(HotkeyId(1), space);
            let down = make_key_event(Modifiers::CTRL_LEFT, Some(Key::Space), true);
            assert_eq!(state.process_event(&down)[0].id, HotkeyId(0));
            let ctrl_up = make_modifier_event(Modifiers::empty(), false, Modifiers::CTRL_LEFT);
            assert!(state.process_event(&ctrl_up).is_empty());
            let repeat = make_key_event(Modifiers::empty(), Some(Key::Space), true);
            assert!(state.process_event(&repeat).is_empty());
            let up = make_key_event(Modifiers::empty(), Some(Key::Space), false);
            let results = state.process_event(&up);
            assert_eq!(results.len(), 1);
            assert_eq!(results[0].id, HotkeyId(0));
            // The next press of Space alone is Space's.
            assert_eq!(state.process_event(&repeat)[0].id, HotkeyId(1));
        }

        /// Ctrl+Enter and Tab held together: each ends with its own main
        /// key, whatever order the keys go up in.
        #[test]
        fn two_hotkeys_held_together_end_by_their_main_keys() {
            #[derive(Clone, Copy, Debug)]
            enum Up {
                Ctrl,
                Enter,
                Tab,
            }
            let orders = [
                [Up::Ctrl, Up::Enter, Up::Tab],
                [Up::Ctrl, Up::Tab, Up::Enter],
                [Up::Enter, Up::Ctrl, Up::Tab],
                [Up::Enter, Up::Tab, Up::Ctrl],
                [Up::Tab, Up::Ctrl, Up::Enter],
                [Up::Tab, Up::Enter, Up::Ctrl],
            ];
            for order in orders {
                let mut state = ManagerState::new();
                let ctrl_enter = HotkeyId(0);
                let tab = HotkeyId(1);
                state.hotkeys.insert(
                    ctrl_enter,
                    Hotkey::new(Modifiers::CTRL, Key::Return).unwrap(),
                );
                state
                    .hotkeys
                    .insert(tab, Hotkey::new(Modifiers::empty(), Key::Tab).unwrap());
                let mut mods = Modifiers::CTRL_LEFT;
                state.process_event(&make_modifier_event(mods, true, Modifiers::CTRL_LEFT));
                state.process_event(&make_key_event(mods, Some(Key::Return), true));
                // Tab after Ctrl went up once, so Tab alone matches.
                state.process_event(&make_modifier_event(
                    Modifiers::empty(),
                    false,
                    Modifiers::CTRL_LEFT,
                ));
                state.process_event(&make_key_event(Modifiers::empty(), Some(Key::Tab), true));
                state.process_event(&make_modifier_event(mods, true, Modifiers::CTRL_LEFT));
                assert_eq!(state.pressed_hotkeys.len(), 2, "{order:?}");
                let mut released = Vec::new();
                for up in order {
                    let event = match up {
                        Up::Ctrl => {
                            mods = Modifiers::empty();
                            make_modifier_event(mods, false, Modifiers::CTRL_LEFT)
                        }
                        Up::Enter => make_key_event(mods, Some(Key::Return), false),
                        Up::Tab => make_key_event(mods, Some(Key::Tab), false),
                    };
                    for e in state.process_event(&event) {
                        assert_eq!(e.state, HotkeyState::Released);
                        released.push((e.id, format!("{up:?}")));
                    }
                }
                released.sort_by_key(|(id, _)| id.0);
                assert_eq!(
                    released,
                    vec![(ctrl_enter, "Enter".to_string()), (tab, "Tab".to_string())],
                    "{order:?}"
                );
            }
        }

        #[test]
        fn wrong_modifiers_dont_trigger() {
            let mut state = ManagerState::new();
            let hotkey = Hotkey::new(Modifiers::CMD, Key::K).unwrap();
            state.hotkeys.insert(HotkeyId(0), hotkey);

            // Press Shift+K instead of Cmd+K
            let event = make_key_event(Modifiers::SHIFT_LEFT, Some(Key::K), true);
            let results = state.process_event(&event);

            assert_eq!(results.len(), 0);
        }

        #[test]
        fn modifier_only_hotkey() {
            let mut state = ManagerState::new();
            let hotkey = Hotkey::new(Modifiers::CMD | Modifiers::SHIFT, None).unwrap();
            let id = HotkeyId(0);
            state.hotkeys.insert(id, hotkey);

            // Press Cmd+Shift (no key) — events use side-specific modifiers
            let event = make_modifier_event(
                Modifiers::CMD_LEFT | Modifiers::SHIFT_LEFT,
                true,
                Modifiers::SHIFT_LEFT,
            );
            let results = state.process_event(&event);

            assert_eq!(results.len(), 1);
            assert_eq!(results[0].state, HotkeyState::Pressed);
        }

        #[test]
        fn multiple_hotkeys_same_key() {
            let mut state = ManagerState::new();

            // Cmd+K and Ctrl+K
            let hotkey1 = Hotkey::new(Modifiers::CMD, Key::K).unwrap();
            let hotkey2 = Hotkey::new(Modifiers::CTRL, Key::K).unwrap();
            let id1 = HotkeyId(0);
            let id2 = HotkeyId(1);
            state.hotkeys.insert(id1, hotkey1);
            state.hotkeys.insert(id2, hotkey2);

            // Press Cmd+K
            let event = make_key_event(Modifiers::CMD_LEFT, Some(Key::K), true);
            let results = state.process_event(&event);

            assert_eq!(results.len(), 1);
            assert_eq!(results[0].id, id1);

            // Press Ctrl+K (release Cmd first)
            state.pressed_hotkeys.clear();
            let event = make_key_event(Modifiers::CTRL_LEFT, Some(Key::K), true);
            let results = state.process_event(&event);

            assert_eq!(results.len(), 1);
            assert_eq!(results[0].id, id2);
        }

        #[test]
        fn key_only_hotkey() {
            let mut state = ManagerState::new();
            let hotkey = Hotkey::new(Modifiers::empty(), Key::F1).unwrap();
            let id = HotkeyId(0);
            state.hotkeys.insert(id, hotkey);

            // Press F1 with no modifiers
            let event = make_key_event(Modifiers::empty(), Some(Key::F1), true);
            let results = state.process_event(&event);

            assert_eq!(results.len(), 1);
            assert_eq!(results[0].state, HotkeyState::Pressed);

            // F1 with modifiers should NOT trigger
            state.pressed_hotkeys.clear();
            let event = make_key_event(Modifiers::CMD_LEFT, Some(Key::F1), true);
            let results = state.process_event(&event);

            assert_eq!(results.len(), 0);
        }

        #[test]
        fn modifier_only_hotkey_not_released_by_unrelated_modifier() {
            let mut state = ManagerState::new();
            let hotkey = Hotkey::new(Modifiers::CMD, None).unwrap();
            let id = HotkeyId(0);
            state.hotkeys.insert(id, hotkey);

            // Cmd down — hotkey pressed
            let event = make_modifier_event(Modifiers::CMD_LEFT, true, Modifiers::CMD_LEFT);
            let results = state.process_event(&event);
            assert_eq!(results.len(), 1);
            assert_eq!(results[0].state, HotkeyState::Pressed);

            // Shift down while Cmd held — no state change
            let event = make_modifier_event(
                Modifiers::CMD_LEFT | Modifiers::SHIFT_LEFT,
                true,
                Modifiers::SHIFT_LEFT,
            );
            assert_eq!(state.process_event(&event).len(), 0);

            // Shift up — Cmd is still held and still matches, so the hotkey
            // must NOT be released
            let event = make_modifier_event(Modifiers::CMD_LEFT, false, Modifiers::SHIFT_LEFT);
            assert_eq!(state.process_event(&event).len(), 0);
            assert!(state.pressed_hotkeys.contains(&id));

            // Cmd up — now it releases
            let event = make_modifier_event(Modifiers::empty(), false, Modifiers::CMD_LEFT);
            let results = state.process_event(&event);
            assert_eq!(results.len(), 1);
            assert_eq!(results[0].state, HotkeyState::Released);
            assert!(!state.pressed_hotkeys.contains(&id));
        }

        #[test]
        fn modifier_only_hotkey_releases_on_own_modifier_release() {
            let mut state = ManagerState::new();
            let hotkey = Hotkey::new(Modifiers::CMD, None).unwrap();
            let id = HotkeyId(0);
            state.hotkeys.insert(id, hotkey);

            let event = make_modifier_event(Modifiers::CMD_LEFT, true, Modifiers::CMD_LEFT);
            state.process_event(&event);
            assert!(state.pressed_hotkeys.contains(&id));

            let event = make_modifier_event(Modifiers::empty(), false, Modifiers::CMD_LEFT);
            let results = state.process_event(&event);
            assert_eq!(results.len(), 1);
            assert_eq!(results[0].state, HotkeyState::Released);
        }

        #[test]
        fn compound_modifier_only_hotkey_releases_on_partial_release() {
            let mut state = ManagerState::new();
            let hotkey = Hotkey::new(Modifiers::CMD | Modifiers::SHIFT, None).unwrap();
            let id = HotkeyId(0);
            state.hotkeys.insert(id, hotkey);

            // Cmd down, then Shift down — pressed once both are held
            let event = make_modifier_event(Modifiers::CMD_LEFT, true, Modifiers::CMD_LEFT);
            assert_eq!(state.process_event(&event).len(), 0);
            let event = make_modifier_event(
                Modifiers::CMD_LEFT | Modifiers::SHIFT_LEFT,
                true,
                Modifiers::SHIFT_LEFT,
            );
            let results = state.process_event(&event);
            assert_eq!(results.len(), 1);
            assert_eq!(results[0].state, HotkeyState::Pressed);

            // Releasing either modifier breaks the match — released
            let event = make_modifier_event(Modifiers::SHIFT_LEFT, false, Modifiers::CMD_LEFT);
            let results = state.process_event(&event);
            assert_eq!(results.len(), 1);
            assert_eq!(results[0].state, HotkeyState::Released);
        }

        #[test]
        fn keyed_hotkey_not_released_by_unrelated_key_release() {
            let mut state = ManagerState::new();
            let hotkey = Hotkey::new(Modifiers::CMD, Key::K).unwrap();
            let id = HotkeyId(0);
            state.hotkeys.insert(id, hotkey);

            let event = make_key_event(Modifiers::CMD_LEFT, Some(Key::K), true);
            state.process_event(&event);
            assert!(state.pressed_hotkeys.contains(&id));

            // Release of a different key while Cmd+K is held — no release
            let event = make_key_event(Modifiers::CMD_LEFT, Some(Key::J), false);
            assert_eq!(state.process_event(&event).len(), 0);
            assert!(state.pressed_hotkeys.contains(&id));
        }

        #[test]
        fn side_specific_hotkey_matches_correct_side() {
            let mut state = ManagerState::new();
            // Register CtrlRight+Space
            let hotkey = Hotkey::new(Modifiers::CTRL_RIGHT, Key::Space).unwrap();
            let id = HotkeyId(0);
            state.hotkeys.insert(id, hotkey);

            // Left ctrl should not trigger
            let event = make_key_event(Modifiers::CTRL_LEFT, Some(Key::Space), true);
            assert_eq!(state.process_event(&event).len(), 0);

            // Right ctrl should trigger
            let event = make_key_event(Modifiers::CTRL_RIGHT, Some(Key::Space), true);
            let results = state.process_event(&event);
            assert_eq!(results.len(), 1);
            assert_eq!(results[0].state, HotkeyState::Pressed);
        }

        #[test]
        fn compound_hotkey_matches_either_side() {
            let mut state = ManagerState::new();
            let hotkey = Hotkey::new(Modifiers::CMD, Key::K).unwrap();
            let id = HotkeyId(0);
            state.hotkeys.insert(id, hotkey);

            // Left Cmd triggers
            let event = make_key_event(Modifiers::CMD_LEFT, Some(Key::K), true);
            let results = state.process_event(&event);
            assert_eq!(results.len(), 1);

            // Release
            state.pressed_hotkeys.clear();

            // Right Cmd also triggers
            let event = make_key_event(Modifiers::CMD_RIGHT, Some(Key::K), true);
            let results = state.process_event(&event);
            assert_eq!(results.len(), 1);
        }
    }
}
