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

    /// Process a key event and return any matching hotkey events
    fn process_event(&mut self, event: &KeyEvent) -> Vec<HotkeyEvent> {
        let mut results = Vec::new();

        if event.is_key_down {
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
            // Check for hotkeys that should be released
            // A hotkey is released when its key is released, or — for modifier
            // events — when the modifiers no longer match. A modifier event
            // (key == None) whose modifiers still match must not release a
            // modifier-only hotkey (e.g. tapping Shift while a Cmd-only hotkey
            // is held).
            let to_release: Vec<HotkeyId> = self
                .hotkeys
                .iter()
                .filter(|(&id, hotkey)| {
                    self.pressed_hotkeys.contains(&id)
                        && !self.tap_through.contains(&id)
                        && ((event.key.is_some() && hotkey.key == event.key)
                            || (event.key.is_none() && !hotkey.modifiers.matches(event.modifiers)))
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
    /// The listener's sluice (macOS, blocking managers only).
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

    /// The sluice (an experiment, macOS only, blocking managers): from
    /// closing on, every key press no hotkey claims is held back, and
    /// [`HotkeyManager::open_sluice`] lets it out later in the order typed.
    fn sluice(&self) -> Result<&Arc<dyn SluiceControl>> {
        self.sluice.as_ref().ok_or_else(|| {
            Error::Platform("the sluice needs a blocking manager on macOS".to_string())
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

    /// Make a registered hotkey's key-down close the sluice right in the tap,
    /// before any key after it is judged.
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
        fn modifier_release_triggers_hotkey_release() {
            let mut state = ManagerState::new();
            let hotkey = Hotkey::new(Modifiers::CMD, Key::K).unwrap();
            let id = HotkeyId(0);
            state.hotkeys.insert(id, hotkey);

            // Press Cmd+K
            let event = make_key_event(Modifiers::CMD_LEFT, Some(Key::K), true);
            state.process_event(&event);
            assert!(state.pressed_hotkeys.contains(&id));

            // Release Cmd (while K is still held) - modifier event
            let event = make_modifier_event(Modifiers::empty(), false, Modifiers::CMD_LEFT);
            let results = state.process_event(&event);

            assert_eq!(results.len(), 1);
            assert_eq!(results[0].state, HotkeyState::Released);
            assert!(!state.pressed_hotkeys.contains(&id));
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
