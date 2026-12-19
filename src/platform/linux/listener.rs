//! Linux keyboard listener reading evdev devices directly
//!
//! A single thread polls every keyboard-capable `/dev/input/event*` device
//! plus an inotify watch on `/dev/input` for hotplug. Reading evdev
//! directly needs no X11 or Wayland connection, so the listener works
//! identically on both and on a bare console; it requires read access to
//! the device nodes (typically membership in the `input` group).
//!
//! # Blocking
//!
//! Without blocking, devices are opened non-exclusively — nothing is
//! grabbed, nothing is injected. With blocking enabled, every *keyboard*
//! is grabbed exclusively (EVIOCGRAB) and its events re-injected through a
//! per-device uinput clone, minus the key events that match a blocking
//! hotkey. Pointer devices are never grabbed (their buttons are observed
//! read-only, so mouse-button hotkeys are detected but not blocked —
//! matching the Windows backend). Blocking therefore additionally needs
//! write access to `/dev/uinput`, verified at spawn.
//!
//! Each listener tracks the device nodes of its own uinput clones and
//! filters exactly those from its enumeration (reading one's own output
//! would loop). Other listeners — including in other processes — read the
//! clones like ordinary keyboards, so a listener stacked behind a blocking
//! one still sees every non-blocked event. Blocking listeners, however,
//! never *grab* each other's clones (recognized by name prefix): two
//! blockers cloning each other's clones would mint new uinput devices
//! without bound. First blocker wins; later ones detect but cannot block
//! what it already grabbed.
//!
//! # Modifier-state recovery
//!
//! Tracked modifiers are seeded from the kernel's key state (EVIOCGKEY) at
//! startup and re-reconciled against it whenever the kernel reports a
//! dropped-buffer overflow (`SYN_DROPPED`) or a device disappears while
//! keys are held. Stale modifiers are cleared with synthetic release
//! events, sharing `release_events` with the Windows listener.
//!
//! # Shutdown
//!
//! Dropping the listener flips the shared `running` flag; the poll loop
//! wakes at least every `POLL_TIMEOUT_MS`, observes it, and exits. Closing
//! the device fds releases every grab, and dropping the uinput clones
//! destroys them.

use std::collections::{HashMap, HashSet};
use std::ffi::CString;
use std::fs;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver};
use std::sync::Arc;
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, UNIX_EPOCH};

use evdev::raw_stream::RawDevice;
use evdev::uinput::VirtualDevice;
use evdev::{
    AbsoluteAxisCode, EventSummary, EventType, InputEvent, KeyCode, RelativeAxisCode,
    SynchronizationCode,
};

use crate::error::{Error, Result};
use crate::platform::state::{release_events, reports_click, stale_modifiers, RECONCILABLE};
use crate::platform::state::{BlockingHotkeys, ListenerState, ReportedDown};
use crate::sluice::{GateVerdict, KeyKind, Replay, SluiceControl, SluiceState, Tapped, Verdict};
use crate::tap_through::{
    self, Current, Flushed, KeyRepeat, PressPart, TapConfig, TapPhase, TapReporter, TapShared,
    TapThroughHotkeys,
};
use crate::types::{Key, KeyEvent, Modifiers};

use super::keycode::{key_code_to_key, key_code_to_modifier};
use super::sluice::{held_frames, kind_of, lock, HeldKey, LinuxSluice, LinuxSluiceControl};

const DEV_INPUT: &str = "/dev/input";

/// Upper bound on how long shutdown and hotplug pickup can lag: the poll
/// loop re-checks the `running` flag at least this often.
const POLL_TIMEOUT_MS: i32 = 100;

/// The side-specific modifier keys we track, paired with their evdev
/// codes. Ordered to match `state::MODIFIER_RELEASE_ORDER`.
const MODIFIER_KEYS: [(KeyCode, Modifiers); 8] = [
    (KeyCode::KEY_LEFTMETA, Modifiers::CMD_LEFT),
    (KeyCode::KEY_RIGHTMETA, Modifiers::CMD_RIGHT),
    (KeyCode::KEY_LEFTSHIFT, Modifiers::SHIFT_LEFT),
    (KeyCode::KEY_RIGHTSHIFT, Modifiers::SHIFT_RIGHT),
    (KeyCode::KEY_LEFTCTRL, Modifiers::CTRL_LEFT),
    (KeyCode::KEY_RIGHTCTRL, Modifiers::CTRL_RIGHT),
    (KeyCode::KEY_LEFTALT, Modifiers::OPT_LEFT),
    (KeyCode::KEY_RIGHTALT, Modifiers::OPT_RIGHT),
];

// Key event values from the kernel input protocol.
/// Name prefix of the uinput re-injection clones. Doubles as the marker by
/// which blocking listeners recognize each other's outputs and refuse to
/// grab them (see `is_passthrough_clone`).
const CLONE_NAME_PREFIX: &str = "handy-keys passthrough: ";

/// Kernel cap on a uinput device name (`UINPUT_MAX_NAME_SIZE`). The evdev
/// crate enforces it with a hard `assert!(name.len() + 1 < 80)` inside
/// `VirtualDevice::builder().name(..)`, so an over-long name is a *panic*,
/// not an `Err` — which kills the whole listener thread and silently
/// disables every hotkey. We truncate before building so the name always
/// fits: the usable budget is 78 bytes (80 - 1 for the NUL - the `<`, not
/// `<=`). Source device names longer than 78 - prefix bytes are common in
/// practice (e.g. input-remapper's `input-remapper <make> <model> forwarded`
/// virtual keyboards), so this is a real crash, not a theoretical one.
const MAX_CLONE_NAME_BYTES: usize = 78;

const KEY_RELEASED: i32 = 0;
const KEY_PRESSED: i32 = 1;
const KEY_AUTOREPEAT: i32 = 2;

/// Blocking state for one listener instance.
struct GrabConfig {
    /// Device nodes of this listener's own uinput clones, excluded from
    /// its enumeration: reading one's own output would loop. Entries are
    /// removed when the backing device (and thus its clone) goes away, so
    /// a later reuse of the node path by real hardware is not filtered.
    own_outputs: HashSet<PathBuf>,
}

/// Listener-wide event-processing state.
struct LinuxState {
    listener: ListenerState,
    /// Non-modifier keys whose press was blocked. Their autorepeats and
    /// release are blocked too, so the re-injected stream never carries an
    /// orphan repeat or key-up.
    blocked_keys: HashSet<KeyCode>,
    /// Modifiers whose press was blocked; the matching release is blocked
    /// for the same reason. Symmetry also protects the reverse case: a
    /// modifier whose press was forwarded is never blocked on release,
    /// even if a matching hotkey was registered mid-hold — otherwise the
    /// compositor would see a press with no release and stick the key.
    blocked_modifiers: Modifiers,
    /// Tap-through hotkeys, when the listener applies them.
    tap: Option<LinuxTap>,
    /// Tapped keys to send on through another device's clone than the one
    /// being drained (two keyboards at once); sent after the drain.
    cross_replay: Vec<(PathBuf, Vec<InputEvent>)>,
    /// Non-modifier keys reported down to the manager: a key a keyboard
    /// took with it when it went away, or whose key-up a SYN_DROPPED lost,
    /// is reported up at the next reconciliation, since the manager ends a
    /// hotkey only when its main key goes up.
    reported: ReportedDown<u16>,
    /// The sluice, when the listener grabs (see [`super::sluice`]).
    sluice: Option<Arc<LinuxSluice>>,
    /// The modifiers each grabbed keyboard's clone holds down now, as they
    /// went out through it: what the desktop sees, for the held keys that
    /// go out later with the modifiers of their press.
    forwarded: HashMap<PathBuf, Modifiers>,
    /// A number per keyboard, for the sluice's keys: a key is its keyboard's
    /// number and its code, so two keyboards' presses of one key stay apart.
    device_ids: HashMap<PathBuf, u32>,
    /// The keyboards whose keys are the caller's own (its typing tool's,
    /// [`LinuxSluice::is_own_source`]): their modifiers (the Ctrl of its
    /// paste) are never a held key's, nor the person's for the hotkeys and
    /// the hold keys, and their keys are no input of the person's.
    own_devices: HashSet<PathBuf>,
    /// The modifiers each keyboard holds down by its own events, grabbed or
    /// not: whose a modifier down now is ([`LinuxState::persons_modifiers`]).
    pressed: HashMap<PathBuf, Modifiers>,
    /// The keyboards whose events go out through a clone: only their
    /// tapped presses can wait in the sluice.
    grabbed: HashSet<PathBuf>,
}

/// The listener's part of tap-through hotkeys. A held-back event is kept as
/// the path of the device it came from: a tapped key is sent on through
/// that device's clone, rebuilt as presses (see [`replay_events`]).
struct LinuxTap {
    hotkeys: TapThroughHotkeys,
    shared: Arc<TapShared<PathBuf>>,
    report: TapReporter,
    repeat: KeyRepeat,
}

/// What happens to a key event, and what goes out ahead of it.
#[derive(Debug, Default)]
struct KeyVerdict {
    /// Withhold the event from the clone.
    block: bool,
    /// A tapped key to send on first: the device whose clone carries it, and
    /// its events, each its own frame. Where the sluice holds keys, it takes
    /// the tapped key as one typed now ([`sluice_tapped`]), and none is
    /// left here.
    replay: Option<(PathBuf, Vec<InputEvent>)>,
}

/// The events that send a tapped key on as `presses` presses. The desktop
/// makes the repeats the applications see, so a held key-down sent on would
/// repeat again there: the key goes down and up `presses - 1` times and down
/// once more, and the event that ended the wait (its key-up, or another key)
/// follows.
fn replay_events(code: u16, presses: u32) -> Vec<InputEvent> {
    let mut events = Vec::new();
    for i in 0..presses.max(1) {
        if i > 0 {
            events.push(InputEvent::new(EventType::KEY.0, code, KEY_RELEASED));
        }
        events.push(InputEvent::new(EventType::KEY.0, code, KEY_PRESSED));
    }
    events
}

impl LinuxTap {
    /// The events and device for a flushed press.
    fn replay(&self, flushed: Flushed<PathBuf>) -> Option<(PathBuf, Vec<InputEvent>)> {
        let device = flushed.events.into_iter().next()?;
        let desktop = self.repeat.lock().ok().and_then(|r| *r);
        let presses = tap_through::tap_press_count(flushed.held_for, flushed.repeats, desktop);
        let code = u16::try_from(flushed.key_id).ok()?;
        Some((device, replay_events(code, presses)))
    }
}

/// An input device the listener is reading.
struct OpenDevice {
    path: PathBuf,
    dev: RawDevice,
    /// The device's name, by which the caller's own keyboards (dotool's,
    /// ydotool's) are told apart for the sluice.
    name: String,
    /// The kernel reported SYN_DROPPED: events were lost. Per the evdev
    /// protocol, everything up to and including the next SYN_REPORT is
    /// unreliable for state tracking; modifier state is then reconciled
    /// against EVIOCGKEY. (The unreliable events are still forwarded to a
    /// grabbed device's clone — the user really typed them.)
    resyncing: bool,
    /// Present when this device is grabbed for blocking: the uinput clone
    /// through which non-blocked events are re-injected.
    output: Option<VirtualDevice>,
    /// The clone's /dev/input nodes, held to unregister them from
    /// `GrabConfig::own_outputs` when this device is removed.
    output_nodes: Vec<PathBuf>,
    /// This keyboard should be grabbed, but keys were physically held when
    /// it was opened. Grabbing mid-press would split the press/release pair
    /// across two devices and wedge the key at the compositor (libinput
    /// discards unbalanced key-ups), so the device stays read-only until
    /// EVIOCGKEY reports it quiet — the pending release itself wakes the
    /// poll loop, and the grab completes then.
    pending_grab: bool,
    /// Events of the in-flight batch, forwarded to `output` as one unit on
    /// SYN_REPORT so batching is preserved. Unused when not grabbed.
    pending: Vec<InputEvent>,
}

/// Internal listener state returned to KeyboardListener
pub(crate) struct LinuxListenerState {
    pub event_receiver: Receiver<KeyEvent>,
    pub thread_handle: Option<JoinHandle<()>>,
    pub running: Arc<AtomicBool>,
    pub blocking_hotkeys: Option<BlockingHotkeys>,
    /// The sluice, when the listener grabs.
    pub sluice: Option<Arc<dyn SluiceControl>>,
}

/// Spawn an evdev keyboard listener for Linux
///
/// Fails if no input device can be opened, or if blocking is requested but
/// `/dev/uinput` is not writable — reported with the fix in the error
/// message — so a caller can tell hotkeys will actually work before this
/// returns Ok.
pub(crate) fn spawn(
    blocking_hotkeys: Option<BlockingHotkeys>,
    tap: Option<TapConfig>,
) -> Result<LinuxListenerState> {
    let mut grab = blocking_hotkeys.as_ref().map(|_| GrabConfig {
        own_outputs: HashSet::new(),
    });
    if grab.is_some() {
        check_uinput_access()?;
    }

    // Watch for hotplug *before* scanning: a node that appears (or becomes
    // readable via udev's chmod) during the scan then shows up as a pending
    // inotify event for the first poll instead of falling into the gap.
    let inotify = Inotify::watch(DEV_INPUT).map_err(|e| {
        Error::Platform(format!(
            "failed to watch {DEV_INPUT} for device hotplug: {e}"
        ))
    })?;
    let devices = open_capturable_devices(&mut grab)?;

    let running = Arc::new(AtomicBool::new(true));
    let thread_running = Arc::clone(&running);

    // Tap-through needs the grab: an event of a device read without one has
    // already reached the desktop.
    let tap = tap.filter(|_| grab.is_some()).map(|config| {
        let shared = Arc::new(TapShared::with_pause(Arc::clone(&config.paused)));
        tap_through::spawn_deadline_watcher(
            Arc::clone(&shared),
            Arc::clone(&running),
            Arc::clone(&config.report),
        );
        LinuxTap {
            hotkeys: config.hotkeys,
            shared,
            report: config.report,
            repeat: config.repeat,
        }
    });

    // The sluice needs the grab too: it holds what the clones don't send.
    let sluice = if grab.is_some() {
        match LinuxSluice::new() {
            Ok(sluice) => Some(sluice),
            Err(e) => {
                eprintln!("handy-keys: no sluice ({e}): keys typed are never held");
                None
            }
        }
    } else {
        None
    };
    let control = sluice
        .as_ref()
        .map(|s| Arc::new(LinuxSluiceControl(Arc::clone(s))) as Arc<dyn SluiceControl>);

    let (tx, rx) = mpsc::channel();
    let mut state = LinuxState {
        listener: ListenerState::new(tx, blocking_hotkeys.clone()),
        blocked_keys: HashSet::new(),
        blocked_modifiers: Modifiers::empty(),
        tap,
        cross_replay: Vec::new(),
        reported: ReportedDown::default(),
        sluice,
        forwarded: HashMap::new(),
        device_ids: HashMap::new(),
        own_devices: HashSet::new(),
        pressed: HashMap::new(),
        grabbed: HashSet::new(),
    };
    // Adopt modifiers physically held right now (e.g. the listener was
    // started from a hotkey press) so they ride along on the next event.
    adopt(&mut state, &held_modifiers(&devices));

    let handle = thread::spawn(move || {
        run_loop(devices, inotify, grab, state, thread_running);
    });

    Ok(LinuxListenerState {
        event_receiver: rx,
        thread_handle: Some(handle),
        running,
        blocking_hotkeys,
        sluice: control,
    })
}

/// Verify /dev/uinput is usable before promising blocking.
fn check_uinput_access() -> Result<()> {
    // VirtualDevice::builder() opens /dev/uinput; nothing is created yet.
    VirtualDevice::builder().map(|_| ()).map_err(|e| {
        Error::Platform(format!(
            "hotkey blocking requires write access to /dev/uinput (non-blocked keystrokes are \
             re-injected through it): {e}. Grant it with a udev rule (e.g. KERNEL==\"uinput\", \
             GROUP=\"input\", MODE=\"0660\" plus input-group membership), or use the non-blocking \
             listener"
        ))
    })
}

/// Open every capturable device under /dev/input, or explain why none could
/// be opened.
fn open_capturable_devices(grab: &mut Option<GrabConfig>) -> Result<Vec<OpenDevice>> {
    let entries = fs::read_dir(DEV_INPUT)
        .map_err(|e| Error::Platform(format!("cannot read {DEV_INPUT}: {e}")))?;

    let mut devices = Vec::new();
    let mut permission_denied = 0usize;

    for entry in entries.flatten() {
        let path = entry.path();
        if !is_event_node(&path) {
            continue;
        }
        match open_device(&path, grab) {
            Ok(Some(device)) => devices.push(device),
            Ok(None) => {} // no keys or buttons we can map (e.g. accelerometers)
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => permission_denied += 1,
            Err(_) => {} // transient (device unplugged mid-scan, etc.)
        }
    }

    if devices.is_empty() {
        return Err(Error::Platform(if permission_denied > 0 {
            format!(
                "permission denied opening {permission_denied} device node(s) under {DEV_INPUT}. \
                 Reading keyboard events requires read access to these nodes: add your user to \
                 the 'input' group (sudo usermod -aG input $USER) and log out and back in"
            )
        } else {
            format!("no keyboard-capable input devices found under {DEV_INPUT}")
        }));
    }

    Ok(devices)
}

fn is_event_node(path: &Path) -> bool {
    path.file_name()
        .and_then(|name| name.to_str())
        .is_some_and(|name| name.starts_with("event"))
}

/// Open one device node, returning Ok(None) if it can't produce any event
/// we can map, or if it is one of this listener's own uinput clones.
///
/// In blocking mode, keyboards are additionally grabbed with a uinput
/// clone attached — immediately if the device is quiet, deferred until
/// its keys are released otherwise (see `OpenDevice::pending_grab`). A
/// failed grab (e.g. another exclusive grabber like keyd got there first)
/// degrades that device to read-only with a warning, so hotkey detection
/// keeps working.
fn open_device(path: &Path, grab: &mut Option<GrabConfig>) -> io::Result<Option<OpenDevice>> {
    if let Some(cfg) = grab {
        if cfg.own_outputs.contains(path) {
            return Ok(None); // our own clone: reading it back would loop
        }
    }
    let dev = RawDevice::open(path)?;
    if !is_capturable(&dev) {
        return Ok(None);
    }
    // Non-blocking so the poll loop can drain each readable device fully
    // without ever sleeping inside a read.
    set_nonblocking(dev.as_raw_fd())?;

    let name = dev.name().unwrap_or_default().to_string();
    let mut device = OpenDevice {
        path: path.to_path_buf(),
        dev,
        name,
        resyncing: false,
        output: None,
        output_nodes: Vec::new(),
        pending_grab: false,
        pending: Vec::new(),
    };

    if let Some(cfg) = grab {
        if is_passthrough_clone(&device.dev) {
            // Another blocking listener's re-injection output. Reading it
            // gives us its keyboard's (non-blocked) events; grabbing it
            // would make that listener see OUR clone as a new keyboard and
            // clone it back — an unbounded device storm. First blocker
            // wins; we detect but cannot block behind it.
            eprintln!(
                "handy-keys: {} is another handy-keys blocking listener's output; its hotkeys \
                 will be detected but not blocked by this listener",
                path.display()
            );
        } else if is_keyboard(&device.dev) {
            if keys_held(&device.dev) {
                device.pending_grab = true; // grab at first quiet moment
            } else {
                complete_grab(&mut device, cfg);
            }
        } else if has_keyboard_keys(&device.dev) {
            // Combo device exposing keyboard keys on a pointer node: the
            // no-grabbing-pointers rule wins, but say so — "why isn't my
            // hotkey blocked" is undebuggable otherwise.
            eprintln!(
                "handy-keys: {} exposes keyboard keys on a pointer device; its hotkeys will be \
                 detected but not blocked (pointer devices are never grabbed)",
                path.display()
            );
        }
    }

    Ok(Some(device))
}

/// Attempt the exclusive grab + clone for a keyboard, degrading to
/// read-only with a warning on failure. Clears `pending_grab` either way —
/// a refused grab (EBUSY from another grabber) won't heal by retrying.
fn complete_grab(device: &mut OpenDevice, cfg: &mut GrabConfig) {
    device.pending_grab = false;
    match grab_with_output(&mut device.dev) {
        Ok((output, nodes)) => {
            cfg.own_outputs.extend(nodes.iter().cloned());
            device.output = Some(output);
            device.output_nodes = nodes;
        }
        Err(e) => {
            eprintln!(
                "handy-keys: cannot grab {} for hotkey blocking ({e}); its hotkeys will be \
                 detected but not blocked",
                device.path.display()
            );
        }
    }
}

/// Whether any key is physically held on the device right now (EVIOCGKEY).
fn keys_held(dev: &RawDevice) -> bool {
    dev.get_key_state()
        .map(|keys| keys.iter().next().is_some())
        .unwrap_or(false)
}

/// Whether this device is a re-injection clone created by a handy-keys
/// blocking listener (this process or another).
fn is_passthrough_clone(dev: &RawDevice) -> bool {
    dev.name()
        .is_some_and(|name| name.starts_with(CLONE_NAME_PREFIX))
}

/// A device is worth reading iff it can emit at least one key or button we
/// can translate: keyboards and keypads via `key_code_to_key`/modifiers,
/// mice via their button codes (BTN_SIDE/BTN_EXTRA are hotkey-relevant).
fn is_capturable(dev: &RawDevice) -> bool {
    if !dev.supported_events().contains(EventType::KEY) {
        return false;
    }
    match dev.supported_keys() {
        Some(keys) => keys
            .iter()
            .any(|code| key_code_to_key(code).is_some() || key_code_to_modifier(code).is_some()),
        None => false,
    }
}

/// Only keyboards are ever grabbed. A pointer (mouse, touchpad — anything
/// with relative or absolute X motion) must never be grabbed: re-injection
/// would add latency to every motion event, and a crash mid-grab is far
/// more disruptive. A device qualifies as a keyboard by emitting at least
/// one mappable non-mouse key.
fn is_keyboard(dev: &RawDevice) -> bool {
    let is_pointer = dev
        .supported_relative_axes()
        .is_some_and(|axes| axes.contains(RelativeAxisCode::REL_X))
        || dev
            .supported_absolute_axes()
            .is_some_and(|axes| axes.contains(AbsoluteAxisCode::ABS_X));
    !is_pointer && has_keyboard_keys(dev)
}

/// Whether the device can emit at least one mappable non-mouse key.
fn has_keyboard_keys(dev: &RawDevice) -> bool {
    dev.supported_keys().is_some_and(|keys| {
        keys.iter().any(|code| {
            key_code_to_modifier(code).is_some()
                || key_code_to_key(code).is_some_and(|key| {
                    !matches!(
                        key,
                        Key::MouseLeft
                            | Key::MouseRight
                            | Key::MouseMiddle
                            | Key::MouseX1
                            | Key::MouseX2
                    )
                })
        })
    })
}

/// Truncate `s` to at most `max_bytes`, never splitting a UTF-8 code point.
/// Returns the whole string when it already fits.
fn truncate_on_char_boundary(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

/// Grab a keyboard exclusively and create the uinput clone that carries
/// its non-blocked events onward to the rest of the system.
fn grab_with_output(dev: &mut RawDevice) -> io::Result<(VirtualDevice, Vec<PathBuf>)> {
    let full_name = format!("{CLONE_NAME_PREFIX}{}", dev.name().unwrap_or("keyboard"));
    // Must fit UINPUT_MAX_NAME_SIZE or the evdev builder panics (see
    // MAX_CLONE_NAME_BYTES). CLONE_NAME_PREFIX (24 bytes) survives the
    // truncation, so `is_passthrough_clone` self-filtering still works.
    let name = truncate_on_char_boundary(&full_name, MAX_CLONE_NAME_BYTES);

    let mut builder = VirtualDevice::builder()?
        .name(name)
        // Clone the vendor/product id so layout-specific quirk handling in
        // compositors follows the real hardware.
        .input_id(dev.input_id());
    if let Some(keys) = dev.supported_keys() {
        // With the mask key the sluice puts beside Alt and Super (see
        // `super::sluice::MASK_KEY`): a clone drops a key it wasn't made with.
        let mut keys: evdev::AttributeSet<KeyCode> = keys.iter().collect();
        keys.insert(KeyCode::new(super::sluice::MASK_KEY));
        builder = builder.with_keys(&keys)?;
    }
    if let Some(misc) = dev.misc_properties() {
        // MSC_SCAN accompanies key events on most keyboards; declare it so
        // forwarded batches keep it.
        builder = builder.with_msc(misc)?;
    }
    let mut output = builder.build()?;
    // Blocks briefly until sysfs lists the clone's device node, so the
    // node is registered for self-filtering before inotify reports it.
    let nodes: Vec<PathBuf> = output
        .enumerate_dev_nodes_blocking()?
        .filter_map(|node| node.ok())
        .collect();

    // The kernel has queued events on our fd since open(), but until the
    // grab lands the compositor received them too — forwarding them would
    // deliver every pre-grab keystroke twice. Discard them (modifier state
    // is seeded from EVIOCGKEY, not from these events); only what arrives
    // after the grab is exclusively ours to re-inject.
    discard_pending_events(dev)?;

    // Grab only after the clone exists, so there is never a moment where
    // keystrokes are swallowed with nowhere to go.
    dev.grab()?;
    Ok((output, nodes))
}

/// Drain and discard everything queued on a (non-blocking) device fd.
fn discard_pending_events(dev: &mut RawDevice) -> io::Result<()> {
    loop {
        match dev.fetch_events() {
            Ok(events) => {
                if events.count() == 0 {
                    return Ok(());
                }
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        }
    }
}

fn set_nonblocking(fd: RawFd) -> io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Every key held on any open device right now (EVIOCGKEY); `None` where a
/// device's state can't be read, so that nothing is taken for up.
fn held_keys(devices: &[OpenDevice]) -> Option<evdev::AttributeSet<KeyCode>> {
    let mut held = evdev::AttributeSet::<KeyCode>::new();
    for device in devices {
        let keys = device.dev.get_key_state().ok()?;
        for key in keys.iter() {
            held.insert(key);
        }
    }
    Some(held)
}

/// The modifiers one open keyboard holds down now, by the kernel's key
/// state (EVIOCGKEY), with the keyboard's name, by which the caller's own
/// keyboards are told apart.
#[derive(Debug, Clone)]
struct HeldOn {
    path: PathBuf,
    name: String,
    modifiers: Modifiers,
}

/// What each open keyboard holds down now ([`HeldOn`]).
fn held_modifiers(devices: &[OpenDevice]) -> Vec<HeldOn> {
    devices
        .iter()
        .map(|device| HeldOn {
            path: device.path.clone(),
            name: device.name.clone(),
            modifiers: physical_modifiers(std::slice::from_ref(device)),
        })
        .collect()
}

/// The modifiers any of the keyboards holds down.
fn all_held(held: &[HeldOn]) -> Modifiers {
    held.iter()
        .fold(Modifiers::empty(), |all, on| all | on.modifiers)
}

/// Adopt the modifiers keyboards hold down that the listener never heard
/// go down (at its start, or a keyboard that just appeared): silently, so
/// they ride along on the next event, each as its keyboard's, so that one
/// the caller's own keyboard holds is the caller's
/// ([`LinuxState::persons_modifiers`]).
fn adopt(state: &mut LinuxState, held: &[HeldOn]) {
    for on in held {
        note_own_keyboard(state, &on.path, &on.name);
        *state
            .pressed
            .entry(on.path.clone())
            .or_insert(Modifiers::empty()) |= on.modifiers;
    }
    state.listener.current_modifiers |= all_held(held);
}

/// A keyboard of the caller's own typing tool ([`LinuxSluice::is_own_source`])
/// is noted as such.
fn note_own_keyboard(state: &mut LinuxState, path: &Path, name: &str) {
    if state
        .sluice
        .as_ref()
        .is_some_and(|sluice| sluice.is_own_source(name))
    {
        state.own_devices.insert(path.to_path_buf());
    }
}

/// Snapshot which tracked modifier keys are physically held right now,
/// per the kernel's own key state (EVIOCGKEY), across all open devices.
fn physical_modifiers(devices: &[OpenDevice]) -> Modifiers {
    let mut held = Modifiers::empty();
    for device in devices {
        if let Ok(keys) = device.dev.get_key_state() {
            for (code, modifier) in MODIFIER_KEYS {
                if keys.contains(code) {
                    held |= modifier;
                }
            }
        }
    }
    held
}

/// Reconcile tracked modifiers against the kernel's key state.
///
/// Stale modifiers are cleared with synthetic release events so consumers
/// tracking press/release state recover; missed presses are adopted
/// silently and ride along on the next real event.
#[cfg(test)]
fn reconcile_modifiers(state: &mut LinuxState, physical: Modifiers) {
    let held = [HeldOn {
        path: PathBuf::new(),
        name: String::new(),
        modifiers: physical,
    }];
    reconcile(state, &held, |_| true);
}

/// Reconcile tracked modifiers and the keys reported down against the
/// kernel's key state: the modifiers each open keyboard holds (`held`),
/// and whether the key of an evdev code is held on any open device
/// (`key_held`).
///
/// A key reported down and no longer held anywhere gets a synthetic key-up,
/// ahead of the modifiers' releases, so the manager ends its hotkey as if
/// its main key had gone up.
fn reconcile(state: &mut LinuxState, held: &[HeldOn], mut key_held: impl FnMut(u16) -> bool) {
    let modifiers = state.listener.current_modifiers;
    for event in state
        .reported
        .release_where(modifiers, |code| !key_held(code))
    {
        let _ = state.listener.event_sender.send(event);
    }
    state.blocked_keys.retain(|code| key_held(code.code()));
    reconcile_tracked_modifiers(state, held);
}

/// The modifiers' half of [`reconcile`].
fn reconcile_tracked_modifiers(state: &mut LinuxState, held: &[HeldOn]) {
    let physical = all_held(held);
    for event in release_events(
        state.listener.current_modifiers,
        stale_modifiers(state.listener.current_modifiers, physical),
    ) {
        state.listener.current_modifiers = event.modifiers;
        let _ = state.listener.event_sender.send(event);
    }
    state.listener.current_modifiers |= physical & RECONCILABLE & !state.listener.current_modifiers;
    // Each keyboard holds what the kernel says it holds: a modifier it no
    // longer holds goes, one it holds unheard is adopted as its own.
    for (path, mods) in state.pressed.iter_mut() {
        *mods &= held
            .iter()
            .find(|on| &on.path == path)
            .map_or(Modifiers::empty(), |on| on.modifiers);
    }
    for on in held {
        note_own_keyboard(state, &on.path, &on.name);
        *state
            .pressed
            .entry(on.path.clone())
            .or_insert(Modifiers::empty()) |= on.modifiers & RECONCILABLE;
    }
    // A modifier no longer physically held anywhere can't produce a
    // release event that would need blocking; drop its stale blocked bit
    // (e.g. left by a keyboard unplugged mid-hold) so a later forwarded
    // press on another keyboard is never paired with a blocked release.
    state.blocked_modifiers &= physical;
}

/// The poll loop: one pollfd per device plus the inotify watch, re-checking
/// the shutdown flag on every wakeup or timeout.
fn run_loop(
    mut devices: Vec<OpenDevice>,
    inotify: Inotify,
    mut grab: Option<GrabConfig>,
    mut state: LinuxState,
    running: Arc<AtomicBool>,
) {
    while running.load(Ordering::SeqCst) {
        let mut pollfds = Vec::with_capacity(devices.len() + 1);
        pollfds.push(libc::pollfd {
            fd: inotify.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        });
        for device in &devices {
            pollfds.push(libc::pollfd {
                fd: device.dev.as_raw_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }
        // Last: what the manager let out of the sluice.
        if let Some(sluice) = &state.sluice {
            pollfds.push(libc::pollfd {
                fd: sluice.wake_fd(),
                events: libc::POLLIN,
                revents: 0,
            });
        }

        let rc = unsafe { libc::poll(pollfds.as_mut_ptr(), pollfds.len() as _, POLL_TIMEOUT_MS) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            match err.raw_os_error() {
                // Transient (signal delivery, kernel allocation pressure):
                // retry, with a nap so a persistent EAGAIN/ENOMEM can't
                // become a busy loop.
                Some(libc::EINTR) => continue,
                Some(libc::EAGAIN) | Some(libc::ENOMEM) => {
                    thread::sleep(std::time::Duration::from_millis(POLL_TIMEOUT_MS as u64));
                    continue;
                }
                // Anything else (EFAULT/EINVAL) is a programming error that
                // won't heal; exiting drops the sender, so receivers see
                // EventLoopNotRunning instead of silently waiting forever.
                _ => {
                    eprintln!("handy-keys: poll on input devices failed: {err}");
                    break;
                }
            }
        }
        if rc == 0 {
            pump_sluice(&mut devices, &mut state, Instant::now());
            continue;
        }

        let mut needs_reconcile = false;
        let mut dead = Vec::new();
        // pollfds[1 + i] corresponds to devices[i].
        for (i, pollfd) in pollfds[1..=devices.len()].iter().enumerate() {
            if pollfd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0 {
                dead.push(i);
                continue;
            }
            if pollfd.revents & libc::POLLIN == 0 {
                continue;
            }
            match drain_device(&mut devices, i, &mut grab, &mut state) {
                Ok(reconcile) => needs_reconcile |= reconcile,
                Err(_) => dead.push(i), // ENODEV: device unplugged
            }
        }
        // Tapped keys of one keyboard that another keyboard's input set off.
        for (path, events) in std::mem::take(&mut state.cross_replay) {
            if let Some(device) = devices.iter_mut().find(|d| d.path == path) {
                emit_frames(&mut device.output, &device.path, &events);
            }
        }

        if !dead.is_empty() {
            for i in dead.into_iter().rev() {
                let device = devices.remove(i);
                forget_device(&mut state, &device.path);
                // Dropping the device destroys its clone; unregister the
                // clone's node paths so real hardware reusing them later
                // is not mistaken for our own output.
                if let Some(cfg) = &mut grab {
                    for node in &device.output_nodes {
                        cfg.own_outputs.remove(node);
                    }
                }
            }
            // A keyboard that vanished mid-chord takes its key-ups with it.
            needs_reconcile = true;
        }

        // Add new devices only after dead entries are gone: a replugged
        // keyboard typically reuses the same /dev/input/eventN path, and
        // when its removal and reappearance land in the same wakeup the
        // dedup check must not match the stale entry.
        if pollfds[0].revents & libc::POLLIN != 0 {
            for path in inotify.drain_event_nodes() {
                try_add_device(&mut devices, &path, &mut grab, &mut state);
            }
        }

        if needs_reconcile {
            let held = held_keys(&devices);
            reconcile(&mut state, &held_modifiers(&devices), |code| {
                held.as_ref()
                    .is_none_or(|keys| keys.contains(KeyCode::new(code)))
            });
            // A modifier the kernel no longer holds isn't held on its clone.
            for device in &devices {
                if let Some(mods) = state.forwarded.get_mut(&device.path) {
                    *mods &= physical_modifiers(std::slice::from_ref(device));
                }
            }
        }

        pump_sluice(&mut devices, &mut state, Instant::now());
    }

    // Leaving: whatever the sluice holds goes out before the grabs go.
    if let Some(sluice) = state.sluice.clone() {
        let mut out: Vec<Replay<HeldKey>> =
            sluice.take_outbox().into_iter().map(|n| n.replay).collect();
        out.extend(lock(&sluice.shared.state).forget());
        send_held(&mut devices, &state.forwarded, out);
    }
}

/// Send what the manager let out of the sluice, and what its hold time let
/// out, through the clones; only once they are out does the draining end
/// (and what was typed meanwhile follow), so a caller that sees the sluice
/// open knows the kernel has every key it held.
fn pump_sluice(devices: &mut [OpenDevice], state: &mut LinuxState, now: Instant) {
    let Some(sluice) = state.sluice.clone() else {
        return;
    };
    let (out, last) = take_due(&sluice, now);
    send_held(devices, &state.forwarded, out);
    if let Some(seq) = last {
        let behind = lock(&sluice.shared.state).on_replayed(seq);
        send_held(devices, &state.forwarded, behind);
    }
}

/// What the manager let out and what the hold time lets out, in order, with
/// the number of the last one that ends a draining.
fn take_due(sluice: &LinuxSluice, now: Instant) -> (Vec<Replay<HeldKey>>, Option<u32>) {
    let mut numbered = sluice.take_outbox();
    {
        let mut s = lock(&sluice.shared.state);
        if s.next_deadline().is_some_and(|due| due <= now) {
            numbered.extend(s.tick(now));
        }
    }
    let last = numbered.iter().rev().find(|n| n.seq != 0).map(|n| n.seq);
    (numbered.into_iter().map(|n| n.replay).collect(), last)
}

/// What goes out of the sluice now, in order: what the manager let out,
/// what its hold time lets out, and, once those are sent (this thread sends
/// them right away, so the draining ends here), what was typed meanwhile.
fn sluice_due(sluice: &LinuxSluice, now: Instant) -> Vec<Replay<HeldKey>> {
    let (mut out, last) = take_due(sluice, now);
    if let Some(seq) = last {
        out.extend(lock(&sluice.shared.state).on_replayed(seq));
    }
    out
}

/// Everything the sluice has, in order, to go out now: what is due
/// ([`sluice_due`]) and then what it holds; the sluice stays as closed as it
/// was, and the presses it let out are no longer its own.
fn flush_held(sluice: &LinuxSluice, now: Instant) -> Vec<Replay<HeldKey>> {
    let mut out = sluice_due(sluice, now);
    out.extend(lock(&sluice.shared.state).flush());
    out
}

/// A keyboard went away (unplugged, gone at a suspend): its clone goes with
/// it, and so does what its clone held down. A press of it the sluice holds
/// gets its key-up now, which never comes from it: a keyboard that comes
/// back at the same node gets the whole press, one that doesn't comes back
/// gets it as a whole press elsewhere ([`held_frames`]), and what the new
/// keyboard sends of that key is its own.
fn forget_device(state: &mut LinuxState, path: &Path) {
    state.forwarded.remove(path);
    state.own_devices.remove(path);
    state.pressed.remove(path);
    state.grabbed.remove(path);
    let (Some(sluice), Some(&id)) = (&state.sluice, state.device_ids.get(path)) else {
        return;
    };
    lock(&sluice.shared.state).end_held_presses_where(|key| key >> 16 == id, |down| down.clone());
}

/// Send held keys on through the clones (see [`held_frames`]).
fn send_held(
    devices: &mut [OpenDevice],
    forwarded: &HashMap<PathBuf, Modifiers>,
    replays: Vec<Replay<HeldKey>>,
) {
    if replays.is_empty() {
        return;
    }
    let live: Vec<PathBuf> = devices
        .iter()
        .filter(|d| d.output.is_some())
        .map(|d| d.path.clone())
        .collect();
    for (path, event) in held_frames(replays, forwarded, &live) {
        if let Some(device) = devices.iter_mut().find(|d| d.path == path) {
            emit_frames(&mut device.output, &device.path, &[event]);
        }
    }
}

/// Drain everything currently readable from one device (`devices[i]`),
/// forwarding non-blocked events to its uinput clone if grabbed, and holding
/// what the sluice holds. Completes a deferred grab once the device goes
/// quiet. Returns whether modifier reconciliation is needed (a SYN_DROPPED
/// resync completed).
fn drain_device(
    devices: &mut [OpenDevice],
    i: usize,
    grab: &mut Option<GrabConfig>,
    state: &mut LinuxState,
) -> io::Result<bool> {
    let mut needs_reconcile = false;
    let mut saw_release = false;
    loop {
        let batch: Vec<InputEvent> = match devices[i].dev.fetch_events() {
            Ok(events) => events.collect(),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            // A signal during the read syscall is not device death; retry.
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        for event in batch {
            let device = &mut devices[i];
            match event.destructure() {
                EventSummary::Synchronization(_, SynchronizationCode::SYN_DROPPED, _) => {
                    device.resyncing = true;
                }
                EventSummary::Synchronization(_, SynchronizationCode::SYN_REPORT, _) => {
                    if device.resyncing {
                        device.resyncing = false;
                        needs_reconcile = true;
                    }
                    // Forward the completed batch as one unit; emit()
                    // appends the SYN_REPORT itself.
                    flush_pending(device);
                }
                EventSummary::Key(_, code, value) => {
                    saw_release |= value == KEY_RELEASED;
                    let resyncing = device.resyncing;
                    let ts = event
                        .timestamp()
                        .duration_since(UNIX_EPOCH)
                        .unwrap_or_default();
                    let source = Source {
                        path: &device.path,
                        name: &device.name,
                        grabbed: device.output.is_some(),
                    };
                    let judged = judge(state, source, code, value, ts, resyncing);
                    if let Some((to, events)) = judged.verdict.replay {
                        let device = &mut devices[i];
                        if to == device.path {
                            emit_frames(&mut device.output, &device.path, &events);
                        } else {
                            state.cross_replay.push((to, events));
                        }
                    }
                    if !judged.release.is_empty() {
                        // What the sluice lets out goes ahead of this
                        // event, and of what its batch holds so far.
                        flush_pending(&mut devices[i]);
                        send_held(devices, &state.forwarded, judged.release);
                    }
                    let device = &mut devices[i];
                    if judged.passes && device.output.is_some() {
                        note_forwarded(&mut state.forwarded, &device.path, code, value);
                        device.pending.push(event);
                    }
                }
                // MSC_SCAN and friends: forward within the batch.
                _ => {
                    if device.output.is_some() {
                        device.pending.push(event);
                    }
                }
            }
        }
    }

    // Deferred grab: the device was opened while keys were held (see
    // `pending_grab`); if a release just came in and the device is quiet
    // now, finish the grab.
    let device = &mut devices[i];
    if device.pending_grab && saw_release {
        if let Some(cfg) = grab {
            if !keys_held(&device.dev) {
                complete_grab(device, cfg);
            }
        }
    }
    Ok(needs_reconcile)
}

/// Send what a grabbed device's batch holds so far through its clone.
fn flush_pending(device: &mut OpenDevice) {
    if let Some(output) = &mut device.output {
        if !device.pending.is_empty() {
            if let Err(e) = output.emit(&device.pending) {
                eprintln!(
                    "handy-keys: failed to re-inject events for {}: {e}",
                    device.path.display()
                );
            }
            device.pending.clear();
        }
    }
}

/// A modifier that went out through a clone: note it down or up there.
fn note_forwarded(
    forwarded: &mut HashMap<PathBuf, Modifiers>,
    path: &Path,
    code: KeyCode,
    value: i32,
) {
    let Some(modifier) = key_code_to_modifier(code) else {
        return;
    };
    let mods = forwarded
        .entry(path.to_path_buf())
        .or_insert(Modifiers::empty());
    match value {
        KEY_PRESSED => *mods |= modifier,
        KEY_RELEASED => *mods &= !modifier,
        _ => {}
    }
}

/// One key event, judged by the hotkeys and the sluice.
struct Judged {
    verdict: KeyVerdict,
    /// Held events to send ahead of it.
    release: Vec<Replay<HeldKey>>,
    /// It goes on through its clone (if it has one).
    passes: bool,
}

/// Judge one key event: the hotkeys first, then the sluice. The caller
/// sends what it lets out, and then notes a passing modifier of a grabbed
/// keyboard as down or up on its clone ([`note_forwarded`]), in that order:
/// what goes out ahead of the modifier goes out without it.
fn judge(
    state: &mut LinuxState,
    source: Source<'_>,
    code: KeyCode,
    value: i32,
    ts: Duration,
    resyncing: bool,
) -> Judged {
    // During a resync the event is unreliable for state tracking (and for
    // a block decision), but the user really typed it: forward it. The
    // sluice can't tell either which of its presses ended meanwhile, so
    // what it holds goes out first, every press with what is held of it:
    // a key-up that passes now finds its key-down out, and nothing
    // typed in the resync overtakes what was typed before.
    if resyncing {
        return Judged {
            verdict: KeyVerdict::default(),
            release: state
                .sluice
                .as_ref()
                .map(|sluice| flush_held(sluice, Instant::now()))
                .unwrap_or_default(),
            passes: true,
        };
    }
    note_own_keyboard(state, source.path, source.name);
    if source.grabbed {
        state.grabbed.insert(source.path.to_path_buf());
    } else {
        state.grabbed.remove(source.path);
    }
    let mut verdict = process_key_at(state, code, value, ts, source.path);
    let mut release = sluice_tapped(state, &mut verdict);
    let step = sluice_step(state, source, code, value, verdict.block);
    release.extend(step.release);
    let passes = !verdict.block && !step.hold;
    Judged {
        verdict,
        release,
        passes,
    }
}

/// A modifier of a keyboard's own events: note it down or up there.
fn note_pressed(pressed: &mut HashMap<PathBuf, Modifiers>, path: &Path, code: KeyCode, value: i32) {
    let Some(modifier) = key_code_to_modifier(code) else {
        return;
    };
    let mods = pressed
        .entry(path.to_path_buf())
        .or_insert(Modifiers::empty());
    match value {
        KEY_PRESSED => *mods |= modifier,
        KEY_RELEASED => *mods &= !modifier,
        _ => {}
    }
}

/// A tapped tap-through press the hotkeys let go of ([`KeyVerdict::replay`])
/// is a key the person typed: while the sluice holds keys it waits there in
/// the order typed, as any key typed now would
/// ([`crate::sluice::Sluice::on_tapped`]), and its key-up to come waits with
/// it. Returns what goes out ahead of the event at hand: what the sluice
/// let out for the press and the press itself, where it goes out now; the
/// replay is then the sluice's, and none is left in `verdict`.
fn sluice_tapped(state: &mut LinuxState, verdict: &mut KeyVerdict) -> Vec<Replay<HeldKey>> {
    let Some(sluice) = state.sluice.clone() else {
        return Vec::new();
    };
    let Some((device, events)) = &verdict.replay else {
        return Vec::new();
    };
    let Some(code) = events.first().map(|e| e.code()) else {
        return Vec::new();
    };
    if !state.grabbed.contains(device) {
        return Vec::new();
    }
    let count = events.iter().filter(|e| e.value() == KEY_PRESSED).count();
    let device = device.clone();
    let mut s = lock(&sluice.shared.state);
    if !s.is_holding() {
        return Vec::new();
    }
    let key_id = (device_id(state, &device) << 16) | u32::from(code);
    let seen = state
        .forwarded
        .iter()
        .filter(|(path, _)| !state.own_devices.contains(*path))
        .fold(Modifiers::empty(), |all, (_, m)| all | *m);
    let kind = kind_of(
        &sluice,
        state.persons_modifiers(false),
        key_code_to_key(KeyCode(code)),
    );
    let now = Instant::now();
    let held = vec![
        HeldKey {
            device,
            code,
            modifiers: seen,
        };
        count.max(1)
    ];
    // Each press after the first as a press of its own.
    let as_presses = |held: Vec<HeldKey>| {
        let mut held = held.into_iter();
        held.next()
            .map(Replay::Down)
            .into_iter()
            .chain(held.map(Replay::RepeatAsPress))
            .collect::<Vec<_>>()
    };
    // The caller's gate decides as for a fresh press (see [`sluice_step`]).
    if matches!(kind, KeyKind::Plain | KeyKind::Command) {
        match sluice
            .shared
            .gate
            .verdict(Some(crate::sluice::LINUX_WINDOW), now)
        {
            GateVerdict::Hold => {}
            GateVerdict::Pass => {
                s.let_press_pass(key_id);
                return Vec::new();
            }
            GateVerdict::LetOutFirst if matches!(s.state(), SluiceState::Closed { .. }) => {
                s.let_press_pass(key_id);
                let mut out = s.flush();
                out.extend(as_presses(held));
                verdict.replay = None;
                return out;
            }
            // While the sluice drains, nothing overtakes its replay.
            GateVerdict::LetOutFirst => {}
        }
    }
    match s.on_tapped(key_id, kind, held, now) {
        Tapped::Held => {
            verdict.replay = None;
            Vec::new()
        }
        // Nothing goes out ahead of it: it goes on as it would without a
        // sluice.
        Tapped::Out { release, .. } if release.is_empty() => Vec::new(),
        Tapped::Out {
            mut release,
            events,
        } => {
            verdict.replay = None;
            release.extend(as_presses(events));
            release
        }
    }
}

/// The sluice's number of a keyboard ([`LinuxState::device_ids`]).
fn device_id(state: &mut LinuxState, path: &Path) -> u32 {
    let next_id = state.device_ids.len() as u32 + 1;
    *state
        .device_ids
        .entry(path.to_path_buf())
        .or_insert(next_id)
}

/// The keyboard a key event came from, for the sluice.
#[derive(Clone, Copy)]
struct Source<'a> {
    path: &'a Path,
    name: &'a str,
    /// Its events go out through a clone: only then can one be held.
    grabbed: bool,
}

/// What the sluice does with one key event.
#[derive(Debug, Default)]
struct SluiceStep {
    /// Held events to send first.
    release: Vec<Replay<HeldKey>>,
    /// Hold this event.
    hold: bool,
}

/// Judge a key event by the sluice, after the hotkeys judged it (`blocked`:
/// a hotkey took it). A blocked key-down may set the mark (an end key) or
/// close the sluice (a trigger); a click lets out what is held by its
/// policy; a key of a grabbed keyboard that isn't the caller's own is held
/// while the sluice is closed and its gate open ([`crate::SluiceGate`], for
/// [`crate::sluice::LINUX_WINDOW`]: the caller knows no password field has
/// the focus); a modifier always passes, but a switch of modifiers only
/// ("Super") lets out what is held first. A key is its keyboard's number
/// and its code, so two keyboards' presses of one key stay apart.
fn sluice_step(
    state: &mut LinuxState,
    device: Source<'_>,
    code: KeyCode,
    value: i32,
    blocked: bool,
) -> SluiceStep {
    let mut step = SluiceStep::default();
    let Some(sluice) = state.sluice.clone() else {
        return step;
    };
    let modifiers = state.listener.current_modifiers;
    let key = key_code_to_key(code);
    let modifier = key_code_to_modifier(code);
    let now = Instant::now();
    if blocked {
        if value == KEY_PRESSED && modifier.is_none() {
            // A hotkey's press, judged by the modifiers its keyboard sees,
            // as the hotkeys judged it.
            let modifiers = state.persons_modifiers(state.own_devices.contains(device.path));
            if sluice.shared.is_mark(modifiers, key) {
                lock(&sluice.shared.state).mark();
            }
            if sluice.shared.is_trigger(modifiers, key) {
                lock(&sluice.shared.state).close(now);
            }
        }
        return step;
    }
    if matches!(
        key,
        Some(Key::MouseLeft | Key::MouseRight | Key::MouseMiddle | Key::MouseX1 | Key::MouseX2)
    ) {
        if value == KEY_PRESSED {
            step.release = lock(&sluice.shared.state).on_click();
        }
        return step;
    }
    if !device.grabbed {
        return step;
    }
    let part = match value {
        KEY_PRESSED => PressPart::Down,
        KEY_AUTOREPEAT => PressPart::Repeat,
        KEY_RELEASED => PressPart::Up,
        _ => return step,
    };
    let key_id = (device_id(state, device.path) << 16) | u32::from(code.0);
    let mut s = lock(&sluice.shared.state);
    let own_key = sluice.is_own_source(device.name);
    if own_key {
        state.own_devices.insert(device.path.to_path_buf());
        if !s.config().hold_own_events {
            return step;
        }
    }
    // The modifiers the person's keyboards hold, and those only the
    // caller's own hold (its paste's Ctrl, which the desktop has down too):
    // a key the person typed in that moment is their key as typed. The
    // caller's own key (held where it asks for that) keeps them all, its
    // own Ctrl first of all.
    let person = |path: &PathBuf| own_key || !state.own_devices.contains(path);
    let seen = state
        .forwarded
        .iter()
        .filter(|(path, _)| person(path))
        .fold(Modifiers::empty(), |all, (_, m)| all | *m);
    let only_own = state
        .forwarded
        .iter()
        .filter(|(path, _)| !person(path))
        .fold(Modifiers::empty(), |all, (_, m)| all | *m)
        - seen;
    let modifiers = modifiers - only_own;
    if modifier.is_some() {
        // Never held. Only a closed sluice lets out ahead of it: one that
        // drains holds what comes, and a modifier mustn't wait.
        if part == PressPart::Down
            && matches!(s.state(), SluiceState::Closed { .. })
            && sluice.is_modifier_switch(modifiers)
        {
            step.release = s
                .on_key(key_id, part, KeyKind::Switch, now, || HeldKey {
                    device: device.path.to_path_buf(),
                    code: code.0,
                    modifiers: Modifiers::empty(),
                })
                .release;
        }
        return step;
    }
    let kind = if part == PressPart::Down {
        kind_of(&sluice, modifiers, key)
    } else {
        KeyKind::Plain
    };
    // A fresh press the caller doesn't allow to hold goes on at once; what
    // is held stays (it was typed where holding was allowed), and a switch
    // or the release key still does what it does.
    // A gate that only ran out (the caller's look came late, nothing said
    // the focus moved) lets out what is held first, so the press never
    // overtakes what was typed before it.
    if part == PressPart::Down
        && matches!(kind, KeyKind::Plain | KeyKind::Command)
        && s.is_holding()
    {
        match sluice
            .shared
            .gate
            .verdict(Some(crate::sluice::LINUX_WINDOW), now)
        {
            GateVerdict::Hold => {}
            GateVerdict::Pass => {
                s.let_press_pass(key_id);
                return step;
            }
            GateVerdict::LetOutFirst if matches!(s.state(), SluiceState::Closed { .. }) => {
                step.release = s.flush();
                s.let_press_pass(key_id);
                return step;
            }
            // While the sluice drains, nothing overtakes its replay.
            GateVerdict::LetOutFirst => {}
        }
    }
    let out = s.on_key(key_id, part, kind, now, || HeldKey {
        device: device.path.to_path_buf(),
        code: code.0,
        modifiers: seen,
    });
    step.release = out.release;
    step.hold = out.verdict == Verdict::Hold;
    step
}

/// Send events on through a grabbed device's clone, each its own frame, so
/// a key's quick downs and ups are never merged into one.
fn emit_frames(output: &mut Option<VirtualDevice>, path: &Path, events: &[InputEvent]) {
    let Some(output) = output else {
        return;
    };
    for event in events {
        if let Err(e) = output.emit(std::slice::from_ref(event)) {
            eprintln!(
                "handy-keys: failed to send a tapped key on for {}: {e}",
                path.display()
            );
            return;
        }
    }
}

/// [`process_key_at`] without tap-through context.
#[cfg(test)]
fn process_key(state: &mut LinuxState, code: KeyCode, value: i32) -> bool {
    process_key_at(state, code, value, Duration::ZERO, Path::new("")).block
}

impl LinuxState {
    /// The modifiers down now as an event of the caller's own keyboard
    /// (`own`) or of the person's sees them: the person's leave out those
    /// only the caller's own keyboards hold (its paste's Ctrl, which the
    /// desktop has down too), so a key they type in that moment is theirs
    /// as typed, for the hotkeys and the hold keys alike.
    fn persons_modifiers(&self, own: bool) -> Modifiers {
        let current = self.listener.current_modifiers;
        if own {
            return current;
        }
        let (only_own, persons) = self.pressed.iter().fold(
            (Modifiers::empty(), Modifiers::empty()),
            |(only_own, persons), (path, m)| {
                if self.own_devices.contains(path) {
                    (only_own | *m, persons)
                } else {
                    (only_own, persons | *m)
                }
            },
        );
        current - (only_own - persons)
    }

    /// Judge a key event against the tap-through hotkeys, with the
    /// modifiers as its keyboard sees them ([`LinuxState::persons_modifiers`]).
    #[allow(clippy::too_many_arguments)]
    fn tap_key(
        &mut self,
        code: KeyCode,
        value: i32,
        key: Key,
        modifiers: Modifiers,
        ts: Duration,
        device: &Path,
        verdict: &mut KeyVerdict,
    ) -> Current {
        let Some(tap) = &self.tap else {
            return Current::Undecided;
        };
        let part = match value {
            KEY_PRESSED => PressPart::Down,
            KEY_AUTOREPEAT => PressPart::Repeat,
            _ => PressPart::Up,
        };
        let matched = if part == PressPart::Down {
            tap_through::lookup(&tap.hotkeys, modifiers, Some(key))
        } else {
            None
        };
        let Ok(mut shared) = tap.shared.state.lock() else {
            return Current::Undecided;
        };
        let outcome = shared.on_key(u32::from(code.0), part, matched, ts, Instant::now(), || {
            device.to_path_buf()
        });
        for e in &outcome.events {
            (tap.report)(*e);
        }
        drop(shared);
        if outcome.events.iter().any(|e| e.phase == TapPhase::Pressed) {
            tap.shared.wake.notify_all();
        }
        verdict.replay = outcome.flush.and_then(|f| tap.replay(f));
        outcome.current
    }

    /// A modifier change or a mouse button: a held-back key goes first.
    fn tap_other(&mut self, ts: Duration, verdict: &mut KeyVerdict) {
        let Some(tap) = &self.tap else {
            return;
        };
        let Ok(mut shared) = tap.shared.state.lock() else {
            return;
        };
        let outcome = shared.on_other_input(ts);
        for e in &outcome.events {
            (tap.report)(*e);
        }
        drop(shared);
        verdict.replay = outcome.flush.and_then(|f| tap.replay(f));
    }
}

/// Translate one kernel key event into the cross-platform KeyEvent stream.
/// Decides whether a grabbed device must withhold this event from its
/// clone (it matched a blocking hotkey, or completes one that did, or is
/// held back for a tap-through hotkey), and what goes out ahead of it.
fn process_key_at(
    state: &mut LinuxState,
    code: KeyCode,
    value: i32,
    ts: Duration,
    device: &Path,
) -> KeyVerdict {
    let mut verdict = KeyVerdict::default();
    verdict.block = process_key_inner(state, code, value, ts, device, &mut verdict);
    verdict
}

fn process_key_inner(
    state: &mut LinuxState,
    code: KeyCode,
    value: i32,
    ts: Duration,
    device: &Path,
    verdict: &mut KeyVerdict,
) -> bool {
    let is_key_down = match value {
        KEY_RELEASED => false,
        // Autorepeat maps to a repeated key-down, matching the other
        // platforms' behavior.
        KEY_PRESSED | KEY_AUTOREPEAT => true,
        _ => return false,
    };
    // The caller's own keyboard's keys are no input of the person's: they
    // end no held-back press, and they see every modifier down.
    let own = state.own_devices.contains(device);

    if let Some(changed_modifier) = key_code_to_modifier(code) {
        if value == KEY_AUTOREPEAT {
            // Repeat of a held modifier changes no state; stays blocked
            // iff its press was.
            return state.blocked_modifiers.contains(changed_modifier);
        }
        // Each keyboard holds its own: a modifier is up once no keyboard
        // holds it, so the caller's Ctrl going up never takes the person's
        // along (nor one keyboard's another's).
        let before = state.persons_modifiers(own);
        note_pressed(&mut state.pressed, device, code, value);
        if is_key_down {
            state.listener.current_modifiers |= changed_modifier;
        } else if !state
            .pressed
            .values()
            .any(|held| held.contains(changed_modifier))
        {
            state.listener.current_modifiers &= !changed_modifier;
        }

        // Only emit when the modifiers changed as the event's keyboard sees
        // them (two keyboards holding the same modifier produce duplicate
        // presses; the person's press of a modifier the caller holds
        // already is a change of theirs, its release while the caller
        // still holds it too).
        let modifiers = state.persons_modifiers(own);
        let changed = modifiers != before;
        if changed {
            // A held-back tap-through key goes out ahead of the change.
            if !own {
                state.tap_other(ts, verdict);
            }
            let _ = state.listener.event_sender.send(KeyEvent {
                modifiers,
                key: None,
                is_key_down,
                changed_modifier: Some(changed_modifier),
            });
        }

        return if is_key_down {
            let block = changed && state.listener.should_block(modifiers, None);
            if block {
                state.blocked_modifiers |= changed_modifier;
            } else {
                // A forwarded press must never be paired with a blocked
                // release: clear any stale blocked bit (e.g. left behind by
                // a keyboard that disappeared mid-hold), mirroring the
                // non-modifier path below.
                state.blocked_modifiers &= !changed_modifier;
            }
            block
        } else {
            // Block the release iff the press was blocked, regardless of
            // what the hotkey set says now (see `blocked_modifiers`).
            let block = state.blocked_modifiers.contains(changed_modifier);
            state.blocked_modifiers &= !changed_modifier;
            block
        };
    }

    let Some(key) = key_code_to_key(code) else {
        return false;
    };

    let modifiers = state.persons_modifiers(own);
    let tap_current = if own {
        Current::Undecided
    } else if matches!(
        key,
        Key::MouseLeft | Key::MouseRight | Key::MouseMiddle | Key::MouseX1 | Key::MouseX2
    ) {
        if value == KEY_PRESSED {
            state.tap_other(ts, verdict);
        }
        Current::Undecided
    } else {
        state.tap_key(code, value, key, modifiers, ts, device, verdict)
    };

    // The press decides; repeats and the release follow it, so the
    // re-injected stream never carries an orphan repeat or key-up.
    let block = match tap_current {
        Current::Block => {
            state.blocked_keys.remove(&code);
            true
        }
        Current::Pass => {
            state.blocked_keys.remove(&code);
            false
        }
        Current::Undecided => match value {
            KEY_PRESSED => {
                let block = state.listener.should_block(modifiers, Some(key));
                if block {
                    state.blocked_keys.insert(code);
                } else {
                    state.blocked_keys.remove(&code);
                }
                block
            }
            KEY_AUTOREPEAT => state.blocked_keys.contains(&code),
            _ => state.blocked_keys.remove(&code),
        },
    };

    // Only report left/right clicks when modifiers are held, to avoid
    // noise, and the release of every click reported (same rule as the
    // macOS and Windows listeners).
    if matches!(key, Key::MouseLeft | Key::MouseRight)
        && !reports_click(&state.reported, code.code(), is_key_down, modifiers)
    {
        return block;
    }

    state.reported.note(code.code(), key, is_key_down);
    let _ = state.listener.event_sender.send(KeyEvent {
        modifiers,
        key: Some(key),
        is_key_down,
        changed_modifier: None,
    });

    block
}

/// Try to open a device node that just appeared (or became accessible) in
/// /dev/input. Failures are expected and silent: inotify fires IN_CREATE
/// before udev has granted the input group read access, and the follow-up
/// IN_ATTRIB after the chmod retries the open. Hotplugged keyboards are
/// grabbed like scanned ones when blocking is enabled.
fn try_add_device(
    devices: &mut Vec<OpenDevice>,
    path: &Path,
    grab: &mut Option<GrabConfig>,
    state: &mut LinuxState,
) {
    if devices.iter().any(|d| d.path == path) {
        return;
    }
    if let Ok(Some(device)) = open_device(path, grab) {
        // Adopt modifiers already held on the new device silently, same as
        // reconciliation does for missed presses.
        adopt(state, &held_modifiers(std::slice::from_ref(&device)));
        devices.push(device);
    }
}

/// Minimal inotify wrapper watching one directory for device hotplug.
struct Inotify {
    fd: OwnedFd,
}

impl Inotify {
    fn watch(dir: &str) -> io::Result<Self> {
        let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(fd) };

        let c_dir = CString::new(dir).expect("watch dir contains no NUL");
        // IN_CREATE: a node appeared. IN_ATTRIB: udev adjusted its
        // ownership/mode, which is the moment opening typically first
        // succeeds for non-root users.
        let wd = unsafe {
            libc::inotify_add_watch(
                fd.as_raw_fd(),
                c_dir.as_ptr(),
                libc::IN_CREATE | libc::IN_ATTRIB,
            )
        };
        if wd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self { fd })
    }

    fn as_raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    /// Drain pending inotify events, returning the paths of event* nodes
    /// that appeared or changed attributes.
    fn drain_event_nodes(&self) -> Vec<PathBuf> {
        let mut paths = Vec::new();
        let mut buf = [0u8; 4096];
        loop {
            let n = unsafe {
                libc::read(
                    self.fd.as_raw_fd(),
                    buf.as_mut_ptr() as *mut libc::c_void,
                    buf.len(),
                )
            };
            if n <= 0 {
                break; // drained (EAGAIN), or watch gone — nothing to do
            }

            let mut offset = 0usize;
            let header_len = std::mem::size_of::<libc::inotify_event>();
            while offset + header_len <= n as usize {
                // read_unaligned: the byte buffer offers no alignment
                // guarantee for the packed event stream.
                let event = unsafe {
                    std::ptr::read_unaligned(buf.as_ptr().add(offset) as *const libc::inotify_event)
                };
                let name_start = offset + header_len;
                let name_end = name_start + event.len as usize;
                if name_end > n as usize {
                    break; // malformed/truncated entry; drop the rest
                }
                // The name field is NUL-padded to its declared length.
                let name_bytes = &buf[name_start..name_end];
                let name_len = name_bytes
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(name_bytes.len());
                if let Ok(name) = std::str::from_utf8(&name_bytes[..name_len]) {
                    if name.starts_with("event") {
                        paths.push(Path::new(DEV_INPUT).join(name));
                    }
                }
                offset = name_end;
            }
        }
        paths.sort();
        paths.dedup();
        paths
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Hotkey;
    use std::sync::mpsc::Receiver;
    use std::sync::Mutex;

    fn state_and_receiver_with(
        hotkeys: &[Hotkey],
    ) -> (LinuxState, Receiver<KeyEvent>, BlockingHotkeys) {
        let (tx, rx) = mpsc::channel();
        let blocking: BlockingHotkeys =
            Arc::new(Mutex::new(hotkeys.iter().cloned().collect::<HashSet<_>>()));
        let state = LinuxState {
            listener: ListenerState::new(tx, Some(Arc::clone(&blocking))),
            blocked_keys: HashSet::new(),
            blocked_modifiers: Modifiers::empty(),
            tap: None,
            cross_replay: Vec::new(),
            reported: ReportedDown::default(),
            sluice: None,
            forwarded: HashMap::new(),
            device_ids: HashMap::new(),
            own_devices: HashSet::new(),
            pressed: HashMap::new(),
            grabbed: HashSet::new(),
        };
        (state, rx, blocking)
    }

    /// A state with Space as a tap-through hotkey held for 300 ms, and the
    /// reports it makes.
    fn tap_state(
        desktop_repeat: Option<(Duration, Duration)>,
    ) -> (LinuxState, Arc<Mutex<Vec<TapPhase>>>) {
        let (mut state, _rx, _) = state_and_receiver_with(&[]);
        let hotkeys: TapThroughHotkeys = Arc::new(Mutex::new(Default::default()));
        hotkeys
            .lock()
            .unwrap()
            .insert("Space".parse().unwrap(), Duration::from_millis(300));
        let phases = Arc::new(Mutex::new(Vec::new()));
        let report: TapReporter = {
            let phases = Arc::clone(&phases);
            Arc::new(move |e: crate::tap_through::TapEvent| phases.lock().unwrap().push(e.phase))
        };
        state.tap = Some(LinuxTap {
            hotkeys,
            shared: Arc::new(TapShared::default()),
            report,
            repeat: Arc::new(Mutex::new(desktop_repeat)),
        });
        (state, phases)
    }

    fn at(ms: u64) -> Duration {
        Duration::from_millis(ms)
    }

    fn kinds(events: &[InputEvent]) -> Vec<(u16, i32)> {
        events.iter().map(|e| (e.code(), e.value())).collect()
    }

    #[test]
    fn a_tapped_space_goes_on_through_its_keyboards_clone() {
        let (mut state, phases) = tap_state(None);
        let kbd = Path::new("/dev/input/event3");
        let down = process_key_at(&mut state, KeyCode::KEY_SPACE, KEY_PRESSED, at(0), kbd);
        assert!(down.block);
        assert!(down.replay.is_none());
        let up = process_key_at(&mut state, KeyCode::KEY_SPACE, KEY_RELEASED, at(100), kbd);
        assert!(!up.block, "the key-up follows the replayed press");
        let (path, events) = up.replay.expect("the press goes on");
        assert_eq!(path, kbd);
        assert_eq!(kinds(&events), vec![(KeyCode::KEY_SPACE.0, KEY_PRESSED)]);
        assert_eq!(
            *phases.lock().unwrap(),
            vec![TapPhase::Pressed, TapPhase::Tapped]
        );
    }

    #[test]
    fn a_longer_tap_types_what_the_desktop_would_have_repeated() {
        let (mut state, _) = tap_state(Some((at(200), at(50))));
        let kbd = Path::new("/dev/input/event3");
        process_key_at(&mut state, KeyCode::KEY_SPACE, KEY_PRESSED, at(0), kbd);
        process_key_at(&mut state, KeyCode::KEY_SPACE, KEY_AUTOREPEAT, at(250), kbd);
        let up = process_key_at(&mut state, KeyCode::KEY_SPACE, KEY_RELEASED, at(290), kbd);
        let (_, events) = up.replay.expect("the press goes on");
        // Repeats at 200 and 250: three presses, the last one's key-up is
        // the real one.
        let space = KeyCode::KEY_SPACE.0;
        assert_eq!(
            kinds(&events),
            vec![
                (space, KEY_PRESSED),
                (space, KEY_RELEASED),
                (space, KEY_PRESSED),
                (space, KEY_RELEASED),
                (space, KEY_PRESSED),
            ]
        );
    }

    #[test]
    fn a_modifier_press_sends_the_held_back_space_first() {
        let (mut state, phases) = tap_state(None);
        let kbd = Path::new("/dev/input/event3");
        process_key_at(&mut state, KeyCode::KEY_SPACE, KEY_PRESSED, at(0), kbd);
        let shift = process_key_at(&mut state, KeyCode::KEY_LEFTSHIFT, KEY_PRESSED, at(30), kbd);
        assert!(!shift.block);
        let (_, events) = shift.replay.expect("Space goes first");
        assert_eq!(kinds(&events), vec![(KeyCode::KEY_SPACE.0, KEY_PRESSED)]);
        // Space's own key-up then passes.
        let up = process_key_at(&mut state, KeyCode::KEY_SPACE, KEY_RELEASED, at(60), kbd);
        assert!(!up.block);
        assert!(up.replay.is_none());
        assert_eq!(
            *phases.lock().unwrap(),
            vec![TapPhase::Pressed, TapPhase::Tapped]
        );
    }

    #[test]
    fn a_held_space_never_reaches_the_clone() {
        let (mut state, phases) = tap_state(None);
        let kbd = Path::new("/dev/input/event3");
        assert!(process_key_at(&mut state, KeyCode::KEY_SPACE, KEY_PRESSED, at(0), kbd).block);
        assert!(process_key_at(&mut state, KeyCode::KEY_SPACE, KEY_AUTOREPEAT, at(250), kbd).block);
        let up = process_key_at(&mut state, KeyCode::KEY_SPACE, KEY_RELEASED, at(900), kbd);
        assert!(up.block);
        assert!(up.replay.is_none());
        assert_eq!(
            *phases.lock().unwrap(),
            vec![TapPhase::Pressed, TapPhase::Held, TapPhase::Released]
        );
    }

    // --- The sluice ---

    use crate::sluice::{Release, SluiceConfig};

    /// A grabbed listener's state with a sluice, closed, whose commands wait
    /// in order and whose clicks send what is held first (as DanyWhere sets
    /// it), and the sluice's control.
    fn sluiced(hotkeys: &[&str]) -> (LinuxState, Arc<LinuxSluice>, LinuxSluiceControl) {
        let (state, sluice, control, _rx) = sluiced_hearing(hotkeys);
        (state, sluice, control)
    }

    /// [`sluiced`], with what the manager hears.
    fn sluiced_hearing(
        hotkeys: &[&str],
    ) -> (
        LinuxState,
        Arc<LinuxSluice>,
        LinuxSluiceControl,
        Receiver<KeyEvent>,
    ) {
        let hotkeys: Vec<Hotkey> = hotkeys.iter().map(|h| h.parse().unwrap()).collect();
        let (mut state, rx, _) = state_and_receiver_with(&hotkeys);
        let sluice = LinuxSluice::new().expect("eventfd");
        state.sluice = Some(Arc::clone(&sluice));
        let control = LinuxSluiceControl(Arc::clone(&sluice));
        control.set_config(SluiceConfig {
            commands: crate::sluice::Interrupt::Hold,
            clicks: crate::sluice::Interrupt::FlushFirst,
            ..SluiceConfig::default()
        });
        control.set_switch_keys(&["Alt+Tab".parse().unwrap(), "Super".parse().unwrap()]);
        // The caller looked: no password field has the focus.
        control.gate().allow_until(
            crate::sluice::LINUX_WINDOW,
            Instant::now() + Duration::from_secs(600),
        );
        control.close();
        (state, sluice, control, rx)
    }

    fn kb(n: u8) -> PathBuf {
        PathBuf::from(format!("/dev/input/event{n}"))
    }

    /// What reaches the desktop, as (keyboard, code, value), in order.
    type Out = Vec<(PathBuf, u16, i32)>;

    /// Type one key event on keyboard `n` (grabbed, named `name`), and note
    /// what goes out through the clones: what the sluice lets out ahead of
    /// it, then the event itself if it passes.
    fn type_on(
        state: &mut LinuxState,
        out: &mut Out,
        n: u8,
        name: &str,
        code: KeyCode,
        value: i32,
    ) {
        let path = kb(n);
        let judged = judge(
            state,
            Source {
                path: &path,
                name,
                grabbed: true,
            },
            code,
            value,
            Duration::ZERO,
            false,
        );
        let live = [kb(1), kb(2)];
        for (p, e) in held_frames(judged.release, &state.forwarded, &live) {
            out.push((p, e.code(), e.value()));
        }
        if judged.passes {
            note_forwarded(&mut state.forwarded, &path, code, value);
            out.push((path, code.0, value));
        }
    }

    fn type_key(state: &mut LinuxState, out: &mut Out, code: KeyCode, value: i32) {
        type_on(state, out, 1, "AT Translated Set 2 keyboard", code, value);
    }

    fn tap(state: &mut LinuxState, out: &mut Out, code: KeyCode) {
        type_key(state, out, code, KEY_PRESSED);
        type_key(state, out, code, KEY_RELEASED);
    }

    /// What the listener's thread sends of the sluice at `now`.
    fn pump(state: &LinuxState, sluice: &LinuxSluice, out: &mut Out, now: Instant) {
        let due = sluice_due(sluice, now);
        for (p, e) in held_frames(due, &state.forwarded, &[kb(1), kb(2)]) {
            out.push((p, e.code(), e.value()));
        }
    }

    fn on(n: u8, code: KeyCode, value: i32) -> (PathBuf, u16, i32) {
        (kb(n), code.0, value)
    }

    #[test]
    fn a_closed_sluice_holds_typed_keys_and_lets_them_out_in_order() {
        let (mut state, sluice, control) = sluiced(&[]);
        let mut out = Vec::new();
        tap(&mut state, &mut out, KeyCode::KEY_A);
        tap(&mut state, &mut out, KeyCode::KEY_B);
        assert!(out.is_empty(), "held keys reached the desktop: {out:?}");
        assert_eq!(control.state(), SluiceState::Closed { held: 4 });

        control.open(Release::Replay);
        // Typed while it drains: waits behind what was let out.
        tap(&mut state, &mut out, KeyCode::KEY_C);
        assert!(out.is_empty());
        pump(&state, &sluice, &mut out, Instant::now());
        assert_eq!(
            out,
            vec![
                on(1, KeyCode::KEY_A, 1),
                on(1, KeyCode::KEY_A, 0),
                on(1, KeyCode::KEY_B, 1),
                on(1, KeyCode::KEY_B, 0),
                on(1, KeyCode::KEY_C, 1),
                on(1, KeyCode::KEY_C, 0),
            ]
        );
        assert_eq!(control.state(), SluiceState::Open);
        out.clear();
        tap(&mut state, &mut out, KeyCode::KEY_D);
        assert_eq!(
            out,
            vec![on(1, KeyCode::KEY_D, 1), on(1, KeyCode::KEY_D, 0)]
        );
    }

    #[test]
    fn an_open_sluice_leaves_every_key_alone() {
        let (mut state, _sluice, control) = sluiced(&[]);
        control.open(Release::Replay);
        let mut out = Vec::new();
        tap(&mut state, &mut out, KeyCode::KEY_A);
        assert_eq!(
            out,
            vec![on(1, KeyCode::KEY_A, 1), on(1, KeyCode::KEY_A, 0)]
        );
    }

    #[test]
    fn modifiers_pass_and_a_held_key_goes_out_with_the_modifiers_of_its_press() {
        let (mut state, sluice, control) = sluiced(&[]);
        let mut out = Vec::new();
        type_key(&mut state, &mut out, KeyCode::KEY_LEFTSHIFT, KEY_PRESSED);
        tap(&mut state, &mut out, KeyCode::KEY_A);
        type_key(&mut state, &mut out, KeyCode::KEY_LEFTSHIFT, KEY_RELEASED);
        assert_eq!(
            out,
            vec![
                on(1, KeyCode::KEY_LEFTSHIFT, 1),
                on(1, KeyCode::KEY_LEFTSHIFT, 0)
            ]
        );
        out.clear();
        control.open(Release::Replay);
        pump(&state, &sluice, &mut out, Instant::now());
        assert_eq!(
            out,
            vec![
                on(1, KeyCode::KEY_LEFTSHIFT, 1),
                on(1, KeyCode::KEY_A, 1),
                on(1, KeyCode::KEY_LEFTSHIFT, 0),
                on(1, KeyCode::KEY_A, 0),
            ]
        );
    }

    #[test]
    fn a_command_waits_in_order_with_its_ctrl() {
        let (mut state, sluice, control) = sluiced(&[]);
        let mut out = Vec::new();
        tap(&mut state, &mut out, KeyCode::KEY_A);
        type_key(&mut state, &mut out, KeyCode::KEY_LEFTCTRL, KEY_PRESSED);
        tap(&mut state, &mut out, KeyCode::KEY_Z);
        type_key(&mut state, &mut out, KeyCode::KEY_LEFTCTRL, KEY_RELEASED);
        out.clear();
        control.open(Release::Replay);
        pump(&state, &sluice, &mut out, Instant::now());
        assert_eq!(
            out,
            vec![
                on(1, KeyCode::KEY_A, 1),
                on(1, KeyCode::KEY_A, 0),
                on(1, KeyCode::KEY_LEFTCTRL, 1),
                on(1, KeyCode::KEY_Z, 1),
                on(1, KeyCode::KEY_LEFTCTRL, 0),
                on(1, KeyCode::KEY_Z, 0),
            ]
        );
    }

    #[test]
    fn an_end_key_marks_where_the_first_part_ends() {
        let (mut state, sluice, control) = sluiced(&["F9"]);
        control.set_mark_key("F9".parse().unwrap(), true);
        let mut out = Vec::new();
        tap(&mut state, &mut out, KeyCode::KEY_A);
        // The end key: a hotkey, blocked, never held, and the mark.
        tap(&mut state, &mut out, KeyCode::KEY_F9);
        tap(&mut state, &mut out, KeyCode::KEY_B);
        assert!(out.is_empty());
        assert_eq!(control.held_before_mark(), 2);
        control.open_to_mark();
        pump(&state, &sluice, &mut out, Instant::now());
        assert_eq!(
            out,
            vec![on(1, KeyCode::KEY_A, 1), on(1, KeyCode::KEY_A, 0)]
        );
        assert_eq!(control.state(), SluiceState::Closed { held: 2 });
        out.clear();
        control.open(Release::Replay);
        pump(&state, &sluice, &mut out, Instant::now());
        assert_eq!(
            out,
            vec![on(1, KeyCode::KEY_B, 1), on(1, KeyCode::KEY_B, 0)]
        );
    }

    #[test]
    fn escape_lets_everything_out_ahead_of_itself() {
        let (mut state, _sluice, control) = sluiced(&[]);
        let mut out = Vec::new();
        tap(&mut state, &mut out, KeyCode::KEY_A);
        type_key(&mut state, &mut out, KeyCode::KEY_ESC, KEY_PRESSED);
        assert_eq!(
            out,
            vec![
                on(1, KeyCode::KEY_A, 1),
                on(1, KeyCode::KEY_A, 0),
                on(1, KeyCode::KEY_ESC, 1)
            ]
        );
        assert_eq!(control.state(), SluiceState::Open);
    }

    #[test]
    fn alt_tab_sends_what_is_held_to_the_old_window_and_the_sluice_stays_closed() {
        let (mut state, _sluice, control) = sluiced(&[]);
        let mut out = Vec::new();
        tap(&mut state, &mut out, KeyCode::KEY_A);
        type_key(&mut state, &mut out, KeyCode::KEY_LEFTALT, KEY_PRESSED);
        type_key(&mut state, &mut out, KeyCode::KEY_TAB, KEY_PRESSED);
        type_key(&mut state, &mut out, KeyCode::KEY_TAB, KEY_RELEASED);
        type_key(&mut state, &mut out, KeyCode::KEY_LEFTALT, KEY_RELEASED);
        assert_eq!(
            out,
            vec![
                on(1, KeyCode::KEY_LEFTALT, 1),
                // Typed without Alt: Alt up for the moment, with the mask
                // key beside it each way, so no Alt is ever tapped alone.
                on(1, KeyCode::KEY_UNKNOWN, 1),
                on(1, KeyCode::KEY_UNKNOWN, 0),
                on(1, KeyCode::KEY_LEFTALT, 0),
                on(1, KeyCode::KEY_A, 1),
                on(1, KeyCode::KEY_LEFTALT, 1),
                on(1, KeyCode::KEY_UNKNOWN, 1),
                on(1, KeyCode::KEY_UNKNOWN, 0),
                on(1, KeyCode::KEY_A, 0),
                on(1, KeyCode::KEY_TAB, 1),
                on(1, KeyCode::KEY_TAB, 0),
                on(1, KeyCode::KEY_LEFTALT, 0),
            ]
        );
        assert!(matches!(control.state(), SluiceState::Closed { .. }));
        out.clear();
        tap(&mut state, &mut out, KeyCode::KEY_B);
        assert!(out.is_empty(), "the new window's keys are held too");
    }

    #[test]
    fn super_sends_what_is_held_first_and_passes_at_once() {
        let (mut state, _sluice, control) = sluiced(&[]);
        let mut out = Vec::new();
        tap(&mut state, &mut out, KeyCode::KEY_A);
        type_key(&mut state, &mut out, KeyCode::KEY_LEFTMETA, KEY_PRESSED);
        assert_eq!(
            out,
            vec![
                on(1, KeyCode::KEY_A, 1),
                on(1, KeyCode::KEY_A, 0),
                on(1, KeyCode::KEY_LEFTMETA, 1)
            ]
        );
        assert!(matches!(control.state(), SluiceState::Closed { held: 0 }));
    }

    #[test]
    fn a_click_sends_what_is_held_first() {
        let (mut state, _sluice, control) = sluiced(&[]);
        let mut out = Vec::new();
        tap(&mut state, &mut out, KeyCode::KEY_A);
        // A mouse's button: its device isn't grabbed.
        let mouse = kb(5);
        let judged = judge(
            &mut state,
            Source {
                path: &mouse,
                name: "Logitech mouse",
                grabbed: false,
            },
            KeyCode::BTN_LEFT,
            KEY_PRESSED,
            Duration::ZERO,
            false,
        );
        assert_eq!(judged.release.len(), 2);
        assert!(judged.passes);
        assert!(matches!(control.state(), SluiceState::Closed { held: 0 }));
    }

    #[test]
    fn the_callers_own_keyboard_and_a_keyboard_not_grabbed_pass() {
        let (mut state, _sluice, control) = sluiced(&[]);
        control.set_own_sources(&["dotool".to_string()]);
        let mut out = Vec::new();
        type_on(
            &mut state,
            &mut out,
            2,
            "dotool keyboard",
            KeyCode::KEY_V,
            KEY_PRESSED,
        );
        type_on(
            &mut state,
            &mut out,
            2,
            "dotool keyboard",
            KeyCode::KEY_V,
            KEY_RELEASED,
        );
        assert_eq!(
            out,
            vec![on(2, KeyCode::KEY_V, 1), on(2, KeyCode::KEY_V, 0)]
        );
        let path = kb(3);
        let judged = judge(
            &mut state,
            Source {
                path: &path,
                name: "keyboard someone else grabbed",
                grabbed: false,
            },
            KeyCode::KEY_A,
            KEY_PRESSED,
            Duration::ZERO,
            false,
        );
        assert!(judged.passes);
        assert_eq!(control.state(), SluiceState::Closed { held: 0 });
    }

    /// The keys that go down on the desktop around each press of `code`:
    /// what is down on any clone when its key-down goes out.
    fn down_around(out: &Out, code: KeyCode) -> Vec<Vec<u16>> {
        let mut down: Vec<(PathBuf, u16)> = Vec::new();
        let mut around = Vec::new();
        for (p, c, value) in out {
            if *c == code.0 && *value == 1 {
                let mut codes: Vec<u16> = down.iter().map(|(_, c)| *c).collect();
                codes.sort();
                around.push(codes);
            }
            let k = (p.clone(), *c);
            match value {
                1 => {
                    if !down.contains(&k) {
                        down.push(k)
                    }
                }
                0 => down.retain(|d| d != &k),
                _ => {}
            }
        }
        around
    }

    /// The caller's paste through dotool's keyboard (number 2): Ctrl down,
    /// V down and up, Ctrl up; `during` runs while its Ctrl is down.
    fn own_paste(
        state: &mut LinuxState,
        out: &mut Out,
        during: impl FnOnce(&mut LinuxState, &mut Out),
    ) {
        let dotool = "dotool keyboard";
        type_on(state, out, 2, dotool, KeyCode::KEY_LEFTCTRL, KEY_PRESSED);
        type_on(state, out, 2, dotool, KeyCode::KEY_V, KEY_PRESSED);
        during(state, out);
        type_on(state, out, 2, dotool, KeyCode::KEY_V, KEY_RELEASED);
        type_on(state, out, 2, dotool, KeyCode::KEY_LEFTCTRL, KEY_RELEASED);
    }

    #[test]
    fn a_key_typed_during_the_callers_paste_goes_out_without_its_ctrl() {
        let (mut state, sluice, control) = sluiced(&[]);
        let mut out = Vec::new();
        own_paste(&mut state, &mut out, |state, out| {
            type_key(state, out, KeyCode::KEY_A, KEY_PRESSED);
        });
        type_key(&mut state, &mut out, KeyCode::KEY_A, KEY_RELEASED);
        assert_eq!(control.state(), SluiceState::Closed { held: 2 });
        control.open(Release::Replay);
        pump(&state, &sluice, &mut out, Instant::now());
        assert_eq!(
            down_around(&out, KeyCode::KEY_A),
            vec![Vec::<u16>::new()],
            "the caller's Ctrl went out around the key: {out:?}"
        );
        assert_eq!(still_down(&out), vec![], "{out:?}");
    }

    #[test]
    fn a_key_typed_during_the_callers_paste_keeps_the_persons_own_modifiers() {
        let (mut state, sluice, control) = sluiced(&[]);
        let mut out = Vec::new();
        type_key(&mut state, &mut out, KeyCode::KEY_LEFTSHIFT, KEY_PRESSED);
        own_paste(&mut state, &mut out, |state, out| {
            type_key(state, out, KeyCode::KEY_A, KEY_PRESSED);
            type_key(state, out, KeyCode::KEY_A, KEY_RELEASED);
        });
        type_key(&mut state, &mut out, KeyCode::KEY_LEFTSHIFT, KEY_RELEASED);
        control.open(Release::Replay);
        pump(&state, &sluice, &mut out, Instant::now());
        assert_eq!(
            down_around(&out, KeyCode::KEY_A),
            vec![vec![KeyCode::KEY_LEFTSHIFT.0]],
            "{out:?}"
        );
        assert_eq!(still_down(&out), vec![], "{out:?}");
    }

    #[test]
    fn a_ctrl_the_person_holds_during_the_callers_paste_stays_theirs() {
        let (mut state, sluice, control) = sluiced(&[]);
        let mut out = Vec::new();
        type_key(&mut state, &mut out, KeyCode::KEY_LEFTCTRL, KEY_PRESSED);
        own_paste(&mut state, &mut out, |state, out| {
            type_key(state, out, KeyCode::KEY_C, KEY_PRESSED);
            type_key(state, out, KeyCode::KEY_C, KEY_RELEASED);
        });
        type_key(&mut state, &mut out, KeyCode::KEY_LEFTCTRL, KEY_RELEASED);
        control.open(Release::Replay);
        pump(&state, &sluice, &mut out, Instant::now());
        assert_eq!(
            down_around(&out, KeyCode::KEY_C),
            vec![vec![KeyCode::KEY_LEFTCTRL.0]],
            "{out:?}"
        );
        assert_eq!(still_down(&out), vec![], "{out:?}");
    }

    #[test]
    fn the_callers_own_paste_held_by_the_sluice_keeps_its_ctrl() {
        // A caller that asks the sluice to hold its own keys too: its
        // Ctrl+V goes out as Ctrl+V, never as "v".
        let (mut state, sluice, control) = sluiced(&[]);
        control.set_config(SluiceConfig {
            commands: crate::sluice::Interrupt::Hold,
            clicks: crate::sluice::Interrupt::FlushFirst,
            hold_own_events: true,
            ..SluiceConfig::default()
        });
        let mut out = Vec::new();
        own_paste(&mut state, &mut out, |_, _| {});
        control.open(Release::Replay);
        pump(&state, &sluice, &mut out, Instant::now());
        assert_eq!(
            down_around(&out, KeyCode::KEY_V),
            vec![vec![KeyCode::KEY_LEFTCTRL.0]],
            "{out:?}"
        );
        assert_eq!(still_down(&out), vec![], "{out:?}");
    }

    #[test]
    fn a_key_down_before_closing_keeps_its_key_up_and_repeats() {
        let (mut state, _sluice, control) = sluiced(&[]);
        control.open(Release::Replay);
        let mut out = Vec::new();
        type_key(&mut state, &mut out, KeyCode::KEY_A, KEY_PRESSED);
        control.close();
        type_key(&mut state, &mut out, KeyCode::KEY_A, KEY_AUTOREPEAT);
        type_key(&mut state, &mut out, KeyCode::KEY_A, KEY_RELEASED);
        assert_eq!(
            out,
            vec![
                on(1, KeyCode::KEY_A, 1),
                on(1, KeyCode::KEY_A, 2),
                on(1, KeyCode::KEY_A, 0)
            ]
        );
    }

    #[test]
    fn a_held_autorepeat_types_once_more_as_a_press_of_its_own() {
        let (mut state, sluice, control) = sluiced(&[]);
        let mut out = Vec::new();
        type_key(&mut state, &mut out, KeyCode::KEY_A, KEY_PRESSED);
        type_key(&mut state, &mut out, KeyCode::KEY_A, KEY_AUTOREPEAT);
        type_key(&mut state, &mut out, KeyCode::KEY_A, KEY_RELEASED);
        control.open(Release::Replay);
        pump(&state, &sluice, &mut out, Instant::now());
        assert_eq!(
            out,
            vec![
                on(1, KeyCode::KEY_A, 1),
                on(1, KeyCode::KEY_A, 0),
                on(1, KeyCode::KEY_A, 1),
                on(1, KeyCode::KEY_A, 0)
            ]
        );
    }

    #[test]
    fn a_caller_that_says_nothing_any_more_loses_no_key() {
        // The dead man's switch: without a refresh, the hold time runs out
        // on the listener's own clock and everything goes out.
        let (mut state, sluice, control) = sluiced(&[]);
        let mut out = Vec::new();
        tap(&mut state, &mut out, KeyCode::KEY_A);
        let hold = SluiceConfig::default().max_hold;
        pump(&state, &sluice, &mut out, Instant::now() + hold / 2);
        assert!(out.is_empty());
        pump(
            &state,
            &sluice,
            &mut out,
            Instant::now() + hold + Duration::from_millis(1),
        );
        assert_eq!(
            out,
            vec![on(1, KeyCode::KEY_A, 1), on(1, KeyCode::KEY_A, 0)]
        );
        assert_eq!(control.state(), SluiceState::Open);
    }

    #[test]
    fn a_blocked_hotkey_is_never_held() {
        let (mut state, _sluice, control) = sluiced(&["F9"]);
        let mut out = Vec::new();
        tap(&mut state, &mut out, KeyCode::KEY_F9);
        assert!(out.is_empty());
        assert_eq!(control.state(), SluiceState::Closed { held: 0 });
    }

    fn state_and_receiver() -> (LinuxState, Receiver<KeyEvent>) {
        let (state, rx, _) = state_and_receiver_with(&[]);
        (state, rx)
    }

    fn recv_event(rx: &Receiver<KeyEvent>) -> KeyEvent {
        rx.try_recv().expect("expected a key event")
    }

    #[test]
    fn modifier_events_emit_only_when_state_changes() {
        let (mut state, rx) = state_and_receiver();

        process_key(&mut state, KeyCode::KEY_LEFTSHIFT, KEY_PRESSED);
        let event = recv_event(&rx);
        assert_eq!(event.modifiers, Modifiers::SHIFT_LEFT);
        assert_eq!(event.key, None);
        assert!(event.is_key_down);
        assert_eq!(event.changed_modifier, Some(Modifiers::SHIFT_LEFT));

        // Duplicate press (second keyboard holding the same key): no event.
        process_key(&mut state, KeyCode::KEY_LEFTSHIFT, KEY_PRESSED);
        assert!(rx.try_recv().is_err());

        process_key(&mut state, KeyCode::KEY_LEFTSHIFT, KEY_RELEASED);
        let event = recv_event(&rx);
        assert_eq!(event.modifiers, Modifiers::empty());
        assert!(!event.is_key_down);
        assert_eq!(event.changed_modifier, Some(Modifiers::SHIFT_LEFT));
    }

    #[test]
    fn modifier_autorepeat_is_silent() {
        let (mut state, rx) = state_and_receiver();

        process_key(&mut state, KeyCode::KEY_LEFTCTRL, KEY_PRESSED);
        let _ = recv_event(&rx);

        process_key(&mut state, KeyCode::KEY_LEFTCTRL, KEY_AUTOREPEAT);
        assert!(rx.try_recv().is_err());
        assert_eq!(state.listener.current_modifiers, Modifiers::CTRL_LEFT);
    }

    #[test]
    fn autorepeat_is_a_repeated_key_down() {
        let (mut state, rx) = state_and_receiver();

        process_key(&mut state, KeyCode::KEY_A, KEY_AUTOREPEAT);
        let event = recv_event(&rx);
        assert_eq!(event.key, Some(Key::A));
        assert!(event.is_key_down);
        assert_eq!(event.changed_modifier, None);
    }

    #[test]
    fn keys_carry_current_modifiers() {
        let (mut state, rx) = state_and_receiver();

        process_key(&mut state, KeyCode::KEY_LEFTMETA, KEY_PRESSED);
        let _ = recv_event(&rx);

        process_key(&mut state, KeyCode::KEY_F20, KEY_PRESSED);
        let event = recv_event(&rx);
        assert_eq!(event.key, Some(Key::F20));
        assert_eq!(event.modifiers, Modifiers::CMD_LEFT);
        assert!(event.is_key_down);
    }

    #[test]
    fn unmapped_keys_and_values_are_ignored() {
        let (mut state, rx) = state_and_receiver();

        process_key(&mut state, KeyCode::KEY_POWER, KEY_PRESSED);
        assert!(rx.try_recv().is_err());

        // Unknown event values (nothing beyond 0/1/2 is defined for keys).
        process_key(&mut state, KeyCode::KEY_A, 3);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn common_mouse_buttons_require_modifiers() {
        let (mut state, rx) = state_and_receiver();

        process_key(&mut state, KeyCode::BTN_LEFT, KEY_PRESSED);
        assert!(rx.try_recv().is_err());

        process_key(&mut state, KeyCode::KEY_LEFTSHIFT, KEY_PRESSED);
        let _ = recv_event(&rx);

        process_key(&mut state, KeyCode::BTN_LEFT, KEY_PRESSED);
        let event = recv_event(&rx);
        assert_eq!(event.key, Some(Key::MouseLeft));
        assert_eq!(event.modifiers, Modifiers::SHIFT_LEFT);
    }

    /// Ctrl+right click held, Ctrl lifted first: the button's release is
    /// still reported, so the hotkey on it ends with the button.
    #[test]
    fn a_click_whose_modifier_went_up_first_reports_its_release() {
        let (mut state, rx) = state_and_receiver();
        process_key(&mut state, KeyCode::KEY_LEFTCTRL, KEY_PRESSED);
        process_key(&mut state, KeyCode::BTN_RIGHT, KEY_PRESSED);
        process_key(&mut state, KeyCode::KEY_LEFTCTRL, KEY_RELEASED);
        let _: Vec<_> = rx.try_iter().collect();
        process_key(&mut state, KeyCode::BTN_RIGHT, KEY_RELEASED);
        let event = recv_event(&rx);
        assert_eq!(event.key, Some(Key::MouseRight));
        assert!(!event.is_key_down);
        assert_eq!(event.modifiers, Modifiers::empty());
        // A click alone afterwards is noise again.
        process_key(&mut state, KeyCode::BTN_RIGHT, KEY_PRESSED);
        process_key(&mut state, KeyCode::BTN_RIGHT, KEY_RELEASED);
        assert!(rx.try_recv().is_err());
    }

    #[test]
    fn side_mouse_buttons_always_report() {
        let (mut state, rx) = state_and_receiver();

        process_key(&mut state, KeyCode::BTN_SIDE, KEY_PRESSED);
        let event = recv_event(&rx);
        assert_eq!(event.key, Some(Key::MouseX1));
        assert_eq!(event.modifiers, Modifiers::empty());
    }

    #[test]
    fn reconcile_clears_stale_and_adopts_missed() {
        let (mut state, rx) = state_and_receiver();
        state.listener.current_modifiers = Modifiers::CMD_LEFT | Modifiers::SHIFT_LEFT;

        // Kernel says: Shift still held, Cmd released, Ctrl newly pressed.
        reconcile_modifiers(&mut state, Modifiers::SHIFT_LEFT | Modifiers::CTRL_RIGHT);

        // Stale Cmd cleared with a synthetic release event…
        let event = recv_event(&rx);
        assert_eq!(event.changed_modifier, Some(Modifiers::CMD_LEFT));
        assert!(!event.is_key_down);
        assert_eq!(event.modifiers, Modifiers::SHIFT_LEFT);
        // …missed Ctrl press adopted silently.
        assert!(rx.try_recv().is_err());
        assert_eq!(
            state.listener.current_modifiers,
            Modifiers::SHIFT_LEFT | Modifiers::CTRL_RIGHT
        );
    }

    #[test]
    fn blocked_hotkey_press_repeat_and_release() {
        let hotkey = Hotkey::new(Modifiers::empty(), Key::F20).unwrap();
        let (mut state, rx, _blocking) = state_and_receiver_with(&[hotkey]);

        // The whole press-repeat-release cycle of a matching key is blocked…
        assert!(process_key(&mut state, KeyCode::KEY_F20, KEY_PRESSED));
        assert!(process_key(&mut state, KeyCode::KEY_F20, KEY_AUTOREPEAT));
        assert!(process_key(&mut state, KeyCode::KEY_F20, KEY_RELEASED));

        // …but every event still reaches the listener's own channel.
        assert_eq!(rx.try_iter().count(), 3);

        // A non-matching key passes through.
        assert!(!process_key(&mut state, KeyCode::KEY_A, KEY_PRESSED));
        assert!(!process_key(&mut state, KeyCode::KEY_A, KEY_RELEASED));
    }

    #[test]
    fn modifiers_gate_blocking() {
        let hotkey = Hotkey::new(Modifiers::CTRL, Key::Space).unwrap();
        let (mut state, _rx, _blocking) = state_and_receiver_with(&[hotkey]);

        // Space alone: not blocked.
        assert!(!process_key(&mut state, KeyCode::KEY_SPACE, KEY_PRESSED));
        assert!(!process_key(&mut state, KeyCode::KEY_SPACE, KEY_RELEASED));

        // Ctrl+Space: blocked (Ctrl itself passes through — it is not a
        // modifier-only hotkey).
        assert!(!process_key(&mut state, KeyCode::KEY_LEFTCTRL, KEY_PRESSED));
        assert!(process_key(&mut state, KeyCode::KEY_SPACE, KEY_PRESSED));
        assert!(process_key(&mut state, KeyCode::KEY_SPACE, KEY_RELEASED));
        assert!(!process_key(
            &mut state,
            KeyCode::KEY_LEFTCTRL,
            KEY_RELEASED
        ));
    }

    #[test]
    fn release_follows_press_decision_when_hotkeys_change() {
        let hotkey = Hotkey::new(Modifiers::empty(), Key::F20).unwrap();
        let (mut state, _rx, blocking) = state_and_receiver_with(&[hotkey]);

        // Press blocked, hotkey unregistered mid-hold: release stays
        // blocked, so the clone never emits an orphan key-up.
        assert!(process_key(&mut state, KeyCode::KEY_F20, KEY_PRESSED));
        blocking.lock().unwrap().clear();
        assert!(process_key(&mut state, KeyCode::KEY_F20, KEY_RELEASED));

        // Press forwarded, hotkey registered mid-hold: release is
        // forwarded too, so the compositor never sees a stuck key.
        assert!(!process_key(&mut state, KeyCode::KEY_F20, KEY_PRESSED));
        blocking
            .lock()
            .unwrap()
            .insert(Hotkey::new(Modifiers::empty(), Key::F20).unwrap());
        assert!(!process_key(&mut state, KeyCode::KEY_F20, KEY_RELEASED));
    }

    #[test]
    fn modifier_only_hotkey_blocks_press_and_release_symmetrically() {
        let hotkey = Hotkey::new(Modifiers::CMD, None).unwrap();
        let (mut state, _rx, blocking) = state_and_receiver_with(&[hotkey]);

        // Press matches the modifier-only hotkey: blocked, and the release
        // is blocked with it.
        assert!(process_key(&mut state, KeyCode::KEY_LEFTMETA, KEY_PRESSED));
        assert!(process_key(
            &mut state,
            KeyCode::KEY_LEFTMETA,
            KEY_AUTOREPEAT
        ));
        assert!(process_key(&mut state, KeyCode::KEY_LEFTMETA, KEY_RELEASED));

        // Forwarded press must never gain a blocked release, even if the
        // hotkey appears mid-hold (a stuck Cmd would be unusable).
        blocking.lock().unwrap().clear();
        assert!(!process_key(&mut state, KeyCode::KEY_LEFTMETA, KEY_PRESSED));
        blocking
            .lock()
            .unwrap()
            .insert(Hotkey::new(Modifiers::CMD, None).unwrap());
        assert!(!process_key(
            &mut state,
            KeyCode::KEY_LEFTMETA,
            KEY_RELEASED
        ));
    }

    #[test]
    fn forwarded_modifier_press_clears_stale_blocked_bit() {
        // A blocked bit can go stale: the keyboard holding the blocked
        // modifier vanishes, so its release event never arrives to clear
        // it. A later press on another keyboard is forwarded (no hotkey
        // registered) — its release must be forwarded too.
        let (mut state, _rx) = state_and_receiver();
        state.blocked_modifiers = Modifiers::CMD_LEFT;

        assert!(!process_key(&mut state, KeyCode::KEY_LEFTMETA, KEY_PRESSED));
        assert!(!process_key(
            &mut state,
            KeyCode::KEY_LEFTMETA,
            KEY_RELEASED
        ));
    }

    /// Ctrl+Return held on a keyboard that goes away: its key-up never
    /// comes, so the reconciliation reports Return up (the manager ends a
    /// hotkey only when its main key goes up), once, ahead of Ctrl's.
    #[test]
    fn reconcile_reports_a_key_no_longer_held_as_up() {
        let (mut state, rx) = state_and_receiver();
        process_key(&mut state, KeyCode::KEY_LEFTCTRL, KEY_PRESSED);
        process_key(&mut state, KeyCode::KEY_ENTER, KEY_PRESSED);
        process_key(&mut state, KeyCode::KEY_TAB, KEY_PRESSED);
        let _: Vec<_> = rx.try_iter().collect();
        let tab = KeyCode::KEY_TAB.code();
        reconcile(&mut state, &[], |code| code == tab);
        let events: Vec<_> = rx.try_iter().map(|e| (e.key, e.is_key_down)).collect();
        assert_eq!(events[0], (Some(Key::Return), false));
        assert!(events[1..].iter().all(|(key, _)| key.is_none()));
        reconcile(&mut state, &[], |code| code == tab);
        assert!(rx.try_iter().all(|e| e.key.is_none()));
        // A key that went up by itself is not reported again.
        process_key(&mut state, KeyCode::KEY_TAB, KEY_RELEASED);
        let _: Vec<_> = rx.try_iter().collect();
        reconcile(&mut state, &[], |_| false);
        assert_eq!(rx.try_iter().count(), 0);
    }

    #[test]
    fn reconcile_prunes_stale_blocked_modifiers() {
        let hotkey = Hotkey::new(Modifiers::CMD, None).unwrap();
        let (mut state, _rx, _blocking) = state_and_receiver_with(&[hotkey]);

        assert!(process_key(&mut state, KeyCode::KEY_LEFTMETA, KEY_PRESSED));
        assert_eq!(state.blocked_modifiers, Modifiers::CMD_LEFT);

        // The keyboard holding Cmd disappears: nothing physically held.
        reconcile_modifiers(&mut state, Modifiers::empty());
        assert_eq!(state.blocked_modifiers, Modifiers::empty());
    }

    #[test]
    fn short_clone_name_is_left_intact() {
        let name = format!("{CLONE_NAME_PREFIX}Some Keyboard");
        assert_eq!(truncate_on_char_boundary(&name, MAX_CLONE_NAME_BYTES), name);
    }

    #[test]
    fn long_clone_name_is_truncated_within_kernel_limit() {
        // input-remapper's real-world virtual keyboard name (>78 bytes with
        // the prefix) is exactly the case that used to panic the evdev
        // builder and take down the listener thread.
        let name = format!(
            "{CLONE_NAME_PREFIX}input-remapper SteelSeries SteelSeries Apex 3 TKL forwarded"
        );
        assert!(name.len() > MAX_CLONE_NAME_BYTES);

        let truncated = truncate_on_char_boundary(&name, MAX_CLONE_NAME_BYTES);
        assert!(truncated.len() <= MAX_CLONE_NAME_BYTES);
        // Must stay under the evdev assert (`name.len() + 1 < 80`).
        assert!(truncated.len() + 1 < 80);
        // The prefix that self-filtering keys on must survive truncation.
        assert!(truncated.starts_with(CLONE_NAME_PREFIX));
    }

    #[test]
    fn truncation_never_splits_a_utf8_code_point() {
        // "é" is two bytes; a naive byte slice at the cap would split it.
        let name = "é".repeat(50);
        let truncated = truncate_on_char_boundary(&name, 5);
        assert!(truncated.len() <= 5);
        // Round-trips as valid UTF-8 (would panic on a mid-code-point cut).
        assert_eq!(truncated, "éé");
    }

    // --- Nothing stays down, nothing waits that must act at once ---

    /// What a clone holds down at the end, as the kernel keeps it: a
    /// key-down sets the key, a key-up clears it (one for a key not down is
    /// dropped), a repeat changes nothing.
    fn still_down(out: &Out) -> Vec<(PathBuf, u16)> {
        let mut down: Vec<(PathBuf, u16)> = Vec::new();
        for (p, code, value) in out {
            let k = (p.clone(), *code);
            match value {
                1 => {
                    if !down.contains(&k) {
                        down.push(k)
                    }
                }
                0 => down.retain(|d| d != &k),
                _ => {}
            }
        }
        down
    }

    #[test]
    fn two_keyboards_typing_the_same_key_leave_nothing_pressed() {
        let (mut state, sluice, control) = sluiced(&[]);
        let mut out = Vec::new();
        let kb = "AT Translated Set 2 keyboard";
        type_on(&mut state, &mut out, 1, kb, KeyCode::KEY_A, KEY_PRESSED);
        type_on(
            &mut state,
            &mut out,
            2,
            "USB keyboard",
            KeyCode::KEY_A,
            KEY_PRESSED,
        );
        type_on(&mut state, &mut out, 1, kb, KeyCode::KEY_A, KEY_RELEASED);
        type_on(
            &mut state,
            &mut out,
            2,
            "USB keyboard",
            KeyCode::KEY_A,
            KEY_RELEASED,
        );
        control.open(Release::Replay);
        pump(&state, &sluice, &mut out, Instant::now());
        assert_eq!(still_down(&out), vec![], "a key stays pressed: {out:?}");
    }

    #[test]
    fn a_held_key_whose_keyboard_went_away_leaves_nothing_pressed() {
        let (mut state, sluice, control) = sluiced(&[]);
        let mut out = Vec::new();
        // Pressed on keyboard 1, which goes away before its key-up.
        type_key(&mut state, &mut out, KeyCode::KEY_A, KEY_PRESSED);
        control.open(Release::Replay);
        let due = sluice_due(&sluice, Instant::now());
        for (p, e) in held_frames(due, &state.forwarded, &[kb(2)]) {
            out.push((p, e.code(), e.value()));
        }
        assert_eq!(still_down(&out), vec![], "a key stays pressed: {out:?}");
    }

    #[test]
    fn a_key_up_in_a_resync_leaves_nothing_pressed() {
        let (mut state, sluice, control) = sluiced(&[]);
        let mut out = Vec::new();
        type_key(&mut state, &mut out, KeyCode::KEY_A, KEY_PRESSED);
        // SYN_DROPPED: the key-up comes during the resync.
        let path = kb(1);
        let judged = judge(
            &mut state,
            Source {
                path: &path,
                name: "AT Translated Set 2 keyboard",
                grabbed: true,
            },
            KeyCode::KEY_A,
            KEY_RELEASED,
            Duration::ZERO,
            true,
        );
        if judged.passes {
            out.push((path.clone(), KeyCode::KEY_A.0, KEY_RELEASED));
        }
        control.open(Release::Replay);
        pump(&state, &sluice, &mut out, Instant::now());
        assert_eq!(still_down(&out), vec![], "a key stays pressed: {out:?}");
    }

    #[test]
    fn super_l_acts_at_once_while_keys_are_held() {
        // DanyWhere's configuration: commands Hold, "Super" a switch.
        let (mut state, _sluice, _control) = sluiced(&[]);
        let mut out = Vec::new();
        type_key(&mut state, &mut out, KeyCode::KEY_LEFTMETA, KEY_PRESSED);
        type_key(&mut state, &mut out, KeyCode::KEY_L, KEY_PRESSED);
        assert!(
            out.contains(&on(1, KeyCode::KEY_L, 1)),
            "Super+L waits for the dictation's end: {out:?}"
        );
    }

    /// Whether the desktop sees a modifier pressed and released with no
    /// other key between (an Alt tap focuses the menu bar in Firefox and
    /// KDE's applications, a Super tap opens GNOME's overview).
    fn modifier_tapped_alone(out: &Out) -> bool {
        let mods = [
            KeyCode::KEY_LEFTALT.0,
            KeyCode::KEY_RIGHTALT.0,
            KeyCode::KEY_LEFTMETA.0,
            KeyCode::KEY_RIGHTMETA.0,
        ];
        let mut armed: Vec<u16> = Vec::new();
        for (_, code, value) in out {
            if mods.contains(code) {
                match value {
                    1 => armed.push(*code),
                    0 if armed.contains(code) => return true,
                    _ => {}
                }
            } else if *value == 1 {
                armed.clear();
            }
        }
        false
    }

    #[test]
    fn alt_tab_with_keys_held_taps_no_alt_alone() {
        let (mut state, _sluice, _control) = sluiced(&[]);
        let mut out = Vec::new();
        tap(&mut state, &mut out, KeyCode::KEY_A);
        type_key(&mut state, &mut out, KeyCode::KEY_LEFTALT, KEY_PRESSED);
        type_key(&mut state, &mut out, KeyCode::KEY_TAB, KEY_PRESSED);
        assert!(!modifier_tapped_alone(&out), "Alt tapped alone: {out:?}");
    }

    #[test]
    fn every_key_with_super_acts_at_once_and_lets_out_what_is_held_first() {
        for key in [
            KeyCode::KEY_TAB,
            KeyCode::KEY_1,
            KeyCode::KEY_LEFT,
            KeyCode::KEY_D,
        ] {
            let (mut state, _sluice, control) = sluiced(&[]);
            let mut out = Vec::new();
            tap(&mut state, &mut out, KeyCode::KEY_A);
            type_key(&mut state, &mut out, KeyCode::KEY_LEFTSHIFT, KEY_PRESSED);
            type_key(&mut state, &mut out, KeyCode::KEY_LEFTMETA, KEY_PRESSED);
            type_key(&mut state, &mut out, key, KEY_PRESSED);
            type_key(&mut state, &mut out, key, KEY_RELEASED);
            let a = out.iter().position(|e| *e == on(1, KeyCode::KEY_A, 1));
            let k = out.iter().position(|e| *e == on(1, key, 1));
            assert!(a.is_some() && k.is_some() && a < k, "{key:?}: {out:?}");
            assert!(out.contains(&on(1, key, 0)), "{key:?}: {out:?}");
            assert_eq!(control.state(), SluiceState::Closed { held: 0 });
        }
    }

    #[test]
    fn a_shut_gate_holds_no_fresh_press_but_keeps_what_it_holds_in_pairs() {
        let (mut state, sluice, control) = sluiced(&[]);
        let mut out = Vec::new();
        type_key(&mut state, &mut out, KeyCode::KEY_A, KEY_PRESSED);
        // The focus went to a password field: the caller shut the gate.
        control.gate().shut();
        tap(&mut state, &mut out, KeyCode::KEY_B);
        type_key(&mut state, &mut out, KeyCode::KEY_A, KEY_RELEASED);
        assert_eq!(
            out,
            vec![on(1, KeyCode::KEY_B, 1), on(1, KeyCode::KEY_B, 0)],
            "only the fresh press went on"
        );
        control.open(Release::Replay);
        pump(&state, &sluice, &mut out, Instant::now());
        assert_eq!(
            out[2..],
            [on(1, KeyCode::KEY_A, 1), on(1, KeyCode::KEY_A, 0)]
        );
        assert_eq!(still_down(&out), vec![]);
    }

    #[test]
    fn a_gate_that_ran_out_without_a_word_lets_out_what_it_holds_before_a_fresh_press() {
        // No word that the focus moved: the caller's look was only late.
        // What is held goes out first, and the fresh press after it, so the
        // keys keep the order they were typed in.
        let (mut state, sluice, control) = sluiced(&[]);
        let mut out = Vec::new();
        tap(&mut state, &mut out, KeyCode::KEY_A);
        control
            .gate()
            .allow_until(crate::sluice::LINUX_WINDOW, Instant::now());
        tap(&mut state, &mut out, KeyCode::KEY_C);
        assert_eq!(
            out,
            vec![
                on(1, KeyCode::KEY_A, 1),
                on(1, KeyCode::KEY_A, 0),
                on(1, KeyCode::KEY_C, 1),
                on(1, KeyCode::KEY_C, 0),
            ]
        );
        assert_eq!(control.state(), SluiceState::Closed { held: 0 });
        // A fresh answer holds again.
        control.gate().allow_until(
            crate::sluice::LINUX_WINDOW,
            Instant::now() + Duration::from_secs(600),
        );
        tap(&mut state, &mut out, KeyCode::KEY_D);
        assert_eq!(control.state(), SluiceState::Closed { held: 2 });
        control.open(Release::Replay);
        pump(&state, &sluice, &mut out, Instant::now());
        assert_eq!(still_down(&out), vec![]);
    }

    #[test]
    fn review344_a_gate_that_lapses_between_two_looks_lets_no_key_overtake_what_is_held() {
        // Review #344: the guard's look ran late (AT-SPI slow, a browser's
        // deep tree): its last answer ran out before the next came, with no
        // word that the focus moved. "Hallo" and then Return are typed.
        let (mut state, sluice, control) = sluiced(&[]);
        let mut out = Vec::new();
        tap(&mut state, &mut out, KeyCode::KEY_H);
        tap(&mut state, &mut out, KeyCode::KEY_A);
        control
            .gate()
            .allow_until(crate::sluice::LINUX_WINDOW, Instant::now());
        tap(&mut state, &mut out, KeyCode::KEY_ENTER);
        control.open(Release::Replay);
        pump(&state, &sluice, &mut out, Instant::now());
        let downs: Vec<u16> = out
            .iter()
            .filter(|(_, _, v)| *v == 1)
            .map(|(_, c, _)| *c)
            .collect();
        assert_eq!(
            downs,
            vec![KeyCode::KEY_H.0, KeyCode::KEY_A.0, KeyCode::KEY_ENTER.0],
            "Return overtook what was typed before it (and the dictated text): {out:?}"
        );
    }

    #[test]
    fn review344_a_held_key_whose_keyboard_came_back_at_the_same_node_leaves_nothing_pressed() {
        // Review #344 (F3 once more): the press is held, its keyboard goes
        // away before the key-up (Bluetooth, resume) and comes back at the
        // same /dev/input/eventN, which the kernel gives the lowest free
        // minor. The removal is run_loop's (`forget_device`).
        let (mut state, sluice, control) = sluiced(&[]);
        let mut out = Vec::new();
        type_key(&mut state, &mut out, KeyCode::KEY_A, KEY_PRESSED);
        forget_device(&mut state, &kb(1));
        state.forwarded.insert(kb(1), Modifiers::empty());
        control.open(Release::Replay);
        pump(&state, &sluice, &mut out, Instant::now());
        assert_eq!(still_down(&out), vec![], "a key stays pressed: {out:?}");
    }

    #[test]
    fn a_held_key_whose_keyboard_came_back_holds_nothing_of_the_new_one() {
        // The keyboard comes back with the key still held down on it: the
        // kernel says so with a fresh press, which is the new keyboard's own.
        let (mut state, sluice, control) = sluiced(&[]);
        let mut out = Vec::new();
        type_key(&mut state, &mut out, KeyCode::KEY_A, KEY_PRESSED);
        forget_device(&mut state, &kb(1));
        state.forwarded.insert(kb(1), Modifiers::empty());
        tap(&mut state, &mut out, KeyCode::KEY_A);
        control.open(Release::Replay);
        pump(&state, &sluice, &mut out, Instant::now());
        assert_eq!(still_down(&out), vec![], "a key stays pressed: {out:?}");
        let downs = out
            .iter()
            .filter(|(_, c, v)| *c == KeyCode::KEY_A.0 && *v == 1)
            .count();
        assert_eq!(downs, 2, "both presses went out: {out:?}");
    }

    #[test]
    fn keys_typed_in_a_resync_follow_what_was_held_before() {
        let (mut state, sluice, control) = sluiced(&[]);
        let mut out = Vec::new();
        tap(&mut state, &mut out, KeyCode::KEY_A);
        let path = kb(1);
        let source = Source {
            path: &path,
            name: "AT Translated Set 2 keyboard",
            grabbed: true,
        };
        let judged = judge(
            &mut state,
            source,
            KeyCode::KEY_B,
            KEY_PRESSED,
            Duration::ZERO,
            true,
        );
        for (p, e) in held_frames(judged.release, &state.forwarded, &[kb(1)]) {
            out.push((p, e.code(), e.value()));
        }
        assert!(judged.passes);
        out.push(on(1, KeyCode::KEY_B, 1));
        assert_eq!(
            out,
            vec![
                on(1, KeyCode::KEY_A, 1),
                on(1, KeyCode::KEY_A, 0),
                on(1, KeyCode::KEY_B, 1)
            ]
        );
        assert_eq!(control.state(), SluiceState::Closed { held: 0 });
        control.open(Release::Replay);
        pump(&state, &sluice, &mut out, Instant::now());
        assert_eq!(out.len(), 3);
    }

    #[test]
    fn a_panic_under_the_sluices_lock_loses_nothing_it_held() {
        let (mut state, sluice, control) = sluiced(&[]);
        let mut out = Vec::new();
        tap(&mut state, &mut out, KeyCode::KEY_A);
        let poisoner = Arc::clone(&sluice);
        let _ = std::thread::spawn(move || {
            let _held = poisoner.shared.state.lock().unwrap();
            panic!("poison the sluice's lock");
        })
        .join();
        assert!(sluice.shared.state.is_poisoned());
        assert_eq!(control.state(), SluiceState::Closed { held: 2 });
        control.open(Release::Replay);
        pump(&state, &sluice, &mut out, Instant::now());
        assert_eq!(
            out,
            vec![on(1, KeyCode::KEY_A, 1), on(1, KeyCode::KEY_A, 0)]
        );
    }

    // --- A tapped press waits in the sluice, and the caller's own keys are
    // neither the person's input nor their modifiers ---

    /// [`sluiced`] with Space as a tap-through hotkey held for 300 ms, and
    /// the phases it reports.
    fn sluiced_with_space(
        hotkeys: &[&str],
    ) -> (
        LinuxState,
        Arc<LinuxSluice>,
        LinuxSluiceControl,
        Arc<Mutex<Vec<TapPhase>>>,
    ) {
        let (mut state, sluice, control) = sluiced(hotkeys);
        let tap_hotkeys: TapThroughHotkeys = Arc::new(Mutex::new(Default::default()));
        tap_hotkeys
            .lock()
            .unwrap()
            .insert("Space".parse().unwrap(), Duration::from_millis(300));
        let phases = Arc::new(Mutex::new(Vec::new()));
        let report: TapReporter = {
            let phases = Arc::clone(&phases);
            Arc::new(move |e: crate::tap_through::TapEvent| phases.lock().unwrap().push(e.phase))
        };
        state.tap = Some(LinuxTap {
            hotkeys: tap_hotkeys,
            shared: Arc::new(TapShared::default()),
            report,
            repeat: Arc::new(Mutex::new(None)),
        });
        (state, sluice, control, phases)
    }

    /// The deadline watcher's tick, long after every hold time.
    fn hold_time_passes(state: &LinuxState) {
        let tap = state.tap.as_ref().unwrap();
        let mut shared = tap.shared.state.lock().unwrap();
        for e in shared.on_deadline(Instant::now() + Duration::from_secs(60)) {
            (tap.report)(e);
        }
    }

    /// [`type_key`] at `ms`, with what the listener's thread sends of a
    /// tapped press too (`KeyVerdict::replay`, which `drain_device` emits
    /// before anything the sluice lets out).
    fn type_at(state: &mut LinuxState, out: &mut Out, code: KeyCode, value: i32, ms: u64) {
        let path = kb(1);
        let judged = judge(
            state,
            Source {
                path: &path,
                name: "AT Translated Set 2 keyboard",
                grabbed: true,
            },
            code,
            value,
            at(ms),
            false,
        );
        if let Some((to, events)) = judged.verdict.replay {
            for e in events {
                out.push((to.clone(), e.code(), e.value()));
            }
        }
        let live = [kb(1), kb(2)];
        for (p, e) in held_frames(judged.release, &state.forwarded, &live) {
            out.push((p, e.code(), e.value()));
        }
        if judged.passes {
            note_forwarded(&mut state.forwarded, &path, code, value);
            out.push((path, code.0, value));
        }
    }

    #[test]
    fn a_space_tapped_while_the_sluice_holds_waits_behind_what_was_typed() {
        let (mut state, sluice, control, phases) = sluiced_with_space(&[]);
        let mut out = Vec::new();
        type_at(&mut state, &mut out, KeyCode::KEY_A, KEY_PRESSED, 0);
        type_at(&mut state, &mut out, KeyCode::KEY_A, KEY_RELEASED, 10);
        type_at(&mut state, &mut out, KeyCode::KEY_SPACE, KEY_PRESSED, 100);
        type_at(&mut state, &mut out, KeyCode::KEY_SPACE, KEY_RELEASED, 150);
        assert_eq!(
            *phases.lock().unwrap(),
            vec![TapPhase::Pressed, TapPhase::Tapped]
        );
        assert_eq!(
            out,
            vec![],
            "the tapped Space reached the desktop while the sluice holds the A typed before it"
        );
        control.open(Release::Replay);
        pump(&state, &sluice, &mut out, Instant::now());
        assert_eq!(
            out,
            vec![
                on(1, KeyCode::KEY_A, 1),
                on(1, KeyCode::KEY_A, 0),
                on(1, KeyCode::KEY_SPACE, 1),
                on(1, KeyCode::KEY_SPACE, 0),
            ]
        );
    }

    #[test]
    fn a_space_cut_short_by_a_letter_while_the_sluice_holds_keeps_its_place() {
        let (mut state, sluice, control, _phases) = sluiced_with_space(&[]);
        let mut out = Vec::new();
        type_at(&mut state, &mut out, KeyCode::KEY_SPACE, KEY_PRESSED, 0);
        type_at(&mut state, &mut out, KeyCode::KEY_B, KEY_PRESSED, 50);
        type_at(&mut state, &mut out, KeyCode::KEY_SPACE, KEY_RELEASED, 80);
        type_at(&mut state, &mut out, KeyCode::KEY_B, KEY_RELEASED, 90);
        assert_eq!(out, vec![], "Space went out ahead of the dictation's text");
        control.open(Release::Replay);
        pump(&state, &sluice, &mut out, Instant::now());
        assert_eq!(
            out,
            vec![
                on(1, KeyCode::KEY_SPACE, 1),
                on(1, KeyCode::KEY_B, 1),
                on(1, KeyCode::KEY_SPACE, 0),
                on(1, KeyCode::KEY_B, 0),
            ]
        );
    }

    #[test]
    fn the_persons_hold_key_pressed_during_the_callers_paste_is_its_hotkeys() {
        // The person presses the hold key (Space) while dotool's Ctrl is
        // down: their keyboard holds no modifier, so it is the hotkey's
        // press.
        let (mut state, _sluice, _control, phases) = sluiced_with_space(&[]);
        let mut out = Vec::new();
        own_paste(&mut state, &mut out, |state, out| {
            type_at(state, out, KeyCode::KEY_SPACE, KEY_PRESSED, 0);
        });
        assert_eq!(*phases.lock().unwrap(), vec![TapPhase::Pressed]);
    }

    #[test]
    fn the_callers_paste_leaves_the_persons_hold_key_a_hold() {
        // The person holds Space (the next dictation) and the caller's
        // paste comes within the hold time: its Ctrl and V are no input of
        // the person's, so the press is still undecided after them.
        let (mut state, _sluice, control, phases) = sluiced_with_space(&[]);
        let mut out = Vec::new();
        type_at(&mut state, &mut out, KeyCode::KEY_SPACE, KEY_PRESSED, 0);
        own_paste(&mut state, &mut out, |_, _| {});
        hold_time_passes(&state);
        assert_eq!(
            *phases.lock().unwrap(),
            vec![TapPhase::Pressed, TapPhase::Held],
            "the caller's own paste made the person's hold a tap"
        );
        assert_eq!(control.state(), SluiceState::Closed { held: 0 });
        assert!(
            !out.iter().any(|(_, c, _)| *c == KeyCode::KEY_SPACE.0),
            "the hold key's Space reached the desktop: {out:?}"
        );
    }

    #[test]
    fn a_letter_typed_during_the_callers_paste_fires_no_hotkey_on_ctrl() {
        // A hotkey on Ctrl+A, and the person types "a" while dotool's Ctrl
        // is down: it is their "a", held like any typed key, not Ctrl+A.
        let (mut state, _sluice, control) = sluiced(&["Ctrl+A"]);
        let mut out = Vec::new();
        own_paste(&mut state, &mut out, |state, out| {
            type_key(state, out, KeyCode::KEY_A, KEY_PRESSED);
            type_key(state, out, KeyCode::KEY_A, KEY_RELEASED);
        });
        assert_eq!(
            control.state(),
            SluiceState::Closed { held: 2 },
            "the hotkey took the person's plain a"
        );
    }

    #[test]
    fn a_hotkey_the_person_presses_during_the_callers_paste_fires() {
        // A hotkey on Shift+C, and the person types Shift+C while dotool's
        // Ctrl is down: their hotkey, not a Ctrl+Shift+C nobody pressed.
        let (mut state, _sluice, control, heard) = sluiced_hearing(&["Shift+C"]);
        let mut out = Vec::new();
        own_paste(&mut state, &mut out, |state, out| {
            type_key(state, out, KeyCode::KEY_LEFTSHIFT, KEY_PRESSED);
            type_key(state, out, KeyCode::KEY_C, KEY_PRESSED);
            type_key(state, out, KeyCode::KEY_C, KEY_RELEASED);
            type_key(state, out, KeyCode::KEY_LEFTSHIFT, KEY_RELEASED);
        });
        // The manager hears Shift+C, once, as the person pressed it.
        let presses: Vec<Modifiers> = heard
            .try_iter()
            .filter(|e| e.key == Some(Key::C) && e.is_key_down)
            .map(|e| e.modifiers)
            .collect();
        assert_eq!(presses, vec![Modifiers::SHIFT_LEFT]);
        assert_eq!(
            control.state(),
            SluiceState::Closed { held: 0 },
            "the person's Shift+C was held as a key, not taken by its hotkey"
        );
        assert!(
            !out.iter().any(|(_, c, _)| *c == KeyCode::KEY_C.0),
            "the hotkey's C reached the desktop: {out:?}"
        );
    }

    #[test]
    fn a_space_tapped_while_the_sluice_is_open_goes_on_at_once() {
        let (mut state, _sluice, control, phases) = sluiced_with_space(&[]);
        control.open(Release::Replay);
        let mut out = Vec::new();
        type_at(&mut state, &mut out, KeyCode::KEY_SPACE, KEY_PRESSED, 0);
        type_at(&mut state, &mut out, KeyCode::KEY_SPACE, KEY_RELEASED, 50);
        assert_eq!(
            *phases.lock().unwrap(),
            vec![TapPhase::Pressed, TapPhase::Tapped]
        );
        assert_eq!(
            out,
            vec![on(1, KeyCode::KEY_SPACE, 1), on(1, KeyCode::KEY_SPACE, 0)]
        );
    }

    #[test]
    fn a_longer_tap_waits_in_the_sluice_with_the_presses_it_typed() {
        // Space held 190 ms where the desktop repeats after 100 ms, every
        // 50 ms: it typed three spaces, which wait as three presses.
        let (mut state, sluice, control, _phases) = sluiced_with_space(&[]);
        *state.tap.as_ref().unwrap().repeat.lock().unwrap() =
            Some((Duration::from_millis(100), Duration::from_millis(50)));
        let mut out = Vec::new();
        type_at(&mut state, &mut out, KeyCode::KEY_A, KEY_PRESSED, 0);
        type_at(&mut state, &mut out, KeyCode::KEY_A, KEY_RELEASED, 10);
        type_at(&mut state, &mut out, KeyCode::KEY_SPACE, KEY_PRESSED, 100);
        type_at(&mut state, &mut out, KeyCode::KEY_SPACE, KEY_RELEASED, 290);
        assert_eq!(out, vec![], "Space went out ahead of the dictation's text");
        control.open(Release::Replay);
        pump(&state, &sluice, &mut out, Instant::now());
        let space = |value| on(1, KeyCode::KEY_SPACE, value);
        assert_eq!(
            out,
            vec![
                on(1, KeyCode::KEY_A, 1),
                on(1, KeyCode::KEY_A, 0),
                space(1),
                space(0),
                space(1),
                space(0),
                space(1),
                space(0),
            ]
        );
    }

    const DOTOOL: &str = "dotool keyboard";

    /// What a keyboard holds down, as the kernel's key state says it.
    fn held_on(n: u8, name: &str, modifiers: Modifiers) -> HeldOn {
        HeldOn {
            path: kb(n),
            name: name.to_string(),
            modifiers,
        }
    }

    /// The person holds Ctrl across the caller's paste (they are about to
    /// press Ctrl+C): the caller's Ctrl going up is not theirs going up, so
    /// their hotkey on Ctrl+C fires afterwards.
    #[test]
    fn the_persons_ctrl_held_across_the_callers_paste_stays_theirs() {
        let (mut state, _sluice, control) = sluiced(&["Ctrl+C"]);
        let mut out = Vec::new();
        type_key(&mut state, &mut out, KeyCode::KEY_LEFTCTRL, KEY_PRESSED);
        own_paste(&mut state, &mut out, |_, _| {});
        out.clear();
        type_key(&mut state, &mut out, KeyCode::KEY_C, KEY_PRESSED);
        assert_eq!(
            state.persons_modifiers(false),
            Modifiers::CTRL_LEFT,
            "the person's Ctrl went with the caller's"
        );
        assert_eq!(
            (control.state(), out),
            (SluiceState::Closed { held: 0 }, vec![]),
            "the person's Ctrl+C was no hotkey's press: held as a key"
        );
    }

    /// The same with Shift while the caller types its text (dotool's
    /// Shift for a capital letter): the person's Shift+C stays theirs.
    #[test]
    fn the_persons_shift_held_across_the_callers_typing_stays_theirs() {
        let (mut state, _sluice, control) = sluiced(&["Shift+C"]);
        let mut out = Vec::new();
        type_key(&mut state, &mut out, KeyCode::KEY_LEFTSHIFT, KEY_PRESSED);
        for (code, value) in [
            (KeyCode::KEY_LEFTSHIFT, KEY_PRESSED),
            (KeyCode::KEY_H, KEY_PRESSED),
            (KeyCode::KEY_H, KEY_RELEASED),
            (KeyCode::KEY_LEFTSHIFT, KEY_RELEASED),
        ] {
            type_on(&mut state, &mut out, 2, DOTOOL, code, value);
        }
        out.clear();
        type_key(&mut state, &mut out, KeyCode::KEY_C, KEY_PRESSED);
        assert_eq!(
            (control.state(), out),
            (SluiceState::Closed { held: 0 }, vec![]),
            "the person's Shift+C was no hotkey's press: held as a key"
        );
    }

    /// The same with the hold key: Ctrl+Space the person types after the
    /// caller's paste, their Ctrl held since before it, is no press of a
    /// hold key on Space alone.
    #[test]
    fn ctrl_space_after_the_callers_paste_is_no_press_of_the_hold_key() {
        let (mut state, _sluice, _control, phases) = sluiced_with_space(&[]);
        let mut out = Vec::new();
        type_at(&mut state, &mut out, KeyCode::KEY_LEFTCTRL, KEY_PRESSED, 0);
        own_paste(&mut state, &mut out, |_, _| {});
        type_at(&mut state, &mut out, KeyCode::KEY_SPACE, KEY_PRESSED, 100);
        assert_eq!(
            *phases.lock().unwrap(),
            vec![],
            "Ctrl+Space was taken as a press of the hold key Space"
        );
    }

    /// What the manager hears: the person's Ctrl down, and no release of it
    /// while they hold it, whatever the caller's Ctrl does meanwhile.
    #[test]
    fn the_manager_hears_no_release_of_a_ctrl_the_person_holds() {
        let (mut state, _sluice, _control, heard) = sluiced_hearing(&[]);
        let mut out = Vec::new();
        type_key(&mut state, &mut out, KeyCode::KEY_LEFTCTRL, KEY_PRESSED);
        own_paste(&mut state, &mut out, |_, _| {});
        let changes: Vec<bool> = heard
            .try_iter()
            .filter(|e| e.changed_modifier.is_some())
            .map(|e| e.is_key_down)
            .collect();
        assert_eq!(changes, vec![true], "the manager heard Ctrl go up");
        type_key(&mut state, &mut out, KeyCode::KEY_LEFTCTRL, KEY_RELEASED);
        let changes: Vec<bool> = heard
            .try_iter()
            .filter(|e| e.changed_modifier.is_some())
            .map(|e| e.is_key_down)
            .collect();
        assert_eq!(changes, vec![false], "the person's release");
    }

    /// The person presses Ctrl while the caller's is down already: theirs
    /// is a change of their modifiers, which a held-back Space goes out
    /// ahead of as a tap, as at any other moment.
    #[test]
    fn a_ctrl_the_person_presses_while_the_callers_is_down_ends_a_held_back_space() {
        let (mut state, sluice, control, phases) = sluiced_with_space(&[]);
        control.open(Release::Drop);
        let mut out = Vec::new();
        type_at(&mut state, &mut out, KeyCode::KEY_SPACE, KEY_PRESSED, 0);
        type_on(
            &mut state,
            &mut out,
            2,
            DOTOOL,
            KeyCode::KEY_LEFTCTRL,
            KEY_PRESSED,
        );
        type_at(&mut state, &mut out, KeyCode::KEY_LEFTCTRL, KEY_PRESSED, 50);
        assert_eq!(
            *phases.lock().unwrap(),
            vec![TapPhase::Pressed, TapPhase::Tapped],
            "the person's Ctrl left the Space undecided"
        );
        drop(sluice);
    }

    /// A Ctrl the person held when the listener started (or when their
    /// keyboard was plugged in, or adopted after a SYN_DROPPED) is theirs
    /// during the caller's paste too.
    #[test]
    fn an_adopted_ctrl_of_the_persons_stays_theirs_during_the_paste() {
        let (mut state, _sluice, control) = sluiced(&["Ctrl+C"]);
        let person = "AT Translated Set 2 keyboard";
        // As a reconciliation adopts.
        reconcile_tracked_modifiers(
            &mut state,
            &[
                held_on(1, person, Modifiers::CTRL_LEFT),
                held_on(2, DOTOOL, Modifiers::empty()),
            ],
        );
        let mut out = Vec::new();
        own_paste(&mut state, &mut out, |state, out| {
            type_key(state, out, KeyCode::KEY_C, KEY_PRESSED);
            type_key(state, out, KeyCode::KEY_C, KEY_RELEASED);
        });
        assert_eq!(
            control.state(),
            SluiceState::Closed { held: 0 },
            "the person's Ctrl+C was held as a plain c, not taken by its hotkey"
        );
    }

    /// The same for a Ctrl adopted with the person's keyboard as it
    /// appears.
    #[test]
    fn a_ctrl_adopted_with_the_persons_keyboard_stays_theirs_during_the_paste() {
        let (mut state, _sluice, control) = sluiced(&["Ctrl+C"]);
        adopt(
            &mut state,
            &[held_on(
                1,
                "AT Translated Set 2 keyboard",
                Modifiers::CTRL_LEFT,
            )],
        );
        let mut out = Vec::new();
        own_paste(&mut state, &mut out, |state, out| {
            type_key(state, out, KeyCode::KEY_C, KEY_PRESSED);
            type_key(state, out, KeyCode::KEY_C, KEY_RELEASED);
        });
        assert_eq!(
            control.state(),
            SluiceState::Closed { held: 0 },
            "the person's Ctrl+C was held as a plain c, not taken by its hotkey"
        );
    }

    /// dotool's keyboard is opened when its Ctrl is already down (the node
    /// appears, udev opens it up, the listener adopts what it holds): the
    /// listener never heard that Ctrl's press, and it is still the caller's.
    #[test]
    fn a_ctrl_the_callers_keyboard_held_when_it_appeared_is_the_callers() {
        let (mut state, _sluice, control) = sluiced(&["Ctrl+A"]);
        adopt(&mut state, &[held_on(2, DOTOOL, Modifiers::CTRL_LEFT)]);
        let mut out = Vec::new();
        type_on(&mut state, &mut out, 2, DOTOOL, KeyCode::KEY_V, KEY_PRESSED);
        type_key(&mut state, &mut out, KeyCode::KEY_A, KEY_PRESSED);
        type_key(&mut state, &mut out, KeyCode::KEY_A, KEY_RELEASED);
        assert_eq!(
            control.state(),
            SluiceState::Closed { held: 2 },
            "the hotkey on Ctrl+A took the person's plain a"
        );
    }

    /// A reconciliation finds the caller's keyboard holding Ctrl that the
    /// listener lost (a SYN_DROPPED): it is the caller's.
    #[test]
    fn a_ctrl_the_callers_keyboard_holds_at_a_reconciliation_is_the_callers() {
        let (mut state, _sluice, control) = sluiced(&["Ctrl+A"]);
        let mut out = Vec::new();
        type_on(&mut state, &mut out, 2, DOTOOL, KeyCode::KEY_V, KEY_PRESSED);
        type_on(
            &mut state,
            &mut out,
            2,
            DOTOOL,
            KeyCode::KEY_V,
            KEY_RELEASED,
        );
        reconcile_tracked_modifiers(
            &mut state,
            &[
                held_on(1, "AT Translated Set 2 keyboard", Modifiers::empty()),
                held_on(2, DOTOOL, Modifiers::CTRL_LEFT),
            ],
        );
        type_key(&mut state, &mut out, KeyCode::KEY_A, KEY_PRESSED);
        type_key(&mut state, &mut out, KeyCode::KEY_A, KEY_RELEASED);
        assert_eq!(
            control.state(),
            SluiceState::Closed { held: 2 },
            "the hotkey on Ctrl+A took the person's plain a"
        );
    }

    /// A trigger hotkey the person presses while the caller's Ctrl is down
    /// fires and so closes the sluice, as it does at any other moment.
    #[test]
    fn a_trigger_pressed_during_the_callers_paste_closes_the_sluice() {
        let (mut state, _sluice, control) = sluiced(&["F9"]);
        control.set_trigger("F9".parse().unwrap(), true);
        control.open(Release::Drop);
        assert_eq!(control.state(), SluiceState::Open);
        let mut out = Vec::new();
        own_paste(&mut state, &mut out, |state, out| {
            type_key(state, out, KeyCode::KEY_F9, KEY_PRESSED);
            type_key(state, out, KeyCode::KEY_F9, KEY_RELEASED);
        });
        assert!(
            !out.iter().any(|(_, c, _)| *c == KeyCode::KEY_F9.0),
            "the hotkey's F9 reached the desktop"
        );
        assert_eq!(
            control.state(),
            SluiceState::Closed { held: 0 },
            "the trigger fired and left the sluice open"
        );
    }

    /// The same for a mark key (an end key).
    #[test]
    fn a_mark_key_pressed_during_the_callers_paste_sets_the_mark() {
        let (mut state, _sluice, control) = sluiced(&["F9"]);
        control.set_mark_key("F9".parse().unwrap(), true);
        let mut out = Vec::new();
        type_key(&mut state, &mut out, KeyCode::KEY_A, KEY_PRESSED);
        type_key(&mut state, &mut out, KeyCode::KEY_A, KEY_RELEASED);
        own_paste(&mut state, &mut out, |state, out| {
            type_key(state, out, KeyCode::KEY_F9, KEY_PRESSED);
            type_key(state, out, KeyCode::KEY_F9, KEY_RELEASED);
        });
        assert_eq!(control.held_before_mark(), 2, "no mark was set");
    }
}
