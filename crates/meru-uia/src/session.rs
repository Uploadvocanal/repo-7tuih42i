//! Windows UI Automation polling driver (compiled in only on Windows).
//!
//! Creates the `CUIAutomation` COM object, then on a fixed interval walks the
//! control view of the desktop:
//!
//! 1. Enumerate top-level windows (children of the root element). Each is fed
//!    to the [`UiObserver`](crate::UiObserver), which admits the ones whose
//!    title matches a target substring and de-duplicates unchanged titles.
//! 2. For every in-scope window, depth-first walk its element subtree (bounded
//!    by `max_depth`) and feed every non-empty element name as candidate text.
//!    The observer de-duplicates text it has already reported for that window.
//!
//! The capture is strictly read-only: we only read `CurrentName` and
//! `CurrentNativeWindowHandle`; we never invoke patterns or inject input.
//!
//! COM is initialised single-threaded-apartment on the calling thread, which
//! also owns the automation object and the poll loop — UI Automation client
//! objects are not free-threaded.

use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use tracing::{debug, warn};
use windows::Win32::System::Com::{
    CoCreateInstance, CoInitializeEx, CoUninitialize, CLSCTX_INPROC_SERVER,
    COINIT_APARTMENTTHREADED,
};
use windows::Win32::UI::Accessibility::{
    CUIAutomation, IUIAutomation, IUIAutomationElement, IUIAutomationTreeWalker,
};

use crate::{now_us, FrameSink, UiObserver};

/// Configuration for a UI observation session.
#[derive(Debug, Clone)]
pub struct SessionConfig {
    /// Window-title substrings to scope to (empty = observe every window).
    pub targets: Vec<String>,
    /// Poll interval.
    pub poll: Duration,
    /// Maximum element-tree depth walked when collecting text per window.
    pub max_depth: u32,
    /// Optional total duration; `None` runs until `stop` is set.
    pub duration: Option<Duration>,
}

/// Summary returned when a session ends.
#[derive(Debug, Clone, Copy, Default)]
pub struct Stats {
    /// Window events forwarded to the sink.
    pub windows_emitted: u64,
    /// Text events forwarded to the sink.
    pub texts_emitted: u64,
}

/// Low 32 bits of a native window handle, used as the frame correlation id.
fn hwnd_id(elem: &IUIAutomationElement) -> u32 {
    // SAFETY: simple property read on a live element; failures map to 0.
    let hwnd = unsafe { elem.CurrentNativeWindowHandle() }.unwrap_or_default();
    (hwnd.0 as usize as u64 & 0xFFFF_FFFF) as u32
}

/// Read an element's name, returning an empty string on any error.
fn name_of(elem: &IUIAutomationElement) -> String {
    // SAFETY: `CurrentName` is a read-only property accessor.
    unsafe { elem.CurrentName() }
        .map(|b| b.to_string())
        .unwrap_or_default()
}

/// Iterate the direct children of `parent` in the given view, calling `f` for
/// each. Sibling/child enumeration that returns `Err` (null pointer) is treated
/// as "no more elements".
fn for_each_child(
    walker: &IUIAutomationTreeWalker,
    parent: &IUIAutomationElement,
    mut f: impl FnMut(IUIAutomationElement),
) {
    // SAFETY: tree-walker accessors on live elements; null results end the walk.
    let mut child = unsafe { walker.GetFirstChildElement(parent) }.ok();
    while let Some(elem) = child {
        let next = unsafe { walker.GetNextSiblingElement(&elem) }.ok();
        f(elem);
        child = next;
    }
}

/// Depth-first walk of a window's subtree (bounded by `max_depth`), feeding
/// every non-empty element name to the observer as candidate text.
fn collect_text(
    walker: &IUIAutomationTreeWalker,
    window: &IUIAutomationElement,
    hwnd: u32,
    max_depth: u32,
    observer: &mut UiObserver,
    sink: &mut dyn FrameSink,
    texts: &mut u64,
) {
    // Explicit stack of (element, depth) to avoid deep recursion.
    let mut stack: Vec<(IUIAutomationElement, u32)> = Vec::new();
    for_each_child(walker, window, |child| stack.push((child, 1)));
    while let Some((elem, depth)) = stack.pop() {
        let text = name_of(&elem);
        if let Some(ev) = observer.observe_text(hwnd, "ui", &text) {
            if sink.send(&ev.to_frame(now_us())).is_ok() {
                *texts += 1;
            }
        }
        if depth < max_depth {
            for_each_child(walker, &elem, |child| stack.push((child, depth + 1)));
        }
    }
}

/// Run the UI observation loop until `stop` is set or `duration` elapses,
/// returning capture statistics.
pub fn run(
    config: &SessionConfig,
    sink: &mut dyn FrameSink,
    stop: &AtomicBool,
) -> anyhow::Result<Stats> {
    // SAFETY: initialise COM for this thread; balanced by `CoUninitialize`.
    unsafe { CoInitializeEx(None, COINIT_APARTMENTTHREADED) }
        .ok()
        .map_err(|e| anyhow::anyhow!("CoInitializeEx failed: {e}"))?;
    let result = (|| -> anyhow::Result<Stats> {
        // SAFETY: standard COM object construction.
        let automation: IUIAutomation =
            unsafe { CoCreateInstance(&CUIAutomation, None, CLSCTX_INPROC_SERVER) }
                .map_err(|e| anyhow::anyhow!("could not create UI Automation object: {e}"))?;
        let walker: IUIAutomationTreeWalker = unsafe { automation.ControlViewWalker() }
            .map_err(|e| anyhow::anyhow!("could not get control-view walker: {e}"))?;

        let mut observer = UiObserver::new(config.targets.clone());
        if observer.captures_everything() {
            warn!("no --target given: observing every visible window (noisy)");
        }
        let mut stats = Stats::default();
        let started = Instant::now();

        while !stop.load(Ordering::Relaxed) {
            // SAFETY: read-only desktop root accessor.
            match unsafe { automation.GetRootElement() } {
                Ok(root) => {
                    for_each_child(&walker, &root, |window| {
                        let title = name_of(&window);
                        let hwnd = hwnd_id(&window);
                        if let Some(ev) = observer.observe_window(hwnd, &title) {
                            if sink.send(&ev.to_frame(now_us())).is_ok() {
                                stats.windows_emitted += 1;
                            }
                            debug!(hwnd, %title, "window observed");
                        }
                        if observer.is_tracked(hwnd) {
                            collect_text(
                                &walker,
                                &window,
                                hwnd,
                                config.max_depth,
                                &mut observer,
                                sink,
                                &mut stats.texts_emitted,
                            );
                        }
                    });
                }
                Err(e) => warn!("GetRootElement failed: {e}"),
            }
            let _ = sink.flush();

            if let Some(d) = config.duration {
                if started.elapsed() >= d {
                    break;
                }
            }
            std::thread::sleep(config.poll);
        }
        Ok(stats)
    })();
    // SAFETY: balances the successful `CoInitializeEx` above.
    unsafe { CoUninitialize() };
    result
}
