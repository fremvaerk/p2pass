//! The place of the main window (`NSWindow`): it moves to the active Space when it comes to the
//! front (`MoveToActiveSpace`), and a show from the menu bar icon moves it to the display of the
//! click (`bridge/tray.rs` decides when). AppKit, so main thread only; elsewhere, and with no main
//! window (the tests), each function does nothing.
//!
//! The main window: the first window of `NSApp.windows()` that can become the main window and is
//! neither a panel nor a child window, which is the Slint (winit) window. The status bar window of
//! the icon, the windows of an open menu and the open and save panels are not. Not through Slint's
//! window handle: `slint` does not re-export `raw-window-handle`, whose trait it needs. The window
//! is found again at each call (it lives as long as the app: Slint only orders it out on a hide).
//!
//! The display that the window is on: the screen with the largest part of the window's frame
//! (AppKit's rule for `NSWindow.screen`), from the frames ([`placement`]). Not `NSWindow.screen`:
//! it is nil for a window that is not on the screen, and the close button orders the window out.
//!
//! The decisions are pure ([`centered_origin`], [`screen_at`], [`screen_of`], [`placement`],
//! [`with_move_to_active_space`]); the rest only reads and writes AppKit.

use objc2::rc::Retained;
use objc2::runtime::NSObjectProtocol;
use objc2::{ClassType, MainThreadMarker};
use objc2_app_kit::{
    NSApplication, NSEvent, NSPanel, NSScreen, NSWindow, NSWindowCollectionBehavior,
    NSWindowStyleMask,
};
use objc2_foundation::{NSPoint, NSRect};

/// A point in AppKit's screen coordinates: points, the origin at the bottom-left corner of the
/// main display, y up. A display left of or below the main display has negative coordinates.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Point {
    pub x: f64,
    pub y: f64,
}

/// A size in points.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Size {
    pub width: f64,
    pub height: f64,
}

/// A rectangle in AppKit's screen coordinates: `x` and `y` are its bottom-left corner.
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Rect {
    pub x: f64,
    pub y: f64,
    pub width: f64,
    pub height: f64,
}

impl Rect {
    fn size(self) -> Size {
        Size {
            width: self.width,
            height: self.height,
        }
    }

    fn max_x(self) -> f64 {
        self.x + self.width
    }

    fn max_y(self) -> f64 {
        self.y + self.height
    }

    /// The area that `self` and `other` have in common (0 when they do not overlap).
    fn overlap(self, other: Rect) -> f64 {
        let width = self.max_x().min(other.max_x()) - self.x.max(other.x);
        let height = self.max_y().min(other.max_y()) - self.y.max(other.y);
        if width > 0.0 && height > 0.0 {
            width * height
        } else {
            0.0
        }
    }
}

/// A display (an `NSScreen`) as plain data, so that it can go through the event loop: its frame,
/// and its visible frame (the frame without the menu bar and the Dock).
#[derive(Clone, Copy, PartialEq, Debug)]
pub struct Display {
    pub frame: Rect,
    pub visible: Rect,
}

/// The origin that puts a window of `size` at the center of `visible` (whole points, rounded
/// down, so that the window stays inside). A window that is wider or taller than `visible` goes to
/// its top-left corner instead: its title bar stays on the display.
pub fn centered_origin(size: Size, visible: Rect) -> Point {
    if size.width > visible.width || size.height > visible.height {
        return Point {
            x: visible.x,
            y: visible.max_y() - size.height,
        };
    }
    Point {
        x: visible.x + ((visible.width - size.width) / 2.0).floor(),
        y: visible.y + ((visible.height - size.height) / 2.0).floor(),
    }
}

/// The index of the first screen in `screens` (frames) that contains `point`, its edges included:
/// a click in the menu bar can be on the top edge of its screen.
pub fn screen_at(point: Point, screens: &[Rect]) -> Option<usize> {
    screens.iter().position(|screen| {
        (screen.x..=screen.max_x()).contains(&point.x)
            && (screen.y..=screen.max_y()).contains(&point.y)
    })
}

/// The index of the screen in `screens` (frames) with the largest part of `window` (a frame), as
/// AppKit's `NSWindow.screen`. `None` when the window is on no screen.
pub fn screen_of(window: Rect, screens: &[Rect]) -> Option<usize> {
    let mut best: Option<(usize, f64)> = None;
    for (index, screen) in screens.iter().enumerate() {
        let area = window.overlap(*screen);
        // A tie keeps the first screen.
        if area > 0.0 && best.is_none_or(|(_, most)| area > most) {
            best = Some((index, area));
        }
    }
    best.map(|(index, _)| index)
}

/// The new origin of a window with the frame `window` for a show on `target`, with the frames of
/// the screens now (`screens`). `None`: the window does not move, because it is on `target`
/// already, or because `target` is no longer a screen (a display removed after the click).
/// Otherwise the window goes to the center of `target`'s visible frame ([`centered_origin`]).
pub fn placement(window: Rect, target: Display, screens: &[Rect]) -> Option<Point> {
    if !screens.contains(&target.frame) {
        return None;
    }
    if screen_of(window, screens).is_some_and(|index| screens[index] == target.frame) {
        return None;
    }
    Some(centered_origin(window.size(), target.visible))
}

/// `behavior` with `MoveToActiveSpace` added; every other flag stays. A window that can join all
/// Spaces keeps its behavior: the two flags are alternatives, and such a window is on the active
/// Space already.
pub fn with_move_to_active_space(
    behavior: NSWindowCollectionBehavior,
) -> NSWindowCollectionBehavior {
    if behavior.contains(NSWindowCollectionBehavior::CanJoinAllSpaces) {
        return behavior;
    }
    behavior | NSWindowCollectionBehavior::MoveToActiveSpace
}

/// The main window comes to the active Space when it comes to the front, and macOS does not
/// switch Spaces (`MoveToActiveSpace`, added to its collection behavior). Idempotent.
pub fn follow_active_space() {
    let Some(window) = MainThreadMarker::new().and_then(main_window) else {
        return;
    };
    let behavior = window.collectionBehavior();
    let wanted = with_move_to_active_space(behavior);
    if wanted != behavior {
        window.setCollectionBehavior(wanted);
    }
}

/// The display of a click on the menu bar icon, read at the click: the screen of the icon's
/// button window (`button_window`), else the screen under the mouse. `None` when neither is known.
pub fn click_display(mtm: MainThreadMarker, button_window: Option<&NSWindow>) -> Option<Display> {
    if let Some(screen) = button_window.and_then(NSWindow::screen) {
        return Some(display(&screen));
    }
    let screens: Vec<Retained<NSScreen>> = NSScreen::screens(mtm).iter().collect();
    let frames: Vec<Rect> = screens.iter().map(|screen| rect(screen.frame())).collect();
    let mouse = NSEvent::mouseLocation();
    screen_at(
        Point {
            x: mouse.x,
            y: mouse.y,
        },
        &frames,
    )
    .map(|index| display(&screens[index]))
}

/// A show from the menu bar icon: the main window moves to the center of `target`'s visible frame
/// when it is not on `target` ([`placement`]); its size stays. Before the show; for a minimized
/// window before it comes back from the Dock (AppKit keeps its normal frame there, so the move sets
/// where it comes back). A window in full screen does not move (it has its own Space).
pub fn move_to_display(target: Display) {
    let Some(mtm) = MainThreadMarker::new() else {
        return;
    };
    let Some(window) = main_window(mtm) else {
        return;
    };
    if window.styleMask().contains(NSWindowStyleMask::FullScreen) {
        return;
    }
    let screens: Vec<Rect> = NSScreen::screens(mtm)
        .iter()
        .map(|screen| rect(screen.frame()))
        .collect();
    if let Some(origin) = placement(rect(window.frame()), target, &screens) {
        window.setFrameOrigin(NSPoint::new(origin.x, origin.y));
    }
}

/// The main window comes to the front and becomes the key window (`makeKeyAndOrderFront:`). After
/// Slint's show, which does nothing for a window that it shows already (for example a window on
/// another Space or behind another app's window); with `MoveToActiveSpace` the window then comes to
/// the active Space.
pub fn order_front() {
    if let Some(window) = MainThreadMarker::new().and_then(main_window) {
        window.makeKeyAndOrderFront(None);
    }
}

/// The main window (module docs): the first window that can become the main window and is
/// neither a panel nor a child window.
fn main_window(mtm: MainThreadMarker) -> Option<Retained<NSWindow>> {
    NSApplication::sharedApplication(mtm)
        .windows()
        .iter()
        .find(|window| {
            window.canBecomeMainWindow()
                && !window.isKindOfClass(NSPanel::class())
                && window.parentWindow().is_none()
        })
}

/// An `NSScreen` as plain data.
fn display(screen: &NSScreen) -> Display {
    Display {
        frame: rect(screen.frame()),
        visible: rect(screen.visibleFrame()),
    }
}

/// An `NSRect` as plain data.
fn rect(r: NSRect) -> Rect {
    Rect {
        x: r.origin.x,
        y: r.origin.y,
        width: r.size.width,
        height: r.size.height,
    }
}

#[cfg(test)]
mod tests {
    use objc2_app_kit::NSWindowCollectionBehavior;

    use super::{
        Display, Point, Rect, Size, centered_origin, placement, screen_at, screen_of,
        with_move_to_active_space,
    };

    fn rect(x: f64, y: f64, width: f64, height: f64) -> Rect {
        Rect {
            x,
            y,
            width,
            height,
        }
    }

    fn size(width: f64, height: f64) -> Size {
        Size { width, height }
    }

    fn point(x: f64, y: f64) -> Point {
        Point { x, y }
    }

    /// The main display, 1440 × 900 with a 25-point menu bar.
    const MAIN: Rect = Rect {
        x: 0.0,
        y: 0.0,
        width: 1440.0,
        height: 900.0,
    };
    const MAIN_VISIBLE: Rect = Rect {
        x: 0.0,
        y: 0.0,
        width: 1440.0,
        height: 875.0,
    };
    /// A display right of the main one, 1920 × 1080, its Dock at the bottom (70 points).
    const RIGHT: Rect = Rect {
        x: 1440.0,
        y: 0.0,
        width: 1920.0,
        height: 1080.0,
    };
    const RIGHT_VISIBLE: Rect = Rect {
        x: 1440.0,
        y: 70.0,
        width: 1920.0,
        height: 985.0,
    };

    fn main_display() -> Display {
        Display {
            frame: MAIN,
            visible: MAIN_VISIBLE,
        }
    }

    fn right_display() -> Display {
        Display {
            frame: RIGHT,
            visible: RIGHT_VISIBLE,
        }
    }

    /// A window smaller than the visible frame goes to its center, in whole points (rounded
    /// down, so that it stays inside).
    #[test]
    fn a_smaller_window_is_centered() {
        assert_eq!(
            centered_origin(size(800.0, 600.0), MAIN_VISIBLE),
            point(320.0, 137.0),
            "(1440 - 800) / 2 and (875 - 600) / 2 = 137.5"
        );
        assert_eq!(
            centered_origin(size(800.0, 600.0), RIGHT_VISIBLE),
            point(1440.0 + 560.0, 70.0 + 192.0),
            "(1920 - 800) / 2 and 70 + (985 - 600) / 2 = 192.5"
        );
        assert_eq!(
            centered_origin(size(1440.0, 875.0), MAIN_VISIBLE),
            point(0.0, 0.0),
            "a window of the visible frame's size fills it"
        );
    }

    /// A window larger than the visible frame goes to its top-left corner (AppKit's origin is the
    /// bottom-left corner, so its top edge is at the visible frame's top edge).
    #[test]
    fn a_larger_window_goes_to_the_top_left_corner() {
        assert_eq!(
            centered_origin(size(1600.0, 1000.0), MAIN_VISIBLE),
            point(0.0, 875.0 - 1000.0)
        );
        assert_eq!(
            centered_origin(size(1600.0, 600.0), MAIN_VISIBLE),
            point(0.0, 875.0 - 600.0),
            "only wider"
        );
        assert_eq!(
            centered_origin(size(800.0, 1000.0), RIGHT_VISIBLE),
            point(1440.0, 70.0 + 985.0 - 1000.0),
            "only taller"
        );
    }

    /// A display left of or below the main one has negative coordinates.
    #[test]
    fn a_display_with_negative_coordinates_works() {
        let left = rect(-1920.0, 0.0, 1920.0, 1055.0);
        assert_eq!(
            centered_origin(size(800.0, 600.0), left),
            point(-1920.0 + 560.0, 227.0),
            "(1055 - 600) / 2 = 227.5"
        );
        let below = rect(-240.0, -1080.0, 1920.0, 1010.0);
        assert_eq!(
            centered_origin(size(800.0, 601.0), below),
            point(-240.0 + 560.0, -1080.0 + 204.0),
            "(1010 - 601) / 2 = 204.5"
        );
        assert_eq!(
            centered_origin(size(2000.0, 1100.0), below),
            point(-240.0, -1080.0 + 1010.0 - 1100.0),
            "larger: the top-left corner"
        );
    }

    /// The mouse fallback: the first screen that contains the point, its edges included (a click
    /// in the menu bar is at the top edge of its screen).
    #[test]
    fn the_screen_under_the_mouse() {
        let left = rect(-1920.0, 0.0, 1920.0, 1080.0);
        let screens = [MAIN, RIGHT, left];
        assert_eq!(screen_at(point(700.0, 450.0), &screens), Some(0));
        assert_eq!(screen_at(point(2000.0, 1079.0), &screens), Some(1));
        assert_eq!(screen_at(point(-10.0, 500.0), &screens), Some(2), "x < 0");
        assert_eq!(
            screen_at(point(700.0, 900.0), &screens),
            Some(0),
            "the top edge of the main display"
        );
        assert_eq!(
            screen_at(point(3000.0, 1080.0), &screens),
            Some(1),
            "the top edge of the right display"
        );
        assert_eq!(screen_at(point(700.0, 901.0), &screens), None, "above");
        assert_eq!(screen_at(point(700.0, 450.0), &[]), None, "no screen");
    }

    /// The window's display: the screen with the largest part of it; none when it is on no
    /// screen.
    #[test]
    fn the_screen_of_a_window() {
        let screens = [MAIN, RIGHT];
        assert_eq!(
            screen_of(rect(100.0, 100.0, 800.0, 600.0), &screens),
            Some(0)
        );
        assert_eq!(
            screen_of(rect(2000.0, 100.0, 800.0, 600.0), &screens),
            Some(1)
        );
        assert_eq!(
            screen_of(rect(1040.0, 100.0, 800.0, 600.0), &screens),
            Some(0),
            "a tie (400 points on each): the first screen"
        );
        assert_eq!(
            screen_of(rect(1140.0, 100.0, 800.0, 600.0), &screens),
            Some(1),
            "300 points on the main display, 500 on the right one"
        );
        assert_eq!(
            screen_of(rect(840.0, 100.0, 800.0, 600.0), &screens),
            Some(0),
            "600 points on the main display, 200 on the right one"
        );
        assert_eq!(
            screen_of(rect(-5000.0, 100.0, 800.0, 600.0), &screens),
            None,
            "on no screen"
        );
    }

    /// A window on the clicked display stays where it is; a window on another display goes to
    /// the center of the clicked display's visible frame.
    #[test]
    fn a_window_moves_only_to_another_display() {
        let screens = [MAIN, RIGHT];
        let on_main = rect(100.0, 100.0, 800.0, 600.0);
        assert_eq!(
            placement(on_main, main_display(), &screens),
            None,
            "it stays"
        );
        assert_eq!(
            placement(on_main, right_display(), &screens),
            Some(point(2000.0, 262.0)),
            "1440 + 560 and 70 + 192"
        );
        let on_right = rect(2500.0, 300.0, 800.0, 600.0);
        assert_eq!(placement(on_right, right_display(), &screens), None);
        assert_eq!(
            placement(on_right, main_display(), &screens),
            Some(point(320.0, 137.0))
        );
    }

    /// A window across two displays is on the one with its larger part.
    #[test]
    fn a_window_across_two_displays_is_on_its_larger_part() {
        let screens = [MAIN, RIGHT];
        let mostly_right = rect(1140.0, 100.0, 800.0, 600.0);
        assert_eq!(placement(mostly_right, right_display(), &screens), None);
        assert_eq!(
            placement(mostly_right, main_display(), &screens),
            Some(point(320.0, 137.0))
        );
    }

    /// A window on no screen moves to the clicked display; a clicked display that is gone (removed
    /// after the click) moves nothing.
    #[test]
    fn a_window_off_the_screens_moves_and_a_removed_display_moves_nothing() {
        let off = rect(-5000.0, 100.0, 800.0, 600.0);
        assert_eq!(
            placement(off, main_display(), &[MAIN, RIGHT]),
            Some(point(320.0, 137.0))
        );
        let on_main = rect(100.0, 100.0, 800.0, 600.0);
        assert_eq!(placement(on_main, right_display(), &[MAIN]), None);
    }

    /// A larger window that moves goes to the top-left corner of the visible frame.
    #[test]
    fn a_larger_window_moves_to_the_top_left_corner() {
        let large = rect(2000.0, 0.0, 1600.0, 1000.0);
        assert_eq!(
            placement(large, main_display(), &[MAIN, RIGHT]),
            Some(point(0.0, -125.0))
        );
    }

    /// `MoveToActiveSpace` is added; every other flag stays; a second add changes nothing; a
    /// window that joins all Spaces keeps its behavior.
    #[test]
    fn move_to_active_space_keeps_the_other_flags() {
        let none = NSWindowCollectionBehavior::Default;
        assert_eq!(
            with_move_to_active_space(none),
            NSWindowCollectionBehavior::MoveToActiveSpace
        );
        let other = NSWindowCollectionBehavior::FullScreenPrimary
            | NSWindowCollectionBehavior::ParticipatesInCycle;
        assert_eq!(
            with_move_to_active_space(other),
            other | NSWindowCollectionBehavior::MoveToActiveSpace
        );
        let once = with_move_to_active_space(other);
        assert_eq!(with_move_to_active_space(once), once, "idempotent");
        let all = NSWindowCollectionBehavior::CanJoinAllSpaces;
        assert_eq!(with_move_to_active_space(all), all);
    }
}
