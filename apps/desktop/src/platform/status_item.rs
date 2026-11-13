//! The menu bar icon (`NSStatusItem`): the p2pass logo in the macOS menu bar while p2pass runs. A
//! left click opens the main window; a right click, or a Control + left click, shows a menu: "Open
//! main window", then "Lock" or "Unlock" (or neither), a separator, "Quit".
//!
//! Not Slint's `SystemTrayIcon`: on macOS a Slint tray with a menu shows the menu on every left
//! click, and its `clicked` comes only without a menu, so it cannot open the window on a left click
//! and show a menu on a right click.
//!
//! The click: the button sends its action on a left and on a right mouse-up (`sendActionOn:`), and
//! the action reads `NSApp.currentEvent` ([`is_menu_click`]). For the menu it attaches the menu to
//! the status item and clicks the button (`performClick:`: the status item shows its menu under the
//! icon); the menu's delegate (the same target) detaches the menu when it closes (`menuDidClose:`),
//! so that the next left click reaches the action again. The detach does not depend on whether
//! `performClick:` returns before or after the menu closes (Apple does not document it). Chosen
//! over `NSMenu popUpMenuPositioningItem:atLocation:inView:` because the status item then places
//! and highlights the menu as it does for every menu bar item (the system look), with no position
//! to compute. A click on the icon and its menu does not activate the app.
//!
//! The display of the click: a left click, "Open main window" and "Unlock" read it at once, before
//! the action goes to the event loop (`platform::window::click_display`: the screen of the button's
//! window, else the screen under the mouse), and give it to the `open` closure, so that the window
//! can open on the display that the user works on.
//!
//! As the rest of `platform`, it knows nothing about the controller: it takes the closures of the
//! three actions (`open` with the display of the click) and has a setter for the Lock/Unlock item.
//! AppKit, so main thread only. The caller keeps the [`StatusItem`] until the process ends: the
//! button and the menu items hold their target weakly.

use objc2::rc::Retained;
use objc2::runtime::{AnyObject, NSObjectProtocol, ProtocolObject, Sel};
use objc2::{DefinedClass, MainThreadMarker, MainThreadOnly, define_class, msg_send, sel};
use objc2_app_kit::{
    NSApplication, NSEventMask, NSEventModifierFlags, NSEventType, NSImage, NSMenu, NSMenuDelegate,
    NSMenuItem, NSStatusBar, NSStatusItem, NSVariableStatusItemLength,
};
use objc2_foundation::{NSObject, NSString};

use super::window::{Display, click_display};

/// The SF Symbol of the icon, and its accessible description.
const SYMBOL: &str = "key.fill";
const NAME: &str = "p2pass";
const OPEN: &str = "Open main window";
const LOCK: &str = "Lock";
const UNLOCK: &str = "Unlock";
const QUIT: &str = "Quit";

/// The Lock/Unlock item of the menu.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum LockItem {
    /// Neither item.
    None,
    /// "Lock": the `lock` closure.
    Lock,
    /// "Unlock": the `open` closure (the window shows the lock screen).
    Unlock,
}

/// A right click, or a click with Control held, shows the menu; any other click opens the window.
pub fn is_menu_click(kind: NSEventType, modifiers: NSEventModifierFlags) -> bool {
    kind == NSEventType::RightMouseUp
        || kind == NSEventType::RightMouseDown
        || modifiers.contains(NSEventModifierFlags::Control)
}

/// What the target of the button and of the menu items holds.
struct Actions {
    item: Retained<NSStatusItem>,
    menu: Retained<NSMenu>,
    open: Box<dyn Fn(Option<Display>)>,
    lock: Box<dyn Fn()>,
    quit: Box<dyn Fn()>,
}

define_class!(
    // SAFETY: `NSObject` has no subclassing requirements, and `Target` does not implement `Drop`.
    #[unsafe(super(NSObject))]
    #[thread_kind = MainThreadOnly]
    // A prefixed name, unique in the process.
    #[name = "P2passStatusItemTarget"]
    #[ivars = Actions]
    /// The target of the icon's button and of its menu items, and the menu's delegate.
    struct Target;

    unsafe impl NSObjectProtocol for Target {}

    unsafe impl NSMenuDelegate for Target {
        /// The menu closed: it leaves the status item, so a left click reaches the action again.
        #[unsafe(method(menuDidClose:))]
        fn menu_did_close(&self, _menu: &NSMenu) {
            self.ivars().item.setMenu(None);
        }
    }

    impl Target {
        /// The button: a left click opens the window; a right or Control click shows the menu.
        #[unsafe(method(p2passStatusItemClicked:))]
        fn clicked(&self, _sender: Option<&AnyObject>) {
            let mtm = self.mtm();
            let actions = self.ivars();
            let menu_click = NSApplication::sharedApplication(mtm)
                .currentEvent()
                .is_some_and(|e| is_menu_click(e.r#type(), e.modifierFlags()));
            if !menu_click {
                (actions.open)(self.click_display());
                return;
            }
            // Detached again by `menuDidClose:`.
            actions.item.setMenu(Some(&actions.menu));
            if let Some(button) = actions.item.button(mtm) {
                // SAFETY: no sender.
                unsafe { button.performClick(None) };
            }
        }

        /// "Open main window" and "Unlock".
        #[unsafe(method(p2passOpenMainWindow:))]
        fn open_main_window(&self, _sender: Option<&AnyObject>) {
            (self.ivars().open)(self.click_display());
        }

        /// "Lock".
        #[unsafe(method(p2passLock:))]
        fn lock(&self, _sender: Option<&AnyObject>) {
            (self.ivars().lock)();
        }

        /// "Quit".
        #[unsafe(method(p2passQuit:))]
        fn quit(&self, _sender: Option<&AnyObject>) {
            (self.ivars().quit)();
        }
    }
);

impl Target {
    fn new(mtm: MainThreadMarker, actions: Actions) -> Retained<Target> {
        let this = Self::alloc(mtm).set_ivars(actions);
        // SAFETY: `NSObject`'s designated initializer.
        unsafe { msg_send![super(this), init] }
    }

    /// The display of the click now (module docs): the screen of the button's window, else the
    /// screen under the mouse.
    fn click_display(&self) -> Option<Display> {
        let mtm = self.mtm();
        let button_window = self
            .ivars()
            .item
            .button(mtm)
            .and_then(|button| button.window());
        click_display(mtm, button_window.as_deref())
    }
}

/// The icon in the menu bar, its menu and their target.
pub struct StatusItem {
    // Kept: the button, the menu items and the menu (its delegate) hold it weakly.
    _target: Retained<Target>,
    lock: Retained<NSMenuItem>,
    unlock: Retained<NSMenuItem>,
}

impl StatusItem {
    /// Puts the icon into the menu bar. `open`: a left click, "Open main window" and "Unlock",
    /// with the display of the click (`None` when it is not known); `lock`: "Lock"; `quit`: "Quit".
    /// The menu starts with neither Lock nor Unlock.
    pub fn new(
        mtm: MainThreadMarker,
        open: impl Fn(Option<Display>) + 'static,
        lock: impl Fn() + 'static,
        quit: impl Fn() + 'static,
    ) -> StatusItem {
        let item = NSStatusBar::systemStatusBar().statusItemWithLength(NSVariableStatusItemLength);
        let menu = NSMenu::new(mtm);
        let open_item = menu_item(mtm, OPEN, sel!(p2passOpenMainWindow:));
        let lock_item = menu_item(mtm, LOCK, sel!(p2passLock:));
        let unlock_item = menu_item(mtm, UNLOCK, sel!(p2passOpenMainWindow:));
        let quit_item = menu_item(mtm, QUIT, sel!(p2passQuit:));
        lock_item.setHidden(true);
        unlock_item.setHidden(true);
        menu.addItem(&open_item);
        menu.addItem(&lock_item);
        menu.addItem(&unlock_item);
        menu.addItem(&NSMenuItem::separatorItem(mtm));
        menu.addItem(&quit_item);
        let target = Target::new(
            mtm,
            Actions {
                item: item.clone(),
                menu,
                open: Box::new(open),
                lock: Box::new(lock),
                quit: Box::new(quit),
            },
        );
        // A weak property: `_target` keeps it.
        target
            .ivars()
            .menu
            .setDelegate(Some(ProtocolObject::from_ref(&*target)));
        let receiver: &AnyObject = &target;
        for entry in [&open_item, &lock_item, &unlock_item, &quit_item] {
            // SAFETY: `Target` has the item's action method.
            unsafe { entry.setTarget(Some(receiver)) };
        }
        if let Some(button) = item.button(mtm) {
            match status_image() {
                Some(image) => button.setImage(Some(&image)),
                None => button.setTitle(&NSString::from_str(NAME)),
            }
            // SAFETY: `Target` has the action method.
            unsafe {
                button.setTarget(Some(receiver));
                button.setAction(Some(sel!(p2passStatusItemClicked:)));
            }
            button.sendActionOn(NSEventMask::LeftMouseUp | NSEventMask::RightMouseUp);
        }
        StatusItem {
            _target: target,
            lock: lock_item,
            unlock: unlock_item,
        }
    }

    /// Only the Lock/Unlock item that `item` names is in the menu.
    pub fn set_lock_item(&self, item: LockItem) {
        self.lock.setHidden(item != LockItem::Lock);
        self.unlock.setHidden(item != LockItem::Unlock);
    }
}

/// A menu item with `title` that sends `action` (no key equivalent).
fn menu_item(mtm: MainThreadMarker, title: &str, action: Sel) -> Retained<NSMenuItem> {
    // SAFETY: `action` is a method of `Target`, which the caller sets as the item's target.
    unsafe {
        NSMenuItem::initWithTitle_action_keyEquivalent(
            NSMenuItem::alloc(mtm),
            &NSString::from_str(title),
            Some(action),
            &NSString::new(),
        )
    }
}

/// The bundle's `StatusIcon` (the p2pass logo, `bundle/StatusIcon.pdf`) as a template image, with
/// [`NAME`] as its accessible description. Without a bundle (`cargo run`, tests) it is not found,
/// and the key of [`key_image`] stands in.
fn status_image() -> Option<Retained<NSImage>> {
    let Some(image) = NSImage::imageNamed(&NSString::from_str("StatusIcon")) else {
        return key_image();
    };
    image.setTemplate(true);
    image.setAccessibilityDescription(Some(&NSString::from_str(NAME)));
    Some(image)
}

/// The SF Symbol `key.fill` as a template image (macOS draws it in the menu bar's colours).
fn key_image() -> Option<Retained<NSImage>> {
    let image = NSImage::imageWithSystemSymbolName_accessibilityDescription(
        &NSString::from_str(SYMBOL),
        Some(&NSString::from_str(NAME)),
    )?;
    image.setTemplate(true);
    Some(image)
}

#[cfg(test)]
mod tests {
    use objc2_app_kit::{NSEventModifierFlags, NSEventType};

    use super::is_menu_click;

    /// A right click, or a left click with Control, shows the menu; any other click opens the
    /// window.
    #[test]
    fn right_click_and_control_click_show_the_menu() {
        let none = NSEventModifierFlags::empty();
        assert!(is_menu_click(NSEventType::RightMouseUp, none));
        assert!(is_menu_click(
            NSEventType::LeftMouseUp,
            NSEventModifierFlags::Control
        ));
        assert!(is_menu_click(
            NSEventType::LeftMouseUp,
            NSEventModifierFlags::Control | NSEventModifierFlags::Shift
        ));
        assert!(!is_menu_click(NSEventType::LeftMouseUp, none));
        assert!(!is_menu_click(
            NSEventType::LeftMouseUp,
            NSEventModifierFlags::Command
        ));
        assert!(!is_menu_click(
            NSEventType::LeftMouseUp,
            NSEventModifierFlags::Option
        ));
    }
}
