//! AppKit AutoLayout & `NSStackView` realization of semantic `telrio_ui` trees.

use std::cell::{Cell, RefCell};
use std::collections::HashMap;
use std::rc::Rc;
use std::sync::Weak;

use objc2::rc::Retained;
use objc2::runtime::{AnyObject, Bool, NSObjectProtocol, ProtocolObject, Sel};
use objc2::{define_class, msg_send, sel, AnyThread, DeclaredClass, MainThreadMarker, MainThreadOnly};
use objc2_app_kit::{
    NSApplication, NSAutoresizingMaskOptions, NSBezelStyle, NSBox, NSBoxType, NSButton,
    NSCellImagePosition, NSColor, NSControl, NSControlSize, NSControlStateValueOff,
    NSControlStateValueOn, NSControlTextEditingDelegate, NSEvent, NSEventModifierFlags,
    NSFocusRingType, NSImageScaling, NSImageView, NSLayoutAttribute, NSLayoutConstraint,
    NSLayoutConstraintOrientation, NSLineBreakMode, NSMenu, NSMenuItem, NSPopover,
    NSPopoverBehavior, NSResponder, NSScrollView, NSSecureTextField, NSSegmentStyle,
    NSSegmentSwitchTracking, NSSegmentedControl, NSStackView, NSStackViewDistribution,
    NSStandardKeyBindingResponding, NSSwitch, NSTextAlignment, NSTextDelegate, NSTextField,
    NSTextFieldDelegate, NSTextView, NSTextViewDelegate, NSTitlePosition, NSTrackingArea,
    NSTrackingAreaOptions, NSUserInterfaceLayoutOrientation, NSView, NSViewController, NSWindow,
};
use objc2_foundation::{
    NSArray, NSNotification, NSObject, NSPoint, NSRange, NSRect, NSRectEdge, NSSize, NSString,
};
use telrio_core::TelrioClient;
use telrio_ui::node::{
    Action, Axis, ButtonStyle, ContextMenuItem, CrossAlign, Icon, InputFieldId, Kind, Node,
    Padding, PickerOption, Sizing, SurfaceKind, TextStyle, Tone,
};
use telrio_ui::reconcile::{mount, Ids, Mounted, NodeId, Patch};

use super::qr_camera::MacQrCameraHost;
use super::style;

pub type ActionSink = Rc<dyn Fn(Action)>;
pub type InputSink = Rc<dyn Fn(InputFieldId, String)>;

/// AppKit standard non-stretching hugging (`NSLayoutPriorityDefaultLow = 250.0`), strictly below
/// `NSLayoutPriorityWindowSizeStayPut (500.0)` so hugging subviews never pull `NSWindow` smaller,
/// while still dominating `HUG_STRETCH (1.0)` spacers and expanding views.
pub(super) const HUG_KEEP: f32 = 250.0;
pub(super) const HUG_STRETCH: f32 = 1.0;
/// Sub-window priority ceiling (`< NSLayoutPriorityWindowSizeStayPut = 500.0`) so subview
/// intrinsic sizes and stack clipping resistance never force `NSWindow` to grow across tabs.
pub(super) const STACK_CLIP_GUARD: f32 = 490.0;
pub(super) const CONTROL_COMPRESS_RESIST: f32 = 450.0;
pub(super) const TEXT_COMPRESS_RESIST: f32 = 250.0;

pub(super) fn build_context_nsmenu(
    mtm: MainThreadMarker,
    items: &[ContextMenuItem],
    sink: &ActionSink,
) -> (Retained<NSMenu>, Vec<Retained<ActionTarget>>) {
    let menu = NSMenu::initWithTitle(NSMenu::alloc(mtm), &NSString::from_str("Context"));
    menu.setAutoenablesItems(false);
    let mut targets = Vec::with_capacity(items.len());
    for entry in items {
        if entry.separator_before && menu.numberOfItems() > 0 {
            menu.addItem(&NSMenuItem::separatorItem(mtm));
        }
        let act = entry.action.clone();
        let sink_cb = Rc::clone(sink);
        let target = ActionTarget::new(mtm, move |_| {
            sink_cb(act.clone());
        });
        let item = unsafe {
            NSMenuItem::initWithTitle_action_keyEquivalent(
                NSMenuItem::alloc(mtm),
                &NSString::from_str(&entry.title),
                Some(ActionTarget::sel()),
                &NSString::from_str(""),
            )
        };
        unsafe {
            item.setTarget(Some(&target));
        }
        item.setEnabled(true);
        menu.addItem(&item);
        targets.push(target);
    }
    (menu, targets)
}

/* ------------------------------------------------------------------ Action Target & Clickable NSBox */

pub struct TargetIvars {
    cb: Box<dyn Fn(&AnyObject)>,
}

define_class!(
    #[unsafe(super(NSObject))]
    #[name = "TelrioActionTarget"]
    #[thread_kind = MainThreadOnly]
    #[ivars = TargetIvars]
    pub struct ActionTarget;

    unsafe impl NSObjectProtocol for ActionTarget {}

    impl ActionTarget {
        #[unsafe(method(fire:))]
        fn fire(&self, sender: &AnyObject) {
            (self.ivars().cb)(sender);
        }
    }
);

impl ActionTarget {
    pub fn new(mtm: MainThreadMarker, cb: impl Fn(&AnyObject) + 'static) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(TargetIvars { cb: Box::new(cb) });
        unsafe { msg_send![super(this), init] }
    }

    pub fn sel() -> Sel {
        sel!(fire:)
    }
}

pub struct ClickBoxIvars {
    pub(super) kind: Cell<SurfaceKind>,
    pub(super) on_click: RefCell<Option<(Action, ActionSink)>>,
    pub(super) context_menu: RefCell<Option<(Vec<ContextMenuItem>, ActionSink)>>,
    pub(super) menu_targets: RefCell<Vec<Retained<ActionTarget>>>,
    pressed: Cell<bool>,
    hovered: Cell<bool>,
}

fn rect_contains_point(r: NSRect, p: NSPoint) -> bool {
    p.x >= r.origin.x
        && p.x <= r.origin.x + r.size.width
        && p.y >= r.origin.y
        && p.y <= r.origin.y + r.size.height
}

define_class!(
    #[unsafe(super(NSBox, NSView))]
    #[name = "TelrioSurfaceBox"]
    #[thread_kind = MainThreadOnly]
    #[ivars = ClickBoxIvars]
    pub struct TelrioSurfaceBox;

    unsafe impl NSObjectProtocol for TelrioSurfaceBox {}

    impl TelrioSurfaceBox {
        #[unsafe(method(allowsVibrancy))]
        fn allows_vibrancy(&self) -> bool {
            false
        }

        #[unsafe(method(mouseEntered:))]
        fn mouse_entered(&self, _event: &NSEvent) {
            if self.ivars().on_click.borrow().is_some() && !self.ivars().hovered.replace(true) {
                apply_surface_box(self, self.ivars().kind.get());
            }
        }

        #[unsafe(method(mouseExited:))]
        fn mouse_exited(&self, _event: &NSEvent) {
            if self.ivars().hovered.replace(false) {
                apply_surface_box(self, self.ivars().kind.get());
            }
        }

        #[unsafe(method(mouseDown:))]
        fn mouse_down(&self, event: &NSEvent) {
            if self.ivars().on_click.borrow().is_some() {
                self.ivars().pressed.set(true);
                self.setAlphaValue(0.80);
            } else {
                let _: () = unsafe { msg_send![super(self), mouseDown: event] };
            }
        }

        #[unsafe(method(mouseDragged:))]
        fn mouse_dragged(&self, event: &NSEvent) {
            if self.ivars().pressed.get() {
                let pt = self.convertPoint_fromView(event.locationInWindow(), None);
                let inside = rect_contains_point(self.bounds(), pt);
                self.setAlphaValue(if inside { 0.80 } else { 1.0 });
            } else {
                let _: () = unsafe { msg_send![super(self), mouseDragged: event] };
            }
        }

        #[unsafe(method(mouseUp:))]
        fn mouse_up(&self, event: &NSEvent) {
            if self.ivars().pressed.replace(false) {
                self.setAlphaValue(1.0);
                let pt = self.convertPoint_fromView(event.locationInWindow(), None);
                if rect_contains_point(self.bounds(), pt) {
                    let clicked = { self.ivars().on_click.borrow().clone() };
                    if let Some((act, sink)) = clicked {
                        sink(act);
                    }
                }
            } else {
                let _: () = unsafe { msg_send![super(self), mouseUp: event] };
            }
        }

        #[unsafe(method_id(menuForEvent:))]
        fn menu_for_event(&self, event: &NSEvent) -> Option<Retained<NSMenu>> {
            let pair = self.ivars().context_menu.borrow().clone();
            match pair {
                Some((items, sink)) if !items.is_empty() => {
                    let mtm = MainThreadMarker::new().expect("main thread");
                    let (menu, targets) = build_context_nsmenu(mtm, &items, &sink);
                    *self.ivars().menu_targets.borrow_mut() = targets;
                    Some(menu)
                }
                _ => unsafe { msg_send![super(self), menuForEvent: event] },
            }
        }
    }
);

impl TelrioSurfaceBox {
    pub(super) fn new(mtm: MainThreadMarker) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(ClickBoxIvars {
            kind: Cell::new(SurfaceKind::Card),
            on_click: RefCell::new(None),
            context_menu: RefCell::new(None),
            menu_targets: RefCell::new(Vec::new()),
            pressed: Cell::new(false),
            hovered: Cell::new(false),
        });
        let b: Retained<Self> = unsafe { msg_send![super(this), init] };
        b.setBoxType(NSBoxType::Custom);
        b.setTitlePosition(NSTitlePosition::NoTitle);
        b.setContentViewMargins(NSSize::new(0.0, 0.0));
        let tracking = unsafe {
            NSTrackingArea::initWithRect_options_owner_userInfo(
                NSTrackingArea::alloc(),
                NSRect::ZERO,
                NSTrackingAreaOptions::MouseEnteredAndExited
                    | NSTrackingAreaOptions::ActiveInKeyWindow
                    | NSTrackingAreaOptions::InVisibleRect,
                Some(&b),
                None,
            )
        };
        b.addTrackingArea(&tracking);
        b
    }
}

pub struct FlippedIvars;

define_class!(
    #[unsafe(super(NSView))]
    #[name = "TelrioFlippedDoc"]
    #[thread_kind = MainThreadOnly]
    #[ivars = FlippedIvars]
    pub struct FlippedDoc;

    unsafe impl NSObjectProtocol for FlippedDoc {}

    impl FlippedDoc {
        #[unsafe(method(isFlipped))]
        fn is_flipped(&self) -> bool {
            true
        }
    }
);

impl FlippedDoc {
    fn new(mtm: MainThreadMarker) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(FlippedIvars);
        unsafe { msg_send![super(this), init] }
    }
}

pub struct FillerIvars;

define_class!(
    #[unsafe(super(NSView))]
    #[name = "TelrioFillerView"]
    #[thread_kind = MainThreadOnly]
    #[ivars = FillerIvars]
    pub struct FillerView;

    unsafe impl NSObjectProtocol for FillerView {}

    impl FillerView {
        #[unsafe(method(intrinsicContentSize))]
        fn intrinsic_size(&self) -> NSSize {
            NSSize::new(0.0, 0.0)
        }
    }
);

impl FillerView {
    fn new_view(mtm: MainThreadMarker) -> Retained<NSView> {
        let this = Self::alloc(mtm).set_ivars(FillerIvars);
        let v: Retained<Self> = unsafe { msg_send![super(this), init] };
        v.setTranslatesAutoresizingMaskIntoConstraints(false);
        for ori in [
            NSLayoutConstraintOrientation::Horizontal,
            NSLayoutConstraintOrientation::Vertical,
        ] {
            v.setContentHuggingPriority_forOrientation(HUG_STRETCH, ori);
            v.setContentCompressionResistancePriority_forOrientation(HUG_STRETCH, ori);
        }
        Retained::into_super(v)
    }
}

/* ------------------------------------------------------------------ Text Input Delegate */

pub struct TextDelegateIvars {
    field_id: InputFieldId,
    input_sink: InputSink,
    action_sink: ActionSink,
    submit_action: RefCell<Option<(Action, ActionSink)>>,
    in_change: Cell<bool>,
}

define_class!(
    #[unsafe(super(NSObject))]
    #[name = "TelrioTextDelegate"]
    #[thread_kind = MainThreadOnly]
    #[ivars = TextDelegateIvars]
    pub struct TelrioTextDelegate;

    unsafe impl NSObjectProtocol for TelrioTextDelegate {}

    #[allow(non_snake_case)]
    unsafe impl NSControlTextEditingDelegate for TelrioTextDelegate {
        #[unsafe(method(controlTextDidChange:))]
        fn controlTextDidChange(&self, notification: &NSNotification) {
            if let Some(obj) = notification.object() {
                if let Ok(tf) = obj.downcast::<NSTextField>() {
                    let s = tf.stringValue().to_string();
                    self.ivars().in_change.set(true);
                    (self.ivars().input_sink)(self.ivars().field_id, s);
                    self.ivars().in_change.set(false);
                }
            }
        }

        #[unsafe(method(control:textView:doCommandBySelector:))]
        unsafe fn control_textView_doCommandBySelector(
            &self,
            _control: &NSControl,
            text_view: &NSTextView,
            command_selector: Sel,
        ) -> bool {
            if command_selector == sel!(insertNewline:) {
                let has_marked: Bool = unsafe { msg_send![text_view, hasMarkedText] };
                if !has_marked.as_bool() {
                    let submitted = { self.ivars().submit_action.borrow().clone() };
                    if let Some((act, sink)) = submitted {
                        sink(act);
                        true
                    } else {
                        false
                    }
                } else {
                    false
                }
            } else if command_selector == sel!(cancelOperation:) {
                let has_marked: Bool = unsafe { msg_send![text_view, hasMarkedText] };
                if !has_marked.as_bool() {
                    match self.ivars().field_id {
                        InputFieldId::DeviceName => {
                            (self.ivars().action_sink)(Action::CancelRenameDevice);
                            true
                        }
                        InputFieldId::EsimNickname => {
                            (self.ivars().action_sink)(Action::CancelRenameEsim);
                            true
                        }
                        InputFieldId::EsimSmdp
                        | InputFieldId::EsimActivationCode
                        | InputFieldId::EsimConfirmationCode
                        | InputFieldId::SearchFilter => {
                            (self.ivars().action_sink)(Action::EscapeKey);
                            true
                        }
                        _ => false,
                    }
                } else {
                    false
                }
            } else {
                false
            }
        }
    }

    unsafe impl NSTextFieldDelegate for TelrioTextDelegate {}
);

impl TelrioTextDelegate {
    fn new(
        mtm: MainThreadMarker,
        field_id: InputFieldId,
        input_sink: InputSink,
        action_sink: ActionSink,
        submit_action: Option<(Action, ActionSink)>,
    ) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(TextDelegateIvars {
            field_id,
            input_sink,
            action_sink,
            submit_action: RefCell::new(submit_action),
            in_change: Cell::new(false),
        });
        unsafe { msg_send![super(this), init] }
    }
}

/* ------------------------------------------------------------------ Auto-Growing Multiline Composer */

pub(super) const COMPOSER_MIN_HEIGHT: f64 = 32.0;
pub(super) const COMPOSER_MAX_HEIGHT: f64 = 110.0;

fn sync_multiline_composer_height(
    tv: &NSTextView,
    scroll: &NSScrollView,
    height_c: &NSLayoutConstraint,
) {
    let content_w = scroll.contentSize().width;
    if let (Some(lm), Some(tc)) = unsafe { (tv.layoutManager(), tv.textContainer()) } {
        if content_w > 16.0 {
            let inset_w = tv.textContainerInset().width * 2.0;
            tc.setContainerSize(NSSize::new((content_w - inset_w).max(16.0), f64::MAX));
        }
        lm.ensureLayoutForTextContainer(&tc);
        let used_h = lm.usedRectForTextContainer(&tc).size.height;
        let inset_h = tv.textContainerInset().height * 2.0;
        let target_h = if tv.string().is_empty() {
            COMPOSER_MIN_HEIGHT
        } else {
            (used_h + inset_h + 2.0)
                .ceil()
                .clamp(COMPOSER_MIN_HEIGHT, COMPOSER_MAX_HEIGHT)
        };
        if (height_c.constant() - target_h).abs() > 0.5 {
            height_c.setConstant(target_h);
        }
    }
}

pub struct PassthroughLabelIvars;

define_class!(
    #[unsafe(super(NSTextField, NSControl, NSView, NSResponder, NSObject))]
    #[name = "TelrioPassthroughLabel"]
    #[thread_kind = MainThreadOnly]
    #[ivars = PassthroughLabelIvars]
    pub struct TelrioPassthroughLabel;

    unsafe impl NSObjectProtocol for TelrioPassthroughLabel {}

    impl TelrioPassthroughLabel {
        #[unsafe(method_id(hitTest:))]
        fn hit_test(&self, _point: NSPoint) -> Option<Retained<NSView>> {
            None
        }
    }
);

impl TelrioPassthroughLabel {
    fn new_placeholder(mtm: MainThreadMarker, text: &str) -> Retained<Self> {
        let this = Self::alloc(mtm).set_ivars(PassthroughLabelIvars);
        let tf: Retained<Self> = unsafe { msg_send![super(this), init] };
        tf.setTranslatesAutoresizingMaskIntoConstraints(false);
        tf.setBezeled(false);
        tf.setDrawsBackground(false);
        tf.setEditable(false);
        tf.setSelectable(false);
        tf.setFont(Some(&style::font(TextStyle::Body)));
        tf.setTextColor(Some(&style::color(Tone::Tertiary)));
        tf.setLineBreakMode(NSLineBreakMode::ByTruncatingTail);
        tf.setMaximumNumberOfLines(1);
        tf.setUsesSingleLineMode(true);
        tf.setStringValue(&NSString::from_str(text));
        tf
    }
}

pub struct ComposerBoxIvars {
    scroll: Retained<NSScrollView>,
    tv: Retained<NSTextView>,
    height_constraint: RefCell<Option<Retained<NSLayoutConstraint>>>,
    last_width: Cell<f64>,
}

define_class!(
    #[unsafe(super(NSBox, NSView, NSResponder, NSObject))]
    #[name = "TelrioComposerBox"]
    #[thread_kind = MainThreadOnly]
    #[ivars = ComposerBoxIvars]
    pub struct TelrioComposerBox;

    unsafe impl NSObjectProtocol for TelrioComposerBox {}

    impl TelrioComposerBox {
        #[unsafe(method(layout))]
        fn layout(&self) {
            let _: () = unsafe { msg_send![super(self), layout] };
            let w = self.bounds().size.width;
            if w > 24.0 && (w - self.ivars().last_width.get()).abs() >= 0.5 {
                self.ivars().last_width.set(w);
                if let Some(hc) = self.ivars().height_constraint.borrow().as_ref() {
                    sync_multiline_composer_height(&self.ivars().tv, &self.ivars().scroll, hc);
                }
            }
        }
    }
);

pub struct MultilineDelegateIvars {
    field_id: InputFieldId,
    scroll: Retained<NSScrollView>,
    tv: Retained<NSTextView>,
    placeholder_lbl: Retained<TelrioPassthroughLabel>,
    height_constraint: Retained<NSLayoutConstraint>,
    input_sink: InputSink,
    submit_action: RefCell<Option<(Action, ActionSink)>>,
    in_change: Cell<bool>,
}

define_class!(
    #[unsafe(super(NSObject))]
    #[name = "TelrioMultilineDelegate"]
    #[thread_kind = MainThreadOnly]
    #[ivars = MultilineDelegateIvars]
    pub struct TelrioMultilineDelegate;

    unsafe impl NSObjectProtocol for TelrioMultilineDelegate {}

    #[allow(non_snake_case)]
    unsafe impl NSTextDelegate for TelrioMultilineDelegate {
        #[unsafe(method(textDidChange:))]
        fn textDidChange(&self, _notification: &NSNotification) {
            let iv = self.ivars();
            let s = iv.tv.string().to_string();
            iv.placeholder_lbl.setHidden(!s.is_empty());
            sync_multiline_composer_height(&iv.tv, &iv.scroll, &iv.height_constraint);
            iv.tv.scrollRangeToVisible(iv.tv.selectedRange());
            iv.in_change.set(true);
            (iv.input_sink)(iv.field_id, s);
            iv.in_change.set(false);
        }
    }

    #[allow(non_snake_case)]
    unsafe impl NSTextViewDelegate for TelrioMultilineDelegate {
        #[unsafe(method(textView:doCommandBySelector:))]
        unsafe fn textView_doCommandBySelector(
            &self,
            text_view: &NSTextView,
            command_selector: Sel,
        ) -> bool {
            if command_selector == sel!(insertNewline:) {
                let has_marked: Bool = unsafe { msg_send![text_view, hasMarkedText] };
                if has_marked.as_bool() {
                    false
                } else {
                    let mtm = MainThreadMarker::new().expect("main thread");
                    let mods = NSApplication::sharedApplication(mtm)
                        .currentEvent()
                        .map(|ev| ev.modifierFlags())
                        .unwrap_or_else(NSEventModifierFlags::empty);
                    let wants_newline = mods.intersects(
                        NSEventModifierFlags::Shift
                            | NSEventModifierFlags::Option
                            | NSEventModifierFlags::Control,
                    );
                    if wants_newline {
                        text_view.insertNewlineIgnoringFieldEditor(None);
                        true
                    } else {
                        let submitted = { self.ivars().submit_action.borrow().clone() };
                        if let Some((act, sink)) = submitted {
                            sink(act);
                            true
                        } else {
                            false
                        }
                    }
                }
            } else {
                false
            }
        }
    }
);

/* ------------------------------------------------------------------ Layout Helpers */

fn as_nsview<T: AsRef<NSView>>(v: &Retained<T>) -> Retained<NSView> {
    Retained::from(v.as_ref())
}

pub(super) struct EdgeConstraints {
    leading: Retained<NSLayoutConstraint>,
    trailing: Retained<NSLayoutConstraint>,
    top: Retained<NSLayoutConstraint>,
    bottom: Retained<NSLayoutConstraint>,
}

impl EdgeConstraints {
    fn set_padding(&self, pad: Padding) {
        if (self.leading.constant() - pad.left).abs() > f64::EPSILON {
            self.leading.setConstant(pad.left);
        }
        if (self.trailing.constant() + pad.right).abs() > f64::EPSILON {
            self.trailing.setConstant(-pad.right);
        }
        if (self.top.constant() - pad.top).abs() > f64::EPSILON {
            self.top.setConstant(pad.top);
        }
        if (self.bottom.constant() + pad.bottom).abs() > f64::EPSILON {
            self.bottom.setConstant(-pad.bottom);
        }
    }

    fn deactivate(&self) {
        self.leading.setActive(false);
        self.trailing.setActive(false);
        self.top.setActive(false);
        self.bottom.setActive(false);
    }
}

pub fn pin_edges(child: &NSView, parent: &NSView, pad: Padding) {
    let mut batch = Vec::with_capacity(4);
    pin_edges_into(child, parent, pad, &mut batch);
    NSLayoutConstraint::activateConstraints(&NSArray::from_retained_slice(&batch));
}

fn pin_edges_into(
    child: &NSView,
    parent: &NSView,
    pad: Padding,
    out: &mut Vec<Retained<NSLayoutConstraint>>,
) {
    let _ = pin_edges_tracked(child, parent, pad, out);
}

fn pin_edges_tracked(
    child: &NSView,
    parent: &NSView,
    pad: Padding,
    out: &mut Vec<Retained<NSLayoutConstraint>>,
) -> EdgeConstraints {
    child.setTranslatesAutoresizingMaskIntoConstraints(false);
    parent.addSubview(child);
    let leading = child
        .leadingAnchor()
        .constraintEqualToAnchor_constant(&parent.leadingAnchor(), pad.left);
    let trailing = child
        .trailingAnchor()
        .constraintEqualToAnchor_constant(&parent.trailingAnchor(), -pad.right);
    let top = child
        .topAnchor()
        .constraintEqualToAnchor_constant(&parent.topAnchor(), pad.top);
    let bottom = child
        .bottomAnchor()
        .constraintEqualToAnchor_constant(&parent.bottomAnchor(), -pad.bottom);
    out.push(leading.clone());
    out.push(trailing.clone());
    out.push(top.clone());
    out.push(bottom.clone());
    EdgeConstraints {
        leading,
        trailing,
        top,
        bottom,
    }
}

pub(super) fn make_stack(
    mtm: MainThreadMarker,
    axis: Axis,
    spacing: f64,
    align: CrossAlign,
    equal_children: bool,
) -> Retained<NSStackView> {
    let stack = NSStackView::new(mtm);
    stack.setTranslatesAutoresizingMaskIntoConstraints(false);
    stack.setOrientation(match axis {
        Axis::Horizontal => NSUserInterfaceLayoutOrientation::Horizontal,
        Axis::Vertical => NSUserInterfaceLayoutOrientation::Vertical,
    });
    stack.setDistribution(if equal_children {
        NSStackViewDistribution::FillEqually
    } else {
        NSStackViewDistribution::Fill
    });
    stack.setSpacing(spacing);
    stack.setDetachesHiddenViews(true);
    let ns_align = match (axis, align) {
        (Axis::Horizontal, CrossAlign::Leading) => NSLayoutAttribute::Top,
        (Axis::Horizontal, CrossAlign::Center) => NSLayoutAttribute::CenterY,
        (Axis::Horizontal, CrossAlign::Trailing) => NSLayoutAttribute::Bottom,
        (Axis::Horizontal, CrossAlign::Fill) => NSLayoutAttribute::CenterY,
        (Axis::Vertical, CrossAlign::Leading) => NSLayoutAttribute::Leading,
        (Axis::Vertical, CrossAlign::Center) => NSLayoutAttribute::CenterX,
        (Axis::Vertical, CrossAlign::Trailing) => NSLayoutAttribute::Trailing,
        (Axis::Vertical, CrossAlign::Fill) => NSLayoutAttribute::Leading,
    };
    stack.setAlignment(ns_align);
    stack.setClippingResistancePriority_forOrientation(
        STACK_CLIP_GUARD,
        NSLayoutConstraintOrientation::Horizontal,
    );
    stack.setClippingResistancePriority_forOrientation(
        STACK_CLIP_GUARD,
        NSLayoutConstraintOrientation::Vertical,
    );
    stack
}

pub(super) fn make_badge_box(
    mtm: MainThreadMarker,
    text: &str,
    pad: Padding,
    out: &mut Vec<Retained<NSLayoutConstraint>>,
) -> (Retained<NSBox>, Retained<NSTextField>) {
    let b = NSBox::new(mtm);
    b.setTranslatesAutoresizingMaskIntoConstraints(false);
    b.setBoxType(NSBoxType::Custom);
    b.setTitlePosition(NSTitlePosition::NoTitle);
    b.setCornerRadius(5.5);
    b.setBorderWidth(0.0);
    b.setContentViewMargins(NSSize::new(0.0, 0.0));
    let lbl = NSTextField::labelWithString(&NSString::from_str(text), mtm);
    lbl.setFont(Some(&style::badge_font()));
    lbl.setLineBreakMode(NSLineBreakMode::ByTruncatingTail);
    lbl.setMaximumNumberOfLines(1);
    lbl.setUsesSingleLineMode(true);
    let content = b.contentView().expect("badge contentView");
    pin_edges_into(&lbl, &content, pad, out);
    b.setContentHuggingPriority_forOrientation(
        HUG_KEEP,
        NSLayoutConstraintOrientation::Horizontal,
    );
    b.setContentHuggingPriority_forOrientation(
        HUG_KEEP,
        NSLayoutConstraintOrientation::Vertical,
    );
    b.setContentCompressionResistancePriority_forOrientation(
        CONTROL_COMPRESS_RESIST,
        NSLayoutConstraintOrientation::Horizontal,
    );
    lbl.setContentCompressionResistancePriority_forOrientation(
        CONTROL_COMPRESS_RESIST,
        NSLayoutConstraintOrientation::Horizontal,
    );
    b.setContentCompressionResistancePriority_forOrientation(
        STACK_CLIP_GUARD,
        NSLayoutConstraintOrientation::Vertical,
    );
    lbl.setContentCompressionResistancePriority_forOrientation(
        STACK_CLIP_GUARD,
        NSLayoutConstraintOrientation::Vertical,
    );
    (b, lbl)
}

pub(super) fn apply_custom_palette(
    surface: &TelrioSurfaceBox,
    palette: (Retained<NSColor>, Retained<NSColor>, f64, f64),
) {
    let (fill, border, bw, radius) = palette;
    surface.setFillColor(&fill);
    surface.setBorderColor(&border);
    if (surface.borderWidth() - bw).abs() > f64::EPSILON {
        surface.setBorderWidth(bw);
    }
    if (surface.cornerRadius() - radius).abs() > f64::EPSILON {
        surface.setCornerRadius(radius);
    }
}

pub(super) fn apply_surface_box(surface: &TelrioSurfaceBox, kind: SurfaceKind) {
    surface.ivars().kind.set(kind);
    let hovered = surface.ivars().hovered.get() && surface.ivars().on_click.borrow().is_some();
    apply_custom_palette(surface, style::surface_palette_state(kind, hovered));
}

/* ------------------------------------------------------------------ Realized Node Parts */

pub(super) type ActivePopoverSlot = Rc<RefCell<Option<(Retained<NSPopover>, MacViewHost)>>>;

pub(super) enum Part {
    Stack {
        stack: Retained<NSStackView>,
        edges: EdgeConstraints,
        axis: Axis,
        align: CrossAlign,
    },
    Scroll {
        scroll: Retained<NSScrollView>,
        doc: Retained<FlippedDoc>,
        stack: Retained<NSStackView>,
        edges: EdgeConstraints,
        auto_bottom: bool,
        focus_child: Option<usize>,
        applied_focus: Option<usize>,
        last_count: usize,
    },
    Surface {
        box_view: Retained<TelrioSurfaceBox>,
        stack: Retained<NSStackView>,
        edges: EdgeConstraints,
        axis: Axis,
        align: CrossAlign,
    },
    Text {
        field: Retained<NSTextField>,
    },
    Badge {
        box_view: Retained<NSBox>,
        label: Retained<NSTextField>,
    },
    Symbol {
        img: Retained<NSImageView>,
    },
    Button {
        btn: Retained<NSButton>,
        action_slot: Rc<RefCell<Action>>,
        _target: Retained<ActionTarget>,
    },
    Input {
        _wrapper: Retained<NSBox>,
        field: Retained<NSTextField>,
        delegate: Retained<TelrioTextDelegate>,
    },
    MultilineInput {
        wrapper: Retained<TelrioComposerBox>,
        scroll: Retained<NSScrollView>,
        tv: Retained<NSTextView>,
        placeholder_lbl: Retained<TelrioPassthroughLabel>,
        height_constraint: Retained<NSLayoutConstraint>,
        delegate: Retained<TelrioMultilineDelegate>,
    },
    Switch {
        sw: Retained<NSSwitch>,
        actions_slot: Rc<RefCell<(Action, Action)>>,
        _target: Retained<ActionTarget>,
    },
    Segmented {
        seg: Retained<NSSegmentedControl>,
        actions_slot: Rc<RefCell<Vec<Action>>>,
        _target: Retained<ActionTarget>,
    },
    PopoverPicker {
        btn: Retained<NSButton>,
        data_slot: Rc<RefCell<(String, Vec<PickerOption>)>>,
        active_popover: ActivePopoverSlot,
        _target: Retained<ActionTarget>,
    },
    MenuButton {
        btn: Retained<NSButton>,
        items_slot: Rc<RefCell<Vec<ContextMenuItem>>>,
        menu_targets: Rc<RefCell<Vec<Retained<ActionTarget>>>>,
        _target: Retained<ActionTarget>,
    },
    QrCamera {
        host: MacQrCameraHost,
    },
    Divider {
        _line: Retained<NSBox>,
    },
    Spacer {
        _filler: Retained<NSView>,
    },
}

pub(super) struct RealizedNode {
    pub(super) outer: Retained<NSView>,
    sizing: Sizing,
    size_constraints: Vec<Retained<NSLayoutConstraint>>,
    spacer_constraints: Vec<Retained<NSLayoutConstraint>>,
    cross_constraints: Vec<Retained<NSLayoutConstraint>>,
    children: Vec<NodeId>,
    pub(super) part: Part,
}

pub struct MacViewHost {
    pub(super) camera_client: Weak<TelrioClient>,
    mtm: MainThreadMarker,
    pub(super) nodes: HashMap<NodeId, RealizedNode>,
    parent_of: HashMap<NodeId, NodeId>,
    action_sink: ActionSink,
    input_sink: InputSink,
}

impl MacViewHost {
    pub fn new(mtm: MainThreadMarker, action_sink: ActionSink, input_sink: InputSink) -> Self {
        Self {
            mtm,
            camera_client: Weak::new(),
            nodes: HashMap::new(),
            parent_of: HashMap::new(),
            action_sink,
            input_sink,
        }
    }

    pub(super) fn refresh_camera(&mut self) {
        for entry in self.nodes.values_mut() {
            if let Part::QrCamera { host } = &mut entry.part {
                host.refresh();
            }
        }
    }

    pub fn mount_view(&mut self, root: &Mounted) -> Retained<NSView> {
        let root_view = self.build_subtree(root);
        self.flush_scroll_positions();
        root_view
    }

    fn build_subtree(&mut self, node: &Mounted) -> Retained<NSView> {
        let mut batch = Vec::with_capacity(node.children.len().saturating_mul(8) + 8);
        let root_view = self.build_subtree_into(node, &mut batch);
        if !batch.is_empty() {
            NSLayoutConstraint::activateConstraints(&NSArray::from_retained_slice(&batch));
        }
        root_view
    }

    fn build_subtree_into(
        &mut self,
        node: &Mounted,
        batch: &mut Vec<Retained<NSLayoutConstraint>>,
    ) -> Retained<NSView> {
        let (outer, part) = self.realize_one(node, batch);
        outer.setTranslatesAutoresizingMaskIntoConstraints(false);
        let mut entry = RealizedNode {
            outer: outer.clone(),
            sizing: node.sizing,
            size_constraints: Vec::new(),
            spacer_constraints: Vec::new(),
            cross_constraints: Vec::new(),
            children: Vec::with_capacity(node.children.len()),
            part,
        };
        collect_sizing_constraints(&mut entry, node.sizing, batch);
        self.nodes.insert(node.id, entry);

        if !node.children.is_empty() {
            let parent_stack = self.nodes.get(&node.id).map(|p| match &p.part {
                Part::Stack { stack, .. }
                | Part::Scroll { stack, .. }
                | Part::Surface { stack, .. } => stack.clone(),
                _ => unreachable!("non-container parent"),
            });
            for child in &node.children {
                let cv = self.build_subtree_into(child, batch);
                if let Some(stack) = &parent_stack {
                    stack.addArrangedSubview(&cv);
                }
                self.nodes
                    .get_mut(&node.id)
                    .unwrap()
                    .children
                    .push(child.id);
                self.parent_of.insert(child.id, node.id);
                self.collect_cross_constraints(node.id, child.id, batch);
            }
            self.collect_parent_spacers(node.id, batch);
        }
        outer
    }

    fn realize_one(
        &self,
        node: &Mounted,
        batch: &mut Vec<Retained<NSLayoutConstraint>>,
    ) -> (Retained<NSView>, Part) {
        let mtm = self.mtm;
        match &node.kind {
            Kind::Stack {
                axis,
                spacing,
                align,
                padding,
                equal_children,
            } => {
                // AppKit's `NSStackView` fails to honor perpendicular `edgeInsets` when alignment
                // is `Top` or `Bottom` (collapsing bottom padding to 0pt and doubling top slack).
                // Pinning an inset-free `NSStackView` inside a container `NSView` via real
                // AutoLayout edge constraints enforces all 4 padding edges across every axis/align.
                let wrapper = NSView::new(mtm);
                wrapper.setTranslatesAutoresizingMaskIntoConstraints(false);
                let stack = make_stack(mtm, *axis, *spacing, *align, *equal_children);
                let stack_v: Retained<NSView> = Retained::into_super(stack.clone());
                let edges = pin_edges_tracked(&stack_v, &wrapper, *padding, batch);
                (
                    wrapper,
                    Part::Stack {
                        stack,
                        edges,
                        axis: *axis,
                        align: *align,
                    },
                )
            }
            Kind::Scroll {
                spacing,
                padding,
                focus_child,
                stick_to_bottom,
            } => {
                let scroll = NSScrollView::new(mtm);
                scroll.setTranslatesAutoresizingMaskIntoConstraints(false);
                scroll.setDrawsBackground(false);
                scroll.setHasVerticalScroller(true);
                scroll.setAutohidesScrollers(true);
                scroll.setContentCompressionResistancePriority_forOrientation(
                    HUG_STRETCH,
                    NSLayoutConstraintOrientation::Vertical,
                );
                scroll.setContentCompressionResistancePriority_forOrientation(
                    HUG_STRETCH,
                    NSLayoutConstraintOrientation::Horizontal,
                );

                let doc = FlippedDoc::new(mtm);
                doc.setTranslatesAutoresizingMaskIntoConstraints(false);
                doc.setContentHuggingPriority_forOrientation(
                    HUG_STRETCH,
                    NSLayoutConstraintOrientation::Horizontal,
                );
                doc.setContentCompressionResistancePriority_forOrientation(
                    HUG_STRETCH,
                    NSLayoutConstraintOrientation::Horizontal,
                );
                let stack = make_stack(mtm, Axis::Vertical, *spacing, CrossAlign::Fill, false);
                let stack_v: Retained<NSView> = Retained::into_super(stack.clone());
                let edges = pin_edges_tracked(&stack_v, &doc, *padding, batch);
                scroll.setDocumentView(Some(&doc));

                let clip = scroll.contentView();
                batch.push(doc.leadingAnchor().constraintEqualToAnchor(&clip.leadingAnchor()));
                batch.push(doc.trailingAnchor().constraintEqualToAnchor(&clip.trailingAnchor()));
                batch.push(doc.topAnchor().constraintEqualToAnchor(&clip.topAnchor()));

                let auto_bottom = *stick_to_bottom;
                let outer: Retained<NSView> = Retained::into_super(scroll.clone());
                (
                    outer,
                    Part::Scroll {
                        scroll,
                        doc,
                        stack,
                        edges,
                        auto_bottom,
                        focus_child: *focus_child,
                        applied_focus: None,
                        last_count: 0,
                    },
                )
            }
            Kind::Surface {
                surface,
                axis,
                spacing,
                align,
                padding,
                on_click,
                context_menu,
            } => {
                let box_v = TelrioSurfaceBox::new(mtm);
                box_v.setTranslatesAutoresizingMaskIntoConstraints(false);
                apply_surface_box(&box_v, *surface);
                *box_v.ivars().on_click.borrow_mut() =
                    on_click.as_ref().map(|a| (a.clone(), Rc::clone(&self.action_sink)));
                if on_click.is_none() && box_v.ivars().hovered.replace(false) {
                    apply_surface_box(&box_v, *surface);
                }
                *box_v.ivars().context_menu.borrow_mut() = (!context_menu.is_empty())
                    .then(|| (context_menu.clone(), Rc::clone(&self.action_sink)));

                let stack = make_stack(mtm, *axis, *spacing, *align, false);
                let content = box_v.contentView().expect("NSBox contentView");
                let stack_v: Retained<NSView> = Retained::into_super(stack.clone());
                let edges = pin_edges_tracked(&stack_v, &content, *padding, batch);

                let outer = as_nsview(&box_v);
                (
                    outer,
                    Part::Surface {
                        box_view: box_v,
                        stack,
                        edges,
                        axis: *axis,
                        align: *align,
                    },
                )
            }
            Kind::Text {
                text,
                style: tstyle,
                tone,
                wraps,
                selectable,
            } => {
                let tf = if *wraps {
                    NSTextField::wrappingLabelWithString(&NSString::from_str(text), mtm)
                } else {
                    NSTextField::labelWithString(&NSString::from_str(text), mtm)
                };
                tf.setTranslatesAutoresizingMaskIntoConstraints(false);
                configure_text(&tf, text, *tstyle, *tone, *wraps, *selectable);
                tf.setContentCompressionResistancePriority_forOrientation(
                    TEXT_COMPRESS_RESIST,
                    NSLayoutConstraintOrientation::Horizontal,
                );
                tf.setContentCompressionResistancePriority_forOrientation(
                    STACK_CLIP_GUARD,
                    NSLayoutConstraintOrientation::Vertical,
                );
                let outer = as_nsview(&tf);
                (outer, Part::Text { field: tf })
            }
            Kind::Badge { text, tone, .. } => {
                let (b, lbl) = make_badge_box(
                    mtm,
                    text,
                    Padding {
                        top: 2.5,
                        right: 7.0,
                        bottom: 2.5,
                        left: 7.0,
                    },
                    batch,
                );
                style_badge(&b, &lbl, text, *tone);
                let outer = as_nsview(&b);
                (
                    outer,
                    Part::Badge {
                        box_view: b,
                        label: lbl,
                    },
                )
            }
            Kind::Symbol {
                icon,
                tone,
                point_size,
            } => {
                let iv = NSImageView::new(mtm);
                iv.setTranslatesAutoresizingMaskIntoConstraints(false);
                iv.setImageScaling(NSImageScaling::ScaleProportionallyUpOrDown);
                style_symbol_view(&iv, *icon, *tone, *point_size);
                iv.setContentHuggingPriority_forOrientation(
                    HUG_KEEP,
                    NSLayoutConstraintOrientation::Horizontal,
                );
                let outer = as_nsview(&iv);
                (outer, Part::Symbol { img: iv })
            }
            Kind::Button {
                title,
                icon,
                style: bstyle,
                action,
                enabled,
            } => {
                let btn = NSButton::new(mtm);
                btn.setTranslatesAutoresizingMaskIntoConstraints(false);
                let large = node.sizing.fixed_height.is_some_and(|h| h >= 36.0);
                style_native_button(&btn, title, *icon, *bstyle, *enabled, large);
                let action_slot = Rc::new(RefCell::new(action.clone()));
                let slot_cb = Rc::clone(&action_slot);
                let sink = Rc::clone(&self.action_sink);
                let target = ActionTarget::new(mtm, move |_| {
                    let act = slot_cb.borrow().clone();
                    sink(act);
                });
                unsafe {
                    btn.setTarget(Some(&target));
                    btn.setAction(Some(ActionTarget::sel()));
                }
                let outer = as_nsview(&btn);
                (
                    outer,
                    Part::Button {
                        btn,
                        action_slot,
                        _target: target,
                    },
                )
            }
            Kind::TextInput {
                field,
                value,
                placeholder,
                icon,
                text_style,
                centered,
                framed,
                secure,
                multiline,
                enabled,
                on_submit,
            } => {
                if *multiline {
                    let scroll = NSScrollView::new(mtm);
                    scroll.setTranslatesAutoresizingMaskIntoConstraints(false);
                    scroll.setDrawsBackground(false);
                    scroll.setHasVerticalScroller(true);
                    scroll.setHasHorizontalScroller(false);
                    scroll.setAutohidesScrollers(true);

                    let tv = NSTextView::new(mtm);
                    tv.setMinSize(NSSize::new(0.0, COMPOSER_MIN_HEIGHT - 2.0));
                    tv.setMaxSize(NSSize::new(f64::MAX, f64::MAX));
                    tv.setVerticallyResizable(true);
                    tv.setHorizontallyResizable(false);
                    tv.setAutoresizingMask(NSAutoresizingMaskOptions::ViewWidthSizable);
                    if let Some(tc) = unsafe { tv.textContainer() } {
                        tc.setContainerSize(NSSize::new(240.0, f64::MAX));
                        tc.setWidthTracksTextView(true);
                    }
                    scroll.setDocumentView(Some(&tv));
                    tv.setDrawsBackground(false);
                    tv.setRichText(false);
                    tv.setImportsGraphics(false);
                    tv.setAutomaticQuoteSubstitutionEnabled(false);
                    tv.setAutomaticDashSubstitutionEnabled(false);
                    tv.setEditable(*enabled);
                    tv.setSelectable(true);
                    tv.setFont(Some(&style::font(TextStyle::Body)));
                    tv.setTextColor(Some(&NSColor::labelColor()));
                    tv.setInsertionPointColor(Some(&NSColor::controlAccentColor()));
                    tv.setTextContainerInset(NSSize::new(6.0, 6.5));
                    tv.setString(&NSString::from_str(value));

                    let placeholder_lbl = TelrioPassthroughLabel::new_placeholder(mtm, placeholder);
                    placeholder_lbl.setHidden(!value.is_empty());

                    let box_alloc = TelrioComposerBox::alloc(mtm).set_ivars(ComposerBoxIvars {
                        scroll: scroll.clone(),
                        tv: tv.clone(),
                        height_constraint: RefCell::new(None),
                        last_width: Cell::new(0.0),
                    });
                    let wrap: Retained<TelrioComposerBox> =
                        unsafe { msg_send![super(box_alloc), init] };
                    wrap.setTranslatesAutoresizingMaskIntoConstraints(false);
                    wrap.setBoxType(NSBoxType::Custom);
                    wrap.setTitlePosition(NSTitlePosition::NoTitle);
                    let (in_fill, in_border) = style::input_field_palette(*enabled);
                    wrap.setCornerRadius(8.5);
                    wrap.setBorderWidth(1.0);
                    wrap.setBorderColor(&in_border);
                    wrap.setFillColor(&in_fill);
                    wrap.setContentViewMargins(NSSize::new(0.0, 0.0));
                    let text_col = if *enabled {
                        NSColor::labelColor()
                    } else {
                        NSColor::secondaryLabelColor()
                    };
                    tv.setTextColor(Some(&text_col));

                    let height_c = wrap
                        .heightAnchor()
                        .constraintEqualToConstant(COMPOSER_MIN_HEIGHT);
                    height_c.setPriority(STACK_CLIP_GUARD);
                    batch.push(height_c.clone());
                    *wrap.ivars().height_constraint.borrow_mut() = Some(height_c.clone());

                    let content = wrap.contentView().expect("composer wrapper contentView");
                    let scroll_v: Retained<NSView> = Retained::into_super(scroll.clone());
                    pin_edges_into(&scroll_v, &content, Padding::ZERO, batch);

                    let ph_v: Retained<NSView> =
                        Retained::into_super(Retained::into_super(Retained::into_super(
                            placeholder_lbl.clone(),
                        )));
                    ph_v.setTranslatesAutoresizingMaskIntoConstraints(false);
                    content.addSubview(&ph_v);
                    batch.push(
                        ph_v.leadingAnchor()
                            .constraintEqualToAnchor_constant(&content.leadingAnchor(), 11.0),
                    );
                    batch.push(
                        ph_v.trailingAnchor()
                            .constraintLessThanOrEqualToAnchor_constant(&content.trailingAnchor(), -10.0),
                    );
                    batch.push(
                        ph_v.topAnchor()
                            .constraintEqualToAnchor_constant(&content.topAnchor(), 6.5),
                    );

                    let submit_pair = on_submit
                        .as_ref()
                        .map(|a| (a.clone(), Rc::clone(&self.action_sink)));
                    let del_alloc = TelrioMultilineDelegate::alloc(mtm).set_ivars(
                        MultilineDelegateIvars {
                            field_id: *field,
                            scroll: scroll.clone(),
                            tv: tv.clone(),
                            placeholder_lbl: placeholder_lbl.clone(),
                            height_constraint: height_c.clone(),
                            input_sink: Rc::clone(&self.input_sink),
                            submit_action: RefCell::new(submit_pair),
                            in_change: Cell::new(false),
                        },
                    );
                    let del: Retained<TelrioMultilineDelegate> =
                        unsafe { msg_send![super(del_alloc), init] };
                    tv.setDelegate(Some(ProtocolObject::from_ref(&*del)));

                    let outer: Retained<NSView> =
                        Retained::into_super(Retained::into_super(wrap.clone()));
                    return (
                        outer,
                        Part::MultilineInput {
                            wrapper: wrap,
                            scroll,
                            tv,
                            placeholder_lbl,
                            height_constraint: height_c,
                            delegate: del,
                        },
                    );
                }
                let wrap = NSBox::new(mtm);
                wrap.setTranslatesAutoresizingMaskIntoConstraints(false);
                wrap.setBoxType(NSBoxType::Custom);
                wrap.setTitlePosition(NSTitlePosition::NoTitle);
                wrap.setCornerRadius(7.5);
                if *framed {
                    let (in_fill, in_border) = style::input_field_palette(*enabled);
                    wrap.setBorderWidth(1.0);
                    wrap.setBorderColor(&in_border);
                    wrap.setFillColor(&in_fill);
                } else {
                    wrap.setBorderWidth(0.0);
                    wrap.setFillColor(&NSColor::clearColor());
                }
                wrap.setContentViewMargins(NSSize::new(0.0, 0.0));
                let target_h = node.sizing.fixed_height.unwrap_or(32.0);
                let single_h = wrap.heightAnchor().constraintEqualToConstant(target_h);
                single_h.setPriority(STACK_CLIP_GUARD);
                batch.push(single_h);

                let row = make_stack(mtm, Axis::Horizontal, 6.0, CrossAlign::Center, false);
                if let Some(ic) = icon {
                    let iv = NSImageView::new(mtm);
                    style_symbol_view(&iv, *ic, Tone::Tertiary, 12.5);
                    iv.setContentHuggingPriority_forOrientation(
                        HUG_KEEP,
                        NSLayoutConstraintOrientation::Horizontal,
                    );
                    row.addArrangedSubview(&iv);
                }

                let tf: Retained<NSTextField> = if *secure {
                    Retained::into_super(NSSecureTextField::new(mtm))
                } else {
                    NSTextField::new(mtm)
                };
                tf.setTranslatesAutoresizingMaskIntoConstraints(false);
                tf.setEditable(*enabled);
                tf.setEnabled(*enabled);
                tf.setSelectable(true);
                tf.setBezeled(false);
                tf.setDrawsBackground(false);
                tf.setFocusRingType(NSFocusRingType::None);
                tf.setUsesSingleLineMode(true);
                tf.setLineBreakMode(NSLineBreakMode::ByClipping);
                if *centered {
                    tf.setAlignment(NSTextAlignment::Center);
                }
                if let Some(cell) = tf.cell() {
                    cell.setWraps(false);
                    cell.setScrollable(true);
                }
                tf.setFont(Some(&style::font(*text_style)));
                let text_col = if *enabled {
                    NSColor::labelColor()
                } else {
                    NSColor::secondaryLabelColor()
                };
                tf.setTextColor(Some(&text_col));
                tf.setPlaceholderString(Some(&NSString::from_str(placeholder)));
                tf.setStringValue(&NSString::from_str(value));
                tf.setContentHuggingPriority_forOrientation(
                    HUG_STRETCH,
                    NSLayoutConstraintOrientation::Horizontal,
                );
                tf.setContentCompressionResistancePriority_forOrientation(
                    250.0,
                    NSLayoutConstraintOrientation::Horizontal,
                );
                row.addArrangedSubview(&tf);

                let content = wrap.contentView().expect("input wrapper contentView");
                let row_v: Retained<NSView> = Retained::into_super(row);
                let in_pad = if *framed {
                    Padding::xy(10.0, 5.0)
                } else {
                    Padding::xy(4.0, 2.0)
                };
                pin_edges_into(&row_v, &content, in_pad, batch);

                let submit_pair = on_submit
                    .as_ref()
                    .map(|a| (a.clone(), Rc::clone(&self.action_sink)));
                let del = TelrioTextDelegate::new(
                    mtm,
                    *field,
                    Rc::clone(&self.input_sink),
                    Rc::clone(&self.action_sink),
                    submit_pair,
                );
                unsafe {
                    tf.setDelegate(Some(ProtocolObject::from_ref(&*del)));
                }

                let outer: Retained<NSView> = Retained::into_super(wrap.clone());
                (
                    outer,
                    Part::Input {
                        _wrapper: wrap,
                        field: tf,
                        delegate: del,
                    },
                )
            }
            Kind::Switch {
                on,
                action_on,
                action_off,
                enabled,
            } => {
                let sw = NSSwitch::new(mtm);
                sw.setTranslatesAutoresizingMaskIntoConstraints(false);
                sw.setEnabled(*enabled);
                sw.setState(if *on {
                    NSControlStateValueOn
                } else {
                    NSControlStateValueOff
                });
                let actions_slot =
                    Rc::new(RefCell::new((action_on.clone(), action_off.clone())));
                let slot_cb = Rc::clone(&actions_slot);
                let sink = Rc::clone(&self.action_sink);
                let target = ActionTarget::new(mtm, move |sender| {
                    let state: isize = unsafe { msg_send![sender, state] };
                    let (a_on, a_off) = slot_cb.borrow().clone();
                    sink(if state == NSControlStateValueOn {
                        a_on
                    } else {
                        a_off
                    });
                });
                unsafe {
                    sw.setTarget(Some(&target));
                    sw.setAction(Some(ActionTarget::sel()));
                }
                let outer = as_nsview(&sw);
                (
                    outer,
                    Part::Switch {
                        sw,
                        actions_slot,
                        _target: target,
                    },
                )
            }
            Kind::Segmented {
                labels,
                selected,
                actions,
                enabled,
            } => {
                let seg = NSSegmentedControl::new(mtm);
                seg.setTranslatesAutoresizingMaskIntoConstraints(false);
                seg.setSegmentStyle(NSSegmentStyle::Automatic);
                seg.setTrackingMode(NSSegmentSwitchTracking::SelectOne);
                sync_native_segmented(&seg, labels, *selected, *enabled);

                let actions_slot = Rc::new(RefCell::new(actions.clone()));
                let slot_cb = Rc::clone(&actions_slot);
                let sink = Rc::clone(&self.action_sink);
                let target = ActionTarget::new(mtm, move |sender| {
                    let idx: isize = unsafe { msg_send![sender, selectedSegment] };
                    if let Ok(u) = usize::try_from(idx) {
                        let act_opt = slot_cb.borrow().get(u).cloned();
                        if let Some(act) = act_opt {
                            sink(act);
                        }
                    }
                });
                unsafe {
                    seg.setTarget(Some(&target));
                    seg.setAction(Some(ActionTarget::sel()));
                }
                seg.setContentHuggingPriority_forOrientation(
                    HUG_KEEP,
                    NSLayoutConstraintOrientation::Horizontal,
                );
                seg.setContentCompressionResistancePriority_forOrientation(
                    CONTROL_COMPRESS_RESIST,
                    NSLayoutConstraintOrientation::Horizontal,
                );
                let outer = as_nsview(&seg);
                (
                    outer,
                    Part::Segmented {
                        seg,
                        actions_slot,
                        _target: target,
                    },
                )
            }
            Kind::PopoverPicker {
                heading,
                label,
                icon,
                style: bstyle,
                options,
                enabled,
            } => {
                let btn = NSButton::new(mtm);
                btn.setTranslatesAutoresizingMaskIntoConstraints(false);
                let large = node.sizing.fixed_height.is_some_and(|h| h >= 36.0);
                style_native_button(&btn, label, *icon, *bstyle, *enabled, large);
                let data_slot = Rc::new(RefCell::new((heading.clone(), options.clone())));
                let active_popover: ActivePopoverSlot = Rc::new(RefCell::new(None));
                let slot_cb = Rc::clone(&data_slot);
                let pop_cb = Rc::clone(&active_popover);
                let sink = Rc::clone(&self.action_sink);
                let btn_cb = btn.clone();
                let target = ActionTarget::new(mtm, move |_| {
                    let (hdr, opts) = slot_cb.borrow().clone();
                    open_picker_popover(mtm, &btn_cb, &hdr, &opts, &sink, &pop_cb);
                });
                unsafe {
                    btn.setTarget(Some(&target));
                    btn.setAction(Some(ActionTarget::sel()));
                }
                let outer = as_nsview(&btn);
                (
                    outer,
                    Part::PopoverPicker {
                        btn,
                        data_slot,
                        active_popover,
                        _target: target,
                    },
                )
            }
            Kind::MenuButton {
                title,
                icon,
                style: bstyle,
                items,
                enabled,
            } => {
                let btn = NSButton::new(mtm);
                btn.setTranslatesAutoresizingMaskIntoConstraints(false);
                let large = node.sizing.fixed_height.is_some_and(|h| h >= 36.0);
                style_native_button(&btn, title, *icon, *bstyle, *enabled, large);
                let items_slot = Rc::new(RefCell::new(items.clone()));
                let menu_targets: Rc<RefCell<Vec<Retained<ActionTarget>>>> =
                    Rc::new(RefCell::new(Vec::new()));
                let slot_cb = Rc::clone(&items_slot);
                let targets_cb = Rc::clone(&menu_targets);
                let sink = Rc::clone(&self.action_sink);
                let btn_cb = btn.clone();
                let target = ActionTarget::new(mtm, move |_| {
                    let cur_items = slot_cb.borrow().clone();
                    if cur_items.is_empty() {
                        return;
                    }
                    let (menu, targets) = build_context_nsmenu(mtm, &cur_items, &sink);
                    *targets_cb.borrow_mut() = targets;
                    let loc = NSPoint::new(0.0, btn_cb.bounds().size.height + 4.0);
                    menu.popUpMenuPositioningItem_atLocation_inView(None, loc, Some(&btn_cb));
                });
                unsafe {
                    btn.setTarget(Some(&target));
                    btn.setAction(Some(ActionTarget::sel()));
                }
                let outer = as_nsview(&btn);
                (
                    outer,
                    Part::MenuButton {
                        btn,
                        items_slot,
                        menu_targets,
                        _target: target,
                    },
                )
            }
            Kind::QrCamera { device_id, active } => {
                let host = MacQrCameraHost::new(mtm, self.camera_client.clone(), device_id, *active);
                let outer = host.root.clone();
                (outer, Part::QrCamera { host })
            }
            Kind::Divider => {
                let line = NSBox::new(mtm);
                line.setTranslatesAutoresizingMaskIntoConstraints(false);
                line.setBoxType(NSBoxType::Custom);
                line.setTitlePosition(NSTitlePosition::NoTitle);
                line.setBorderWidth(0.0);
                line.setFillColor(&NSColor::separatorColor());
                let outer: Retained<NSView> = Retained::into_super(line.clone());
                (outer, Part::Divider { _line: line })
            }
            Kind::Spacer => {
                let filler = FillerView::new_view(mtm);
                (filler.clone(), Part::Spacer { _filler: filler })
            }
        }
    }

    fn insert_child_view(
        &mut self,
        parent_id: NodeId,
        index: usize,
        child_id: NodeId,
        child_view: &NSView,
    ) {
        let parent_stack = self.nodes.get(&parent_id).map(|p| match &p.part {
            Part::Stack { stack, .. }
            | Part::Scroll { stack, .. }
            | Part::Surface { stack, .. } => stack.clone(),
            _ => unreachable!("non-container parent"),
        });
        let Some(stack) = parent_stack else {
            return;
        };

        let cur_len = self.nodes[&parent_id].children.len();
        let pos = index.min(cur_len);
        stack.insertArrangedSubview_atIndex(child_view, pos as isize);
        self.nodes
            .get_mut(&parent_id)
            .unwrap()
            .children
            .insert(pos, child_id);
        self.parent_of.insert(child_id, parent_id);
        self.sync_cross_constraint(parent_id, child_id);
        self.sync_parent_spacers(parent_id);
    }

    /// Ensure multiple sibling `Part::Spacer` views inside the same stack share equal length
    /// along the stack axis so centered hero layouts never collapse into one-sided slack.
    fn sync_parent_spacers(&mut self, parent_id: NodeId) {
        let mut batch = Vec::new();
        self.collect_parent_spacers(parent_id, &mut batch);
        if !batch.is_empty() {
            NSLayoutConstraint::activateConstraints(&NSArray::from_retained_slice(&batch));
        }
    }

    fn collect_parent_spacers(
        &mut self,
        parent_id: NodeId,
        batch: &mut Vec<Retained<NSLayoutConstraint>>,
    ) {
        let Some((p_axis, child_ids)) = self.nodes.get_mut(&parent_id).and_then(|p| {
            for c in p.spacer_constraints.drain(..) {
                c.setActive(false);
            }
            let axis = match &p.part {
                Part::Stack { axis, .. } | Part::Surface { axis, .. } => *axis,
                Part::Scroll { .. } => Axis::Vertical,
                _ => return None,
            };
            Some((axis, p.children.clone()))
        }) else {
            return;
        };

        let spacers: Vec<Retained<NSView>> = child_ids
            .into_iter()
            .filter_map(|cid| {
                let n = self.nodes.get(&cid)?;
                matches!(n.part, Part::Spacer { .. }).then(|| n.outer.clone())
            })
            .collect();
        if spacers.len() < 2 {
            return;
        }
        let first = &spacers[0];
        let mut built = Vec::with_capacity(spacers.len() - 1);
        for other in &spacers[1..] {
            let c = match p_axis {
                Axis::Vertical => other
                    .heightAnchor()
                    .constraintEqualToAnchor(&first.heightAnchor()),
                Axis::Horizontal => other
                    .widthAnchor()
                    .constraintEqualToAnchor(&first.widthAnchor()),
            };
            c.setPriority(999.0);
            batch.push(c.clone());
            built.push(c);
        }
        if let Some(p) = self.nodes.get_mut(&parent_id) {
            p.spacer_constraints = built;
        }
    }

    fn sync_cross_constraint(&mut self, parent_id: NodeId, child_id: NodeId) {
        let mut batch = Vec::with_capacity(2);
        self.collect_cross_constraints(parent_id, child_id, &mut batch);
        if !batch.is_empty() {
            NSLayoutConstraint::activateConstraints(&NSArray::from_retained_slice(&batch));
        }
    }

    fn collect_cross_constraints(
        &mut self,
        parent_id: NodeId,
        child_id: NodeId,
        batch: &mut Vec<Retained<NSLayoutConstraint>>,
    ) {
        let parent_info = self.nodes.get(&parent_id).and_then(|p| match &p.part {
            Part::Stack {
                stack, axis, align, ..
            } => Some((stack.clone(), *axis, *align)),
            Part::Scroll { stack, .. } => Some((stack.clone(), Axis::Vertical, CrossAlign::Fill)),
            Part::Surface {
                stack, axis, align, ..
            } => Some((stack.clone(), *axis, *align)),
            _ => None,
        });
        let Some((stack, p_axis, p_align)) = parent_info else {
            return;
        };
        if let Some(child_entry) = self.nodes.get_mut(&child_id) {
            for old_c in child_entry.cross_constraints.drain(..) {
                old_c.setActive(false);
            }
            match p_axis {
                Axis::Vertical if p_align == CrossAlign::Fill || child_entry.sizing.expand_x => {
                    if child_entry.sizing.max_width.is_some() {
                        // A max-width child inside a stretching container grows up to
                        // `min(max_width, stack.width)` without pulling `stack.width` down.
                        let bound = child_entry
                            .outer
                            .widthAnchor()
                            .constraintLessThanOrEqualToAnchor(&stack.widthAnchor());
                        bound.setPriority(999.0);

                        let stretch = child_entry
                            .outer
                            .widthAnchor()
                            .constraintEqualToAnchor(&stack.widthAnchor());
                        stretch.setPriority(250.0);
                        batch.push(bound.clone());
                        batch.push(stretch.clone());
                        child_entry.cross_constraints.push(bound);
                        child_entry.cross_constraints.push(stretch);
                    } else {
                        let c = child_entry
                            .outer
                            .widthAnchor()
                            .constraintEqualToAnchor(&stack.widthAnchor());
                        c.setPriority(999.0);
                        batch.push(c.clone());
                        child_entry.cross_constraints.push(c);
                    }
                }
                Axis::Vertical if child_entry.sizing.fixed_width.is_none() => {
                    let bound = child_entry
                        .outer
                        .widthAnchor()
                        .constraintLessThanOrEqualToAnchor(&stack.widthAnchor());
                    bound.setPriority(999.0);
                    batch.push(bound.clone());
                    child_entry.cross_constraints.push(bound);
                }
                Axis::Horizontal if p_align == CrossAlign::Fill && child_entry.sizing.expand_y => {
                    let c = child_entry
                        .outer
                        .heightAnchor()
                        .constraintEqualToAnchor(&stack.heightAnchor());
                    c.setPriority(999.0);
                    batch.push(c.clone());
                    child_entry.cross_constraints.push(c);
                }
                _ => {}
            }
        }
    }

    pub fn flush_scroll_positions(&mut self) {
        let mut focus_targets: Vec<(NodeId, NodeId)> = Vec::new();
        for (&nid, entry) in &mut self.nodes {
            let cur_len = entry.children.len();
            if let Part::Scroll {
                scroll,
                doc,
                auto_bottom,
                focus_child,
                applied_focus,
                last_count,
                ..
            } = &mut entry.part
            {
                if let Some(target_idx) = *focus_child {
                    if *applied_focus != Some(target_idx) {
                        *applied_focus = Some(target_idx);
                        *last_count = cur_len;
                        if let Some(&cid) = entry.children.get(target_idx) {
                            focus_targets.push((nid, cid));
                        }
                    }
                } else {
                    *applied_focus = None;
                    if *auto_bottom && cur_len != *last_count {
                        *last_count = cur_len;
                        if cur_len > 0 {
                            if let Some(win) = scroll.window() {
                                win.layoutIfNeeded();
                            } else if scroll.bounds().size.width > 0.0 {
                                scroll.layoutSubtreeIfNeeded();
                            }
                            let doc_h = doc.bounds().size.height;
                            let clip_h = scroll.contentView().bounds().size.height;
                            if doc_h > clip_h && clip_h > 0.0 {
                                doc.scrollPoint(NSPoint::new(0.0, doc_h - clip_h));
                            }
                        }
                    }
                }
            }
        }

        for (scroll_id, child_id) in focus_targets {
            let child_view = self.nodes.get(&child_id).map(|e| e.outer.clone());
            if let (
                Some(cv),
                Some(Part::Scroll {
                    scroll, doc, ..
                }),
            ) = (child_view, self.nodes.get(&scroll_id).map(|e| &e.part))
            {
                if let Some(win) = scroll.window() {
                    win.layoutIfNeeded();
                } else if scroll.bounds().size.width > 0.0 {
                    scroll.layoutSubtreeIfNeeded();
                }
                let doc_h = doc.bounds().size.height;
                let clip_h = scroll.contentView().bounds().size.height;
                if doc_h > clip_h && clip_h > 0.0 {
                    let rect = cv.convertRect_toView(cv.bounds(), Some(doc));
                    let centered_y = (rect.origin.y + rect.size.height * 0.5 - clip_h * 0.5)
                        .clamp(0.0, (doc_h - clip_h).max(0.0));
                    doc.scrollPoint(NSPoint::new(0.0, centered_y));
                }
            }
        }
    }

    pub fn apply_patches(&mut self, patches: Vec<Patch>) {
        if patches.is_empty() {
            return;
        }
        for patch in patches {
            match patch {
                Patch::Update { id, sizing, kind } => {
                    let mut refresh_cross = None;
                    if let Some(entry) = self.nodes.get_mut(&id) {
                        if let Some(sz) = sizing {
                            entry.sizing = sz;
                            apply_sizing_constraints(entry, sz);
                            refresh_cross = self.parent_of.get(&id).copied();
                        }
                        let large = entry.sizing.fixed_height.is_some_and(|h| h >= 36.0);
                        if let Some(k) = kind {
                            update_part(&mut entry.part, k, large, &self.action_sink);
                        }
                    }
                    if let Some(pid) = refresh_cross {
                        self.sync_cross_constraint(pid, id);
                    }
                }
                Patch::Remove { parent, id } => {
                    self.detach_from_parent(parent, id);
                    self.remove_subtree(id);
                }
                Patch::Insert {
                    parent,
                    index,
                    node,
                } => {
                    let view = self.build_subtree(&node);
                    self.insert_child_view(parent, index, node.id, &view);
                }
                Patch::Replace { old, node } => {
                    if let Some(pid) = self.parent_of.get(&old).copied() {
                        let idx = self
                            .nodes
                            .get(&pid)
                            .and_then(|p| p.children.iter().position(|&c| c == old))
                            .unwrap_or(0);
                        self.detach_from_parent(pid, old);
                        self.remove_subtree(old);
                        let new_v = self.build_subtree(&node);
                        self.insert_child_view(pid, idx, node.id, &new_v);
                    } else {
                        let host_superview = self
                            .nodes
                            .get(&old)
                            .and_then(|e| unsafe { e.outer.superview() });
                        self.remove_subtree(old);
                        let new_v = self.build_subtree(&node);
                        if let Some(sv) = host_superview {
                            pin_edges(&new_v, &sv, Padding::ZERO);
                        }
                    }
                }
            }
        }
        self.flush_scroll_positions();
    }

    pub fn realized_texts(&self) -> Vec<String> {
        let mut out = Vec::with_capacity(self.nodes.len());
        for entry in self.nodes.values() {
            match &entry.part {
                Part::Text { field } => out.push(field.stringValue().to_string()),
                Part::Badge { label, .. } => out.push(label.stringValue().to_string()),
                Part::Button { btn, .. }
                | Part::PopoverPicker { btn, .. }
                | Part::MenuButton { btn, .. } => {
                    out.push(btn.title().to_string());
                }
                _ => {}
            }
        }
        out
    }

    pub fn focus_input(&self, window: &NSWindow, target: InputFieldId) -> bool {
        for entry in self.nodes.values() {
            if let Part::Input {
                field, delegate, ..
            } = &entry.part
            {
                if delegate.ivars().field_id == target {
                    window.makeFirstResponder(Some(field));
                    unsafe { field.selectText(None) };
                    return true;
                }
            }
        }
        false
    }

    fn detach_from_parent(&mut self, parent_id: NodeId, child_id: NodeId) {
        let child_v = self.nodes.get(&child_id).map(|c| c.outer.clone());
        if let (Some(p), Some(cv)) = (self.nodes.get_mut(&parent_id), child_v) {
            p.children.retain(|&c| c != child_id);
            match &p.part {
                Part::Stack { stack, .. }
                | Part::Scroll { stack, .. }
                | Part::Surface { stack, .. } => {
                    stack.removeArrangedSubview(&cv);
                    cv.removeFromSuperview();
                }
                _ => {}
            }
        }
        self.parent_of.remove(&child_id);
        self.sync_parent_spacers(parent_id);
    }

    fn remove_subtree(&mut self, id: NodeId) {
        let kids = self
            .nodes
            .get(&id)
            .map(|n| n.children.clone())
            .unwrap_or_default();
        for k in kids {
            self.remove_subtree(k);
        }
        self.parent_of.remove(&id);
        if let Some(mut entry) = self.nodes.remove(&id) {
            if let Part::PopoverPicker { active_popover, .. } = &entry.part {
                if let Some((pop, _)) = active_popover.borrow_mut().take() {
                    pop.close();
                }
            }
            if let Part::Stack { edges, .. }
            | Part::Scroll { edges, .. }
            | Part::Surface { edges, .. } = &entry.part
            {
                edges.deactivate();
            }
            for c in entry.size_constraints.drain(..) {
                c.setActive(false);
            }
            for sc in entry.spacer_constraints.drain(..) {
                sc.setActive(false);
            }
            for cc in entry.cross_constraints.drain(..) {
                cc.setActive(false);
            }
            entry.outer.removeFromSuperview();
            let _ = &entry.part;
        }
    }
}

fn apply_sizing_constraints(entry: &mut RealizedNode, sz: Sizing) {
    let mut batch = Vec::with_capacity(4);
    collect_sizing_constraints(entry, sz, &mut batch);
    if !batch.is_empty() {
        NSLayoutConstraint::activateConstraints(&NSArray::from_retained_slice(&batch));
    }
}

fn collect_sizing_constraints(
    entry: &mut RealizedNode,
    sz: Sizing,
    batch: &mut Vec<Retained<NSLayoutConstraint>>,
) {
    for c in entry.size_constraints.drain(..) {
        c.setActive(false);
    }
    let v = &entry.outer;
    if let Some(w) = sz.fixed_width {
        let c = v.widthAnchor().constraintEqualToConstant(w);
        c.setPriority(STACK_CLIP_GUARD);
        batch.push(c.clone());
        entry.size_constraints.push(c);
    }
    if let Some(h) = sz.fixed_height {
        let c = v.heightAnchor().constraintEqualToConstant(h);
        c.setPriority(STACK_CLIP_GUARD);
        batch.push(c.clone());
        entry.size_constraints.push(c);
    }
    if let Some(min_w) = sz.min_width {
        let c = v.widthAnchor().constraintGreaterThanOrEqualToConstant(min_w);
        c.setPriority(STACK_CLIP_GUARD);
        batch.push(c.clone());
        entry.size_constraints.push(c);
    }
    if let Some(max_w) = sz.max_width {
        let c = v.widthAnchor().constraintLessThanOrEqualToConstant(max_w);
        c.setPriority(STACK_CLIP_GUARD);
        batch.push(c.clone());
        entry.size_constraints.push(c);
    }
    v.setContentHuggingPriority_forOrientation(
        if sz.expand_x { HUG_STRETCH } else { HUG_KEEP },
        NSLayoutConstraintOrientation::Horizontal,
    );
    v.setContentHuggingPriority_forOrientation(
        if sz.expand_y { HUG_STRETCH } else { 260.0 },
        NSLayoutConstraintOrientation::Vertical,
    );
    if let Part::Stack { stack, .. } | Part::Surface { stack, .. } = &entry.part {
        stack.setHuggingPriority_forOrientation(
            if sz.expand_x { HUG_STRETCH } else { 250.0 },
            NSLayoutConstraintOrientation::Horizontal,
        );
        stack.setHuggingPriority_forOrientation(
            if sz.expand_y { HUG_STRETCH } else { 250.0 },
            NSLayoutConstraintOrientation::Vertical,
        );
    }
    if matches!(entry.part, Part::Scroll { .. }) {
        v.setContentCompressionResistancePriority_forOrientation(
            HUG_STRETCH,
            NSLayoutConstraintOrientation::Vertical,
        );
        v.setContentCompressionResistancePriority_forOrientation(
            HUG_STRETCH,
            NSLayoutConstraintOrientation::Horizontal,
        );
    } else if sz.expand_y {
        v.setContentCompressionResistancePriority_forOrientation(
            240.0,
            NSLayoutConstraintOrientation::Vertical,
        );
    }
}

fn update_part(part: &mut Part, kind: Kind, large: bool, action_sink: &ActionSink) {
    match (part, kind) {
        (
            Part::Stack { stack, edges, .. },
            Kind::Stack {
                spacing, padding, ..
            },
        ) => {
            stack.setSpacing(spacing);
            edges.set_padding(padding);
        }
        (
            Part::Scroll {
                stack,
                edges,
                auto_bottom,
                focus_child: fc_slot,
                ..
            },
            Kind::Scroll {
                spacing,
                padding,
                focus_child,
                stick_to_bottom,
            },
        ) => {
            stack.setSpacing(spacing);
            edges.set_padding(padding);
            *auto_bottom = stick_to_bottom;
            *fc_slot = focus_child;
        }
        (
            Part::Surface {
                box_view,
                stack,
                edges,
                ..
            },
            Kind::Surface {
                surface,
                spacing,
                padding,
                on_click,
                context_menu,
                ..
            },
        ) => {
            *box_view.ivars().on_click.borrow_mut() =
                on_click.map(|a| (a, Rc::clone(action_sink)));
            if box_view.ivars().on_click.borrow().is_none() {
                box_view.ivars().hovered.set(false);
            }
            apply_surface_box(box_view, surface);
            stack.setSpacing(spacing);
            edges.set_padding(padding);
            *box_view.ivars().context_menu.borrow_mut() =
                (!context_menu.is_empty()).then(|| (context_menu, Rc::clone(action_sink)));
        }
        (
            Part::Text { field },
            Kind::Text {
                text,
                style: tstyle,
                tone,
                wraps,
                selectable,
            },
        ) => {
            configure_text(field, &text, tstyle, tone, wraps, selectable);
        }
        (Part::Badge { box_view, label }, Kind::Badge { text, tone, .. }) => {
            style_badge(box_view, label, &text, tone);
        }
        (
            Part::Symbol { img },
            Kind::Symbol {
                icon,
                tone,
                point_size,
            },
        ) => {
            style_symbol_view(img, icon, tone, point_size);
        }
        (
            Part::Button {
                btn, action_slot, ..
            },
            Kind::Button {
                title,
                icon,
                style: bstyle,
                action,
                enabled,
            },
        ) => {
            style_native_button(btn, &title, icon, bstyle, enabled, large);
            *action_slot.borrow_mut() = action;
        }
        (
            Part::Input {
                _wrapper,
                field,
                delegate,
            },
            Kind::TextInput {
                value,
                placeholder,
                text_style,
                framed,
                enabled,
                on_submit,
                ..
            },
        ) => {
            if !enabled && field.currentEditor().is_some() {
                if let Some(win) = field.window() {
                    win.makeFirstResponder(None);
                }
            }
            if field.isEditable() != enabled {
                field.setEditable(enabled);
            }
            if field.isEnabled() != enabled {
                field.setEnabled(enabled);
            }
            if framed {
                let (in_fill, in_border) = style::input_field_palette(enabled);
                _wrapper.setFillColor(&in_fill);
                _wrapper.setBorderColor(&in_border);
            }
            let text_col = if enabled {
                NSColor::labelColor()
            } else {
                NSColor::secondaryLabelColor()
            };
            field.setTextColor(Some(&text_col));
            let next_font = style::font(text_style);
            field.setFont(Some(&next_font));
            if let Some(editor) = field.currentEditor() {
                editor.setFont(Some(&next_font));
            }
            let cur_ph = field
                .placeholderString()
                .map(|s| s.to_string())
                .unwrap_or_default();
            if cur_ph != placeholder {
                field.setPlaceholderString(Some(&NSString::from_str(&placeholder)));
            }
            let has_editor = field.currentEditor().is_some();
            let is_esim_manual = matches!(
                delegate.ivars().field_id,
                InputFieldId::EsimSmdp | InputFieldId::EsimActivationCode
            );
            // Never overwrite active InputMethodKit composition unless programmatically cleared/split
            if (!delegate.ivars().in_change.get() || is_esim_manual)
                && (!has_editor || value.is_empty() || is_esim_manual)
                && field.stringValue().to_string() != value
            {
                let ns = NSString::from_str(&value);
                field.setStringValue(&ns);
                if let Some(editor) = field.currentEditor() {
                    editor.setString(&ns);
                    editor.setSelectedRange(NSRange::new(ns.length(), 0));
                }
            }
            *delegate.ivars().submit_action.borrow_mut() =
                on_submit.map(|a| (a, Rc::clone(action_sink)));
        }
        (
            Part::MultilineInput {
                wrapper,
                scroll,
                tv,
                placeholder_lbl,
                height_constraint,
                delegate,
            },
            Kind::TextInput {
                value,
                placeholder,
                enabled,
                on_submit,
                ..
            },
        ) => {
            if !enabled {
                if let Some(win) = tv.window() {
                    let is_resp = win
                        .firstResponder()
                        .is_some_and(|r| std::ptr::eq(Retained::as_ptr(&r).cast::<()>(), Retained::as_ptr(tv).cast::<()>()));
                    if is_resp {
                        win.makeFirstResponder(None);
                    }
                }
            }
            if tv.isEditable() != enabled {
                tv.setEditable(enabled);
            }
            let (in_fill, in_border) = style::input_field_palette(enabled);
            wrapper.setFillColor(&in_fill);
            wrapper.setBorderColor(&in_border);
            let text_col = if enabled {
                NSColor::labelColor()
            } else {
                NSColor::secondaryLabelColor()
            };
            tv.setTextColor(Some(&text_col));
            if placeholder_lbl.stringValue().to_string() != placeholder {
                placeholder_lbl.setStringValue(&NSString::from_str(&placeholder));
            }
            let has_marked: Bool = unsafe { msg_send![&**tv, hasMarkedText] };
            if !delegate.ivars().in_change.get()
                && !has_marked.as_bool()
                && tv.string().to_string() != value
            {
                let ns = NSString::from_str(&value);
                tv.setString(&ns);
                tv.setSelectedRange(NSRange::new(ns.length(), 0));
                sync_multiline_composer_height(tv, scroll, height_constraint);
            }
            placeholder_lbl.setHidden(!tv.string().is_empty());
            *delegate.ivars().submit_action.borrow_mut() =
                on_submit.map(|a| (a, Rc::clone(action_sink)));
        }
        (
            Part::Switch {
                sw, actions_slot, ..
            },
            Kind::Switch {
                on,
                action_on,
                action_off,
                enabled,
            },
        ) => {
            let wanted = if on {
                NSControlStateValueOn
            } else {
                NSControlStateValueOff
            };
            if sw.state() != wanted {
                sw.setState(wanted);
            }
            if sw.isEnabled() != enabled {
                sw.setEnabled(enabled);
            }
            *actions_slot.borrow_mut() = (action_on, action_off);
        }
        (
            Part::Segmented {
                seg, actions_slot, ..
            },
            Kind::Segmented {
                labels,
                selected,
                actions,
                enabled,
            },
        ) => {
            sync_native_segmented(seg, &labels, selected, enabled);
            *actions_slot.borrow_mut() = actions;
        }
        (
            Part::PopoverPicker { btn, data_slot, .. },
            Kind::PopoverPicker {
                heading,
                label,
                icon,
                style,
                options,
                enabled,
            },
        ) => {
            style_native_button(btn, &label, icon, style, enabled, large);
            *data_slot.borrow_mut() = (heading, options);
        }
        (
            Part::MenuButton {
                btn,
                items_slot,
                menu_targets,
                ..
            },
            Kind::MenuButton {
                title,
                icon,
                style,
                items,
                enabled,
            },
        ) => {
            style_native_button(btn, &title, icon, style, enabled, large);
            *items_slot.borrow_mut() = items;
            menu_targets.borrow_mut().clear();
        }
        (Part::QrCamera { host }, Kind::QrCamera { device_id, active }) => {
            host.sync(&device_id, active);
        }
        (Part::Divider { .. }, Kind::Divider) => {}
        (Part::Spacer { .. }, Kind::Spacer) => {}
        _ => {}
    }
}

fn open_picker_popover(
    mtm: MainThreadMarker,
    anchor_btn: &NSButton,
    heading: &str,
    options: &[PickerOption],
    sink: &ActionSink,
    active_slot: &ActivePopoverSlot,
) {
    if let Some((prev, _)) = active_slot.borrow_mut().take() {
        let was_shown = prev.isShown();
        prev.close();
        if was_shown {
            return;
        }
    }
    if options.is_empty() {
        return;
    }

    let pop_width = 280.0_f64;
    let row_width = pop_width - 20.0;

    let option_rows: Vec<Node> = options
        .iter()
        .map(|opt| {
            let mut text_items = vec![Node::text(&opt.title, TextStyle::BodyMedium, Tone::Default)];
            if !opt.subtitle.is_empty() {
                text_items.push(Node::text(&opt.subtitle, TextStyle::Caption, Tone::Secondary));
            }
            let mut row_items = vec![
                Node::symbol(
                    Icon::CircleFill,
                    if opt.ready { Tone::Success } else { Tone::Warning },
                    8.5,
                ),
                Node::col(2.0, CrossAlign::Leading, text_items).expand_x(),
            ];
            if opt.selected {
                row_items.push(Node::symbol(Icon::Check, Tone::Accent, 13.0));
            }
            Node::surface(
                if opt.selected {
                    SurfaceKind::SelectedCard
                } else {
                    SurfaceKind::Subtle
                },
                Axis::Horizontal,
                9.0,
                CrossAlign::Center,
                Padding::xy(11.0, 8.0),
                Some(opt.action.clone()),
                row_items,
            )
            .width(row_width)
        })
        .collect();

    let mut root_children = Vec::with_capacity(2);
    if !heading.trim().is_empty() {
        root_children.push(Node::text(heading, TextStyle::Caption, Tone::Secondary));
    }
    if options.len() > 6 {
        root_children.push(
            Node::scroll(6.0, Padding::ZERO, option_rows)
                .width(row_width)
                .height(310.0),
        );
    } else {
        root_children.push(Node::col(6.0, CrossAlign::Fill, option_rows));
    }
    let root_node = Node::col(6.0, CrossAlign::Fill, root_children)
        .padded(Padding::all(10.0))
        .width(pop_width);

    let slot_for_close = Rc::clone(active_slot);
    let sink_for_row = Rc::clone(sink);
    let row_sink: ActionSink = Rc::new(move |act| {
        let prev = slot_for_close.borrow_mut().take();
        if let Some((ref p, _)) = prev {
            p.close();
        }
        sink_for_row(act);
        drop(prev);
    });

    let mut ids = Ids::default();
    let mounted = mount(root_node, &mut ids);
    let mut pop_host = MacViewHost::new(mtm, row_sink, Rc::new(|_, _| {}));
    let root_view = pop_host.mount_view(&mounted);
    root_view.layoutSubtreeIfNeeded();
    let fitting = root_view.fittingSize();

    let popover = NSPopover::new(mtm);
    popover.setBehavior(NSPopoverBehavior::Transient);
    popover.setAnimates(true);
    let vc = NSViewController::new(mtm);
    vc.setView(&root_view);
    popover.setContentViewController(Some(&vc));
    if fitting.width > 0.0 && fitting.height > 0.0 {
        popover.setContentSize(fitting);
    }

    let win_pt = anchor_btn.convertPoint_toView(NSPoint::ZERO, None);
    let pop_above = win_pt.y < 200.0;
    let edge = match (pop_above, anchor_btn.isFlipped()) {
        (true, true) | (false, false) => NSRectEdge::MinY,
        (true, false) | (false, true) => NSRectEdge::MaxY,
    };
    *active_slot.borrow_mut() = Some((popover.clone(), pop_host));
    popover.showRelativeToRect_ofView_preferredEdge(anchor_btn.bounds(), anchor_btn, edge);
}

fn configure_text(
    tf: &NSTextField,
    text: &str,
    tstyle: TextStyle,
    tone: Tone,
    wraps: bool,
    selectable: bool,
) {
    tf.setFont(Some(&style::font(tstyle)));
    tf.setTextColor(Some(&style::color(tone)));
    tf.setSelectable(selectable);
    tf.setLineBreakMode(if wraps {
        NSLineBreakMode::ByWordWrapping
    } else {
        NSLineBreakMode::ByTruncatingTail
    });
    tf.setMaximumNumberOfLines(if wraps { 0 } else { 1 });
    tf.setUsesSingleLineMode(!wraps);
    tf.setAllowsExpansionToolTips(!wraps);
    tf.setStringValue(&NSString::from_str(text));
}

pub(super) fn style_badge(box_view: &NSBox, label: &NSTextField, text: &str, tone: Tone) {
    label.setStringValue(&NSString::from_str(text));
    let col = style::color(tone);
    label.setTextColor(Some(&col));
    box_view.setFillColor(&col.colorWithAlphaComponent(0.14));
}

pub(super) fn style_symbol_view(iv: &NSImageView, icon: Icon, tone: Tone, point_size: f64) {
    iv.setImage(style::colored_symbol_for_tone(icon, tone, point_size).as_deref());
}

fn sync_native_segmented(
    seg: &NSSegmentedControl,
    labels: &[String],
    selected: Option<usize>,
    enabled: bool,
) {
    seg.setEnabled(enabled);
    let count = labels.len() as isize;
    if seg.segmentCount() != count {
        seg.setSegmentCount(count);
    }
    for (i, lbl) in labels.iter().enumerate() {
        let cur = seg
            .labelForSegment(i as isize)
            .map(|s| s.to_string())
            .unwrap_or_default();
        if cur != *lbl {
            seg.setWidth_forSegment(0.0, i as isize);
            seg.setLabel_forSegment(&NSString::from_str(lbl), i as isize);
        }
    }
    let wanted = selected
        .filter(|&i| i < labels.len())
        .map(|i| i as isize)
        .unwrap_or(-1);
    if seg.selectedSegment() != wanted {
        seg.setSelectedSegment(wanted);
    }
}

fn style_native_button(
    btn: &NSButton,
    title: &str,
    icon: Option<Icon>,
    bstyle: ButtonStyle,
    enabled: bool,
    large: bool,
) {
    btn.setEnabled(enabled);
    btn.setControlSize(if large {
        NSControlSize::Large
    } else {
        NSControlSize::Regular
    });
    btn.setFont(Some(&style::font(if large {
        TextStyle::SectionHeading
    } else {
        TextStyle::BodyMedium
    })));
    btn.setLineBreakMode(NSLineBreakMode::ByTruncatingTail);
    btn.setAllowsExpansionToolTips(true);
    btn.setContentCompressionResistancePriority_forOrientation(
        CONTROL_COMPRESS_RESIST,
        NSLayoutConstraintOrientation::Horizontal,
    );
    if let Some(cell) = btn.cell() {
        cell.setUsesSingleLineMode(true);
        cell.setLineBreakMode(NSLineBreakMode::ByTruncatingTail);
    }
    btn.setTitle(&NSString::from_str(title));
    btn.setHasDestructiveAction(matches!(bstyle, ButtonStyle::Danger));

    match bstyle {
        ButtonStyle::Primary => {
            btn.setBordered(true);
            btn.setBezelStyle(NSBezelStyle::Push);
            btn.setBezelColor(enabled.then(NSColor::controlAccentColor).as_deref());
            btn.setContentTintColor(None);
        }
        ButtonStyle::Success => {
            btn.setBordered(true);
            btn.setBezelStyle(NSBezelStyle::Push);
            btn.setBezelColor(enabled.then(NSColor::systemGreenColor).as_deref());
            btn.setContentTintColor(None);
        }
        ButtonStyle::Danger => {
            btn.setBordered(true);
            btn.setBezelStyle(NSBezelStyle::Push);
            btn.setBezelColor(enabled.then(NSColor::systemRedColor).as_deref());
            btn.setContentTintColor(None);
        }
        ButtonStyle::Secondary => {
            btn.setBordered(true);
            btn.setBezelStyle(NSBezelStyle::Push);
            btn.setBezelColor(None);
            btn.setContentTintColor(None);
        }
        ButtonStyle::Ghost => {
            btn.setBordered(false);
            btn.setBezelColor(None);
            btn.setContentTintColor(Some(&NSColor::secondaryLabelColor()));
        }
    }

    match icon {
        Some(ic) => {
            let sym_pt = if large { 15.0 } else { 12.5 };
            btn.setImage(style::sized_symbol(ic, sym_pt).as_deref());
            btn.setImagePosition(if title.is_empty() {
                NSCellImagePosition::ImageOnly
            } else {
                NSCellImagePosition::ImageLeading
            });
            btn.setImageHugsTitle(!title.is_empty());
        }
        None => {
            btn.setImage(None);
            btn.setImagePosition(NSCellImagePosition::NoImage);
        }
    }
}
