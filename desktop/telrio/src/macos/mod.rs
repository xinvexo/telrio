//! Native macOS application shell (Persistent Two-Column Split Architecture):
//! - `FullSizeContentView` + centered titlebar `NSSegmentedControl` (Messages | Phone | Devices | Settings)
//! - ONE persistent 304pt Left Master Card hosting `VirtualMasterList` (`NSTableView` cell recycling)
//! - ONE persistent Right Detail Container reconciled via `MacViewHost`
//! - Floating top Toast capsule with one-shot auto-dismiss (zero steady-state timers)
//! - Native right-click `NSMenu` context menus, `NSAlert` destructive confirmation, and CoreAudio 16 kHz.

pub mod audio;
pub mod qr_camera;
mod self_test;
pub mod style;
mod updater;
pub mod view_host;
pub mod virtual_list;

use std::cell::RefCell;
use std::env;
use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::rc::Rc;
use std::sync::Arc;

use dispatch2::DispatchQueue;
use objc2::rc::Retained;
use objc2::runtime::{AnyObject, NSObjectProtocol, ProtocolObject};
use objc2::{
    define_class, msg_send, sel, AnyThread, DefinedClass, MainThreadMarker, MainThreadOnly,
};
use objc2_app_kit::{
    NSAlert, NSAlertFirstButtonReturn, NSAlertStyle, NSAppearanceCustomization, NSApplication,
    NSApplicationActivationPolicy, NSApplicationDelegate, NSAutoresizingMaskOptions,
    NSBackingStoreType, NSBitmapImageRep, NSCalibratedRGBColorSpace, NSCellImagePosition,
    NSCompositingOperation, NSControlSize, NSGraphicsContext, NSImage, NSImageScaling,
    NSImageView, NSLayoutConstraint, NSLayoutConstraintOrientation, NSLineBreakMode, NSMenu,
    NSMenuItem, NSModalResponseOK, NSOpenPanel, NSPasteboard, NSPasteboardTypeString,
    NSRectFillUsingOperation, NSSegmentStyle, NSSegmentSwitchTracking, NSSegmentedControl,
    NSStatusBar, NSStatusItem, NSTextField, NSVariableStatusItemLength, NSView,
    NSVisualEffectBlendingMode, NSVisualEffectMaterial, NSVisualEffectState, NSVisualEffectView,
    NSWindow, NSWindowDelegate, NSWindowOcclusionState, NSWindowStyleMask, NSWindowTitleVisibility,
};
use objc2_foundation::{
    NSArray, NSBundle, NSData, NSNotification, NSObject, NSPoint, NSRect, NSSize, NSString,
    NSTimer,
};
use telrio_core::{
    t, text, AudioMode, ClientEvent, ConnectionState, HubEndpoint, Lang, TelrioClient, UiStatePatch,
    UiSubscriptionId,
};
use telrio_proto::release::ReleaseSource;
use telrio_proto::{ClientPlatform, DeviceStatus, SimLineStatus};
use telrio_ui::model::{DesktopUiModel, SideEffect};
use telrio_ui::node::{
    Action, Axis, CrossAlign, Icon, InputFieldId, NavEntry, NavTab, Node, Padding, SurfaceKind,
    TextStyle, ToastBanner, Tone, WindowScaffold,
};
use telrio_ui::reconcile::{mount, reconcile, sync_mounted_input, Ids, Mounted};
use telrio_ui::scaffold::{MASTER_SIDEBAR_WIDTH, SPLIT_COLUMN_GAP};

use self::audio::MacAudioEngine;
use self::view_host::{
    apply_surface_box, make_stack, pin_edges, style_symbol_view, ActionSink, ActionTarget,
    InputSink, MacViewHost, TelrioSurfaceBox, HUG_KEEP, HUG_STRETCH,
};
use self::virtual_list::VirtualMasterList;

/// Compact fingerprint of line availability (excluding battery/temperature telemetry) so pure
/// battery updates never trigger VDOM reconciliation on the Messages or Phone tabs.
#[derive(Clone, PartialEq, Eq)]
struct LineTopologyEntry {
    device_id: String,
    device_name: String,
    online: bool,
    lines: Vec<SimLineStatus>,
}

fn extract_line_topology(devices: &[DeviceStatus]) -> Vec<LineTopologyEntry> {
    devices
        .iter()
        .map(|d| LineTopologyEntry {
            device_id: d.device_id.clone(),
            device_name: d.device_name.clone(),
            online: d.online,
            lines: d.lines.clone(),
        })
        .collect()
}

/* ------------------------------------------------------------------ Persistent Reconciled Slot */

struct SlotHost {
    container: Retained<NSView>,
    host: MacViewHost,
    mounted: Option<Mounted>,
    ids: Ids,
}

impl SlotHost {
    fn new(mtm: MainThreadMarker, host: MacViewHost, stretch_x: bool, stretch_y: bool) -> Self {
        let container = NSView::new(mtm);
        container.setTranslatesAutoresizingMaskIntoConstraints(false);
        container.setContentHuggingPriority_forOrientation(
            if stretch_x { HUG_STRETCH } else { HUG_KEEP },
            NSLayoutConstraintOrientation::Horizontal,
        );
        container.setContentHuggingPriority_forOrientation(
            if stretch_y { HUG_STRETCH } else { 260.0 },
            NSLayoutConstraintOrientation::Vertical,
        );
        if stretch_x {
            container.setContentCompressionResistancePriority_forOrientation(
                HUG_STRETCH,
                NSLayoutConstraintOrientation::Horizontal,
            );
        }
        if stretch_y {
            container.setContentCompressionResistancePriority_forOrientation(
                HUG_STRETCH,
                NSLayoutConstraintOrientation::Vertical,
            );
        }
        Self {
            container,
            host,
            mounted: None,
            ids: Ids::default(),
        }
    }

    fn sync(&mut self, next: Option<Node>) {
        if self.container.isHidden() != next.is_none() {
            self.container.setHidden(next.is_none());
        }
        let Some(node) = next else { return };
        if let Some(mounted) = &mut self.mounted {
            let patches = reconcile(mounted, node, &mut self.ids);
            self.host.apply_patches(patches);
        } else {
            let mounted = mount(node, &mut self.ids);
            let view = self.host.mount_view(&mounted);
            pin_edges(&view, &self.container, Padding::ZERO);
            self.mounted = Some(mounted);
        }
    }

    fn sync_input(&mut self, field: InputFieldId, value: &str) {
        if let Some(mounted) = &mut self.mounted {
            sync_mounted_input(mounted, field, value);
        }
    }

    fn focus_input(&self, window: &NSWindow, field: InputFieldId) -> bool {
        self.host.focus_input(window, field)
    }

    fn realized_texts(&self) -> Vec<String> {
        self.host.realized_texts()
    }
}

/* ------------------------------------------------------------------ Persistent Split Window Shell */

struct PersistentSplitShell {
    handoff_slot: SlotHost,
    master_card: Retained<TelrioSurfaceBox>,
    master_header: SlotHost,
    master_search: SlotHost,
    master_list: VirtualMasterList,
    master_bottom: SlotHost,
    detail_slot: SlotHost,
    toast_pill: Retained<TelrioSurfaceBox>,
    toast_dot: Retained<NSImageView>,
    toast_label: Retained<NSTextField>,
    active_toast_id: Option<u64>,
}

impl PersistentSplitShell {
    fn new(
        mtm: MainThreadMarker,
        content_pane: &NSView,
        nav_seg: &NSSegmentedControl,
        action_sink: &ActionSink,
        input_sink: &InputSink,
        camera_client: std::sync::Weak<TelrioClient>,
    ) -> Self {
        let slot = |stretch_y| {
            let host = MacViewHost::new(mtm, Rc::clone(action_sink), Rc::clone(input_sink));
            SlotHost::new(mtm, host, true, stretch_y)
        };
        let handoff_slot = slot(false);
        handoff_slot.container.setHidden(true);

        // 1. Single persistent Left Master Card (`304pt` fixed width, never recreated across tabs)
        let master_card = TelrioSurfaceBox::new(mtm);
        master_card.setTranslatesAutoresizingMaskIntoConstraints(false);
        apply_surface_box(&master_card, SurfaceKind::Card);

        let master_header = slot(false);
        let master_search = slot(false);
        let master_list = VirtualMasterList::new(mtm, Rc::clone(action_sink));
        let master_bottom = slot(false);
        master_search.container.setHidden(true);
        master_bottom.container.setHidden(true);

        let master_stack = make_stack(mtm, Axis::Vertical, 10.0, CrossAlign::Fill, false);
        master_stack.addArrangedSubview(&master_header.container);
        master_stack.addArrangedSubview(&master_search.container);
        master_stack.addArrangedSubview(&master_list.root);
        master_stack.addArrangedSubview(&master_bottom.container);

        let master_content = master_card.contentView().expect("master_card contentView");
        let master_stack_v: Retained<NSView> = Retained::into_super(master_stack.clone());
        pin_edges(&master_stack_v, &master_content, Padding::all(12.0));

        NSLayoutConstraint::activateConstraints(&NSArray::from_retained_slice(&[
            master_card
                .widthAnchor()
                .constraintEqualToConstant(MASTER_SIDEBAR_WIDTH),
            master_header
                .container
                .widthAnchor()
                .constraintEqualToAnchor(&master_stack.widthAnchor()),
            master_search
                .container
                .widthAnchor()
                .constraintEqualToAnchor(&master_stack.widthAnchor()),
            master_list
                .root
                .widthAnchor()
                .constraintEqualToAnchor(&master_stack.widthAnchor()),
            master_bottom
                .container
                .widthAnchor()
                .constraintEqualToAnchor(&master_stack.widthAnchor()),
        ]));

        // 2. Single persistent Right Detail Container
        let mut detail_slot = slot(true);
        detail_slot.host.camera_client = camera_client;

        // 3. Deterministic 2-Column Split Viewport (Left 304pt fixed, Right pinned to exact remaining width)
        let split_row = NSView::new(mtm);
        split_row.setTranslatesAutoresizingMaskIntoConstraints(false);
        split_row.setContentHuggingPriority_forOrientation(
            HUG_STRETCH,
            NSLayoutConstraintOrientation::Horizontal,
        );
        split_row.setContentHuggingPriority_forOrientation(
            HUG_STRETCH,
            NSLayoutConstraintOrientation::Vertical,
        );
        split_row.setContentCompressionResistancePriority_forOrientation(
            HUG_STRETCH,
            NSLayoutConstraintOrientation::Horizontal,
        );
        split_row.setContentCompressionResistancePriority_forOrientation(
            HUG_STRETCH,
            NSLayoutConstraintOrientation::Vertical,
        );
        let master_card_v: Retained<NSView> =
            Retained::into_super(Retained::into_super(master_card.clone()));
        split_row.addSubview(&master_card_v);
        split_row.addSubview(&detail_slot.container);

        NSLayoutConstraint::activateConstraints(&NSArray::from_retained_slice(&[
            master_card_v
                .leadingAnchor()
                .constraintEqualToAnchor(&split_row.leadingAnchor()),
            master_card_v
                .topAnchor()
                .constraintEqualToAnchor(&split_row.topAnchor()),
            master_card_v
                .bottomAnchor()
                .constraintEqualToAnchor(&split_row.bottomAnchor()),
            detail_slot
                .container
                .leadingAnchor()
                .constraintEqualToAnchor_constant(&master_card_v.trailingAnchor(), SPLIT_COLUMN_GAP),
            detail_slot
                .container
                .trailingAnchor()
                .constraintEqualToAnchor(&split_row.trailingAnchor()),
            detail_slot
                .container
                .topAnchor()
                .constraintEqualToAnchor(&split_row.topAnchor()),
            detail_slot
                .container
                .bottomAnchor()
                .constraintEqualToAnchor(&split_row.bottomAnchor()),
        ]));

        // 4. Outer vertical chrome stack (`[optional handoff banner, persistent split row]`)
        let chrome_stack = make_stack(mtm, Axis::Vertical, 10.0, CrossAlign::Fill, false);
        chrome_stack.addArrangedSubview(&handoff_slot.container);
        chrome_stack.addArrangedSubview(&split_row);

        let chrome_v: Retained<NSView> = Retained::into_super(chrome_stack.clone());
        chrome_v.setTranslatesAutoresizingMaskIntoConstraints(false);
        content_pane.addSubview(&chrome_v);

        // 5. Floating Top Toast Capsule (z-ordered above chrome_stack)
        let toast_pill = TelrioSurfaceBox::new(mtm);
        toast_pill.setTranslatesAutoresizingMaskIntoConstraints(false);
        apply_surface_box(&toast_pill, SurfaceKind::Card);
        toast_pill.setCornerRadius(15.0);
        *toast_pill.ivars().on_click.borrow_mut() =
            Some((Action::DismissToast, Rc::clone(action_sink)));

        let toast_dot = NSImageView::new(mtm);
        toast_dot.setTranslatesAutoresizingMaskIntoConstraints(false);
        style_symbol_view(&toast_dot, Icon::CircleFill, Tone::Danger, 8.5);

        let toast_label = NSTextField::wrappingLabelWithString(&NSString::from_str(""), mtm);
        toast_label.setTranslatesAutoresizingMaskIntoConstraints(false);
        toast_label.setFont(Some(&style::font(TextStyle::BodyMedium)));
        toast_label.setTextColor(Some(&style::color(Tone::Default)));
        toast_label.setLineBreakMode(NSLineBreakMode::ByTruncatingTail);
        toast_label.setMaximumNumberOfLines(3);
        toast_label.setPreferredMaxLayoutWidth(508.0);
        toast_label.setContentCompressionResistancePriority_forOrientation(
            250.0,
            NSLayoutConstraintOrientation::Horizontal,
        );

        let toast_row = make_stack(mtm, Axis::Horizontal, 8.0, CrossAlign::Center, false);
        toast_row.addArrangedSubview(&toast_dot);
        toast_row.addArrangedSubview(&toast_label);
        let toast_content = toast_pill.contentView().expect("toast contentView");
        toast_content.setWantsLayer(true);
        let toast_row_v: Retained<NSView> = Retained::into_super(toast_row);
        pin_edges(&toast_row_v, &toast_content, Padding::xy(14.0, 7.5));
        toast_pill.setHidden(true);

        let toast_v: Retained<NSView> =
            Retained::into_super(Retained::into_super(toast_pill.clone()));
        content_pane.addSubview(&toast_v);

        NSLayoutConstraint::activateConstraints(&NSArray::from_retained_slice(&[
            nav_seg
                .centerXAnchor()
                .constraintEqualToAnchor(&content_pane.centerXAnchor()),
            nav_seg
                .topAnchor()
                .constraintEqualToAnchor_constant(&content_pane.topAnchor(), 8.0),
            chrome_v
                .leadingAnchor()
                .constraintEqualToAnchor_constant(&content_pane.leadingAnchor(), 12.0),
            chrome_v
                .trailingAnchor()
                .constraintEqualToAnchor_constant(&content_pane.trailingAnchor(), -12.0),
            chrome_v
                .topAnchor()
                .constraintEqualToAnchor_constant(&nav_seg.bottomAnchor(), 10.0),
            chrome_v
                .bottomAnchor()
                .constraintEqualToAnchor_constant(&content_pane.bottomAnchor(), -12.0),
            handoff_slot
                .container
                .widthAnchor()
                .constraintEqualToAnchor(&chrome_stack.widthAnchor()),
            split_row
                .widthAnchor()
                .constraintEqualToAnchor(&chrome_stack.widthAnchor()),
            toast_v
                .centerXAnchor()
                .constraintEqualToAnchor(&content_pane.centerXAnchor()),
            toast_v
                .topAnchor()
                .constraintEqualToAnchor_constant(&nav_seg.bottomAnchor(), 8.0),
            toast_v
                .widthAnchor()
                .constraintLessThanOrEqualToConstant(560.0),
            toast_label
                .widthAnchor()
                .constraintLessThanOrEqualToConstant(508.0),
        ]));

        Self {
            handoff_slot,
            master_card,
            master_header,
            master_search,
            master_list,
            master_bottom,
            detail_slot,
            toast_pill,
            toast_dot,
            toast_label,
            active_toast_id: None,
        }
    }

    /// Returns `Some(toast_id)` if a newly issued toast requires a one-shot auto-dismiss timer.
    fn sync(&mut self, scaffold: WindowScaffold) -> Option<Option<u64>> {
        self.handoff_slot.sync(scaffold.handoff_banner);
        self.master_header.sync(Some(scaffold.master.header));
        self.master_search.sync(scaffold.master.search);
        self.master_list.sync(
            scaffold.master.rows,
            scaffold.master.empty_icon,
            &scaffold.master.empty_title,
            scaffold.master.empty_subtitle.as_deref(),
        );
        self.master_bottom.sync(scaffold.master.bottom_bar);
        self.detail_slot.sync(Some(scaffold.detail));

        self.sync_toast(scaffold.toast.as_ref())
    }

    fn sync_toast(&mut self, toast: Option<&ToastBanner>) -> Option<Option<u64>> {
        match toast {
            Some(t) => {
                let is_new = self.active_toast_id != Some(t.id);
                self.active_toast_id = Some(t.id);
                style_symbol_view(&self.toast_dot, Icon::CircleFill, t.tone, 8.5);
                self.toast_label
                    .setStringValue(&NSString::from_str(&t.text));
                if self.toast_pill.isHidden() {
                    self.toast_pill.setHidden(false);
                }
                is_new.then_some(Some(t.id))
            }
            None => {
                let was_some = self.active_toast_id.take().is_some();
                if !self.toast_pill.isHidden() {
                    self.toast_pill.setHidden(true);
                }
                was_some.then_some(None)
            }
        }
    }

    fn sync_input(&mut self, field: InputFieldId, value: &str) {
        self.master_search.sync_input(field, value);
        self.detail_slot.sync_input(field, value);
    }

    fn focus_input(&self, window: &NSWindow, field: InputFieldId) {
        if !self.detail_slot.focus_input(window, field) {
            let _ = self.master_search.focus_input(window, field);
        }
    }
}

struct ControllerState {
    mtm: MainThreadMarker,
    self_test: bool,
    client: Arc<TelrioClient>,
    ui_sub: UiSubscriptionId,
    last_line_topology: Vec<LineTopologyEntry>,
    audio: MacAudioEngine,
    model: DesktopUiModel,
    shell: PersistentSplitShell,
    app_delegate: Retained<AppDelegate>,
    window: Retained<NSWindow>,
    toolbar_ctrl: TopNavController,
    status_item: Retained<NSStatusItem>,
    last_tray_title: String,
    call_tick_timer: Option<Retained<NSTimer>>,
    toast_timer: Option<Retained<NSTimer>>,
}

thread_local! {
    static APP_STATE: RefCell<Option<Rc<RefCell<ControllerState>>>> = const { RefCell::new(None) };
}

/* ------------------------------------------------------------------ Translucent Background Wash */

define_class!(
    #[unsafe(super(NSView))]
    #[name = "TelrioBackdropWash"]
    #[thread_kind = MainThreadOnly]
    pub struct BackdropWash;

    impl BackdropWash {
        #[unsafe(method(drawRect:))]
        fn draw_rect(&self, dirty: NSRect) {
            let col = if style::is_dark(&self.effectiveAppearance()) {
                style::srgb(26, 27, 30, 0.58)
            } else {
                style::srgb(245, 246, 249, 0.52)
            };
            col.setFill();
            NSRectFillUsingOperation(dirty, NSCompositingOperation::SourceOver);
        }
    }
);

fn translucent_pane(mtm: MainThreadMarker, init_size: NSSize) -> Retained<NSView> {
    let pane = NSVisualEffectView::initWithFrame(
        NSVisualEffectView::alloc(mtm),
        NSRect::new(NSPoint::ZERO, init_size),
    );
    pane.setAutoresizingMask(
        NSAutoresizingMaskOptions::ViewWidthSizable | NSAutoresizingMaskOptions::ViewHeightSizable,
    );
    pane.setMaterial(NSVisualEffectMaterial::UnderWindowBackground);
    pane.setBlendingMode(NSVisualEffectBlendingMode::BehindWindow);
    pane.setState(NSVisualEffectState::Active);
    let wash: Retained<BackdropWash> = unsafe { msg_send![BackdropWash::alloc(mtm), init] };
    let wash_v: Retained<NSView> = Retained::into_super(wash);
    pin_edges(&wash_v, &pane, Padding::ZERO);
    Retained::into_super(pane)
}

/* ------------------------------------------------------------------ Native Centered Titlebar Segmented Control */

pub struct TopNavController {
    nav_seg: Retained<NSSegmentedControl>,
    nav_tabs: RefCell<Vec<NavTab>>,
    last_nav_labels: RefCell<Vec<String>>,
    _target: Retained<ActionTarget>,
}

impl TopNavController {
    fn new(mtm: MainThreadMarker) -> Self {
        let nav_seg = NSSegmentedControl::new(mtm);
        nav_seg.setTranslatesAutoresizingMaskIntoConstraints(false);
        nav_seg.setSegmentStyle(NSSegmentStyle::Automatic);
        nav_seg.setTrackingMode(NSSegmentSwitchTracking::SelectOne);
        nav_seg.setControlSize(NSControlSize::Large);
        nav_seg.setSegmentCount(4);
        nav_seg.setSelectedSegment(0);

        let nav_target = ActionTarget::new(mtm, |sender| {
            let idx: isize = unsafe { msg_send![sender, selectedSegment] };
            let tab_opt = APP_STATE.with(|c| {
                c.borrow().as_ref().and_then(|rc| {
                    let st = rc.borrow();
                    usize::try_from(idx)
                        .ok()
                        .and_then(|u| st.toolbar_ctrl.nav_tabs.borrow().get(u).copied())
                })
            });
            if let Some(tab) = tab_opt {
                handle_ui_action(Action::SwitchTab(tab));
            }
        });
        unsafe {
            nav_seg.setTarget(Some(&nav_target));
            nav_seg.setAction(Some(ActionTarget::sel()));
        }

        Self {
            nav_seg,
            nav_tabs: RefCell::new(vec![
                NavTab::Messages,
                NavTab::Phone,
                NavTab::Lines,
                NavTab::Settings,
            ]),
            last_nav_labels: RefCell::new(Vec::new()),
            _target: nav_target,
        }
    }

    fn sync(&self, nav: &[NavEntry], selected_tab: NavTab) {
        let formatted_labels: Vec<String> = nav
            .iter()
            .map(|e| match &e.badge {
                Some(b) if !b.is_empty() => format!("{} ({b})", e.title),
                _ => e.title.clone(),
            })
            .collect();

        if *self.last_nav_labels.borrow() != formatted_labels {
            *self.last_nav_labels.borrow_mut() = formatted_labels.clone();
            *self.nav_tabs.borrow_mut() = nav.iter().map(|e| e.tab).collect();

            self.nav_seg.setSegmentCount(nav.len() as isize);
            for (i, entry) in nav.iter().enumerate() {
                let seg_idx = i as isize;
                self.nav_seg.setWidth_forSegment(0.0, seg_idx);
                self.nav_seg
                    .setLabel_forSegment(&NSString::from_str(&formatted_labels[i]), seg_idx);
                if let Some(img) = style::sized_symbol(entry.icon, 12.5) {
                    img.setTemplate(true);
                    self.nav_seg.setImage_forSegment(Some(&img), seg_idx);
                    self.nav_seg.setImageScaling_forSegment(
                        NSImageScaling::ScaleProportionallyDown,
                        seg_idx,
                    );
                }
            }
        }

        if let Some(sel_idx) = nav.iter().position(|e| e.tab == selected_tab) {
            if self.nav_seg.selectedSegment() != sel_idx as isize {
                self.nav_seg.setSelectedSegment(sel_idx as isize);
            }
        }
    }
}

/* ------------------------------------------------------------------ App & Window Delegates */

pub struct AppDelegateIvars;

define_class!(
    #[unsafe(super(NSObject))]
    #[name = "TelrioMacAppDelegate"]
    #[thread_kind = MainThreadOnly]
    #[ivars = AppDelegateIvars]
    pub struct AppDelegate;

    unsafe impl NSObjectProtocol for AppDelegate {}

    unsafe impl NSApplicationDelegate for AppDelegate {
        #[unsafe(method(applicationShouldTerminateAfterLastWindowClosed:))]
        fn terminate_after_close(&self, _app: &NSApplication) -> bool {
            false
        }

        #[unsafe(method(applicationShouldHandleReopen:hasVisibleWindows:))]
        fn should_reopen(&self, _app: &NSApplication, _visible: bool) -> bool {
            show_main_window();
            false
        }

        #[unsafe(method(applicationDidBecomeActive:))]
        fn did_become_active(&self, _notification: &NSNotification) {
            foreground_may_have_changed();
        }

        #[unsafe(method(applicationDidResignActive:))]
        fn did_resign_active(&self, _notification: &NSNotification) {
            foreground_may_have_changed();
        }
    }

    impl AppDelegate {
        #[unsafe(method(menuShowWindow:))]
        fn menu_show_window(&self, _sender: &AnyObject) {
            show_main_window();
        }

        #[unsafe(method(menuQuit:))]
        fn menu_quit(&self, _sender: &AnyObject) {
            quit_cleanly();
        }

        #[unsafe(method(menuNewSms:))]
        fn menu_new_sms(&self, _sender: &AnyObject) {
            handle_ui_action(Action::StartNewSms);
        }

        #[unsafe(method(menuFind:))]
        fn menu_find(&self, _sender: &AnyObject) {
            handle_ui_action(Action::FocusSearch);
        }

        #[unsafe(method(menuTab1:))]
        fn menu_tab1(&self, _sender: &AnyObject) {
            handle_ui_action(Action::SwitchTab(NavTab::Messages));
        }

        #[unsafe(method(menuTab2:))]
        fn menu_tab2(&self, _sender: &AnyObject) {
            handle_ui_action(Action::SwitchTab(NavTab::Phone));
        }

        #[unsafe(method(menuTab3:))]
        fn menu_tab3(&self, _sender: &AnyObject) {
            handle_ui_action(Action::SwitchTab(NavTab::Lines));
        }

        #[unsafe(method(menuTab4:))]
        fn menu_tab4(&self, _sender: &AnyObject) {
            handle_ui_action(Action::SwitchTab(NavTab::Settings));
        }

        #[unsafe(method(onCallDurationTick:))]
        fn on_call_tick(&self, _timer: &NSTimer) {
            refresh_call_duration_tick_on_main();
        }

        #[unsafe(method(onToastDismissTick:))]
        fn on_toast_dismiss_tick(&self, _timer: &NSTimer) {
            dismiss_expired_toast_on_main();
        }
    }
);

pub struct WinDelegateIvars;

define_class!(
    #[unsafe(super(NSObject))]
    #[name = "TelrioMacWinDelegate"]
    #[thread_kind = MainThreadOnly]
    #[ivars = WinDelegateIvars]
    pub struct WinDelegate;

    unsafe impl NSObjectProtocol for WinDelegate {}

    unsafe impl NSWindowDelegate for WinDelegate {
        #[unsafe(method(windowShouldClose:))]
        fn window_should_close(&self, sender: &NSWindow) -> bool {
            hide_main_window_to_tray(sender);
            false
        }

        #[unsafe(method(windowDidChangeOcclusionState:))]
        fn occlusion_changed(&self, _notification: &NSNotification) {
            foreground_may_have_changed();
        }
    }
);

/// The app has come to the front or left it, or its window has come into view or gone out
/// of it: the core is told where that leaves it, once whatever is going on has returned.
fn foreground_may_have_changed() {
    unsafe { DispatchQueue::main().exec_async_f(std::ptr::null_mut(), sync_foreground_on_main) };
}

/// The app is in front of the user while it is the active one and some of its window can be
/// seen. Only then is what the window shows of a conversation read.
extern "C" fn sync_foreground_on_main(_ctx: *mut c_void) {
    let stop_scanning = APP_STATE.with(|cell| {
        let Some(rc) = cell.borrow().as_ref().cloned() else { return false };
        let mut st = rc.borrow_mut();
        let seen = st.window.occlusionState().contains(NSWindowOcclusionState::Visible);
        st.client.set_foreground(seen && NSApplication::sharedApplication(st.mtm).isActive());
        !seen && std::mem::take(&mut st.model.esim_scanning_qr)
    });
    if stop_scanning {
        refresh_ui_on_main();
    }
}

/* ------------------------------------------------------------------ Actions & Reconciliation */

fn write_clipboard(text: &str) {
    let pb = NSPasteboard::generalPasteboard();
    pb.clearContents();
    let _ = pb.setString_forType(&NSString::from_str(text), unsafe { NSPasteboardTypeString });
}

fn current_client() -> Option<Arc<TelrioClient>> {
    APP_STATE.with(|cell| cell.borrow().as_ref().map(|rc| Arc::clone(&rc.borrow().client)))
}

fn load_image_rgba(path: &Path) -> Option<(Vec<u8>, u32, u32, u32)> {
    let data = std::fs::read(path).ok()?;
    let ns_data = NSData::with_bytes(&data);
    let img = NSImage::initWithData(NSImage::alloc(), &ns_data)?;
    let pt_size = img.size();
    let (raw_w, raw_h) = NSBitmapImageRep::imageRepWithData(&ns_data)
        .map(|r| (r.pixelsWide() as f64, r.pixelsHigh() as f64))
        .filter(|&(pw, ph)| pw >= 8.0 && ph >= 8.0)
        .unwrap_or((pt_size.width, pt_size.height));
    if raw_w < 8.0 || raw_h < 8.0 {
        return None;
    }
    let max_dim = raw_w.max(raw_h);
    let scale = if max_dim > 2400.0 { 2400.0 / max_dim } else { 1.0 };
    let w = (raw_w * scale).round().max(8.0) as isize;
    let h = (raw_h * scale).round().max(8.0) as isize;
    let rep = unsafe {
        NSBitmapImageRep::initWithBitmapDataPlanes_pixelsWide_pixelsHigh_bitsPerSample_samplesPerPixel_hasAlpha_isPlanar_colorSpaceName_bytesPerRow_bitsPerPixel(
            NSBitmapImageRep::alloc(),
            std::ptr::null_mut(),
            w,
            h,
            8,
            4,
            true,
            false,
            NSCalibratedRGBColorSpace,
            w * 4,
            32,
        )
    }?;
    let ctx = NSGraphicsContext::graphicsContextWithBitmapImageRep(&rep)?;
    NSGraphicsContext::saveGraphicsState_class();
    NSGraphicsContext::setCurrentContext(Some(&ctx));
    img.drawInRect(NSRect::new(
        NSPoint::new(0.0, 0.0),
        NSSize::new(w as f64, h as f64),
    ));
    ctx.flushGraphics();
    NSGraphicsContext::restoreGraphicsState_class();

    let ptr = rep.bitmapData();
    if ptr.is_null() {
        return None;
    }
    let bpr = rep.bytesPerRow() as usize;
    let hu = h as usize;
    let bytes = unsafe { std::slice::from_raw_parts(ptr, bpr * hu) }.to_vec();
    Some((bytes, w as u32, h as u32, bpr as u32))
}

fn pick_qr_image_path(mtm: MainThreadMarker) -> Option<PathBuf> {
    let panel = NSOpenPanel::openPanel(mtm);
    panel.setCanChooseFiles(true);
    panel.setCanChooseDirectories(false);
    panel.setAllowsMultipleSelection(false);
    if panel.runModal() != NSModalResponseOK {
        return None;
    }
    let url = panel.URL()?;
    let path = url.path()?;
    Some(PathBuf::from(path.to_string()))
}

fn hide_main_window_to_tray(window: &NSWindow) {
    window.orderOut(None);
    if let Some(mtm) = MainThreadMarker::new() {
        let app = NSApplication::sharedApplication(mtm);
        if app.activationPolicy() != NSApplicationActivationPolicy::Accessory {
            let _ = app.setActivationPolicy(NSApplicationActivationPolicy::Accessory);
        }
    }
    foreground_may_have_changed();
}

fn bring_window_front() {
    APP_STATE.with(|cell| {
        if let Some(rc) = cell.borrow().as_ref() {
            let st = rc.borrow();
            if st.window.isMiniaturized() {
                st.window.deminiaturize(None);
            }
            st.window.makeKeyAndOrderFront(None);
            #[allow(deprecated)]
            NSApplication::sharedApplication(st.mtm).activateIgnoringOtherApps(true);
        }
    });
}

fn show_main_window() {
    let switched_to_regular = APP_STATE.with(|cell| {
        let Some(rc) = cell.borrow().as_ref().cloned() else {
            return false;
        };
        let st = rc.borrow();
        if !st.self_test {
            let app = NSApplication::sharedApplication(st.mtm);
            if app.activationPolicy() != NSApplicationActivationPolicy::Regular {
                let _ = app.setActivationPolicy(NSApplicationActivationPolicy::Regular);
                return true;
            }
        }
        false
    });
    bring_window_front();
    if switched_to_regular {
        DispatchQueue::main().exec_async(|| {
            bring_window_front();
            foreground_may_have_changed();
        });
    } else {
        foreground_may_have_changed();
    }
}

fn quit_cleanly() {
    let mtm_opt = APP_STATE.with(|cell| {
        if let Some(rc) = cell.borrow().as_ref() {
            let mut st = rc.borrow_mut();
            if let Some(t) = st.call_tick_timer.take() {
                t.invalidate();
            }
            if let Some(t) = st.toast_timer.take() {
                t.invalidate();
            }
            st.audio.set_mode(AudioMode::Idle);
            let sub = st.ui_sub;
            st.client.unsubscribe_ui(sub);
            st.client.shutdown();
            Some(st.mtm)
        } else {
            None
        }
    });
    if let Some(mtm) = mtm_opt {
        NSApplication::sharedApplication(mtm).terminate(None);
    }
}

fn dismiss_expired_toast_on_main() {
    APP_STATE.with(|cell| {
        let Some(rc) = cell.borrow().as_ref().cloned() else {
            return;
        };
        let mut st = rc.borrow_mut();
        if let Some(t) = st.toast_timer.take() {
            t.invalidate();
        }
        if st.model.dismiss_toast(None) {
            let _ = st.shell.sync_toast(None);
        }
    });
}

extern "C" fn wakeup_on_main(_ctx: *mut c_void) {
    process_client_events_on_main();
}

fn tab_needs_body_reconcile(
    tab: NavTab,
    patch: &UiStatePatch,
    line_topology_changed: bool,
) -> bool {
    if patch.connection.is_some()
        || patch.prefs.is_some()
        || patch.live_calls.is_some()
        || patch.pending_ops.is_some()
    {
        return true;
    }
    match tab {
        NavTab::Messages => patch.sms.is_some() || line_topology_changed,
        NavTab::Phone => patch.calls.is_some() || line_topology_changed,
        NavTab::Lines => patch.devices.is_some(),
        NavTab::Settings => patch.app.is_some(),
    }
}

fn process_client_events_on_main() {
    let mut should_raise_window = false;
    let mut force_body = false;
    let mut patch_opt: Option<UiStatePatch> = None;
    let mut update_package = None;

    APP_STATE.with(|cell| {
        let Some(rc) = cell.borrow().as_ref().cloned() else {
            return;
        };
        let mut st = rc.borrow_mut();
        let events = st.client.drain_events();
        let patch = st.client.pull_ui_patch(st.ui_sub);
        if events.is_empty() && patch.is_empty() {
            return;
        }
        for ev in events {
            match ev {
                ClientEvent::SnapshotChanged
                | ClientEvent::PushAttestRequested { .. }
                | ClientEvent::CallClaimedElsewhere { .. }
                | ClientEvent::CallEnded { .. } => {}
                ClientEvent::UpdateReady { path } => update_package = Some(PathBuf::from(path)),
                ClientEvent::IncomingCallRinging { .. } => {
                    st.model.tab = NavTab::Phone;
                    should_raise_window = true;
                    force_body = true;
                }
                ClientEvent::NewInboundSms { sms } => {
                    if st.model.selected_thread.is_none() {
                        st.model.selected_thread = Some(telrio_core::SmsThreadKey::of(&sms));
                        force_body = true;
                    }
                }
                ClientEvent::CommandFeedback {
                    req_id,
                    kind,
                    ok,
                    message,
                } => {
                    let client = Arc::clone(&st.client);
                    st.model
                        .on_command_feedback(&client, req_id, kind, ok, &message);
                    force_body = true;
                }
            }
        }
        patch_opt = Some(patch);
    });

    if let Some(package) = update_package {
        install_update(&package);
    }
    if should_raise_window {
        show_main_window();
    }
    if let Some(patch) = patch_opt {
        refresh_ui_with_patch_on_main(Some(&patch), force_body);
    }
}

/// Put the newer release whose package the core has fetched in this app's place, and start
/// again as it.
fn install_update(package: &Path) {
    let Some(client) = current_client() else {
        return;
    };
    match updater::bundle().and_then(|bundle| updater::install(package, &bundle).map(|()| bundle)) {
        Ok(bundle) => {
            client.clear_wakeup_callback();
            client.shutdown();
            updater::relaunch(&bundle)
        }
        Err(reason) => client.app_update_failed(reason),
    }
}

fn confirm_modal_alert(
    mtm: MainThreadMarker,
    title: &str,
    message: &str,
    confirm_label: &str,
    destructive: bool,
) -> bool {
    let alert = NSAlert::new(mtm);
    alert.setAlertStyle(if destructive {
        NSAlertStyle::Warning
    } else {
        NSAlertStyle::Informational
    });
    alert.setMessageText(&NSString::from_str(title));
    alert.setInformativeText(&NSString::from_str(message));
    let confirm_btn = alert.addButtonWithTitle(&NSString::from_str(confirm_label));
    if destructive {
        confirm_btn.setHasDestructiveAction(true);
    }
    let cancel_btn = alert.addButtonWithTitle(&NSString::from_str(t().cancel));
    cancel_btn.setKeyEquivalent(&NSString::from_str("\u{1b}"));
    alert.runModal() == NSAlertFirstButtonReturn
}

fn handle_ui_action(action: Action) {
    let (effect, mtm_opt) = APP_STATE.with(|cell| {
        let Some(rc) = cell.borrow().as_ref().cloned() else {
            return (SideEffect::None, None);
        };
        let mut st = rc.borrow_mut();
        let mtm = st.mtm;
        let client = Arc::clone(&st.client);
        (st.model.dispatch(action, &client), Some(mtm))
    });
    let mut focus_after_refresh: Option<InputFieldId> = None;
    match effect {
        SideEffect::None => {}
        SideEffect::CopyToClipboard(s) => write_clipboard(&s),
        SideEffect::FocusInput(field) => {
            focus_after_refresh = Some(field);
        }
        SideEffect::PickEsimQrImage { device_id } => {
            if let Some(mtm) = mtm_opt {
                if let Some(path) = pick_qr_image_path(mtm) {
                    if let Some(client) = current_client() {
                        match load_image_rgba(&path) {
                            Some((rgba, w, h, bpr)) => {
                                let _ = client.preview_esim_image_rgba(&device_id, &rgba, w, h, bpr);
                            }
                            None => {
                                let _ = client.preview_esim_image_rgba(&device_id, &[], 0, 0, 0);
                            }
                        }
                    }
                }
            }
        }
        SideEffect::Confirm {
            title,
            message,
            confirm_label,
            destructive,
            on_confirm,
        } => {
            if let Some(mtm) = mtm_opt {
                if confirm_modal_alert(mtm, &title, &message, &confirm_label, destructive) {
                    handle_ui_action(on_confirm);
                    return;
                }
            }
        }
        // The pages are drawn again below; the menus are the shell's own.
        SideEffect::LanguageChanged => APP_STATE.with(|cell| {
            if let Some(rc) = cell.borrow().as_ref() {
                let st = rc.borrow();
                install_app_menu(st.mtm, &NSApplication::sharedApplication(st.mtm), &st.app_delegate);
                st.status_item.setMenu(Some(&tray_menu(st.mtm, &st.app_delegate)));
            }
        }),
    }
    refresh_ui_on_main();
    if let Some(field) = focus_after_refresh {
        APP_STATE.with(|cell| {
            if let Some(rc) = cell.borrow().as_ref() {
                let st = rc.borrow();
                st.shell.focus_input(&st.window, field);
            }
        });
    }
}

fn handle_ui_input(field: InputFieldId, value: String) {
    let needs_refresh = APP_STATE.with(|cell| {
        let Some(rc) = cell.borrow().as_ref().cloned() else {
            return false;
        };
        let mut st = rc.borrow_mut();
        st.shell.sync_input(field, &value);
        st.model.on_input_changed(field, value)
    });
    if needs_refresh {
        refresh_ui_on_main();
    }
}

fn refresh_call_duration_tick_on_main() {
    let only_toolbar = APP_STATE.with(|cell| {
        cell.borrow().as_ref().is_some_and(|rc| {
            let st = rc.borrow();
            st.model.tab != NavTab::Phone && st.client.snapshot().remote_handoff_call().is_none()
        })
    });
    if only_toolbar {
        APP_STATE.with(|cell| {
            let Some(rc) = cell.borrow().as_ref().cloned() else {
                return;
            };
            let st = rc.borrow();
            let snap = st.client.snapshot();
            let nav = st.model.build_nav_entries(&snap);
            st.toolbar_ctrl.sync(&nav, st.model.tab);
        });
    } else {
        refresh_ui_on_main();
    }
}

fn camera_permission_changed() {
    APP_STATE.with(|cell| {
        if let Some(rc) = cell.borrow().as_ref() {
            rc.borrow_mut().shell.detail_slot.host.refresh_camera();
        }
    });
}

fn refresh_ui_on_main() {
    refresh_ui_with_patch_on_main(None, true);
}

fn refresh_ui_with_patch_on_main(patch: Option<&UiStatePatch>, force_body: bool) {
    APP_STATE.with(|cell| {
        let Some(rc) = cell.borrow().as_ref().cloned() else {
            return;
        };
        let mut st = rc.borrow_mut();
        let snap = st.client.snapshot();
        let prev_sel_thread = st.model.selected_thread.clone();
        let prev_tab = st.model.tab;
        st.model.sync_from_snapshot(&snap);
        // A conversation the window shows is read: if that changes anything, the core says
        // so, and the window is drawn again with it.
        st.client.set_viewed_thread(st.model.viewed_thread());
        let model_nav_changed =
            st.model.selected_thread != prev_sel_thread || st.model.tab != prev_tab;

        let line_topology_changed = if patch.is_none_or(|p| p.devices.is_some()) {
            let next_topo = extract_line_topology(&snap.devices);
            let changed = next_topo != st.last_line_topology;
            if changed {
                st.last_line_topology = next_topo;
            }
            changed
        } else {
            false
        };

        if patch.is_none_or(|p| p.live_calls.is_some() || p.connection.is_some()) {
            st.audio.set_mode(snap.audio_mode());

            if snap.has_visible_calls() {
                if st.call_tick_timer.is_none() {
                    let timer = unsafe {
                        NSTimer::scheduledTimerWithTimeInterval_target_selector_userInfo_repeats(
                            1.0,
                            &st.app_delegate,
                            sel!(onCallDurationTick:),
                            None,
                            true,
                        )
                    };
                    st.call_tick_timer = Some(timer);
                }
            } else if let Some(timer) = st.call_tick_timer.take() {
                timer.invalidate();
            }
        }

        let tray_title = if snap.local_stage_call().is_some() {
            format!(" {}", t().tray_in_call)
        } else if snap.unread_total > 0 {
            format!(" ({})", snap.unread_total)
        } else {
            String::new()
        };
        if st.last_tray_title != tray_title {
            st.last_tray_title = tray_title.clone();
            if let Some(btn) = st.status_item.button(st.mtm) {
                btn.setTitle(&NSString::from_str(&tray_title));
            }
        }

        let effective_tab = if matches!(snap.connection, ConnectionState::Unconfigured) {
            NavTab::Settings
        } else {
            st.model.tab
        };
        let should_reconcile_body = force_body
            || model_nav_changed
            || match patch {
                None => true,
                Some(p) => tab_needs_body_reconcile(effective_tab, p, line_topology_changed),
            };

        if !should_reconcile_body {
            let nav = st.model.build_nav_entries(&snap);
            st.toolbar_ctrl.sync(&nav, effective_tab);
            return;
        }

        let scaffold = st.model.window_scaffold(&snap);
        st.toolbar_ctrl.sync(&scaffold.nav, scaffold.selected_tab);

        let ControllerState {
            shell,
            app_delegate,
            toast_timer,
            ..
        } = &mut *st;

        if let Some(toast_change) = shell.sync(scaffold) {
            if let Some(old_t) = toast_timer.take() {
                old_t.invalidate();
            }
            if toast_change.is_some() {
                let timer = unsafe {
                    NSTimer::scheduledTimerWithTimeInterval_target_selector_userInfo_repeats(
                        2.6,
                        app_delegate,
                        sel!(onToastDismissTick:),
                        None,
                        false,
                    )
                };
                *toast_timer = Some(timer);
            }
        }
    });
}

/* ------------------------------------------------------------------ Application Entry */

fn default_data_dir() -> PathBuf {
    if let Ok(custom) = env::var("TELRIO_DATA_DIR") {
        if !custom.is_empty() {
            return PathBuf::from(custom);
        }
    }
    let home = env::var("HOME").unwrap_or_else(|_| "/tmp".into());
    PathBuf::from(home).join("Library/Application Support/Telrio")
}

/// The language the system would have Telrio in: its own choice among the two the client
/// speaks, by the user's list of languages (and by `AppleLanguages`, where that is set for this
/// one program).
fn system_lang() -> Lang {
    let ours = NSArray::from_retained_slice(&[NSString::from_str("en"), NSString::from_str("zh-Hans")]);
    NSBundle::preferredLocalizationsFromArray(&ours)
        .firstObject()
        .map_or(Lang::En, |tag| Lang::from_tag(&tag.to_string()))
}

/// The version of this `telrio` desktop build.
pub const VERSION: telrio_proto::SemVer = telrio_proto::SemVer::must_parse(env!("CARGO_PKG_VERSION"));

pub fn run() {
    let mut self_test = false;
    let mut screenshot_dir: Option<PathBuf> = None;
    let mut cli_url: Option<String> = None;
    let mut cli_token: Option<String> = None;
    let mut cli_lang: Option<Lang> = None;
    let mut data_dir = default_data_dir();

    let mut args = env::args().skip(1);
    while let Some(a) = args.next() {
        match a.as_str() {
            "-V" | "--version" => {
                telrio_proto::release::say_version("telrio", VERSION);
                return;
            }
            "--self-test" => self_test = true,
            "--screenshot-dir" => {
                if let Some(d) = args.next() {
                    screenshot_dir = Some(PathBuf::from(d));
                    self_test = true;
                }
            }
            "--hub-url" => cli_url = args.next(),
            "--token" => cli_token = args.next(),
            // Override detected system locale for UI testing without changing macOS language settings.
            "--lang" => cli_lang = args.next().map(|tag| Lang::from_tag(&tag)),
            "--data-dir" => {
                if let Some(d) = args.next() {
                    data_dir = PathBuf::from(d);
                }
            }
            _ => {}
        }
    }

    let mtm = MainThreadMarker::new().expect("Telrio macOS UI must run on main thread");
    let app = NSApplication::sharedApplication(mtm);
    app.setActivationPolicy(if self_test {
        NSApplicationActivationPolicy::Accessory
    } else {
        NSApplicationActivationPolicy::Regular
    });

    let app_del_alloc = AppDelegate::alloc(mtm).set_ivars(AppDelegateIvars);
    let app_delegate: Retained<AppDelegate> = unsafe { msg_send![super(app_del_alloc), init] };
    app.setDelegate(Some(ProtocolObject::from_ref(&*app_delegate)));

    // Before anything is written: the language is the one chosen in the settings, or else
    // the system's.
    let client = TelrioClient::start_standalone(Some(data_dir), ClientPlatform::Macos);
    // The pictures of a self-test are of states it makes itself, not of what is published.
    if !self_test && updater::takes_releases() {
        client.look_for_releases(VERSION, ReleaseSource::telrio());
    } else {
        client.set_app_version(VERSION);
    }
    if let (Some(address), Some(token)) = (&cli_url, &cli_token) {
        match HubEndpoint::parse(address) {
            Ok(hub) => client.connect(hub, token, Some("Mac")),
            Err(e) => eprintln!("invalid --hub-url: {e}"),
        }
    }
    let snap = client.snapshot();
    let system_lang = cli_lang.unwrap_or_else(system_lang);
    text::set_lang(snap.prefs.language.unwrap_or(system_lang));
    install_app_menu(mtm, &app, &app_delegate);

    let win_style = NSWindowStyleMask::Titled
        | NSWindowStyleMask::Closable
        | NSWindowStyleMask::Miniaturizable
        | NSWindowStyleMask::Resizable
        | NSWindowStyleMask::FullSizeContentView;
    let window = unsafe {
        NSWindow::initWithContentRect_styleMask_backing_defer(
            NSWindow::alloc(mtm),
            NSRect::new(NSPoint::new(0.0, 0.0), NSSize::new(1040.0, 680.0)),
            win_style,
            NSBackingStoreType::Buffered,
            false,
        )
    };
    unsafe { window.setReleasedWhenClosed(false) };
    window.setContentMinSize(NSSize::new(960.0, 664.0));
    window.setTitle(&NSString::from_str("Telrio"));
    window.setTitleVisibility(NSWindowTitleVisibility::Hidden);
    window.setTitlebarAppearsTransparent(true);

    let win_del_alloc = WinDelegate::alloc(mtm).set_ivars(WinDelegateIvars);
    let win_delegate: Retained<WinDelegate> = unsafe { msg_send![super(win_del_alloc), init] };
    window.setDelegate(Some(ProtocolObject::from_ref(&*win_delegate)));

    let mut model = DesktopUiModel::default();
    model.system_lang = system_lang;
    model.sync_from_snapshot(&snap);
    let init_scaffold = model.window_scaffold(&snap);

    let init_content_size = NSSize::new(1040.0, 680.0);
    let content_pane = translucent_pane(mtm, init_content_size);
    window.setContentView(Some(&content_pane));
    window.setContentSize(init_content_size);

    let toolbar_ctrl = TopNavController::new(mtm);
    toolbar_ctrl.sync(&init_scaffold.nav, init_scaffold.selected_tab);
    content_pane.addSubview(&toolbar_ctrl.nav_seg);

    let status_item =
        NSStatusBar::systemStatusBar().statusItemWithLength(NSVariableStatusItemLength);
    if let Some(btn) = status_item.button(mtm) {
        if let Some(img) = style::tray_template_icon().or_else(|| style::sized_symbol(Icon::Call, 13.0)) {
            btn.setImage(Some(&img));
            btn.setImagePosition(NSCellImagePosition::ImageLeading);
        } else {
            btn.setTitle(&NSString::from_str("Telrio"));
        }
    }
    status_item.setMenu(Some(&tray_menu(mtm, &app_delegate)));

    let action_sink: ActionSink = Rc::new(handle_ui_action);
    let input_sink: InputSink = Rc::new(handle_ui_input);

    let camera_client = if self_test { std::sync::Weak::new() } else { Arc::downgrade(&client) };
    let mut shell = PersistentSplitShell::new(
        mtm, &content_pane, &toolbar_ctrl.nav_seg, &action_sink, &input_sink, camera_client,
    );
    let _ = shell.sync(init_scaffold);

    let ui_sub = client.subscribe_ui();
    let _ = client.pull_ui_patch(ui_sub);
    let init_topology = extract_line_topology(&snap.devices);
    let audio = MacAudioEngine::new(Arc::clone(&client), !self_test);
    let state_rc = Rc::new(RefCell::new(ControllerState {
        mtm,
        self_test,
        client: Arc::clone(&client),
        ui_sub,
        last_line_topology: init_topology,
        audio,
        model,
        shell,
        app_delegate: app_delegate.clone(),
        window: window.clone(),
        toolbar_ctrl,
        status_item,
        last_tray_title: String::new(),
        call_tick_timer: None,
        toast_timer: None,
    }));
    APP_STATE.with(|c| *c.borrow_mut() = Some(state_rc));

    client.set_wakeup_callback(|| unsafe {
        DispatchQueue::main().exec_async_f(std::ptr::null_mut(), wakeup_on_main);
    });

    if self_test {
        self_test::run_automated_self_test(
            &client,
            cli_url.is_some(),
            screenshot_dir.as_deref(),
            &window,
        );
        let _ = &win_delegate;
        return;
    }

    window.center();
    window.makeKeyAndOrderFront(None);
    #[allow(deprecated)]
    app.activateIgnoringOtherApps(true);
    app.run();
}

fn tray_menu(mtm: MainThreadMarker, delegate: &AppDelegate) -> Retained<NSMenu> {
    let t = t();
    let menu = NSMenu::initWithTitle(NSMenu::alloc(mtm), &NSString::from_str("Telrio"));
    unsafe {
        let open_item = NSMenuItem::initWithTitle_action_keyEquivalent(
            NSMenuItem::alloc(mtm),
            &NSString::from_str(t.tray_open),
            Some(sel!(menuShowWindow:)),
            &NSString::from_str("o"),
        );
        open_item.setTarget(Some(delegate));
        menu.addItem(&open_item);
        menu.addItem(&NSMenuItem::separatorItem(mtm));

        let quit_item = NSMenuItem::initWithTitle_action_keyEquivalent(
            NSMenuItem::alloc(mtm),
            &NSString::from_str(t.menu_quit),
            Some(sel!(menuQuit:)),
            &NSString::from_str("q"),
        );
        quit_item.setTarget(Some(delegate));
        menu.addItem(&quit_item);
    }
    menu
}

fn install_app_menu(mtm: MainThreadMarker, app: &NSApplication, delegate: &AppDelegate) {
    let t = t();
    let bar = NSMenu::new(mtm);
    let app_item = NSMenuItem::new(mtm);
    let app_menu = NSMenu::initWithTitle(NSMenu::alloc(mtm), &NSString::from_str("Telrio"));
    unsafe {
        let prefs = NSMenuItem::initWithTitle_action_keyEquivalent(
            NSMenuItem::alloc(mtm),
            &NSString::from_str(t.menu_settings),
            Some(sel!(menuTab4:)),
            &NSString::from_str(","),
        );
        prefs.setTarget(Some(delegate));
        app_menu.addItem(&prefs);
        app_menu.addItem(&NSMenuItem::separatorItem(mtm));

        let quit = NSMenuItem::initWithTitle_action_keyEquivalent(
            NSMenuItem::alloc(mtm),
            &NSString::from_str(t.menu_quit),
            Some(sel!(menuQuit:)),
            &NSString::from_str("q"),
        );
        quit.setTarget(Some(delegate));
        app_menu.addItem(&quit);
    }
    app_item.setSubmenu(Some(&app_menu));
    bar.addItem(&app_item);

    let edit_item = NSMenuItem::new(mtm);
    let edit_menu = NSMenu::initWithTitle(NSMenu::alloc(mtm), &NSString::from_str(t.menu_edit));
    unsafe {
        for (title, action, key) in [
            (t.menu_cut, sel!(cut:), "x"),
            (t.menu_copy, sel!(copy:), "c"),
            (t.menu_paste, sel!(paste:), "v"),
            (t.menu_select_all, sel!(selectAll:), "a"),
        ] {
            let it = NSMenuItem::initWithTitle_action_keyEquivalent(
                NSMenuItem::alloc(mtm),
                &NSString::from_str(title),
                Some(action),
                &NSString::from_str(key),
            );
            edit_menu.addItem(&it);
        }
        edit_menu.addItem(&NSMenuItem::separatorItem(mtm));
        let find_item = NSMenuItem::initWithTitle_action_keyEquivalent(
            NSMenuItem::alloc(mtm),
            &NSString::from_str(t.search),
            Some(sel!(menuFind:)),
            &NSString::from_str("f"),
        );
        find_item.setTarget(Some(delegate));
        edit_menu.addItem(&find_item);
    }
    edit_item.setSubmenu(Some(&edit_menu));
    bar.addItem(&edit_item);

    let win_item = NSMenuItem::new(mtm);
    let win_menu = NSMenu::initWithTitle(NSMenu::alloc(mtm), &NSString::from_str(t.menu_window));
    unsafe {
        let new_sms = NSMenuItem::initWithTitle_action_keyEquivalent(
            NSMenuItem::alloc(mtm),
            &NSString::from_str(t.menu_new_message),
            Some(sel!(menuNewSms:)),
            &NSString::from_str("n"),
        );
        new_sms.setTarget(Some(delegate));
        win_menu.addItem(&new_sms);
        win_menu.addItem(&NSMenuItem::separatorItem(mtm));

        for (title, action, key) in [
            (t.tab_messages, sel!(menuTab1:), "1"),
            (t.tab_phone, sel!(menuTab2:), "2"),
            (t.tab_devices, sel!(menuTab3:), "3"),
            (t.tab_settings, sel!(menuTab4:), "4"),
        ] {
            let it = NSMenuItem::initWithTitle_action_keyEquivalent(
                NSMenuItem::alloc(mtm),
                &NSString::from_str(title),
                Some(action),
                &NSString::from_str(key),
            );
            it.setTarget(Some(delegate));
            win_menu.addItem(&it);
        }
        win_menu.addItem(&NSMenuItem::separatorItem(mtm));

        for (title, action, key) in [
            (t.menu_minimize, sel!(performMiniaturize:), "m"),
            (t.menu_close_window, sel!(performClose:), "w"),
        ] {
            let it = NSMenuItem::initWithTitle_action_keyEquivalent(
                NSMenuItem::alloc(mtm),
                &NSString::from_str(title),
                Some(action),
                &NSString::from_str(key),
            );
            win_menu.addItem(&it);
        }
    }
    win_item.setSubmenu(Some(&win_menu));
    bar.addItem(&win_item);
    app.setMainMenu(Some(&bar));
}
