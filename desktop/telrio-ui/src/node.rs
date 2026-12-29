//! Semantic, toolkit-native declarative UI nodes and persistent split-window descriptors
//! for Telrio Desktop.

use telrio_core::{Lang, SmsThreadKey};
use telrio_proto::LineAccessMode;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Axis {
    Horizontal,
    Vertical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrossAlign {
    Leading,
    Center,
    Trailing,
    Fill,
}

#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Padding {
    pub top: f64,
    pub right: f64,
    pub bottom: f64,
    pub left: f64,
}

impl Padding {
    pub const ZERO: Self = Self {
        top: 0.0,
        right: 0.0,
        bottom: 0.0,
        left: 0.0,
    };

    pub const fn all(v: f64) -> Self {
        Self {
            top: v,
            right: v,
            bottom: v,
            left: v,
        }
    }

    pub const fn xy(x: f64, y: f64) -> Self {
        Self {
            top: y,
            right: x,
            bottom: y,
            left: x,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tone {
    Default,
    Secondary,
    Tertiary,
    Accent,
    Success,
    Warning,
    Danger,
    OnAccent,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TextStyle {
    PageTitle,
    SectionHeading,
    CardTitle,
    Body,
    BodyMedium,
    Compact,
    Caption,
    Mono,
    Figure,
    DialDisplay,
    DialKeyDigit,
    DialHero,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Icon {
    Messages,
    Phone,
    Recents,
    Lines,
    Settings,
    Compose,
    Send,
    Call,
    CallOut,
    CallIn,
    CallMissed,
    Hangup,
    Mic,
    MicOff,
    Copy,
    Backspace,
    Sim,
    Search,
    Check,
    Server,
    CircleFill,
    Trash,
    ChevronLeft,
    ChevronRight,
    More,
    QrCode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SurfaceKind {
    /// Transparent hit/context-menu wrapper (`0pt` border, `0pt` radius).
    Plain,
    /// Crisp elevated card (`controlBackgroundColor`, `11pt` radius, `1pt` `separatorColor` border).
    Card,
    /// Selected card (`controlAccentColor` border + subtle accent tint).
    SelectedCard,
    /// Soft recessed row or panel (`10pt` radius).
    Subtle,
    /// Outbound chat bubble (`controlAccentColor` fill, `14pt` radius).
    BubbleOut,
    /// Inbound chat bubble (soft fill, `14pt` radius).
    BubbleIn,
    /// Tactile rounded dialer key (`15pt` radius).
    DialKey,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ButtonStyle {
    Primary,
    Success,
    Danger,
    Secondary,
    Ghost,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NavTab {
    Messages,
    Phone,
    Lines,
    Settings,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SettingsSection {
    Server,
    General,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SelectionScope {
    Threads,
    Messages,
    Calls,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NavEntry {
    pub tab: NavTab,
    pub icon: Icon,
    pub title: String,
    pub badge: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Action {
    SwitchTab(NavTab),
    SelectDevice(String),
    SelectSettingsSection(SettingsSection),
    SelectNodeLine {
        iccid: String,
    },
    SelectSmsSendLine {
        iccid: String,
    },
    SelectThread(SmsThreadKey),
    SelectSmsSearchHit {
        thread: SmsThreadKey,
        matched_seq: Option<u64>,
    },
    StartNewSms,
    SendSmsSubmit,

    // Unified selection & deletion lifecycle across Threads, Chat Messages, and Call History
    ToggleSelectionMode(SelectionScope),
    ToggleAllInScope(SelectionScope),
    RequestDeleteSelected(SelectionScope),

    EnterSelectionWithThread(SmsThreadKey),
    ToggleThreadSelected(SmsThreadKey),
    RequestDeleteThreads(Vec<SmsThreadKey>),
    ConfirmDeleteThreads(Vec<SmsThreadKey>),

    EnterSelectionWithSms(u64),
    ToggleSmsSelected(u64),
    RequestDeleteSms(Vec<u64>),
    ConfirmDeleteSms(Vec<u64>),

    /// The calls of a row of the call history, selected or not as one.
    EnterSelectionWithCalls(Vec<u64>),
    ToggleCallsSelected(Vec<u64>),
    RequestDeleteCalls(Vec<u64>),
    ConfirmDeleteCalls(Vec<u64>),
    /// Show every call between a card and a number, in place of the keypad.
    OpenCallDetail(SmsThreadKey),
    CloseCallDetail,

    DismissToast,
    /// Go to the conversation a card has with a number, or begin one.
    MessagePeer(SmsThreadKey),
    DialPeer {
        line_iccid: String,
        peer: String,
    },
    CopyText(String),
    CopyEid(String),
    KeypadPress(char),
    KeypadBackspace,
    KeypadClear,
    DialCurrentInput,
    QuickDial(String),
    AnswerCall {
        device_id: String,
        call_id: String,
    },
    TakeoverCall {
        device_id: String,
        call_id: String,
    },
    HangupCall {
        device_id: String,
        call_id: String,
    },
    EndAndAnswerCall {
        end_device_id: String,
        end_call_id: String,
        answer_device_id: String,
        answer_call_id: String,
    },
    FocusCall {
        device_id: String,
        call_id: String,
    },
    ToggleMute,
    SetCollapseOtpBody(bool),
    SetEnableP2pMedia(bool),
    /// The server form's TLS switch.
    SetHubTls(bool),
    /// The language of the interface: one of them, or the system's (`None`).
    SetLanguage(Option<Lang>),
    SetRecentsFilterMissed(bool),
    ConnectServer,
    DisconnectServer,
    ToggleOtpOriginal(u64),
    SwitchProfile {
        device_id: String,
        iccid: String,
    },
    SetLineAccessMode {
        device_id: String,
        iccid: String,
        mode: LineAccessMode,
    },
    SetDeviceFlightMode {
        device_id: String,
        flight_mode: bool,
    },
    StartRenameDevice(String),
    CancelRenameDevice,
    SubmitRenameDevice,
    ResetDeviceName(String),
    StartAddEsim(String),
    CancelAddEsim(String),
    SetEsimScanMode(bool),
    FocusEsimCode,
    PickEsimQrImage(String),
    SubmitPreviewEsim(String),
    SubmitInstallEsim(String),
    StartRenameEsim {
        device_id: String,
        iccid: String,
    },
    CancelRenameEsim,
    SubmitRenameEsim,
    ResetEsimNickname {
        device_id: String,
        iccid: String,
    },
    RequestDeleteEsim {
        device_id: String,
        iccid: String,
        name: String,
    },
    ConfirmDeleteEsim {
        device_id: String,
        iccid: String,
    },
    /// Look at the releases again: the app for itself, the hub for itself and its nodes.
    CheckUpdates(Program),
    /// A program is to become the newer release there is for it: asked first, then
    /// (`Upgrade`) done.
    RequestUpgrade(Program),
    Upgrade(Program),
    FocusSearch,
    EscapeKey,
}

/// A program whose version a page shows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Program {
    App,
    Hub,
    /// The node on a device, by the device's id.
    Node(String),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputFieldId {
    DialNumber,
    SmsRecipient,
    SmsComposeText,
    SearchFilter,
    HubHost,
    HubPort,
    ClientToken,
    ClientName,
    DeviceName,
    EsimSmdp,
    EsimActivationCode,
    EsimConfirmationCode,
    EsimNickname,
}

#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Sizing {
    pub fixed_width: Option<f64>,
    pub fixed_height: Option<f64>,
    pub min_width: Option<f64>,
    pub max_width: Option<f64>,
    pub expand_x: bool,
    pub expand_y: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PickerOption {
    pub title: String,
    pub subtitle: String,
    pub ready: bool,
    pub selected: bool,
    pub action: Action,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContextMenuItem {
    pub title: String,
    pub action: Action,
    pub destructive: bool,
    pub separator_before: bool,
}

impl ContextMenuItem {
    pub fn normal(title: impl Into<String>, action: Action) -> Self {
        Self {
            title: title.into(),
            action,
            destructive: false,
            separator_before: false,
        }
    }

    pub fn destructive(title: impl Into<String>, action: Action) -> Self {
        Self {
            title: title.into(),
            action,
            destructive: true,
            separator_before: true,
        }
    }
}

/// Lightweight declarative row descriptor consumed directly by AppKit's cell-recycling
/// `NSTableView` in the persistent left master sidebar.
#[derive(Debug, Clone, PartialEq)]
pub struct VirtualRow {
    pub key: String,
    pub selected: bool,
    /// `Some(true/false)` when multi-select mode is active for this list; `None` in normal mode.
    pub checked: Option<bool>,
    pub leading_dot: Option<Tone>,
    pub leading_icon: Option<(Icon, Tone)>,
    pub title: String,
    pub title_tone: Tone,
    pub title_badge: Option<(String, Tone)>,
    pub trailing_top: String,
    pub trailing_badge: Option<(String, Tone)>,
    pub subtitle_badge: Option<(String, Tone)>,
    /// Small marks before the subtitle: at most `SUBTITLE_ICONS` of them are shown.
    pub subtitle_icons: Vec<(Icon, Tone)>,
    pub subtitle: String,
    pub subtitle_mono: bool,
    pub footnote: Option<(String, Tone)>,
    pub footnote_trailing: Option<String>,
    pub on_click: Action,
    /// Optional trailing detail/chevron tap action independent of `on_click`.
    pub on_accessory: Option<Action>,
    pub context_menu: Vec<ContextMenuItem>,
}

impl VirtualRow {
    pub const SUBTITLE_ICONS: usize = 3;

    pub fn new(key: impl Into<String>, title: impl Into<String>, on_click: Action) -> Self {
        Self {
            key: key.into(),
            selected: false,
            checked: None,
            leading_dot: None,
            leading_icon: None,
            title: title.into(),
            title_tone: Tone::Default,
            title_badge: None,
            trailing_top: String::new(),
            trailing_badge: None,
            subtitle_badge: None,
            subtitle_icons: Vec::new(),
            subtitle: String::new(),
            subtitle_mono: false,
            footnote: None,
            footnote_trailing: None,
            on_click,
            on_accessory: None,
            context_menu: Vec::new(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ToastBanner {
    pub id: u64,
    pub text: String,
    pub tone: Tone,
}

#[derive(Debug, Clone, PartialEq)]
pub struct MasterPaneSpec {
    pub header: Node,
    pub search: Option<Node>,
    pub rows: Vec<VirtualRow>,
    pub empty_icon: Icon,
    pub empty_title: String,
    pub empty_subtitle: Option<String>,
    pub bottom_bar: Option<Node>,
}

/// Persistent two-column desktop window scaffold: one fixed 304pt left master pane backed by
/// virtualized `NSTableView` + one flexible right detail pane, plus top bar & transient toast.
#[derive(Debug, Clone, PartialEq)]
pub struct WindowScaffold {
    pub nav: Vec<NavEntry>,
    pub selected_tab: NavTab,
    pub handoff_banner: Option<Node>,
    pub toast: Option<ToastBanner>,
    pub master: MasterPaneSpec,
    pub detail: Node,
}

#[derive(Debug, Clone, PartialEq)]
pub enum Kind {
    Stack {
        axis: Axis,
        spacing: f64,
        align: CrossAlign,
        padding: Padding,
        equal_children: bool,
    },
    Scroll {
        spacing: f64,
        padding: Padding,
        focus_child: Option<usize>,
        stick_to_bottom: bool,
    },
    Surface {
        surface: SurfaceKind,
        axis: Axis,
        spacing: f64,
        align: CrossAlign,
        padding: Padding,
        on_click: Option<Action>,
        context_menu: Vec<ContextMenuItem>,
    },
    Text {
        text: String,
        style: TextStyle,
        tone: Tone,
        wraps: bool,
        selectable: bool,
    },
    Badge {
        text: String,
        tone: Tone,
        icon: Option<Icon>,
    },
    Symbol {
        icon: Icon,
        tone: Tone,
        point_size: f64,
    },
    Button {
        title: String,
        icon: Option<Icon>,
        style: ButtonStyle,
        action: Action,
        enabled: bool,
    },
    TextInput {
        field: InputFieldId,
        value: String,
        placeholder: String,
        icon: Option<Icon>,
        text_style: TextStyle,
        centered: bool,
        framed: bool,
        secure: bool,
        multiline: bool,
        enabled: bool,
        on_submit: Option<Action>,
    },
    Switch {
        on: bool,
        action_on: Action,
        action_off: Action,
        enabled: bool,
    },
    Segmented {
        labels: Vec<String>,
        selected: Option<usize>,
        actions: Vec<Action>,
        enabled: bool,
    },
    PopoverPicker {
        heading: String,
        label: String,
        icon: Option<Icon>,
        style: ButtonStyle,
        options: Vec<PickerOption>,
        enabled: bool,
    },
    MenuButton {
        title: String,
        icon: Option<Icon>,
        style: ButtonStyle,
        items: Vec<ContextMenuItem>,
        enabled: bool,
    },
    QrCamera {
        device_id: String,
        active: bool,
    },
    Divider,
    Spacer,
}

impl Kind {
    pub fn same_component(&self, other: &Self) -> bool {
        matches!(
            (self, other),
            (
                Self::Stack {
                    axis: a1,
                    align: al1,
                    equal_children: eq1,
                    ..
                },
                Self::Stack {
                    axis: a2,
                    align: al2,
                    equal_children: eq2,
                    ..
                }
            ) if a1 == a2 && al1 == al2 && eq1 == eq2
        ) || matches!((self, other), (Self::Scroll { .. }, Self::Scroll { .. }))
            || matches!(
                (self, other),
                (
                    Self::Surface {
                        axis: a1,
                        align: al1,
                        ..
                    },
                    Self::Surface {
                        axis: a2,
                        align: al2,
                        ..
                    }
                ) if a1 == a2 && al1 == al2
            )
            || matches!(
                (self, other),
                (Self::Text { wraps: a, .. }, Self::Text { wraps: b, .. }) if a == b
            )
            || matches!((self, other), (Self::Badge { .. }, Self::Badge { .. }))
            || matches!((self, other), (Self::Symbol { .. }, Self::Symbol { .. }))
            || matches!((self, other), (Self::Button { .. }, Self::Button { .. }))
            || matches!(
                (self, other),
                (
                    Self::TextInput {
                        field: f1,
                        centered: c1,
                        framed: fr1,
                        secure: s1,
                        multiline: m1,
                        ..
                    },
                    Self::TextInput {
                        field: f2,
                        centered: c2,
                        framed: fr2,
                        secure: s2,
                        multiline: m2,
                        ..
                    }
                ) if f1 == f2 && c1 == c2 && fr1 == fr2 && s1 == s2 && m1 == m2
            )
            || matches!((self, other), (Self::Switch { .. }, Self::Switch { .. }))
            || matches!((self, other), (Self::Segmented { .. }, Self::Segmented { .. }))
            || matches!(
                (self, other),
                (Self::PopoverPicker { .. }, Self::PopoverPicker { .. })
            )
            || matches!((self, other), (Self::MenuButton { .. }, Self::MenuButton { .. }))
            || matches!((self, other), (Self::QrCamera { .. }, Self::QrCamera { .. }))
            || matches!((self, other), (Self::Divider, Self::Divider))
            || matches!((self, other), (Self::Spacer, Self::Spacer))
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Node {
    pub key: Option<String>,
    pub sizing: Sizing,
    pub kind: Kind,
    pub children: Vec<Node>,
}

impl Node {
    pub fn row(spacing: f64, align: CrossAlign, children: Vec<Node>) -> Self {
        Self {
            key: None,
            sizing: Sizing::default(),
            kind: Kind::Stack {
                axis: Axis::Horizontal,
                spacing,
                align,
                padding: Padding::ZERO,
                equal_children: false,
            },
            children,
        }
    }

    pub fn equal_row(spacing: f64, children: Vec<Node>) -> Self {
        Self {
            key: None,
            sizing: Sizing {
                expand_x: true,
                ..Sizing::default()
            },
            kind: Kind::Stack {
                axis: Axis::Horizontal,
                spacing,
                align: CrossAlign::Fill,
                padding: Padding::ZERO,
                equal_children: true,
            },
            children,
        }
    }

    pub fn col(spacing: f64, align: CrossAlign, children: Vec<Node>) -> Self {
        Self {
            key: None,
            sizing: Sizing::default(),
            kind: Kind::Stack {
                axis: Axis::Vertical,
                spacing,
                align,
                padding: Padding::ZERO,
                equal_children: false,
            },
            children,
        }
    }

    pub fn padded(mut self, padding: Padding) -> Self {
        match &mut self.kind {
            Kind::Stack { padding: p, .. }
            | Kind::Scroll { padding: p, .. }
            | Kind::Surface { padding: p, .. } => {
                *p = padding;
                self
            }
            _ => {
                // Wrap leaf widgets (`Text`, `Button`, etc.) so `.padded(...)` is never a silent no-op.
                let ex = self.sizing.expand_x;
                let mut wrap = Self::row(0.0, CrossAlign::Center, vec![self]);
                if let Kind::Stack { padding: p, .. } = &mut wrap.kind {
                    *p = padding;
                }
                if ex {
                    wrap = wrap.expand_x();
                }
                wrap
            }
        }
    }

    pub fn scroll(spacing: f64, padding: Padding, children: Vec<Node>) -> Self {
        Self {
            key: None,
            sizing: Sizing {
                expand_x: true,
                expand_y: true,
                ..Sizing::default()
            },
            kind: Kind::Scroll {
                spacing,
                padding,
                focus_child: None,
                stick_to_bottom: false,
            },
            children,
        }
    }

    pub fn focus_child(mut self, index: Option<usize>) -> Self {
        if let Kind::Scroll { focus_child, .. } = &mut self.kind {
            *focus_child = index;
        }
        self
    }

    pub fn stick_to_bottom(mut self) -> Self {
        if let Kind::Scroll {
            stick_to_bottom, ..
        } = &mut self.kind
        {
            *stick_to_bottom = true;
        }
        self
    }

    pub fn card(spacing: f64, padding: Padding, children: Vec<Node>) -> Self {
        Self::surface(
            SurfaceKind::Card,
            Axis::Vertical,
            spacing,
            CrossAlign::Fill,
            padding,
            None,
            children,
        )
    }

    pub fn surface(
        surface: SurfaceKind,
        axis: Axis,
        spacing: f64,
        align: CrossAlign,
        padding: Padding,
        on_click: Option<Action>,
        children: Vec<Node>,
    ) -> Self {
        Self {
            key: None,
            sizing: Sizing::default(),
            kind: Kind::Surface {
                surface,
                axis,
                spacing,
                align,
                padding,
                on_click,
                context_menu: Vec::new(),
            },
            children,
        }
    }

    pub fn context_menu(mut self, menu: Vec<ContextMenuItem>) -> Self {
        if let Kind::Surface { context_menu, .. } = &mut self.kind {
            *context_menu = menu;
        }
        self
    }

    pub fn text(text: impl Into<String>, style: TextStyle, tone: Tone) -> Self {
        Self {
            key: None,
            sizing: Sizing::default(),
            kind: Kind::Text {
                text: text.into(),
                style,
                tone,
                wraps: false,
                selectable: false,
            },
            children: Vec::new(),
        }
    }

    pub fn paragraph(text: impl Into<String>, style: TextStyle, tone: Tone) -> Self {
        Self {
            key: None,
            sizing: Sizing::default(),
            kind: Kind::Text {
                text: text.into(),
                style,
                tone,
                wraps: true,
                selectable: true,
            },
            children: Vec::new(),
        }
    }

    pub fn selectable(mut self) -> Self {
        if let Kind::Text { selectable, .. } = &mut self.kind {
            *selectable = true;
        }
        self
    }

    pub fn badge(text: impl Into<String>, tone: Tone, icon: Option<Icon>) -> Self {
        Self {
            key: None,
            sizing: Sizing::default(),
            kind: Kind::Badge {
                text: text.into(),
                tone,
                icon,
            },
            children: Vec::new(),
        }
    }

    pub fn symbol(icon: Icon, tone: Tone, point_size: f64) -> Self {
        Self {
            key: None,
            sizing: Sizing::default(),
            kind: Kind::Symbol {
                icon,
                tone,
                point_size,
            },
            children: Vec::new(),
        }
    }

    pub fn button(
        title: impl Into<String>,
        icon: Option<Icon>,
        style: ButtonStyle,
        action: Action,
    ) -> Self {
        Self {
            key: None,
            sizing: Sizing::default(),
            kind: Kind::Button {
                title: title.into(),
                icon,
                style,
                action,
                enabled: true,
            },
            children: Vec::new(),
        }
    }

    pub fn enabled(mut self, is_enabled: bool) -> Self {
        match &mut self.kind {
            Kind::Button { enabled, .. }
            | Kind::Switch { enabled, .. }
            | Kind::Segmented { enabled, .. }
            | Kind::PopoverPicker { enabled, .. }
            | Kind::MenuButton { enabled, .. }
            | Kind::TextInput { enabled, .. } => {
                *enabled = is_enabled;
            }
            _ => {}
        }
        self
    }

    pub fn input(
        field: InputFieldId,
        value: impl Into<String>,
        placeholder: impl Into<String>,
        icon: Option<Icon>,
        secure: bool,
        on_submit: Option<Action>,
    ) -> Self {
        Self {
            key: None,
            sizing: Sizing {
                expand_x: true,
                ..Sizing::default()
            },
            kind: Kind::TextInput {
                field,
                value: value.into(),
                placeholder: placeholder.into(),
                icon,
                text_style: TextStyle::Body,
                centered: false,
                framed: true,
                secure,
                multiline: false,
                enabled: true,
                on_submit,
            },
            children: Vec::new(),
        }
    }

    pub fn text_style(mut self, style: TextStyle) -> Self {
        if let Kind::TextInput { text_style, .. } = &mut self.kind {
            *text_style = style;
        }
        self
    }

    pub fn centered(mut self) -> Self {
        if let Kind::TextInput { centered, .. } = &mut self.kind {
            *centered = true;
        }
        self
    }

    pub fn borderless(mut self) -> Self {
        if let Kind::TextInput { framed, .. } = &mut self.kind {
            *framed = false;
        }
        self
    }

    /// Auto-growing multi-line text composer (`1..=5` lines, scrollable beyond 5 lines;
    /// `Enter` submits `on_submit`, `Shift+Enter` / `Option+Enter` inserts a newline).
    pub fn multiline_input(
        field: InputFieldId,
        value: impl Into<String>,
        placeholder: impl Into<String>,
        on_submit: Option<Action>,
    ) -> Self {
        Self {
            key: None,
            sizing: Sizing {
                expand_x: true,
                ..Sizing::default()
            },
            kind: Kind::TextInput {
                field,
                value: value.into(),
                placeholder: placeholder.into(),
                icon: None,
                text_style: TextStyle::Body,
                centered: false,
                framed: true,
                secure: false,
                multiline: true,
                enabled: true,
                on_submit,
            },
            children: Vec::new(),
        }
    }

    pub fn switch(on: bool, action_on: Action, action_off: Action) -> Self {
        Self {
            key: None,
            sizing: Sizing::default(),
            kind: Kind::Switch {
                on,
                action_on,
                action_off,
                enabled: true,
            },
            children: Vec::new(),
        }
    }

    pub fn segmented(options: Vec<(String, Action)>, selected: Option<usize>) -> Self {
        let mut labels = Vec::with_capacity(options.len());
        let mut actions = Vec::with_capacity(options.len());
        for (lbl, act) in options {
            labels.push(lbl);
            actions.push(act);
        }
        Self {
            key: None,
            sizing: Sizing::default(),
            kind: Kind::Segmented {
                labels,
                selected,
                actions,
                enabled: true,
            },
            children: Vec::new(),
        }
    }

    pub fn popover_picker(
        heading: impl Into<String>,
        label: impl Into<String>,
        icon: Option<Icon>,
        style: ButtonStyle,
        options: Vec<PickerOption>,
    ) -> Self {
        Self {
            key: None,
            sizing: Sizing::default(),
            kind: Kind::PopoverPicker {
                heading: heading.into(),
                label: label.into(),
                icon,
                style,
                options,
                enabled: true,
            },
            children: Vec::new(),
        }
    }

    pub fn menu_button(
        title: impl Into<String>,
        icon: Option<Icon>,
        style: ButtonStyle,
        items: Vec<ContextMenuItem>,
    ) -> Self {
        Self {
            key: None,
            sizing: Sizing::default(),
            kind: Kind::MenuButton {
                title: title.into(),
                icon,
                style,
                items,
                enabled: true,
            },
            children: Vec::new(),
        }
    }

    pub fn qr_camera(device_id: impl Into<String>, active: bool) -> Self {
        Self {
            key: None,
            sizing: Sizing {
                fixed_width: Some(440.0),
                fixed_height: Some(284.0),
                ..Sizing::default()
            },
            kind: Kind::QrCamera {
                device_id: device_id.into(),
                active,
            },
            children: Vec::new(),
        }
    }

    pub fn divider() -> Self {
        Self {
            key: None,
            sizing: Sizing {
                expand_x: true,
                fixed_height: Some(1.0),
                ..Sizing::default()
            },
            kind: Kind::Divider,
            children: Vec::new(),
        }
    }

    pub fn spacer() -> Self {
        Self {
            key: None,
            sizing: Sizing {
                expand_x: true,
                expand_y: true,
                ..Sizing::default()
            },
            kind: Kind::Spacer,
            children: Vec::new(),
        }
    }

    pub fn width(mut self, w: f64) -> Self {
        self.sizing.fixed_width = Some(w);
        self.sizing.expand_x = false;
        self
    }

    pub fn height(mut self, h: f64) -> Self {
        self.sizing.fixed_height = Some(h);
        self
    }

    pub fn min_width(mut self, w: f64) -> Self {
        self.sizing.min_width = Some(w);
        self
    }

    pub fn max_width(mut self, w: f64) -> Self {
        self.sizing.max_width = Some(w);
        self
    }

    pub fn expand_x(mut self) -> Self {
        self.sizing.expand_x = true;
        self
    }

    pub fn expand_y(mut self) -> Self {
        self.sizing.expand_y = true;
        self
    }

    pub fn expand(mut self) -> Self {
        self.sizing.expand_x = true;
        self.sizing.expand_y = true;
        self
    }

    pub fn with_key(mut self, key: impl Into<String>) -> Self {
        self.key = Some(key.into());
        self
    }
}
