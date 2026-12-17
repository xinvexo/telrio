//! Native AppKit `NSTableView` cell-recycling virtual list for the persistent left master sidebar.
//!
//! Why: `NSStackView` realizes all `N` rows upfront and runs global Cassowary AutoLayout ($O(N^2)$),
//! choking on 100+ rows. `NSTableView` recycles only the ~12 visible row cell views regardless of
//! whether the backing store holds 10 or 10,000 items, with native right-click `NSMenu` support.

use std::cell::{Cell, RefCell};
use std::rc::Rc;

use objc2::rc::Retained;
use objc2::runtime::{NSObjectProtocol, ProtocolObject};
use objc2::{define_class, msg_send, DeclaredClass, MainThreadMarker, MainThreadOnly, AnyThread};
use objc2_app_kit::{
    NSBox, NSColor, NSControl, NSControlTextEditingDelegate, NSEvent, NSImageScaling, NSImageView,
    NSLayoutConstraint, NSLayoutConstraintOrientation, NSLineBreakMode, NSMenu, NSResponder,
    NSScrollView, NSStackView, NSTableColumn, NSTableView, NSTableViewColumnAutoresizingStyle,
    NSTableViewDataSource, NSTableViewDelegate, NSTableViewSelectionHighlightStyle,
    NSTableViewStyle, NSTextField, NSTrackingArea, NSTrackingAreaOptions,
    NSUserInterfaceItemIdentification, NSView,
};
use objc2_foundation::{NSArray, NSObject, NSRect, NSSize, NSString};
use telrio_ui::node::{
    Action, Axis, CrossAlign, Icon, Padding, TextStyle, Tone, VirtualRow,
};

use super::style;
use super::view_host::{
    apply_custom_palette, build_context_nsmenu, make_badge_box, make_stack, pin_edges, style_badge,
    style_symbol_view, ActionSink, ActionTarget, TelrioSurfaceBox, HUG_KEEP, HUG_STRETCH,
    TEXT_COMPRESS_RESIST,
};

const CELL_PAD_X: f64 = 10.0;
const CELL_PAD_Y: f64 = 7.5;
/// How much of a row's trailing end is its chevron's to be clicked at.
const ACCESSORY_HIT_WIDTH: f64 = 36.0;

struct SharedListModel {
    rows: RefCell<Vec<VirtualRow>>,
    sink: ActionSink,
    allocated_cells: Cell<usize>,
}

/* ------------------------------------------------------------------ Recycled Master Row Cell */

pub struct MasterCellIvars {
    card: Retained<TelrioSurfaceBox>,
    col: Retained<NSStackView>,
    check_iv: Retained<NSImageView>,
    dot_iv: Retained<NSImageView>,
    icon_iv: Retained<NSImageView>,
    title_lbl: Retained<NSTextField>,
    title_badge_box: Retained<NSBox>,
    title_badge_lbl: Retained<NSTextField>,
    trailing_top_lbl: Retained<NSTextField>,
    trailing_badge_box: Retained<NSBox>,
    trailing_badge_lbl: Retained<NSTextField>,
    accessory_iv: Retained<NSImageView>,
    sub_row: Retained<NSStackView>,
    sub_badge_box: Retained<NSBox>,
    sub_badge_lbl: Retained<NSTextField>,
    sub_icon_ivs: [Retained<NSImageView>; VirtualRow::SUBTITLE_ICONS],
    sub_lbl: Retained<NSTextField>,
    foot_row: Retained<NSStackView>,
    foot_lbl: Retained<NSTextField>,
    foot_trail_lbl: Retained<NSTextField>,
    is_selected: Cell<bool>,
}

define_class!(
    #[unsafe(super(NSView))]
    #[name = "TelrioMasterCellView"]
    #[thread_kind = MainThreadOnly]
    #[ivars = MasterCellIvars]
    pub struct TelrioMasterCellView;

    unsafe impl NSObjectProtocol for TelrioMasterCellView {}
);

fn make_pill_badge(
    mtm: MainThreadMarker,
    batch: &mut Vec<Retained<NSLayoutConstraint>>,
) -> (Retained<NSBox>, Retained<NSTextField>) {
    make_badge_box(
        mtm,
        "",
        Padding {
            top: 2.0,
            right: 6.5,
            bottom: 2.0,
            left: 6.5,
        },
        batch,
    )
}

fn make_one_line_label(mtm: MainThreadMarker, tstyle: TextStyle, stretch: bool) -> Retained<NSTextField> {
    let tf = NSTextField::labelWithString(&NSString::from_str(""), mtm);
    tf.setTranslatesAutoresizingMaskIntoConstraints(false);
    tf.setFont(Some(&style::font(tstyle)));
    tf.setLineBreakMode(NSLineBreakMode::ByTruncatingTail);
    tf.setMaximumNumberOfLines(1);
    tf.setUsesSingleLineMode(true);
    tf.setAllowsExpansionToolTips(true);
    tf.setContentHuggingPriority_forOrientation(
        if stretch { HUG_STRETCH } else { HUG_KEEP },
        NSLayoutConstraintOrientation::Horizontal,
    );
    tf.setContentCompressionResistancePriority_forOrientation(
        if stretch { TEXT_COMPRESS_RESIST } else { HUG_KEEP },
        NSLayoutConstraintOrientation::Horizontal,
    );
    tf.setContentHuggingPriority_forOrientation(
        HUG_KEEP,
        NSLayoutConstraintOrientation::Vertical,
    );
    tf.setContentCompressionResistancePriority_forOrientation(
        999.0,
        NSLayoutConstraintOrientation::Vertical,
    );
    tf
}

/// A place for a symbol in a row: as wide as the symbol it is given, and no wider.
fn make_symbol_view(mtm: MainThreadMarker) -> Retained<NSImageView> {
    let iv = NSImageView::new(mtm);
    iv.setTranslatesAutoresizingMaskIntoConstraints(false);
    iv.setImageScaling(NSImageScaling::ScaleProportionallyUpOrDown);
    iv.setContentHuggingPriority_forOrientation(HUG_KEEP, NSLayoutConstraintOrientation::Horizontal);
    iv
}

impl TelrioMasterCellView {
    fn new_reusable(mtm: MainThreadMarker, ident: &NSString) -> Retained<Self> {
        let card = TelrioSurfaceBox::new(mtm);
        card.setTranslatesAutoresizingMaskIntoConstraints(false);
        apply_custom_palette(&card, style::master_row_palette(false, false));

        let check_iv = make_symbol_view(mtm);
        let dot_iv = make_symbol_view(mtm);
        let icon_iv = make_symbol_view(mtm);

        let mut batch = Vec::with_capacity(20);
        let title_lbl = make_one_line_label(mtm, TextStyle::CardTitle, true);
        let (title_badge_box, title_badge_lbl) = make_pill_badge(mtm, &mut batch);
        let trailing_top_lbl = make_one_line_label(mtm, TextStyle::Caption, false);
        trailing_top_lbl.setTextColor(Some(&style::color(Tone::Tertiary)));
        let (trailing_badge_box, trailing_badge_lbl) = make_pill_badge(mtm, &mut batch);
        let accessory_iv = make_symbol_view(mtm);
        style_symbol_view(&accessory_iv, Icon::ChevronRight, Tone::Tertiary, 11.0);

        let top_row = make_stack(mtm, Axis::Horizontal, 6.0, CrossAlign::Center, false);
        top_row.addArrangedSubview(&check_iv);
        top_row.addArrangedSubview(&dot_iv);
        top_row.addArrangedSubview(&icon_iv);
        top_row.addArrangedSubview(&title_lbl);
        top_row.addArrangedSubview(&title_badge_box);
        top_row.addArrangedSubview(&trailing_top_lbl);
        top_row.addArrangedSubview(&trailing_badge_box);
        top_row.addArrangedSubview(&accessory_iv);

        let (sub_badge_box, sub_badge_lbl) = make_pill_badge(mtm, &mut batch);
        let sub_lbl = make_one_line_label(mtm, TextStyle::Compact, true);
        sub_lbl.setTextColor(Some(&style::color(Tone::Secondary)));
        let sub_icon_ivs: [Retained<NSImageView>; VirtualRow::SUBTITLE_ICONS] = std::array::from_fn(|_| make_symbol_view(mtm));
        let sub_row = make_stack(mtm, Axis::Horizontal, 6.0, CrossAlign::Center, false);
        sub_row.addArrangedSubview(&sub_badge_box);
        for sub_icon_iv in &sub_icon_ivs {
            sub_row.addArrangedSubview(sub_icon_iv);
        }
        sub_row.addArrangedSubview(&sub_lbl);

        let foot_lbl = make_one_line_label(mtm, TextStyle::Caption, true);
        let foot_trail_lbl = make_one_line_label(mtm, TextStyle::Mono, false);
        foot_trail_lbl.setTextColor(Some(&style::color(Tone::Secondary)));
        let foot_row = make_stack(mtm, Axis::Horizontal, 6.0, CrossAlign::Center, false);
        foot_row.addArrangedSubview(&foot_lbl);
        foot_row.addArrangedSubview(&foot_trail_lbl);

        let col = make_stack(mtm, Axis::Vertical, 3.5, CrossAlign::Fill, false);
        for row_s in [&top_row, &sub_row, &foot_row] {
            row_s.setContentHuggingPriority_forOrientation(
                HUG_KEEP,
                NSLayoutConstraintOrientation::Vertical,
            );
            row_s.setContentCompressionResistancePriority_forOrientation(
                999.0,
                NSLayoutConstraintOrientation::Vertical,
            );
        }
        col.addArrangedSubview(&top_row);
        col.addArrangedSubview(&sub_row);
        col.addArrangedSubview(&foot_row);

        let content = card.contentView().expect("card contentView");
        let col_v: Retained<NSView> = Retained::into_super(col.clone());
        col_v.setTranslatesAutoresizingMaskIntoConstraints(false);
        content.addSubview(&col_v);

        let top_ge = col_v
            .topAnchor()
            .constraintGreaterThanOrEqualToAnchor_constant(&content.topAnchor(), CELL_PAD_Y);
        top_ge.setPriority(999.0);
        let bot_le = col_v
            .bottomAnchor()
            .constraintLessThanOrEqualToAnchor_constant(&content.bottomAnchor(), -CELL_PAD_Y);
        bot_le.setPriority(999.0);

        batch.extend([
            col_v
                .leadingAnchor()
                .constraintEqualToAnchor_constant(&content.leadingAnchor(), CELL_PAD_X),
            col_v
                .trailingAnchor()
                .constraintEqualToAnchor_constant(&content.trailingAnchor(), -CELL_PAD_X),
            col_v
                .centerYAnchor()
                .constraintEqualToAnchor(&content.centerYAnchor()),
            top_ge,
            bot_le,
            top_row.widthAnchor().constraintEqualToAnchor(&col.widthAnchor()),
            sub_row.widthAnchor().constraintEqualToAnchor(&col.widthAnchor()),
            foot_row.widthAnchor().constraintEqualToAnchor(&col.widthAnchor()),
        ]);
        NSLayoutConstraint::activateConstraints(&NSArray::from_retained_slice(&batch));

        let this = Self::alloc(mtm).set_ivars(MasterCellIvars {
            card: card.clone(),
            col,
            check_iv,
            dot_iv,
            icon_iv,
            title_lbl,
            title_badge_box,
            title_badge_lbl,
            trailing_top_lbl,
            trailing_badge_box,
            trailing_badge_lbl,
            accessory_iv,
            sub_row,
            sub_badge_box,
            sub_badge_lbl,
            sub_icon_ivs,
            sub_lbl,
            foot_row,
            foot_lbl,
            foot_trail_lbl,
            is_selected: Cell::new(false),
        });
        let cell: Retained<Self> = unsafe { msg_send![super(this), init] };
        cell.setIdentifier(Some(ident));
        let card_v: Retained<NSView> = Retained::into_super(Retained::into_super(card));
        pin_edges(
            &card_v,
            &cell,
            Padding {
                top: 1.0,
                right: 0.0,
                bottom: 1.0,
                left: 0.0,
            },
        );
        cell
    }

    fn set_hovered(&self, hovered: bool) {
        let iv = self.ivars();
        apply_custom_palette(
            &iv.card,
            style::master_row_palette(iv.is_selected.get(), hovered),
        );
    }

    fn bind(&self, r: &VirtualRow, hovered: bool) {
        let iv = self.ivars();
        iv.is_selected.set(r.selected);
        apply_custom_palette(
            &iv.card,
            style::master_row_palette(r.selected, hovered),
        );

        match r.checked {
            Some(checked) => {
                style_symbol_view(
                    &iv.check_iv,
                    if checked { Icon::Check } else { Icon::CircleFill },
                    if checked { Tone::Accent } else { Tone::Tertiary },
                    if checked { 12.0 } else { 8.5 },
                );
                iv.check_iv.setHidden(false);
            }
            None => iv.check_iv.setHidden(true),
        }

        match r.leading_dot {
            Some(tone) => {
                style_symbol_view(&iv.dot_iv, Icon::CircleFill, tone, 8.0);
                iv.dot_iv.setHidden(false);
            }
            None => iv.dot_iv.setHidden(true),
        }

        match r.leading_icon {
            Some((icon, tone)) => {
                style_symbol_view(&iv.icon_iv, icon, tone, 13.5);
                iv.icon_iv.setHidden(false);
            }
            None => iv.icon_iv.setHidden(true),
        }

        iv.title_lbl.setStringValue(&NSString::from_str(&r.title));
        iv.title_lbl.setTextColor(Some(&style::color(r.title_tone)));

        match &r.title_badge {
            Some((txt, tone)) => {
                style_badge(&iv.title_badge_box, &iv.title_badge_lbl, txt, *tone);
                iv.title_badge_box.setHidden(false);
            }
            None => iv.title_badge_box.setHidden(true),
        }

        if r.trailing_top.is_empty() {
            iv.trailing_top_lbl.setHidden(true);
        } else {
            iv.trailing_top_lbl.setTextColor(Some(&style::color(if r.selected {
                Tone::Secondary
            } else {
                Tone::Tertiary
            })));
            iv.trailing_top_lbl
                .setStringValue(&NSString::from_str(&r.trailing_top));
            iv.trailing_top_lbl.setHidden(false);
        }

        match &r.trailing_badge {
            Some((txt, tone)) => {
                style_badge(&iv.trailing_badge_box, &iv.trailing_badge_lbl, txt, *tone);
                iv.trailing_badge_box.setHidden(false);
            }
            None => iv.trailing_badge_box.setHidden(true),
        }

        iv.accessory_iv.setHidden(r.on_accessory.is_none());

        let has_sub = r.subtitle_badge.is_some() || !r.subtitle_icons.is_empty() || !r.subtitle.is_empty();
        iv.sub_row.setHidden(!has_sub);
        if has_sub {
            match &r.subtitle_badge {
                Some((txt, tone)) => {
                    style_badge(&iv.sub_badge_box, &iv.sub_badge_lbl, txt, *tone);
                    iv.sub_badge_box.setHidden(false);
                }
                None => iv.sub_badge_box.setHidden(true),
            }
            for (at, sub_icon_iv) in iv.sub_icon_ivs.iter().enumerate() {
                if let Some(&(icon, tone)) = r.subtitle_icons.get(at) {
                    style_symbol_view(sub_icon_iv, icon, tone, 10.5);
                }
                sub_icon_iv.setHidden(at >= r.subtitle_icons.len());
            }
            if r.subtitle.is_empty() {
                iv.sub_lbl.setHidden(true);
            } else {
                iv.sub_lbl.setFont(Some(&style::font(if r.subtitle_mono {
                    TextStyle::Mono
                } else {
                    TextStyle::Compact
                })));
                iv.sub_lbl
                    .setStringValue(&NSString::from_str(&r.subtitle));
                iv.sub_lbl.setHidden(false);
            }
        }

        match &r.footnote {
            Some((txt, tone)) => {
                let effective_tone = if r.selected && *tone == Tone::Tertiary {
                    Tone::Secondary
                } else {
                    *tone
                };
                iv.foot_lbl.setStringValue(&NSString::from_str(txt));
                iv.foot_lbl.setTextColor(Some(&style::color(effective_tone)));
                match &r.footnote_trailing {
                    Some(tr) => {
                        iv.foot_trail_lbl.setStringValue(&NSString::from_str(tr));
                        iv.foot_trail_lbl.setHidden(false);
                    }
                    None => iv.foot_trail_lbl.setHidden(true),
                }
                iv.foot_row.setHidden(false);
            }
            None => iv.foot_row.setHidden(true),
        }
    }

    fn natural_row_height(&self) -> f64 {
        let iv = self.ivars();
        iv.col.layoutSubtreeIfNeeded();
        // `col` fitting height + vertical cell pad + 2pt outer row pad + 4pt headroom
        (iv.col.fittingSize().height + CELL_PAD_Y * 2.0 + 6.0).ceil()
    }
}

/* ------------------------------------------------------------------ Interactive NSTableView */

pub struct TableIvars {
    model: Rc<SharedListModel>,
    pressed_row: Cell<isize>,
    hovered_row: Cell<isize>,
    menu_targets: RefCell<Vec<Retained<ActionTarget>>>,
}

define_class!(
    #[unsafe(super(NSTableView, NSControl, NSView, NSResponder, NSObject))]
    #[name = "TelrioVirtualTableView"]
    #[thread_kind = MainThreadOnly]
    #[ivars = TableIvars]
    pub struct TelrioVirtualTableView;

    unsafe impl NSObjectProtocol for TelrioVirtualTableView {}

    impl TelrioVirtualTableView {
        #[unsafe(method(layout))]
        fn layout(&self) {
            let _: () = unsafe { msg_send![super(self), layout] };
            self.sizeLastColumnToFit();
        }

        #[unsafe(method(frameOfCellAtColumn:row:))]
        fn frame_of_cell(&self, column: isize, row: isize) -> NSRect {
            let mut r: NSRect =
                unsafe { msg_send![super(self), frameOfCellAtColumn: column, row: row] };
            let w = self.bounds().size.width;
            if column == 0 && w > 0.0 {
                r.origin.x = 0.0;
                r.size.width = w;
            }
            r
        }

        #[unsafe(method(mouseMoved:))]
        fn mouse_moved(&self, event: &NSEvent) {
            let pt = self.convertPoint_fromView(event.locationInWindow(), None);
            let next_row = self.rowAtPoint(pt);
            self.update_hovered_row(next_row);
        }

        #[unsafe(method(mouseExited:))]
        fn mouse_exited(&self, _event: &NSEvent) {
            self.update_hovered_row(-1);
        }

        #[unsafe(method(mouseDown:))]
        fn mouse_down(&self, event: &NSEvent) {
            let pt = self.convertPoint_fromView(event.locationInWindow(), None);
            let row = self.rowAtPoint(pt);
            self.ivars().pressed_row.set(row);
            if row >= 0 {
                if let Some(v) = self.viewAtColumn_row_makeIfNecessary(0, row, false) {
                    v.setAlphaValue(0.80);
                }
            }
        }

        #[unsafe(method(mouseDragged:))]
        fn mouse_dragged(&self, event: &NSEvent) {
            let pressed = self.ivars().pressed_row.get();
            if pressed >= 0 {
                let pt = self.convertPoint_fromView(event.locationInWindow(), None);
                let inside = self.rowAtPoint(pt) == pressed;
                if let Some(v) = self.viewAtColumn_row_makeIfNecessary(0, pressed, false) {
                    v.setAlphaValue(if inside { 0.80 } else { 1.0 });
                }
            }
        }

        #[unsafe(method(mouseUp:))]
        fn mouse_up(&self, event: &NSEvent) {
            let pressed = self.ivars().pressed_row.replace(-1);
            if pressed >= 0 {
                if let Some(v) = self.viewAtColumn_row_makeIfNecessary(0, pressed, false) {
                    v.setAlphaValue(1.0);
                }
                let pt = self.convertPoint_fromView(event.locationInWindow(), None);
                if self.rowAtPoint(pt) == pressed {
                    // A row with a chevron at its trailing end takes a click there for it.
                    let on_accessory = pt.x >= self.bounds().size.width - ACCESSORY_HIT_WIDTH;
                    let action_opt = self.ivars().model.rows.borrow().get(pressed as usize).map(|r| {
                        let accessory = r.on_accessory.as_ref().filter(|_| on_accessory);
                        accessory.unwrap_or(&r.on_click).clone()
                    });
                    if let Some(act) = action_opt {
                        (self.ivars().model.sink)(act);
                    }
                }
            }
        }

        #[unsafe(method_id(menuForEvent:))]
        fn menu_for_event(&self, event: &NSEvent) -> Option<Retained<NSMenu>> {
            let pt = self.convertPoint_fromView(event.locationInWindow(), None);
            let row = self.rowAtPoint(pt);
            let items_opt = (row >= 0).then(|| {
                self.ivars()
                    .model
                    .rows
                    .borrow()
                    .get(row as usize)
                    .map(|r| r.context_menu.clone())
            }).flatten();
            match items_opt {
                Some(items) if !items.is_empty() => {
                    let mtm = MainThreadMarker::new().expect("main thread");
                    let (menu, targets) =
                        build_context_nsmenu(mtm, &items, &self.ivars().model.sink);
                    *self.ivars().menu_targets.borrow_mut() = targets;
                    Some(menu)
                }
                _ => None,
            }
        }
    }
);

impl TelrioVirtualTableView {
    fn update_hovered_row(&self, next: isize) {
        let prev = self.ivars().hovered_row.replace(next);
        if prev == next {
            return;
        }
        if prev >= 0 {
            if let Some(v) = self.viewAtColumn_row_makeIfNecessary(0, prev, false) {
                if let Ok(cell) = v.downcast::<TelrioMasterCellView>() {
                    cell.set_hovered(false);
                }
            }
        }
        if next >= 0 {
            if let Some(v) = self.viewAtColumn_row_makeIfNecessary(0, next, false) {
                if let Ok(cell) = v.downcast::<TelrioMasterCellView>() {
                    cell.set_hovered(true);
                }
            }
        }
    }
}

/* ------------------------------------------------------------------ DataSource & Delegate */

pub struct AdapterIvars {
    model: Rc<SharedListModel>,
}

define_class!(
    #[unsafe(super(NSObject))]
    #[name = "TelrioTableAdapter"]
    #[thread_kind = MainThreadOnly]
    #[ivars = AdapterIvars]
    pub struct TelrioTableAdapter;

    unsafe impl NSObjectProtocol for TelrioTableAdapter {}

    unsafe impl NSControlTextEditingDelegate for TelrioTableAdapter {}

    #[allow(non_snake_case)]
    unsafe impl NSTableViewDataSource for TelrioTableAdapter {
        #[unsafe(method(numberOfRowsInTableView:))]
        fn numberOfRowsInTableView(&self, _table_view: &NSTableView) -> isize {
            self.ivars().model.rows.borrow().len() as isize
        }
    }

    #[allow(non_snake_case)]
    unsafe impl NSTableViewDelegate for TelrioTableAdapter {
        #[unsafe(method_id(tableView:viewForTableColumn:row:))]
        fn tableView_viewForTableColumn_row(
            &self,
            table_view: &NSTableView,
            _table_column: Option<&NSTableColumn>,
            row: isize,
        ) -> Option<Retained<NSView>> {
            if row < 0 {
                None
            } else {
                let ident = NSString::from_str("TelrioMasterCell");
                let cell: Retained<TelrioMasterCellView> =
                    if let Some(reused) =
                        unsafe { table_view.makeViewWithIdentifier_owner(&ident, None) }
                    {
                        reused
                            .downcast::<TelrioMasterCellView>()
                            .unwrap_or_else(|_| {
                                let mtm = MainThreadMarker::new().expect("main thread");
                                self.ivars()
                                    .model
                                    .allocated_cells
                                    .set(self.ivars().model.allocated_cells.get() + 1);
                                TelrioMasterCellView::new_reusable(mtm, &ident)
                            })
                    } else {
                        let mtm = MainThreadMarker::new().expect("main thread");
                        self.ivars()
                            .model
                            .allocated_cells
                            .set(self.ivars().model.allocated_cells.get() + 1);
                        TelrioMasterCellView::new_reusable(mtm, &ident)
                    };
                if let Some(spec) = self.ivars().model.rows.borrow().get(row as usize) {
                    let hovered = table_view
                        .downcast_ref::<TelrioVirtualTableView>()
                        .is_some_and(|tv| tv.ivars().hovered_row.get() == row);
                    cell.bind(spec, hovered);
                }
                Some(Retained::into_super(cell))
            }
        }
    }
);

/* ------------------------------------------------------------------ Public VirtualMasterList */

pub struct VirtualMasterList {
    pub root: Retained<NSView>,
    scroll: Retained<NSScrollView>,
    table: Retained<TelrioVirtualTableView>,
    _adapter: Retained<TelrioTableAdapter>,
    empty_stack: Retained<NSStackView>,
    empty_icon_iv: Retained<NSImageView>,
    empty_title_lbl: Retained<NSTextField>,
    empty_sub_lbl: Retained<NSTextField>,
    measure_cell: Retained<TelrioMasterCellView>,
    tier_heights: [f64; 32],
    model: Rc<SharedListModel>,
    last_row_height: f64,
}

impl VirtualMasterList {
    pub fn new(mtm: MainThreadMarker, sink: ActionSink) -> Self {
        let model = Rc::new(SharedListModel {
            rows: RefCell::new(Vec::new()),
            sink,
            allocated_cells: Cell::new(0),
        });

        let root = NSView::new(mtm);
        root.setTranslatesAutoresizingMaskIntoConstraints(false);
        root.setContentHuggingPriority_forOrientation(
            HUG_STRETCH,
            NSLayoutConstraintOrientation::Vertical,
        );
        root.setContentHuggingPriority_forOrientation(
            HUG_STRETCH,
            NSLayoutConstraintOrientation::Horizontal,
        );
        root.setContentCompressionResistancePriority_forOrientation(
            HUG_STRETCH,
            NSLayoutConstraintOrientation::Vertical,
        );

        let scroll = NSScrollView::new(mtm);
        scroll.setTranslatesAutoresizingMaskIntoConstraints(false);
        scroll.setDrawsBackground(false);
        scroll.setHasVerticalScroller(true);
        scroll.setAutohidesScrollers(true);

        let tbl_alloc = TelrioVirtualTableView::alloc(mtm).set_ivars(TableIvars {
            model: Rc::clone(&model),
            pressed_row: Cell::new(-1),
            hovered_row: Cell::new(-1),
            menu_targets: RefCell::new(Vec::new()),
        });
        let table: Retained<TelrioVirtualTableView> = unsafe { msg_send![super(tbl_alloc), init] };
        table.setHeaderView(None);
        table.setBackgroundColor(&NSColor::clearColor());
        table.setSelectionHighlightStyle(NSTableViewSelectionHighlightStyle::None);
        table.setStyle(NSTableViewStyle::FullWidth);
        table.setIntercellSpacing(NSSize::new(0.0, 2.0));
        table.setRowHeight(58.0);
        table.setColumnAutoresizingStyle(
            NSTableViewColumnAutoresizingStyle::UniformColumnAutoresizingStyle,
        );
        let tracking = unsafe {
            NSTrackingArea::initWithRect_options_owner_userInfo(
                NSTrackingArea::alloc(),
                NSRect::ZERO,
                NSTrackingAreaOptions::MouseEnteredAndExited
                    | NSTrackingAreaOptions::MouseMoved
                    | NSTrackingAreaOptions::ActiveInKeyWindow
                    | NSTrackingAreaOptions::InVisibleRect,
                Some(&table),
                None,
            )
        };
        table.addTrackingArea(&tracking);

        let col = NSTableColumn::initWithIdentifier(
            NSTableColumn::alloc(mtm),
            &NSString::from_str("MainColumn"),
        );
        col.setMinWidth(180.0);
        col.setWidth(278.0);
        table.addTableColumn(&col);

        let ad_alloc = TelrioTableAdapter::alloc(mtm).set_ivars(AdapterIvars {
            model: Rc::clone(&model),
        });
        let adapter: Retained<TelrioTableAdapter> = unsafe { msg_send![super(ad_alloc), init] };
        unsafe {
            table.setDataSource(Some(ProtocolObject::from_ref(&*adapter)));
            table.setDelegate(Some(ProtocolObject::from_ref(&*adapter)));
        }

        scroll.setDocumentView(Some(&table));
        let scroll_v: Retained<NSView> = Retained::into_super(scroll.clone());
        pin_edges(&scroll_v, &root, Padding::ZERO);

        // Centered empty-state overlay
        let empty_icon_iv = NSImageView::new(mtm);
        empty_icon_iv.setTranslatesAutoresizingMaskIntoConstraints(false);
        style_symbol_view(&empty_icon_iv, Icon::Messages, Tone::Tertiary, 26.0);

        let empty_title_lbl =
            NSTextField::labelWithString(&NSString::from_str(""), mtm);
        empty_title_lbl.setFont(Some(&style::font(TextStyle::BodyMedium)));
        empty_title_lbl.setTextColor(Some(&style::color(Tone::Secondary)));

        let empty_sub_lbl =
            NSTextField::wrappingLabelWithString(&NSString::from_str(""), mtm);
        empty_sub_lbl.setFont(Some(&style::font(TextStyle::Caption)));
        empty_sub_lbl.setTextColor(Some(&style::color(Tone::Tertiary)));

        let empty_stack = make_stack(mtm, Axis::Vertical, 6.0, CrossAlign::Center, false);
        empty_stack.addArrangedSubview(&empty_icon_iv);
        empty_stack.addArrangedSubview(&empty_title_lbl);
        empty_stack.addArrangedSubview(&empty_sub_lbl);

        let empty_v: Retained<NSView> = Retained::into_super(empty_stack.clone());
        empty_v.setTranslatesAutoresizingMaskIntoConstraints(false);
        root.addSubview(&empty_v);
        NSLayoutConstraint::activateConstraints(&NSArray::from_retained_slice(&[
            empty_v
                .leadingAnchor()
                .constraintEqualToAnchor_constant(&root.leadingAnchor(), 14.0),
            empty_v
                .trailingAnchor()
                .constraintEqualToAnchor_constant(&root.trailingAnchor(), -14.0),
            empty_v
                .centerYAnchor()
                .constraintEqualToAnchor(&root.centerYAnchor()),
        ]));

        let measure_cell =
            TelrioMasterCellView::new_reusable(mtm, &NSString::from_str("TelrioMeasureCell"));
        measure_cell
            .widthAnchor()
            .constraintEqualToConstant(278.0)
            .setActive(true);

        Self {
            root,
            scroll,
            table,
            _adapter: adapter,
            empty_stack,
            empty_icon_iv,
            empty_title_lbl,
            empty_sub_lbl,
            measure_cell,
            tier_heights: [0.0; 32],
            model,
            last_row_height: 60.0,
        }
    }

    pub fn allocated_cell_count(&self) -> usize {
        self.model.allocated_cells.get()
    }

    fn row_tier_mask(r: &VirtualRow) -> usize {
        let top_badge = usize::from(r.title_badge.is_some() || r.trailing_badge.is_some());
        let has_sub = usize::from(r.subtitle_badge.is_some() || !r.subtitle_icons.is_empty() || !r.subtitle.is_empty());
        let sub_badge = usize::from(r.subtitle_badge.is_some());
        let sub_mono = usize::from(r.subtitle_mono);
        let has_foot = usize::from(r.footnote.is_some());
        top_badge | (has_sub << 1) | (sub_badge << 2) | (sub_mono << 3) | (has_foot << 4)
    }

    fn measured_tier_height(&mut self, tier: usize) -> f64 {
        let cached = self.tier_heights[tier];
        if cached > 0.0 {
            return cached;
        }
        // Never shown: a row is as tall as the tallest of what it may hold, so the sample has
        // Latin letters with ascenders and descenders and Chinese ones in every place.
        let mut sample = VirtualRow::new("measure", "Ag 网关节点 9", Action::DismissToast);
        sample.leading_dot = Some(Tone::Success);
        sample.trailing_top = "14 小时前".into();
        if (tier & 1) != 0 {
            sample.trailing_badge = Some(("2/4 线".into(), Tone::Secondary));
        }
        if (tier & 2) != 0 {
            sample.subtitle = "ZTE ZX297520V3 · uk-node 预览".into();
            sample.subtitle_mono = (tier & 8) != 0;
        }
        if (tier & 4) != 0 {
            sample.subtitle_badge = Some(("UK Gateway · SIM 1".into(), Tone::Secondary));
        }
        if (tier & 16) != 0 {
            sample.footnote = Some(("当前卡: 未设置".into(), Tone::Secondary));
            sample.footnote_trailing = Some("80% 充电中".into());
        }
        self.measure_cell.bind(&sample, false);
        let h = self.measure_cell.natural_row_height();
        self.tier_heights[tier] = h;
        h
    }

    /// Verifies in real AppKit geometry that every realized visible cell and every non-hidden text
    /// label inside it has sufficient vertical height without clipping.
    pub fn assert_visible_cells_unclipped(&self) {
        self.scroll.layoutSubtreeIfNeeded();
        self.table.layoutSubtreeIfNeeded();
        let total = self.model.rows.borrow().len() as isize;
        for row in 0..total.min(16) {
            let Some(view) = self.table.viewAtColumn_row_makeIfNecessary(0, row, true) else {
                continue;
            };
            view.layoutSubtreeIfNeeded();
            let Ok(cell) = view.downcast::<TelrioMasterCellView>() else {
                continue;
            };
            let iv = cell.ivars();
            let scroll_w = self.scroll.bounds().size.width;
            if scroll_w > 40.0 {
                let card_in_scroll = iv
                    .card
                    .convertRect_toView(iv.card.bounds(), Some(&self.scroll));
                let left_margin = card_in_scroll.origin.x;
                let right_margin = scroll_w - (card_in_scroll.origin.x + card_in_scroll.size.width);
                assert!(
                    (left_margin - right_margin).abs() <= 2.0 && left_margin.abs() <= 2.0,
                    "VirtualMasterList row {row} horizontal margin asymmetry inside scroll view: left={left_margin:.1}pt right={right_margin:.1}pt (scroll_w={scroll_w:.1}pt)"
                );
            }
            let content_h = iv
                .card
                .contentView()
                .map(|cv| cv.bounds().size.height)
                .unwrap_or(0.0);
            let col_fit_h = iv.col.fittingSize().height + CELL_PAD_Y * 2.0;
            assert!(
                content_h + 0.5 >= col_fit_h,
                "VirtualMasterList row {row} card content height ({content_h:.1}pt) clipped stack fitting height ({col_fit_h:.1}pt)"
            );
            for (name, lbl, parent_hidden) in [
                ("title_lbl", &iv.title_lbl, false),
                ("trailing_top_lbl", &iv.trailing_top_lbl, false),
                ("sub_lbl", &iv.sub_lbl, iv.sub_row.isHidden()),
                ("foot_lbl", &iv.foot_lbl, iv.foot_row.isHidden()),
                ("foot_trail_lbl", &iv.foot_trail_lbl, iv.foot_row.isHidden()),
            ] {
                if !parent_hidden && !lbl.isHidden() {
                    let actual_h = lbl.bounds().size.height;
                    let intrinsic_h = lbl.intrinsicContentSize().height;
                    assert!(
                        actual_h + 0.5 >= intrinsic_h,
                        "VirtualMasterList row {row} label {name} vertically clipped ({actual_h:.1}pt < {intrinsic_h:.1}pt)"
                    );
                }
            }
            for (name, badge_box, parent_hidden) in [
                ("title_badge_box", &iv.title_badge_box, false),
                ("trailing_badge_box", &iv.trailing_badge_box, false),
                ("sub_badge_box", &iv.sub_badge_box, iv.sub_row.isHidden()),
            ] {
                if !parent_hidden && !badge_box.isHidden() {
                    if let Some(cv) = iv.card.contentView() {
                        let rect = badge_box.convertRect_toView(badge_box.bounds(), Some(&cv));
                        assert!(
                            rect.origin.y >= -0.5
                                && rect.origin.y + rect.size.height <= content_h + 0.5,
                            "VirtualMasterList row {row} badge {name} clipped by card bounds (y={:.1}..{:.1} vs content_h={content_h:.1})",
                            rect.origin.y,
                            rect.origin.y + rect.size.height
                        );
                    }
                }
            }
        }
    }

    pub fn sync(
        &mut self,
        rows: Vec<VirtualRow>,
        empty_icon: Icon,
        empty_title: &str,
        empty_subtitle: Option<&str>,
    ) {
        let mut seen_tiers = 0u32;
        let mut row_height = 56.0_f64;
        for r in &rows {
            let tier = Self::row_tier_mask(r);
            let bit = 1u32 << tier;
            if (seen_tiers & bit) == 0 {
                seen_tiers |= bit;
                row_height = row_height.max(self.measured_tier_height(tier));
            }
        }

        let height_changed = (self.last_row_height - row_height).abs() > f64::EPSILON;
        let rows_changed = *self.model.rows.borrow() != rows;

        if height_changed {
            self.last_row_height = row_height;
            self.table.setRowHeight(row_height);
        }

        if rows.is_empty() {
            self.scroll.setHidden(true);
            style_symbol_view(&self.empty_icon_iv, empty_icon, Tone::Tertiary, 26.0);
            self.empty_title_lbl
                .setStringValue(&NSString::from_str(empty_title));
            match empty_subtitle {
                Some(sub) if !sub.is_empty() => {
                    self.empty_sub_lbl.setStringValue(&NSString::from_str(sub));
                    self.empty_sub_lbl.setHidden(false);
                }
                _ => self.empty_sub_lbl.setHidden(true),
            }
            self.empty_stack.setHidden(false);
        } else {
            self.empty_stack.setHidden(true);
            self.scroll.setHidden(false);
        }

        if rows_changed || height_changed {
            *self.model.rows.borrow_mut() = rows;
            self.table.reloadData();
        }
    }
}
