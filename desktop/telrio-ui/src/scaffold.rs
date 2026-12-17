//! Shared persistent split-window scaffold, selectable pane headers, and bottom selection bars.
//!
//! Why: Every selectable list (conversations, a conversation's messages, the call list) MUST
//! share one exact layout contract:
//! - Normal header: `[leading title/node] <spacer> [optional trailing controls] [Select]`
//! - Selecting header: `[N selected] <spacer> [Select all / Deselect all] [Done]` (`Done` stays
//!   at the exact top-right slot)
//! - Selecting bottom bar: `[optional secondary action] [Delete selected (N)]` at the bottom of
//!   the pane.

use telrio_core::t;

use crate::node::{
    Action, Axis, ButtonStyle, CrossAlign, Node, Padding, SelectionScope, SurfaceKind, TextStyle,
    Tone, VirtualRow, WindowScaffold, Icon,
};

/// Single authoritative left master sidebar width across the persistent split window.
pub const MASTER_SIDEBAR_WIDTH: f64 = 304.0;
pub const SPLIT_COLUMN_GAP: f64 = 12.0;

pub fn build_selectable_header(
    leading_normal: Node,
    trailing_normal: Vec<Node>,
    scope: SelectionScope,
    selecting: bool,
    selected_count: usize,
    all_selected: bool,
    can_select: bool,
) -> Node {
    let t = t();
    if selecting {
        Node::row(
            6.0,
            CrossAlign::Center,
            vec![
                Node::text(
                    t.selected_count(selected_count),
                    TextStyle::SectionHeading,
                    Tone::Default,
                ),
                Node::spacer(),
                Node::button(
                    if all_selected { t.deselect_all } else { t.select_all },
                    None,
                    ButtonStyle::Ghost,
                    Action::ToggleAllInScope(scope),
                ),
                Node::button(
                    t.done,
                    None,
                    ButtonStyle::Secondary,
                    Action::ToggleSelectionMode(scope),
                ),
            ],
        )
        .expand_x()
    } else {
        let mut items = Vec::with_capacity(trailing_normal.len() + 3);
        items.push(leading_normal);
        items.push(Node::spacer());
        items.extend(trailing_normal);
        if can_select {
            items.push(Node::button(
                t.select,
                None,
                ButtonStyle::Ghost,
                Action::ToggleSelectionMode(scope),
            ));
        }
        Node::row(6.0, CrossAlign::Center, items).expand_x()
    }
}

pub fn build_selection_bottom_bar(scope: SelectionScope, selected_count: usize) -> Node {
    Node::button(
        t().delete_selected(selected_count),
        Some(Icon::Trash),
        ButtonStyle::Danger,
        Action::RequestDeleteSelected(scope),
    )
    .height(32.0)
    .expand_x()
    .enabled(selected_count > 0)
    .with_key("selection-delete-btn")
}

impl WindowScaffold {
    /// Materializes a pure `Node` projection of the entire scaffold (used by headless unit tests
    /// to inspect master rows, headers, detail controls, and banners uniformly).
    pub fn to_semantic_tree(&self) -> Node {
        let mut master_items = Vec::with_capacity(4);
        master_items.push(self.master.header.clone());
        if let Some(search) = &self.master.search {
            master_items.push(search.clone());
        }
        let row_nodes: Vec<Node> = if self.master.rows.is_empty() {
            let mut empty_col = vec![
                Node::symbol(self.master.empty_icon, Tone::Tertiary, 24.0),
                Node::text(&self.master.empty_title, TextStyle::BodyMedium, Tone::Secondary),
            ];
            if let Some(sub) = &self.master.empty_subtitle {
                empty_col.push(Node::paragraph(sub, TextStyle::Caption, Tone::Tertiary));
            }
            vec![Node::col(6.0, CrossAlign::Center, empty_col)
                .padded(Padding::xy(12.0, 36.0))
                .expand_x()]
        } else {
            self.master.rows.iter().map(virtual_row_to_node).collect()
        };
        master_items.push(Node::scroll(6.0, Padding::ZERO, row_nodes).with_key("master-list"));
        if let Some(bot) = &self.master.bottom_bar {
            master_items.push(bot.clone());
        }

        let left_master = Node::card(10.0, Padding::all(12.0), master_items)
            .width(MASTER_SIDEBAR_WIDTH)
            .expand_y()
            .with_key("persistent-master-pane");

        let split_row = Node::row(
            SPLIT_COLUMN_GAP,
            CrossAlign::Fill,
            vec![left_master, self.detail.clone()],
        )
        .expand()
        .with_key("persistent-split-row");

        let mut root_rows = Vec::with_capacity(3);
        if let Some(toast) = &self.toast {
            root_rows.push(
                Node::badge(&toast.text, toast.tone, None).with_key("global-toast-banner"),
            );
        }
        if let Some(banner) = &self.handoff_banner {
            root_rows.push(banner.clone().with_key("global-handoff-banner"));
        }
        root_rows.push(split_row);
        Node::col(10.0, CrossAlign::Fill, root_rows).expand()
    }
}

fn virtual_row_to_node(r: &VirtualRow) -> Node {
    let mut top = Vec::new();
    if let Some(checked) = r.checked {
        top.push(Node::symbol(
            if checked { Icon::Check } else { Icon::CircleFill },
            if checked { Tone::Accent } else { Tone::Tertiary },
            11.0,
        ));
    }
    if let Some(dot_tone) = r.leading_dot {
        top.push(Node::symbol(Icon::CircleFill, dot_tone, 8.0));
    }
    if let Some((ic, ic_tone)) = r.leading_icon {
        top.push(Node::symbol(ic, ic_tone, 14.0));
    }
    top.push(Node::text(&r.title, TextStyle::CardTitle, r.title_tone).expand_x());
    if let Some((b_txt, b_tone)) = &r.title_badge {
        top.push(Node::badge(b_txt, *b_tone, None));
    }
    if !r.trailing_top.is_empty() {
        top.push(Node::text(&r.trailing_top, TextStyle::Caption, Tone::Tertiary));
    }
    if let Some((tb_txt, tb_tone)) = &r.trailing_badge {
        top.push(Node::badge(tb_txt, *tb_tone, None));
    }

    let mut col = vec![Node::row(6.0, CrossAlign::Center, top).expand_x()];
    if r.subtitle_badge.is_some() || !r.subtitle_icons.is_empty() || !r.subtitle.is_empty() {
        let mut sub_row = Vec::new();
        if let Some((sb_txt, sb_tone)) = &r.subtitle_badge {
            sub_row.push(Node::badge(sb_txt, *sb_tone, None));
        }
        for (icon, tone) in r.subtitle_icons.iter().take(VirtualRow::SUBTITLE_ICONS) {
            sub_row.push(Node::symbol(*icon, *tone, 11.0));
        }
        if !r.subtitle.is_empty() {
            sub_row.push(
                Node::text(
                    &r.subtitle,
                    if r.subtitle_mono {
                        TextStyle::Mono
                    } else {
                        TextStyle::Compact
                    },
                    Tone::Secondary,
                )
                .expand_x(),
            );
        }
        col.push(Node::row(6.0, CrossAlign::Center, sub_row).expand_x());
    }
    if let Some((fn_txt, fn_tone)) = &r.footnote {
        let mut fn_row = vec![Node::text(fn_txt, TextStyle::Caption, *fn_tone).expand_x()];
        if let Some(ft) = &r.footnote_trailing {
            fn_row.push(Node::text(ft, TextStyle::Mono, Tone::Secondary));
        }
        col.push(Node::row(6.0, CrossAlign::Center, fn_row).expand_x());
    }

    Node::surface(
        if r.selected {
            SurfaceKind::SelectedCard
        } else {
            SurfaceKind::Subtle
        },
        Axis::Vertical,
        4.0,
        CrossAlign::Fill,
        Padding::xy(11.0, 9.0),
        Some(r.on_click.clone()),
        col,
    )
    .context_menu(r.context_menu.clone())
    .expand_x()
    .with_key(r.key.clone())
}
