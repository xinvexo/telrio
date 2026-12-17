//! Keyed virtual-node reconciler emitting minimal ordered patches for native toolkits.

use std::collections::HashMap;

use crate::node::{InputFieldId, Kind, Node, Sizing};

pub type NodeId = u64;

#[derive(Debug, Clone)]
pub struct Mounted {
    pub id: NodeId,
    pub key: Option<String>,
    pub sizing: Sizing,
    pub kind: Kind,
    pub children: Vec<Mounted>,
}

#[derive(Debug, Clone)]
pub enum Patch {
    Insert {
        parent: NodeId,
        index: usize,
        node: Mounted,
    },
    Remove {
        parent: NodeId,
        id: NodeId,
    },
    Replace {
        old: NodeId,
        node: Mounted,
    },
    Update {
        id: NodeId,
        sizing: Option<Sizing>,
        kind: Option<Kind>,
    },
}

#[derive(Debug, Default)]
pub struct Ids(NodeId);

impl Ids {
    pub fn alloc(&mut self) -> NodeId {
        self.0 += 1;
        self.0
    }
}

pub fn mount(node: Node, ids: &mut Ids) -> Mounted {
    Mounted {
        id: ids.alloc(),
        key: node.key,
        sizing: node.sizing,
        kind: node.kind,
        children: node
            .children
            .into_iter()
            .map(|c| mount(c, ids))
            .collect(),
    }
}

/// Keep a mounted `Kind::TextInput`'s cached `value` synchronized with live user keystrokes
/// when full-window reconciliation is intentionally skipped during typing.
pub fn sync_mounted_input(node: &mut Mounted, target: InputFieldId, new_val: &str) -> bool {
    if let Kind::TextInput { field, value, .. } = &mut node.kind {
        if *field == target {
            if value != new_val {
                *value = new_val.to_string();
            }
            return true;
        }
    }
    for child in &mut node.children {
        if sync_mounted_input(child, target, new_val) {
            return true;
        }
    }
    false
}

pub fn reconcile(old: &mut Mounted, new: Node, ids: &mut Ids) -> Vec<Patch> {
    let mut patches = Vec::new();
    diff_node(old, new, ids, &mut patches);
    patches
}

fn diff_node(old: &mut Mounted, new: Node, ids: &mut Ids, patches: &mut Vec<Patch>) {
    if !old.kind.same_component(&new.kind) {
        let mounted = mount(new, ids);
        patches.push(Patch::Replace {
            old: old.id,
            node: mounted.clone(),
        });
        *old = mounted;
        return;
    }

    let sizing_changed = old.sizing != new.sizing;
    let kind_changed = old.kind != new.kind;
    if sizing_changed || kind_changed {
        patches.push(Patch::Update {
            id: old.id,
            sizing: sizing_changed.then_some(new.sizing),
            kind: kind_changed.then(|| new.kind.clone()),
        });
        old.sizing = new.sizing;
        old.kind = new.kind;
    }

    diff_children(old.id, &mut old.children, new.children, ids, patches);
}

fn diff_children(
    parent_id: NodeId,
    old_children: &mut Vec<Mounted>,
    new_children: Vec<Node>,
    ids: &mut Ids,
    patches: &mut Vec<Patch>,
) {
    let mut old_by_key: HashMap<String, Mounted> = HashMap::new();
    let mut old_unkeyed: HashMap<usize, Mounted> = HashMap::new();
    let mut unkeyed_idx = 0usize;

    let prev_order: Vec<NodeId> = old_children.iter().map(|c| c.id).collect();
    for child in old_children.drain(..) {
        if let Some(k) = &child.key {
            old_by_key.insert(k.clone(), child);
        } else {
            old_unkeyed.insert(unkeyed_idx, child);
            unkeyed_idx += 1;
        }
    }

    let mut next_children = Vec::with_capacity(new_children.len());
    let mut new_unkeyed_idx = 0usize;
    let mut kept_ids = Vec::with_capacity(new_children.len());

    let mut reused_slots: Vec<(Option<Mounted>, Node)> = Vec::with_capacity(new_children.len());
    for new_child in new_children {
        let matched = if let Some(k) = &new_child.key {
            old_by_key.remove(k)
        } else {
            let m = old_unkeyed.remove(&new_unkeyed_idx);
            new_unkeyed_idx += 1;
            m
        };
        if let Some(m) = &matched {
            kept_ids.push(m.id);
        }
        reused_slots.push((matched, new_child));
    }

    for (_, dead) in old_by_key {
        patches.push(Patch::Remove {
            parent: parent_id,
            id: dead.id,
        });
    }
    for (_, dead) in old_unkeyed {
        patches.push(Patch::Remove {
            parent: parent_id,
            id: dead.id,
        });
    }

    if !is_subsequence(&kept_ids, &prev_order) {
        for (slot_opt, _) in &mut reused_slots {
            if let Some(existing) = slot_opt.take() {
                patches.push(Patch::Remove {
                    parent: parent_id,
                    id: existing.id,
                });
            }
        }
    }

    for (idx, (matched_opt, new_child)) in reused_slots.into_iter().enumerate() {
        if let Some(mut existing) = matched_opt {
            diff_node(&mut existing, new_child, ids, patches);
            next_children.push(existing);
        } else {
            let mounted = mount(new_child, ids);
            patches.push(Patch::Insert {
                parent: parent_id,
                index: idx,
                node: mounted.clone(),
            });
            next_children.push(mounted);
        }
    }

    *old_children = next_children;
}

fn is_subsequence(needle: &[NodeId], haystack: &[NodeId]) -> bool {
    let mut h_iter = haystack.iter();
    for &id in needle {
        if !h_iter.any(|&h| h == id) {
            return false;
        }
    }
    true
}
