//! Single authoritative multi-select state machine reused across SMS threads, chat messages,
//! and call history records.

use std::collections::HashSet;
use std::hash::Hash;

#[derive(Debug, Clone)]
pub struct SelectionSet<K: Eq + Hash> {
    active: bool,
    selected: HashSet<K>,
}

impl<K: Eq + Hash> Default for SelectionSet<K> {
    fn default() -> Self {
        Self::new()
    }
}

impl<K: Eq + Hash> SelectionSet<K> {
    pub fn new() -> Self {
        Self {
            active: false,
            selected: HashSet::new(),
        }
    }

    pub fn is_active(&self) -> bool {
        self.active
    }

    pub fn toggle_mode(&mut self) {
        self.active = !self.active;
        self.selected.clear();
    }

    pub fn enter_with(&mut self, item: K) {
        self.active = true;
        self.selected.clear();
        self.selected.insert(item);
    }

    pub fn exit(&mut self) {
        self.active = false;
        self.selected.clear();
    }

    pub fn toggle_item(&mut self, item: K) {
        self.active = true;
        if !self.selected.remove(&item) {
            self.selected.insert(item);
        }
    }

    pub fn toggle_all(&mut self, universe: Vec<K>) {
        if universe.is_empty() {
            return;
        }
        self.active = true;
        let all_in = universe.iter().all(|k| self.selected.contains(k));
        if all_in {
            for k in &universe {
                self.selected.remove(k);
            }
        } else {
            self.selected.extend(universe);
        }
    }

    pub fn contains(&self, item: &K) -> bool {
        self.active && self.selected.contains(item)
    }

    pub fn len(&self) -> usize {
        if self.active {
            self.selected.len()
        } else {
            0
        }
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn are_all_selected(&self, universe: &[K]) -> bool {
        self.active && !universe.is_empty() && universe.iter().all(|k| self.selected.contains(k))
    }

    pub fn sorted_vec(&self) -> Vec<K>
    where
        K: Clone + Ord,
    {
        if !self.active {
            return Vec::new();
        }
        let mut out: Vec<K> = self.selected.iter().cloned().collect();
        out.sort();
        out
    }

    pub fn cloned_vec(&self) -> Vec<K>
    where
        K: Clone,
    {
        if !self.active {
            return Vec::new();
        }
        self.selected.iter().cloned().collect()
    }

    pub fn remove_confirmed<'a>(&mut self, removed: impl IntoIterator<Item = &'a K>)
    where
        K: 'a,
    {
        for k in removed {
            self.selected.remove(k);
        }
        if self.selected.is_empty() {
            self.active = false;
        }
    }

    pub fn prune(&mut self, mut keep: impl FnMut(&K) -> bool, universe_empty: bool) {
        if !self.selected.is_empty() {
            self.selected.retain(|k| keep(k));
        }
        if universe_empty {
            self.exit();
        }
    }
}
