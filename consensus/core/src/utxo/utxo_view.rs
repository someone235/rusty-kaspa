use super::utxo_diff::*;
use crate::tx::*;

/// An abstraction for read-only queries over a UTXO collection
pub trait UtxoView {
    fn get(&self, outpoint: &TransactionOutpoint) -> Option<UtxoEntry>;

    /// Compare the complete visible entry without requiring the caller to take ownership.
    fn contains_entry(&self, outpoint: &TransactionOutpoint, expected: &UtxoEntry) -> bool {
        self.get(outpoint).as_ref() == Some(expected)
    }
}

/// Composes a UTXO view from a base UTXO view and a UTXO diff
/// Note: can be used to compose any number of diff layers by nesting instances
pub struct ComposedUtxoView<V: UtxoView, D: ImmutableUtxoDiff> {
    base: V,
    diff: D,
}

impl<V: UtxoView, D: ImmutableUtxoDiff> ComposedUtxoView<V, D> {
    pub fn new(base: V, diff: D) -> Self {
        Self { base, diff }
    }
}

impl<V: UtxoView, D: ImmutableUtxoDiff> UtxoView for ComposedUtxoView<V, D> {
    fn get(&self, outpoint: &TransactionOutpoint) -> Option<UtxoEntry> {
        // First check diff added entries
        if let Some(entry) = self.diff.added().get(outpoint) {
            return Some(entry.clone());
        }
        // If not in added, but in removed, then considered removed
        if self.diff.removed().contains_key(outpoint) {
            return None;
        }
        // Fallback to base view
        self.base.get(outpoint)
    }

    fn contains_entry(&self, outpoint: &TransactionOutpoint, expected: &UtxoEntry) -> bool {
        if let Some(entry) = self.diff.added().get(outpoint) {
            return entry == expected;
        }
        !self.diff.removed().contains_key(outpoint) && self.base.contains_entry(outpoint, expected)
    }
}

impl<T: UtxoView> UtxoView for &T {
    fn get(&self, outpoint: &TransactionOutpoint) -> Option<UtxoEntry> {
        (*self).get(outpoint)
    }

    fn contains_entry(&self, outpoint: &TransactionOutpoint, expected: &UtxoEntry) -> bool {
        (*self).contains_entry(outpoint, expected)
    }
}

pub trait UtxoViewComposition: UtxoView + Sized {
    fn compose<D: ImmutableUtxoDiff>(self, diff: D) -> ComposedUtxoView<Self, D>;
}

impl<T: UtxoView> UtxoViewComposition for T {
    fn compose<D: ImmutableUtxoDiff>(self, diff: D) -> ComposedUtxoView<Self, D> {
        ComposedUtxoView::new(self, diff)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utxo::utxo_collection::UtxoCollection;

    #[test]
    fn contains_entry_follows_the_visible_diff_layer() {
        let outpoint = TransactionOutpoint::new(1.into(), 0);
        let missing = TransactionOutpoint::new(2.into(), 0);
        let script = [7; 256];
        let mut other_script = script;
        other_script[255] = 9;
        let funding = UtxoEntry::new(42, ScriptPublicKey::new(0, ScriptVec::from_slice(&script)), 10, false, None);
        let replacement =
            UtxoEntry { script_public_key: ScriptPublicKey::new(0, ScriptVec::from_slice(&other_script)), ..funding.clone() };
        let mut base = UtxoCollection::default();
        base.insert(outpoint, funding.clone());
        let empty = UtxoDiff::default();
        let fallback = (&base).compose(&empty);
        assert!(fallback.contains_entry(&outpoint, &funding));
        assert!(!fallback.contains_entry(&missing, &funding));

        let mut replace = UtxoDiff::default();
        replace.remove.insert(outpoint, funding.clone());
        replace.add.insert(outpoint, replacement.clone());
        let replaced = fallback.compose(&replace);
        assert!(replaced.contains_entry(&outpoint, &replacement));
        assert!(!replaced.contains_entry(&outpoint, &funding));

        let mut remove = UtxoDiff::default();
        remove.remove.insert(outpoint, replacement.clone());
        let removed = replaced.compose(&remove);
        assert!(!removed.contains_entry(&outpoint, &replacement));
        assert!(!removed.contains_entry(&outpoint, &funding));
    }
}
