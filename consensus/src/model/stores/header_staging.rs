//! Read-your-writes view used by the ordered header receiver. The thread scope
//! ends before its RocksDB batch and all shared store caches are published.
use super::{
    block_window_cache::BlockWindowHeap, ghostdag::GhostdagData, headers::HeaderWithBlockLevel, reachability::ReachabilityChanges,
};
use crate::processes::ghostdag::ordering::SortableBlock;
use kaspa_consensus_core::{BlockHashMap, BlockHashSet, blockhash::BlockHashes, blockstatus::BlockStatus};
use kaspa_hashes::Hash;
use std::{cell::RefCell, sync::Arc};

pub(crate) struct StagedHeader {
    pub header: HeaderWithBlockLevel,
    pub ghostdag: Arc<GhostdagData>,
    pub parents: BlockHashes,
    pub non_daa: Arc<BlockHashSet>,
    pub depth: Hash,
    pub finality: Hash,
    pub difficulty_window: Option<Arc<BlockWindowHeap>>,
    pub median_window: Option<Arc<BlockWindowHeap>>,
}

#[derive(Default)]
pub(crate) struct HeaderWrites {
    pub reachability: ReachabilityChanges,
    pub selected_tip: Option<SortableBlock>,
    pub invalid: BlockHashSet,
}

#[derive(Default)]
struct View {
    stores: [usize; 7],
    headers: BlockHashMap<StagedHeader>,
    writes: HeaderWrites,
    difficulty_cache: usize,
    median_cache: usize,
}

thread_local! {
    static CURRENT: RefCell<Option<View>> = const { RefCell::new(None) };
}

pub(crate) fn start(stores: [usize; 7], difficulty_cache: usize, median_cache: usize) {
    CURRENT.with_borrow_mut(|view| {
        assert!(view.is_none());
        *view = Some(View { stores, difficulty_cache, median_cache, ..Default::default() });
    });
}
pub(crate) fn finish() -> Option<HeaderWrites> {
    CURRENT.with_borrow_mut(|view| view.take().map(|view| view.writes))
}
fn for_store<'a, S>(view: &'a Option<View>, store: &S) -> Option<&'a View> {
    view.as_ref().filter(|v| v.stores.contains(&std::ptr::from_ref(store).addr()))
}

pub(crate) fn read<S, T>(store: &S, hash: Hash, f: impl FnOnce(&StagedHeader) -> T) -> Option<T> {
    CURRENT.with_borrow(|view| Some(f(for_store(view, store)?.headers.get(&hash)?)))
}
pub(crate) fn children<S>(store: &S, hash: Hash) -> Option<(bool, Vec<Hash>)> {
    CURRENT.with_borrow(|view| {
        let headers = &for_store(view, store)?.headers;
        let new_parent = headers.contains_key(&hash);
        let children: Vec<_> = headers.iter().filter_map(|(&h, data)| data.parents.contains(&hash).then_some(h)).collect();
        (new_parent || !children.is_empty()).then_some((new_parent, children))
    })
}
pub(crate) fn insert(hash: Hash, data: StagedHeader) {
    CURRENT.with_borrow_mut(|view| {
        view.as_mut().unwrap().headers.insert(hash, data);
    });
}
pub(crate) fn status<S>(store: &S, hash: Hash) -> Option<BlockStatus> {
    CURRENT.with_borrow(|view| {
        let view = for_store(view, store)?;
        if view.writes.invalid.contains(&hash) {
            Some(BlockStatus::StatusInvalid)
        } else {
            view.headers.contains_key(&hash).then_some(BlockStatus::StatusHeaderOnly)
        }
    })
}
pub(crate) fn invalidate(hash: Hash) -> bool {
    CURRENT.with_borrow_mut(|view| {
        view.as_mut().is_some_and(|view| {
            view.writes.invalid.insert(hash);
            true
        })
    })
}
pub(crate) fn window(cache: usize, hash: Hash) -> Option<Arc<BlockWindowHeap>> {
    CURRENT.with_borrow(|view| {
        let view = view.as_ref()?;
        let header = view.headers.get(&hash)?;
        if cache == view.difficulty_cache {
            header.difficulty_window.clone()
        } else if cache == view.median_cache {
            header.median_window.clone()
        } else {
            None
        }
    })
}
pub(crate) fn with_reachability<S, T>(store: &S, f: impl FnOnce(&ReachabilityChanges) -> Option<T>) -> Option<T> {
    CURRENT.with_borrow(|view| f(&for_store(view, store)?.writes.reachability))
}
pub(crate) fn update_reachability(
    f: impl FnOnce(ReachabilityChanges, Option<SortableBlock>) -> (ReachabilityChanges, Option<SortableBlock>),
) {
    let (data, tip) = CURRENT.with_borrow_mut(|view| {
        let writes = &mut view.as_mut().unwrap().writes;
        (std::mem::take(&mut writes.reachability), writes.selected_tip.take())
    });
    let (data, tip) = f(data, tip);
    CURRENT.with_borrow_mut(|view| {
        let writes = &mut view.as_mut().unwrap().writes;
        writes.reachability = data;
        writes.selected_tip = tip;
    });
}
