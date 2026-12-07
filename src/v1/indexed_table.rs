//! Immutable SAC1 tables of ordered u32 keys and byte values.
//!
//! The directory routes by key bits. A bounded leaf stores at most eight
//! adjacent keys in one independently authenticated byte object.
use std::iter::Peekable;

mod dense;
pub use dense::build_dense;

use super::profiles::SnapshotProfiles;
use super::resources::{Budget, Limits, Profile};
use super::wire::{FRAME, FrameDecoder, FrameView};
use super::{
    Error, ObjectRef, ObjectStore, PositionalStore, ReadAt, Reader, Result, cbor, corrupt,
};

pub const ID: &str = "sac.indexed_table.v1";
const VERSION: u32 = 1;
const LEAF_BITS: u32 = 3;
const LEAF_WIDTH: usize = 1 << LEAF_BITS;
// Narrow branches near the leaves limit the number of unrelated child IDs
// authenticated on a scattered lookup.
const SHIFTS: [u32; 8] = [3, 6, 9, 14, 19, 24, 29, 32];
const BRANCH_LEVELS: usize = SHIFTS.len() - 1;
const ROOT: usize = BRANCH_LEVELS - 1;
const MAX_LEAF: usize = 128 * 1024;
const MAX_BRANCH: usize = 8 + 32 * 32 + 64;
const ROUTE_MEMORY: usize =
    MAX_LEAF * 4 + FRAME * BRANCH_LEVELS + (BRANCH_LEVELS - 1) * MAX_BRANCH * 5;

const fn width(level: usize) -> u32 {
    1 << (SHIFTS[level + 1] - SHIFTS[level])
}

/// Write a table from strictly increasing keys. Only one active leaf and
/// the bounded branch frontier are buffered. Attach the returned declaration
/// to the snapshot to publish it. Values remain opaque, including empty ones.
pub fn build<S, I, V>(store: &mut S, rows: I, limits: &Limits) -> Result<Profile>
where
    S: ObjectStore + ?Sized,
    I: IntoIterator<Item = (u32, V)>,
    V: AsRef<[u8]>,
{
    let mut writer = Writer {
        store,
        rows: rows.into_iter().peekable(),
        budget: Budget::new(limits.clone()),
        previous: None,
    };
    writer.budget.depth(BRANCH_LEVELS)?;
    let root = writer.branch(0, ROOT)?;
    Ok(Profile {
        id: ID.into(),
        version: VERSION,
        root,
    })
}

fn record(kind: &str, bitmap: u32) -> Vec<u8> {
    profile_record(kind, bitmap.to_le_bytes().to_vec())
}

fn profile_record(kind: &str, data: Vec<u8>) -> Vec<u8> {
    cbor::encode(&cbor::Value::Array(vec![
        cbor::Value::Text(ID.into()),
        cbor::Value::Text(kind.into()),
        cbor::Value::Uint(VERSION.into()),
        cbor::Value::Bytes(data),
    ]))
}

fn bitmap(bytes: &[u8], count: usize, level: usize) -> Result<u32> {
    let bits = u32::from_le_bytes(
        bytes
            .try_into()
            .map_err(|_| corrupt("indexed table bitmap"))?,
    );
    if bits.count_ones() as usize != count || bits.checked_shr(width(level)).unwrap_or(0) != 0 {
        return Err(corrupt("indexed table child count"));
    }
    Ok(bits)
}

struct Writer<'a, S: ?Sized, I: Iterator> {
    store: &'a mut S,
    rows: Peekable<I>,
    budget: Budget,
    previous: Option<u32>,
}

impl<S, I, V> Writer<'_, S, I>
where
    S: ObjectStore + ?Sized,
    I: Iterator<Item = (u32, V)>,
    V: AsRef<[u8]>,
{
    fn branch(&mut self, base: u32, level: usize) -> Result<ObjectRef> {
        let mut children = Vec::new();
        let mut bits = 0;
        let shift = SHIFTS[level];
        let mask = u32::MAX.checked_shl(SHIFTS[level + 1]).unwrap_or(0);
        while let Some(&(key, _)) = self.rows.peek() {
            if self.previous.is_some_and(|previous| key <= previous) {
                return Err(corrupt("indexed table keys must increase"));
            }
            if key & mask != base {
                break;
            }
            let slot = (key >> shift) & (width(level) - 1);
            let next = key & (u32::MAX << shift);
            let child = if level == 0 {
                self.leaf(next)?
            } else {
                self.branch(next, level - 1)?
            };
            self.budget.charge_edge()?;
            bits |= 1 << slot;
            children.push(child);
        }
        self.budget.time()?;
        let bytes = record(if level == ROOT { "root" } else { "branch" }, bits);
        self.store.put_unretained(8, 1, &bytes, &children)
    }

    fn leaf(&mut self, base: u32) -> Result<ObjectRef> {
        let mut body = vec![0; 1 + LEAF_WIDTH * 4];
        while let Some(&(key, _)) = self.rows.peek() {
            if self.previous.is_some_and(|previous| key <= previous) {
                return Err(corrupt("indexed table keys must increase"));
            }
            if key & !(LEAF_WIDTH as u32 - 1) != base {
                break;
            }
            let (_, value) = self.rows.next().unwrap();
            let value = value.as_ref();
            self.budget.entry(value.len() as u64)?;
            let length = body.len().saturating_add(value.len());
            if length + 8 > MAX_LEAF {
                return Err(Error::Limit("indexed table leaf bytes"));
            }
            self.budget
                .memory(length + BRANCH_LEVELS * 32 * size_of::<ObjectRef>())?;
            body.extend_from_slice(value);
            let slot = (key - base) as usize;
            body[0] |= 1 << slot;
            let position = 1 + slot * 4;
            body[position..position + 4].copy_from_slice(&(length as u32).to_le_bytes());
            self.previous = Some(key);
        }
        // Store cumulative ends even for absent slots, so rank and offset
        // selection are constant time and present empty values stay distinct.
        let mut previous = (1 + LEAF_WIDTH * 4) as u32;
        for end in body[1..1 + LEAF_WIDTH * 4].chunks_exact_mut(4) {
            let offset = u32::from_le_bytes((&*end).try_into().unwrap());
            if offset == 0 {
                end.copy_from_slice(&previous.to_le_bytes());
            } else {
                previous = offset;
            }
        }
        self.budget.time()?;
        self.store.put_unretained(7, 1, &body, &[])
    }
}

/// A table pinned to the supplied positional store's admitted snapshot.
pub struct IndexedTable<'a, S: ReadAt> {
    store: &'a PositionalStore<S>,
    root: super::profiles::ProfileRoot,
    layout: Layout,
}

enum Layout {
    Radix(u32),
    Dense(dense::Dense),
}

impl<'a, S: ReadAt> IndexedTable<'a, S> {
    pub fn open(store: &'a PositionalStore<S>, limits: &Limits) -> Result<Option<Self>> {
        let snapshot = store.reader().snapshot().ok_or(Error::Missing)?;
        let profiles = SnapshotProfiles::discover(store, snapshot, limits)?;
        let Some(root) = profiles.open_root(store, ID, VERSION, limits, |_| false)? else {
            return Ok(None);
        };
        let layout = if root.payload().len() == 4 {
            Layout::Radix(bitmap(root.payload(), root.children().len(), ROOT)?)
        } else {
            Layout::Dense(dense::Dense::open(root.payload(), root.children())?)
        };
        Ok(Some(Self {
            store,
            root,
            layout,
        }))
    }

    /// Partition a sorted selection for independent visits. Dense tables keep
    /// every shard in one range so readers can share the archive without
    /// fetching the same directory and slab in different workers.
    pub fn partition_keys<'keys>(
        &self,
        keys: &'keys [u32],
        max_parts: std::num::NonZeroUsize,
    ) -> Result<Vec<&'keys [u32]>> {
        if !keys.is_sorted() {
            return Err(corrupt("indexed table lookup keys must not decrease"));
        }
        if keys.is_empty() {
            return Ok(Vec::new());
        }
        let width = keys.len().div_ceil(max_parts.get());
        Ok(match self.layout {
            Layout::Radix(_) => keys.chunks(width).collect(),
            Layout::Dense(dense) => dense.partition_keys(keys, max_parts.get()),
        })
    }

    /// Visit each requested key in nondecreasing order, including duplicate
    /// keys and misses. Only routed frames are loaded. Each frame and its
    /// selected values are checked before any of that frame's callbacks.
    pub fn visit(
        &self,
        keys: &[u32],
        limits: &Limits,
        visit: impl FnMut(u32, Option<&[u8]>) -> Result<()>,
    ) -> Result<()> {
        if !keys.is_sorted() {
            return Err(corrupt("indexed table lookup keys must not decrease"));
        }
        self.traverse(Selection::Keys(keys), limits, visit)
    }

    /// Authenticate all rows once and keep a compact, independent copy.
    /// Preparation obeys the supplied traversal and memory limits. Subsequent
    /// reads need no archive access, and contiguous tables use direct indexing.
    pub fn prepare(&self, limits: &Limits) -> Result<PreparedTable> {
        let mut table = PreparedTable::default();
        let scratch = match self.layout {
            Layout::Radix(_) => ROUTE_MEMORY,
            Layout::Dense(dense) => dense.scratch_bound(),
        };
        let memory = limits.max_memory_bytes.saturating_sub(scratch);
        self.traverse(Selection::All(0), limits, |key, value| {
            let value = value.expect("full traversal visits only present values");
            let length = table.values.len().saturating_add(value.len());
            let end = u32::try_from(length).map_err(|_| Error::Limit("prepared table bytes"))?;
            let row_capacity = capacity(&table.rows, table.rows.len() + 1);
            let value_capacity = capacity(&table.values, length);
            if row_capacity
                .saturating_mul(size_of::<Row>())
                .saturating_add(value_capacity)
                > memory
            {
                return Err(Error::Limit("resident memory"));
            }
            table.reserve(row_capacity, value_capacity)?;
            table.values.extend_from_slice(value);
            table.rows.push(Row { key, end });
            Ok(())
        })?;
        table.dense_start = table.rows.first().and_then(|first| {
            let last = table.rows.last().unwrap();
            (u64::from(last.key - first.key) + 1 == table.rows.len() as u64).then_some(first.key)
        });
        Ok(table)
    }

    fn traverse(
        &self,
        selection: Selection<'_>,
        limits: &Limits,
        visit: impl FnMut(u32, Option<&[u8]>) -> Result<()>,
    ) -> Result<()> {
        let bitmap = match self.layout {
            Layout::Radix(bitmap) => bitmap,
            Layout::Dense(dense) => {
                return dense.traverse(self.store, &self.root, selection, limits, visit);
            }
        };
        let mut operation = Lookup {
            reader: self.store.reader(),
            source: &self.store.source,
            budget: Budget::new(limits.clone()),
            visit,
        };
        operation.budget.depth(BRANCH_LEVELS)?;
        let mut scratch: [FrameScratch; BRANCH_LEVELS] =
            std::array::from_fn(|_| FrameScratch::default());
        operation.branch(
            ROOT,
            bitmap,
            selection,
            &mut scratch,
            Children::Root(self.root.children()),
        )?;
        operation.budget.time()
    }
}

/// An owned table derived from a fully authenticated indexed-table snapshot.
#[derive(Default)]
pub struct PreparedTable {
    rows: Vec<Row>,
    values: Vec<u8>,
    dense_start: Option<u32>,
}

struct Row {
    key: u32,
    end: u32,
}

fn capacity<T>(values: &Vec<T>, needed: usize) -> usize {
    if needed <= values.capacity() {
        values.capacity()
    } else {
        needed.max(values.capacity().saturating_mul(2))
    }
}

impl PreparedTable {
    fn reserve(&mut self, rows: usize, values: usize) -> Result<()> {
        if rows > self.rows.capacity() {
            self.rows
                .try_reserve_exact(rows - self.rows.len())
                .map_err(|_| Error::Limit("prepared table rows"))?;
        }
        if values > self.values.capacity() {
            self.values
                .try_reserve_exact(values - self.values.len())
                .map_err(|_| Error::Limit("prepared table bytes"))?;
        }
        Ok(())
    }

    /// Return the exact bytes for one key, including present empty values.
    pub fn get(&self, key: u32) -> Option<&[u8]> {
        let index = match self.dense_start {
            Some(first) => key.checked_sub(first)? as usize,
            None => self.rows.binary_search_by_key(&key, |row| row.key).ok()?,
        };
        let end = self.rows.get(index)?.end as usize;
        let begin = if index == 0 {
            0
        } else {
            self.rows[index - 1].end as usize
        };
        Some(&self.values[begin..end])
    }
}

#[derive(Default)]
struct FrameScratch {
    bytes: Vec<u8>,
    decoder: FrameDecoder,
}

enum Children<'a> {
    Root(&'a [ObjectRef]),
    Frame(&'a FrameView<'a>),
}

impl Children<'_> {
    fn at(&self, index: usize) -> ObjectRef {
        match self {
            Self::Root(children) => children[index],
            Self::Frame(frame) => frame.child(index).unwrap(),
        }
    }
}

#[derive(Clone, Copy)]
enum Selection<'a> {
    Keys(&'a [u32]),
    All(u32),
}

fn set_bits(mut bits: u32) -> impl Iterator<Item = u32> {
    std::iter::from_fn(move || {
        if bits == 0 {
            return None;
        }
        let bit = 1 << bits.trailing_zeros();
        bits &= !bit;
        Some(bit)
    })
}

impl<'a> Selection<'a> {
    fn children(self, level: usize, bits: u32) -> impl Iterator<Item = (u32, Self)> {
        let shift = SHIFTS[level];
        let mut present = set_bits(bits);
        let mut next = self;
        std::iter::from_fn(move || match &mut next {
            Selection::All(base) => {
                let bit = present.next()?;
                Some((bit, Selection::All(*base | (bit.trailing_zeros() << shift))))
            }
            Selection::Keys(keys) => {
                let prefix = *keys.first()? >> shift;
                let split = keys.partition_point(|key| *key >> shift == prefix);
                let (selected, remaining) = keys.split_at(split);
                *keys = remaining;
                Some((
                    1 << (prefix & (width(level) - 1)),
                    Selection::Keys(selected),
                ))
            }
        })
    }
}

struct Lookup<'a, S, F> {
    reader: &'a Reader,
    source: &'a S,
    budget: Budget,
    visit: F,
}

impl<S: ReadAt, F: FnMut(u32, Option<&[u8]>) -> Result<()>> Lookup<'_, S, F> {
    fn branch(
        &mut self,
        level: usize,
        bits: u32,
        selection: Selection<'_>,
        scratch: &mut [FrameScratch],
        children: Children<'_>,
    ) -> Result<()> {
        for (bit, selected) in selection.children(level, bits) {
            if bits & bit == 0 {
                let Selection::Keys(selected) = selected else {
                    unreachable!()
                };
                for &key in selected {
                    self.emit(key, None)?;
                }
                continue;
            }
            let child = children.at((bits & (bit - 1)).count_ones() as usize);
            let (work, lower) = scratch.split_first_mut().unwrap();
            let cap = if level == 0 { MAX_LEAF } else { MAX_BRANCH };
            let max_children = if level == 0 {
                0
            } else {
                width(level - 1) as usize
            };
            let max_wire = FRAME + cap + 12 * max_children + 7;
            if child.address.length as usize > max_wire {
                return Err(Error::Limit("indexed table frame span"));
            }
            self.budget.charge_edge()?;
            self.budget.charge_reference(child)?;
            self.budget
                .memory((child.address.length as usize + cap * 3).saturating_add(
                    (BRANCH_LEVELS - lower.len() - 1) * (MAX_BRANCH * 4 + FRAME),
                ))?;
            let view = self.reader.frame_at(
                self.source,
                child,
                &mut work.bytes,
                &mut work.decoder,
                cap,
            )?;
            self.budget.charge_decoded(view.canonical_len())?;
            if level == 0 {
                if (view.kind, view.version, view.child_count()) != (7, 1, 0) {
                    return Err(corrupt("indexed table leaf kind"));
                }
                self.leaf(view.body, selected)?;
            } else {
                if (view.kind, view.version) != (8, 1) {
                    return Err(corrupt("indexed table branch kind"));
                }
                let [id, kind, version, data] = super::cbor_view::admitted(view.body)?.fields()?;
                if id.text()? != ID
                    || kind.text()? != "branch"
                    || version.uint()? != u64::from(VERSION)
                {
                    return Err(corrupt("indexed table branch type"));
                }
                let next_level = level - 1;
                let bits = bitmap(data.bytes()?, view.child_count(), next_level)?;
                if bits == 0 {
                    return Err(corrupt("empty indexed table branch"));
                }
                self.branch(next_level, bits, selected, lower, Children::Frame(&view))?;
            }
        }
        Ok(())
    }

    fn leaf(&mut self, body: &[u8], selection: Selection<'_>) -> Result<()> {
        let start = 1 + LEAF_WIDTH * 4;
        if body.len() < start || body[0] == 0 {
            return Err(corrupt("indexed table leaf header"));
        }
        let (header, data) = body.split_at(start);
        let bits = header[0];
        let offsets = header[1..].as_chunks::<4>().0;
        let mut prior = start;
        for (index, &offset) in offsets.iter().enumerate() {
            let end = u32::from_le_bytes(offset) as usize;
            if end < prior || end > body.len() || (bits & (1 << index) == 0 && end != prior) {
                return Err(corrupt("indexed table leaf offset"));
            }
            prior = end;
        }
        if prior != body.len() {
            return Err(corrupt("indexed table leaf trailing bytes"));
        }
        let mut emit = |key: u32| {
            let slot = key as usize & (LEAF_WIDTH - 1);
            let value = if bits & (1 << slot) == 0 {
                None
            } else {
                let begin = slot
                    .checked_sub(1)
                    .map_or(start, |i| u32::from_le_bytes(offsets[i]) as usize);
                let end = u32::from_le_bytes(offsets[slot]) as usize;
                Some(&data[begin - start..end - start])
            };
            self.emit(key, value)
        };
        match selection {
            Selection::Keys(keys) => keys.iter().copied().try_for_each(&mut emit),
            Selection::All(base) => {
                set_bits(bits.into()).try_for_each(|bit| emit(base | bit.trailing_zeros()))
            }
        }
    }

    fn emit(&mut self, key: u32, value: Option<&[u8]>) -> Result<()> {
        self.budget
            .entry(value.map_or(0, |value| value.len() as u64))?;
        (self.visit)(key, value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::v1::{
        MemoryStore,
        resources::{ArchiveBuilder, snapshot},
    };
    use std::cell::Cell;

    struct CountingSource<'a> {
        bytes: &'a [u8],
        borrow_frames: bool,
        reads: Cell<usize>,
    }

    impl ReadAt for CountingSource<'_> {
        fn len(&self) -> Result<u64> {
            Ok(self.bytes.len() as u64)
        }

        fn read_exact_at(&self, offset: u64, bytes: &mut [u8]) -> Result<()> {
            self.reads.set(self.reads.get() + 1);
            self.bytes.read_exact_at(offset, bytes)
        }

        fn slice_at(&self, offset: u64, length: usize) -> Option<&[u8]> {
            self.borrow_frames
                .then(|| self.bytes.slice_at(offset, length))
                .flatten()
        }
    }

    fn publish(store: &mut MemoryStore, table: Profile) {
        let directory = ArchiveBuilder::new(store).finish_directory().unwrap();
        let snap = snapshot(store, directory, vec![table], Vec::new()).unwrap();
        store.publish(snap).unwrap();
    }

    #[test]
    fn visits_sparse_and_dense_keys_without_copying_mapped_frames() {
        let mut store = MemoryStore::sealed();
        let limits = Limits::default();
        let value = vec![0xab; 2048];
        let keys = [0, 1, 7, 8, 31, 32, 63, 511, 512, 1 << 28, u32::MAX];
        let rows = keys
            .into_iter()
            .filter(|&key| key != 7)
            .map(|key| (key, if key == 8 { &[][..] } else { &value[..] }));
        let table = build(&mut store, rows, &limits).unwrap();
        publish(&mut store, table);
        for borrow_frames in [true, false] {
            let positional = PositionalStore::open(CountingSource {
                bytes: store.as_bytes(),
                borrow_frames,
                reads: Cell::new(0),
            })
            .unwrap();
            let reader = IndexedTable::open(&positional, &limits).unwrap().unwrap();
            positional.source.reads.set(0);
            let request = [
                0,
                1,
                1,
                2,
                7,
                8,
                9,
                31,
                32,
                63,
                511,
                512,
                513,
                1 << 28,
                u32::MAX,
            ];
            let mut result = Vec::new();
            reader
                .visit(&request, &limits, |key, value| {
                    result.push((key, value.map(|data| (data.len(), data.first().copied()))));
                    Ok(())
                })
                .unwrap();
            let expected: Vec<_> = request
                .into_iter()
                .map(|key| {
                    let value = match key {
                        8 => Some((0, None)),
                        2 | 7 | 9 | 513 => None,
                        _ => Some((2048, Some(0xab))),
                    };
                    (key, value)
                })
                .collect();
            assert_eq!(result, expected);
            assert_eq!(positional.source.reads.get() == 0, borrow_frames);
            let prepared = reader.prepare(&limits).unwrap();
            let prepared_results: Vec<_> = request
                .into_iter()
                .map(|key| {
                    (
                        key,
                        prepared
                            .get(key)
                            .map(|value| (value.len(), value.first().copied())),
                    )
                })
                .collect();
            assert_eq!(prepared_results, expected);
            assert!(prepared.dense_start.is_none());
            assert!(
                reader
                    .visit(&[2, 1], &limits, |_, _| unreachable!())
                    .is_err()
            );

            let single_leaf = Limits {
                max_frames: BRANCH_LEVELS as u64,
                ..limits.clone()
            };
            reader
                .visit(&[0, 0, 1, 2, 3, 4, 5, 6, 7], &single_leaf, |_, _| Ok(()))
                .unwrap();
            assert!(matches!(
                reader.visit(&[0, 8], &single_leaf, |_, _| Ok(())),
                Err(Error::Limit("frame visits"))
            ));
        }
    }

    #[test]
    fn changed_leaf_bytes_fail_authentication_before_yielding() {
        let mut memory = MemoryStore::sealed();
        memory.set_compression_level(0);
        let limits = Limits::default();
        let table = build(&mut memory, [(123, b"value")], &limits).unwrap();
        let mut current = table.root;
        for _ in 0..BRANCH_LEVELS {
            current = memory.get(current).unwrap().children[0];
        }
        publish(&mut memory, table);
        let mut changed = memory.as_bytes().to_vec();
        let leaf_body = current.address.offset as usize + FRAME + 8;
        changed[leaf_body + 1 + LEAF_WIDTH * 4] ^= 1;
        let positional = PositionalStore::open(changed.as_slice()).unwrap();
        let reader = IndexedTable::open(&positional, &limits).unwrap().unwrap();
        assert!(matches!(
            reader.visit(&[123], &limits, |_, _| unreachable!()),
            Err(Error::Corrupt(_))
        ));
        assert!(matches!(reader.prepare(&limits), Err(Error::Corrupt(_))));
    }

    #[test]
    fn rejects_invalid_input_and_handles_an_empty_table() {
        let mut store = MemoryStore::sealed();
        let limits = Limits::default();
        assert!(build(&mut store, [(1, b"a"), (1, b"b")], &limits).is_err());
        assert!(build(&mut store, [(99, b"a"), (0, b"b")], &limits).is_err());
        let empty = build(&mut store, std::iter::empty::<(u32, &[u8])>(), &limits).unwrap();
        publish(&mut store, empty);
        let positional = PositionalStore::open(store.as_bytes()).unwrap();
        let reader = IndexedTable::open(&positional, &limits).unwrap().unwrap();
        let mut seen = 0;
        let no_frames = Limits {
            max_frames: 0,
            ..limits
        };
        reader
            .visit(&[0, 1, u32::MAX], &no_frames, |_, value| {
                assert!(value.is_none());
                seen += 1;
                Ok(())
            })
            .unwrap();
        assert_eq!(seen, 3);
        assert_eq!(reader.prepare(&no_frames).unwrap().get(0), None);
    }

    #[test]
    fn prepared_dense_offsets_support_empty_values_and_survive_the_source() {
        let prepared = {
            let mut memory = MemoryStore::sealed();
            let limits = Limits::default();
            let table = build(
                &mut memory,
                [(u32::MAX - 1, &b""[..]), (u32::MAX, &b"last"[..])],
                &limits,
            )
            .unwrap();
            publish(&mut memory, table);
            let store = PositionalStore::open(memory.as_bytes()).unwrap();
            let table = IndexedTable::open(&store, &limits).unwrap().unwrap();
            let narrow = Limits {
                max_entries: 1,
                ..limits.clone()
            };
            assert!(matches!(
                table.prepare(&narrow),
                Err(Error::Limit("output entries"))
            ));
            table.prepare(&limits).unwrap()
        };
        assert_eq!(prepared.dense_start, Some(u32::MAX - 1));
        assert_eq!(prepared.get(0), None);
        assert_eq!(prepared.get(u32::MAX - 1), Some(&b""[..]));
        assert_eq!(prepared.get(u32::MAX), Some(&b"last"[..]));
    }

    #[test]
    fn rejects_authenticated_leaf_with_false_absence_offsets() {
        let mut store = MemoryStore::sealed();
        let limits = Limits::default();
        let mut body = vec![1; 1 + LEAF_WIDTH * 4 + 3];
        for end in body[1..1 + LEAF_WIDTH * 4].chunks_exact_mut(4) {
            end.copy_from_slice(&((1 + LEAF_WIDTH * 4) as u32).to_le_bytes());
        }
        let end = body.len() as u32;
        body[5..9].copy_from_slice(&end.to_le_bytes());
        let mut root = store.put(7, 1, &body, &[]).unwrap();
        for level in 1..=BRANCH_LEVELS {
            let kind = if level == BRANCH_LEVELS {
                "root"
            } else {
                "branch"
            };
            root = store.put(8, 1, &record(kind, 1), &[root]).unwrap();
        }
        publish(
            &mut store,
            Profile {
                id: ID.into(),
                version: VERSION,
                root,
            },
        );
        let positional = PositionalStore::open(store.as_bytes()).unwrap();
        let reader = IndexedTable::open(&positional, &limits).unwrap().unwrap();
        assert!(matches!(
            reader.visit(&[0], &limits, |_, _| unreachable!()),
            Err(Error::Corrupt(_))
        ));
    }
}
