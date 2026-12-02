//! Reader-table files and the slot record they hold.
//!
//! The table lets a writer see the commits that readers outside its own `Db`
//! have pinned. It lives in the store directory:
//! - `.readers/table` holds [`SLOT_COUNT`] records of [`RECORD_LEN`] bytes.
//! - `.readers/<i>.lock` is the lock file of slot `i`.
//!
//! A reader owns slot `i` while it holds the exclusive lock on `<i>.lock`, so a
//! slot whose process died is free again. A writer tells a live slot from a
//! dead one by trying that lock. The record of a slot nobody holds means
//! nothing.
//!
//! The record lives in a separate file from the lock. A classic `F_SETLK` lock
//! drops when its process closes any descriptor of the locked file. A reader
//! that wrote through its lock file releases its own slot.
//!
//! A record is a word and its bitwise complement, both little-endian. A read
//! that sees the two disagree saw a write in flight.

/// Directory that holds the table and the slot lock files.
pub(super) const READER_TABLE_DIR: &str = ".readers";

/// File that holds the slot records.
pub(super) const READER_TABLE_PATH: &str = ".readers/table";

/// Slots in the table. Each observer handle holds one for its life.
pub(crate) const SLOT_COUNT: u32 = 32;

/// Bytes per record: the word and its complement.
pub(super) const RECORD_LEN: usize = 16;

/// Bytes the table spans.
pub(super) const TABLE_LEN: usize = RECORD_LEN * SLOT_COUNT as usize;

const FREE_WORD: u64 = 0;
const PENDING_WORD: u64 = u64::MAX;

/// Path of the lock file that owns slot `index`.
pub(super) fn slot_lock_path(index: u32) -> String {
    format!("{READER_TABLE_DIR}/{index}.lock")
}

/// Byte offset of slot `index` in the table file.
pub(super) fn slot_offset(index: u32) -> u64 {
    u64::from(index) * RECORD_LEN as u64
}

/// Index of slot `index`'s first byte in an in-memory copy of the table.
pub(super) fn slot_start(index: u32) -> usize {
    index as usize * RECORD_LEN
}

/// What one slot record says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum SlotRecord {
    /// No pin.
    Free,
    /// A reader holds the slot and has not chosen its commit yet.
    Pending,
    /// A reader is pinned at this commit.
    Pinned(u64),
    /// The word and its complement disagree: a write was in flight.
    Torn,
}

impl SlotRecord {
    /// The record bytes for this state. `Torn` has no encoding and writes as
    /// `Pending`, the state that holds back the most.
    pub(super) fn encode(self) -> [u8; RECORD_LEN] {
        let word = match self {
            Self::Free => FREE_WORD,
            Self::Pending | Self::Torn => PENDING_WORD,
            // A commit id of `u64::MAX - 1` or above pins as pending, which
            // holds back more than the pin and never less.
            Self::Pinned(commit) => commit.checked_add(1).unwrap_or(PENDING_WORD),
        };
        let mut out = [0u8; RECORD_LEN];
        out[..8].copy_from_slice(&word.to_le_bytes());
        out[8..].copy_from_slice(&(!word).to_le_bytes());
        out
    }

    /// Decode one record. A short slice past the end of the file is `Free`.
    pub(super) fn decode(bytes: &[u8]) -> Self {
        let Some(record) = bytes.get(..RECORD_LEN) else {
            return Self::Free;
        };
        let mut word = [0u8; 8];
        word.copy_from_slice(&record[..8]);
        let mut check = [0u8; 8];
        check.copy_from_slice(&record[8..]);
        let word = u64::from_le_bytes(word);
        if u64::from_le_bytes(check) != !word {
            // A table that a writer extended reads as zeros, and so does a
            // record nobody wrote.
            if word == FREE_WORD && u64::from_le_bytes(check) == 0 {
                return Self::Free;
            }
            return Self::Torn;
        }
        match word {
            FREE_WORD => Self::Free,
            PENDING_WORD => Self::Pending,
            pinned => Self::Pinned(pinned - 1),
        }
    }

    /// The commit a live slot holds back: reuse stays below it. A pending or
    /// torn slot holds back every free page.
    pub(super) fn floor(self) -> Option<u64> {
        match self {
            Self::Free => None,
            Self::Pending | Self::Torn => Some(0),
            Self::Pinned(commit) => Some(commit),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_state_round_trips() {
        for record in [
            SlotRecord::Free,
            SlotRecord::Pending,
            SlotRecord::Pinned(0),
            SlotRecord::Pinned(41),
            SlotRecord::Pinned(u64::MAX - 2),
        ] {
            assert_eq!(SlotRecord::decode(&record.encode()), record);
        }
    }

    #[test]
    fn zeroed_and_missing_records_are_free() {
        assert_eq!(SlotRecord::decode(&[0u8; RECORD_LEN]), SlotRecord::Free);
        assert_eq!(SlotRecord::decode(&[0u8; 3]), SlotRecord::Free);
    }

    /// Half of an old record beside half of a later one is torn, and a torn slot
    /// holds back every free page.
    #[test]
    fn a_half_written_record_is_torn_and_holds_back_everything() {
        let old = SlotRecord::Pinned(7).encode();
        let new = SlotRecord::Pinned(9).encode();
        let mut mixed = old;
        mixed[8..].copy_from_slice(&new[8..]);
        assert_eq!(SlotRecord::decode(&mixed), SlotRecord::Torn);
        assert_eq!(SlotRecord::Torn.floor(), Some(0));
        assert_eq!(SlotRecord::Pending.floor(), Some(0));
        assert_eq!(SlotRecord::Pinned(9).floor(), Some(9));
        assert_eq!(SlotRecord::Free.floor(), None);
    }

    #[test]
    fn a_pin_at_the_top_of_the_range_holds_back_everything() {
        let record = SlotRecord::decode(&SlotRecord::Pinned(u64::MAX).encode());
        assert_eq!(record, SlotRecord::Pending);
    }

    #[test]
    fn slots_tile_the_table() {
        assert_eq!(slot_start(SLOT_COUNT - 1) + RECORD_LEN, TABLE_LEN);
        assert_eq!(slot_offset(2), 2 * RECORD_LEN as u64);
        assert_eq!(slot_lock_path(3), ".readers/3.lock");
    }
}
