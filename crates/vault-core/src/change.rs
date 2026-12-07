//! The one change a session stages while `Editing`, and how a commit applies and, on failure,
//! reverts it
//!
//! Applying and reverting move records and fields in place, so a failed commit restores the
//! exact previous container without ever copying plaintext. Whatever a change replaces or
//! removes is wiped when the commit succeeds and the undo record is dropped

use std::mem;
use std::time::{SystemTime, UNIX_EPOCH};

use vault_format::{Record, RecordPayload, VaultContainer};
use vault_ipc::RecordContent;
use zeroize::{Zeroize, Zeroizing};

use crate::convert;
use crate::error::CoreError;

/// A checked create, update or delete; every field wipes itself when dropped
pub(crate) enum Change {
    Create {
        title: Zeroizing<String>,
        payload: RecordPayload,
    },
    Update {
        id: u64,
        title: Zeroizing<String>,
        payload: RecordPayload,
    },
    Delete {
        id: u64,
    },
}

/// What a failed commit needs to put the container back
pub(crate) enum Undo {
    Create { next_id: u64 },
    Update { index: usize, previous: Record },
    Delete { index: usize, record: Record },
}

impl Change {
    /// A new record; its id is assigned from `next_id` when the change is applied
    pub(crate) fn create(
        container: &VaultContainer,
        content: &mut RecordContent,
    ) -> Result<Self, CoreError> {
        container
            .next_id
            .checked_add(1)
            .ok_or(CoreError::Exhausted)?;
        let (title, payload) = convert::take_content(content);
        Ok(Change::Create { title, payload })
    }

    /// Replaces the title and payload of record `id`; `created_at` is kept
    pub(crate) fn update(
        container: &VaultContainer,
        id: u64,
        content: &mut RecordContent,
    ) -> Result<Self, CoreError> {
        position(container, id)?;
        let (title, payload) = convert::take_content(content);
        Ok(Change::Update { id, title, payload })
    }

    pub(crate) fn delete(container: &VaultContainer, id: u64) -> Result<Self, CoreError> {
        position(container, id)?;
        Ok(Change::Delete { id })
    }

    /// Applies the change at Unix time `now`, returning the record id and how to revert it
    pub(crate) fn apply(
        self,
        container: &mut VaultContainer,
        now: u64,
    ) -> Result<(u64, Undo), CoreError> {
        match self {
            Change::Create { title, payload } => {
                let id = container.next_id;
                let next_id = id.checked_add(1).ok_or(CoreError::Exhausted)?;
                push_record(
                    &mut container.records,
                    Record {
                        id,
                        title,
                        created_at: now,
                        updated_at: now,
                        payload,
                    },
                );
                // Never lowered, so ids stay monotonic and are never reused (ADR-0005)
                container.next_id = next_id;
                Ok((id, Undo::Create { next_id: id }))
            }
            Change::Update { id, title, payload } => {
                let index = position(container, id)?;
                let record = &mut container.records[index];
                let previous = Record {
                    id,
                    title: mem::replace(&mut record.title, title),
                    created_at: record.created_at,
                    updated_at: mem::replace(&mut record.updated_at, now),
                    payload: mem::replace(&mut record.payload, payload),
                };
                Ok((id, Undo::Update { index, previous }))
            }
            Change::Delete { id } => {
                let index = position(container, id)?;
                let record = container.records.remove(index);
                Ok((id, Undo::Delete { index, record }))
            }
        }
    }
}

impl Undo {
    /// Puts the container back exactly as it was before the change was applied
    pub(crate) fn revert(self, container: &mut VaultContainer) {
        match self {
            Undo::Create { next_id } => {
                container.records.pop();
                container.next_id = next_id;
            }
            Undo::Update {
                index,
                mut previous,
            } => {
                let record = &mut container.records[index];
                mem::swap(&mut record.title, &mut previous.title);
                mem::swap(&mut record.updated_at, &mut previous.updated_at);
                mem::swap(&mut record.payload, &mut previous.payload);
            }
            // `remove` keeps the capacity, so this never reallocates
            Undo::Delete { index, record } => container.records.insert(index, record),
        }
    }
}

/// Unix seconds; a host clock before 1970 reads as 0
pub(crate) fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |since| since.as_secs())
}

fn position(container: &VaultContainer, id: u64) -> Result<usize, CoreError> {
    container
        .records
        .binary_search_by_key(&id, |record| record.id)
        .map_err(|_| CoreError::NotFound)
}

/// Appends `record`; a full vector is grown by hand, so the buffer it leaves holds no stale
/// copy of record metadata or string lengths when it is freed
fn push_record(records: &mut Vec<Record>, record: Record) {
    if records.len() == records.capacity() {
        let mut grown = Vec::with_capacity(records.capacity().max(4) * 2);
        grown.append(records);
        records.zeroize();
        *records = grown;
    }
    records.push(record);
}
