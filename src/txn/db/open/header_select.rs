//! Reading both A/B header slots and choosing the active one.

use crate::crypto::SecretKey;
use crate::errors::PagedbError;
use crate::pager::header::{ActiveSlot, authenticate_slot_with_kek, read_header_slot};
use crate::pager::structural_header::MainDbHeaderFields;
use crate::vfs::VfsFile;
use crate::{RealmId, Result};

use super::DbModeCapabilities;
use super::header_probe::{check_format_version, check_page_size, unverifiable_header_cause};

/// One A/B slot's decoded fields and any authenticated capability refusal.
/// A failed MAC and a verified header from a newer build are different answers;
/// one `Option` cannot preserve both.
type SlotDecode = (Option<(MainDbHeaderFields, bool)>, Option<PagedbError>);

/// Read both header slots from `file` and choose the active one.
///
/// Returns the active slot's fields, which slot it is, and whether the primary
/// key (rather than the counterpart) authenticated it.
pub(super) async fn select_header<F: VfsFile>(
    file: &mut F,
    kek: &SecretKey,
    counterpart_kek: Option<&SecretKey>,
    page_size: usize,
) -> Result<(MainDbHeaderFields, ActiveSlot, bool)> {
    let mut buf_a = vec![0u8; page_size];
    let mut buf_b = vec![0u8; page_size];
    let first_complete = read_header_slot(file, 0, &mut buf_a).await?;
    let page_size_u64 = u64::try_from(page_size)
        .map_err(|_| PagedbError::Io(std::io::Error::other("page_size > u64")))?;
    let second_complete = read_header_slot(file, page_size_u64, &mut buf_b).await?;

    // Before deriving anything, settle the questions a MAC can only answer
    // as "unverifiable" — and that a caller would then reasonably read as
    // "my data is gone".
    //
    // Both are decided from cleartext framing that no key protects. Page
    // size goes first because a wrong one makes every later check
    // meaningless: the slot boundaries, the MAC extent, and slot B's offset
    // are all derived from it.
    check_page_size(&buf_a, &buf_b, page_size)?;
    check_format_version(&buf_a, &buf_b)?;

    let try_decode = |buf: &[u8]| -> SlotDecode {
        for (candidate, primary) in [(Some(kek), true), (counterpart_kek, false)] {
            let Some(candidate) = candidate else {
                continue;
            };
            match authenticate_slot_with_kek(buf, candidate, page_size) {
                Ok(Some((fields, _))) => return (Some((fields, primary)), None),
                Ok(None) => {}
                // This key authenticated the slot, so trying a counterpart
                // cannot make its advertised capability disappear.
                Err(error) => return (None, Some(error)),
            }
        }
        (None, None)
    };

    let (a, a_capability) = try_decode(&buf_a);
    let (b, b_capability) = try_decode(&buf_b);
    // An authenticated capability is not a torn write. Its meaning may
    // affect the whole store, so even a newer understood alternate cannot
    // establish that falling back is safe. Refuse before recovery or writes.
    if let Some(error) = a_capability.or(b_capability) {
        return Err(error);
    }
    match (a, b) {
        (Some(a), Some(b)) => {
            if a.0.seq >= b.0.seq {
                Ok((a.0, ActiveSlot::A, a.1))
            } else {
                Ok((b.0, ActiveSlot::B, b.1))
            }
        }
        (Some(a), None) => Ok((a.0, ActiveSlot::A, a.1)),
        (None, Some(b)) => Ok((b.0, ActiveSlot::B, b.1)),
        // Neither slot verified. Whether that means "wrong key" or "damaged
        // store" is not decidable from the MAC — but it is decidable from the
        // framing around it, and the two demand opposite reactions from the
        // operator.
        (None, None) => Err(unverifiable_header_cause(
            &buf_a,
            first_complete,
            &buf_b,
            second_complete,
            page_size,
        )),
    }
}

/// Refuse a header this open must not serve.
pub(super) fn admit_header(
    fields: &MainDbHeaderFields,
    realm: RealmId,
    capabilities: DbModeCapabilities,
) -> Result<()> {
    // The realm is authenticated: it lives inside the slot the HK-MAC just
    // covered, so a mismatch here is the caller's parameter and never a
    // forged header.
    if fields.realm_id != realm {
        return Err(PagedbError::RealmMismatch {
            stored: fields.realm_id,
            supplied: realm,
        });
    }

    // A restored directory shares its source's DEK and nonce space. A
    // Standalone writer on it repeats the source's nonces. Only
    // `rekey_into_writer`, which gives the directory a fresh identity,
    // clears the restore mode.
    if capabilities.rejects_unpromoted_restore()
        && fields.restore_mode != super::super::restore_mode::STANDALONE
    {
        return Err(PagedbError::RestoredNotPromoted);
    }
    Ok(())
}
