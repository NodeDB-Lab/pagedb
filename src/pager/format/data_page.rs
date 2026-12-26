//! Format A — encrypted data page envelope (32-byte header + body + 16-byte
//! AEAD tag). Used for every B+ tree, counter, catalog, and segment data
//! page.
//!
//! Header: `cipher_id` (1) ‖ `page_kind` (1) ‖ `flags` (2) ‖ `mk_epoch` (8) ‖
//! `nonce` (12) ‖ `birth` (8). The header is cleartext. The AAD binds every
//! field except `flags` and the nonce, and the nonce feeds the AEAD itself.
//! `birth` is the commit that wrote the page.

use crate::Result;
use crate::crypto::{Aad, Cipher, CipherId, Nonce};
use crate::errors::PagedbError;

use super::page_kind::PageKind;

pub const HEADER_LEN: usize = 32;
pub const TAG_LEN: usize = 16;
pub const ENVELOPE_OVERHEAD: usize = HEADER_LEN + TAG_LEN;

const OFF_CIPHER_ID: usize = 0;
const OFF_PAGE_KIND: usize = 1;
const OFF_FLAGS: usize = 2;
const OFF_MK_EPOCH: usize = 4;
const OFF_NONCE: usize = 12;
const OFF_BIRTH: usize = 24;
// body starts at HEADER_LEN; tag is at end-TAG_LEN.

/// Number of usable body bytes in a `page_size`-byte page.
#[must_use]
pub const fn body_capacity(page_size: usize) -> usize {
    page_size - ENVELOPE_OVERHEAD
}

/// Immutable view of the body bytes within a sealed page buffer.
#[must_use]
pub fn body(page: &[u8]) -> &[u8] {
    &page[HEADER_LEN..page.len() - TAG_LEN]
}

/// Mutable view of the body bytes within a page buffer. Caller writes
/// plaintext here before calling `seal_data_page`.
pub fn body_mut(page: &mut [u8]) -> &mut [u8] {
    let end = page.len() - TAG_LEN;
    &mut page[HEADER_LEN..end]
}

/// Seal a data page in place. Caller has already written the plaintext into
/// `body_mut(page_buf)`. After this returns, the page is on-wire form:
/// header bytes are populated, body is replaced by ciphertext (for AEAD
/// modes) or left as plaintext (for plaintext+MAC mode), and the tag is
/// written into the trailing 16 bytes.
///
/// `aad` must already encode the same `cipher_id`, `page_kind`, `mk_epoch`,
/// and other identity fields the header carries — pagedb relies on AAD as
/// the cryptographic binding between the header and the body. The header's
/// `birth` is copied from `aad`.
pub fn seal_data_page(
    page_buf: &mut [u8],
    page_kind: PageKind,
    flags: u16,
    mk_epoch: u64,
    nonce: &Nonce,
    aad: &Aad,
    cipher: &Cipher,
) -> Result<()> {
    if page_buf.len() < ENVELOPE_OVERHEAD + 1 {
        return Err(PagedbError::PayloadTooLarge);
    }
    // Encrypt the body in place first, while the buffer is still purely
    // plaintext, so the tag is computed over the actual on-wire bytes.
    let body_end = page_buf.len() - TAG_LEN;
    let tag = {
        let body = &mut page_buf[HEADER_LEN..body_end];
        cipher.encrypt(nonce, aad, body)?
    };
    page_buf[body_end..body_end + TAG_LEN].copy_from_slice(&tag);
    // Write header bytes.
    page_buf[OFF_CIPHER_ID] = cipher.id().as_byte();
    page_buf[OFF_PAGE_KIND] = page_kind.as_byte();
    page_buf[OFF_FLAGS..OFF_FLAGS + 2].copy_from_slice(&flags.to_le_bytes());
    page_buf[OFF_MK_EPOCH..OFF_MK_EPOCH + 8].copy_from_slice(&mk_epoch.to_le_bytes());
    page_buf[OFF_NONCE..OFF_NONCE + 12].copy_from_slice(nonce.as_bytes());
    page_buf[OFF_BIRTH..OFF_BIRTH + 8].copy_from_slice(&aad.birth_bytes());
    Ok(())
}

/// Extract the cleartext `birth` field: the commit that wrote the page.
///
/// The AAD binds it, so the value counts only once the page has opened under
/// an AAD built from it.
pub fn extract_page_birth(page_buf: &[u8]) -> Result<u64> {
    if page_buf.len() < ENVELOPE_OVERHEAD + 1 {
        return Err(PagedbError::PayloadTooLarge);
    }
    let mut birth = [0u8; 8];
    birth.copy_from_slice(&page_buf[OFF_BIRTH..OFF_BIRTH + 8]);
    Ok(u64::from_le_bytes(birth))
}

/// Extract the `cipher_id` and `mk_epoch` fields from the on-disk page header
/// bytes without performing decryption. These values drive cipher and DEK
/// selection on the read path: AAD is constructed from on-disk header bytes,
/// not from any pager-level `active_epoch` or configured cipher. This makes
/// mixed-epoch and mixed-cipher page coexistence work correctly without
/// requiring any global invariant.
pub fn extract_page_header_ids(page_buf: &[u8]) -> Result<(CipherId, u64)> {
    if page_buf.len() < ENVELOPE_OVERHEAD + 1 {
        return Err(PagedbError::PayloadTooLarge);
    }
    let cipher_id = CipherId::from_byte(page_buf[OFF_CIPHER_ID])?;
    let mut mk_buf = [0u8; 8];
    mk_buf.copy_from_slice(&page_buf[OFF_MK_EPOCH..OFF_MK_EPOCH + 8]);
    let mk_epoch = u64::from_le_bytes(mk_buf);
    Ok((cipher_id, mk_epoch))
}

/// Extract the on-disk `page_kind` byte from a page header without decrypting.
/// The kind byte is plaintext header metadata (bound into the AEAD AAD), so a
/// tampered byte still fails authentication in [`open_data_page`]; peeking it is
/// safe and lets a kind-agnostic reader (B+ tree navigation) pick the AAD kind
/// from the page itself instead of authenticating twice to discover the kind.
pub fn extract_page_kind(page_buf: &[u8]) -> Result<PageKind> {
    if page_buf.len() <= OFF_PAGE_KIND {
        return Err(PagedbError::PayloadTooLarge);
    }
    PageKind::from_byte(page_buf[OFF_PAGE_KIND])
}

/// What a page's envelope records about the seal that wrote it.
///
/// The envelope is cleartext. Under an AEAD cipher the nonce feeds the tag, so
/// an opened page proves these bytes. `PlaintextMac` tags only the AAD and body,
/// so its nonce proves nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SealStamp {
    /// The first six bytes of the nonce: the sealing file's identity prefix.
    pub identity: [u8; 6],
    /// The last six bytes of the nonce, little-endian.
    pub counter: u64,
    pub mk_epoch: u64,
    pub cipher_id: CipherId,
}

/// Read the seal fields of a page envelope without decrypting.
pub fn read_seal_stamp(page_buf: &[u8]) -> Result<SealStamp> {
    let (cipher_id, mk_epoch) = extract_page_header_ids(page_buf)?;
    let mut identity = [0u8; 6];
    identity.copy_from_slice(&page_buf[OFF_NONCE..OFF_NONCE + 6]);
    let mut counter = [0u8; 8];
    counter[..6].copy_from_slice(&page_buf[OFF_NONCE + 6..OFF_NONCE + 12]);
    Ok(SealStamp {
        identity,
        counter: u64::from_le_bytes(counter),
        mk_epoch,
        cipher_id,
    })
}

/// Open a data page in place. On success the body slot of `page_buf` holds the
/// decrypted plaintext and the authenticated `page_kind` is returned. On
/// failure (`ChecksumFailure`), the body slot is in an unspecified state and
/// the caller must discard the page.
///
/// Only the kind is handed back: every other header field is either already
/// checked here against the caller's own inputs (`cipher_id` against the
/// cipher, `page_kind` against the AAD) or is a decryption input the caller
/// supplied in the first place, so returning it would only invite a second,
/// weaker check downstream.
///
/// `expected_aad` must be constructed from the same identity fields the
/// caller expects this page to carry. AAD mismatch surfaces as
/// `ChecksumFailure` (an attacker-meaningful misroute can never produce a
/// usable plaintext).
pub fn open_data_page(
    page_buf: &mut [u8],
    expected_aad: &Aad,
    cipher: &Cipher,
) -> Result<PageKind> {
    if page_buf.len() < ENVELOPE_OVERHEAD + 1 {
        return Err(PagedbError::PayloadTooLarge);
    }
    let cipher_id = CipherId::from_byte(page_buf[OFF_CIPHER_ID])?;
    let page_kind = PageKind::from_byte(page_buf[OFF_PAGE_KIND])?;
    let mut nonce_buf = [0u8; 12];
    nonce_buf.copy_from_slice(&page_buf[OFF_NONCE..OFF_NONCE + 12]);
    let mut file_id6 = [0u8; 6];
    file_id6.copy_from_slice(&nonce_buf[..6]);
    let mut counter_buf = [0u8; 8];
    counter_buf[..6].copy_from_slice(&nonce_buf[6..]);
    let counter = u64::from_le_bytes(counter_buf);
    let nonce = Nonce::from_parts(file_id6, counter);
    // Defense in depth: cipher.id() must match the byte in the header.
    if cipher.id() != cipher_id {
        return Err(PagedbError::ChecksumFailure);
    }
    // Verify that the header's page_kind byte matches the page_kind encoded
    // in the caller-supplied AAD (AAD layout: cipher_id[0], page_kind[1]).
    // A tampered header byte that differs from the AAD is detectable here
    // before attempting decryption.
    if page_buf[OFF_PAGE_KIND] != expected_aad.0[1] {
        return Err(PagedbError::ChecksumFailure);
    }
    // The same check for the birth field: the header must carry the birth
    // the AAD names.
    if page_buf[OFF_BIRTH..OFF_BIRTH + 8] != expected_aad.birth_bytes() {
        return Err(PagedbError::ChecksumFailure);
    }
    let body_end = page_buf.len() - TAG_LEN;
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&page_buf[body_end..body_end + TAG_LEN]);
    let body = &mut page_buf[HEADER_LEN..body_end];
    cipher.decrypt(&nonce, expected_aad, body, &tag)?;
    Ok(page_kind)
}

/// Refuse-only check for an intact `v0.1.x` `main.db` data page.
///
/// `v0.1.0` used a 24-byte header (no `birth` field) and a 50-byte AAD while
/// keeping `MAIN_FORMAT_VERSION = 1`. When a `format_version == 1` store fails
/// its first `v0.2.0` page open with `PageUnverifiable`, open calls this helper
/// to distinguish an intact `0.1.x` store (`FormatVersionUnsupported`) from
/// actual damage (`Corruption`). Never admits the page.
pub(crate) fn is_v0_1_data_page(
    raw_page: &[u8],
    page_id: u64,
    realm_id: crate::RealmId,
    mk_epoch: u64,
    cipher: &Cipher,
) -> bool {
    const V0_1_HEADER_LEN: usize = 24;
    if raw_page.len() < V0_1_HEADER_LEN + TAG_LEN + 1 {
        return false;
    }
    let Ok(cipher_id) = CipherId::from_byte(raw_page[OFF_CIPHER_ID]) else {
        return false;
    };
    if cipher_id != cipher.id() {
        return false;
    }
    let Ok(page_kind) = PageKind::from_byte(raw_page[OFF_PAGE_KIND]) else {
        return false;
    };
    let mut epoch_bytes = [0u8; 8];
    epoch_bytes.copy_from_slice(&raw_page[OFF_MK_EPOCH..OFF_MK_EPOCH + 8]);
    if u64::from_le_bytes(epoch_bytes) != mk_epoch {
        return false;
    }
    let mut file_id6 = [0u8; 6];
    file_id6.copy_from_slice(&raw_page[OFF_NONCE..OFF_NONCE + 6]);
    let mut counter_buf = [0u8; 8];
    counter_buf[..6].copy_from_slice(&raw_page[OFF_NONCE + 6..OFF_NONCE + 12]);
    let nonce = Nonce::from_parts(file_id6, u64::from_le_bytes(counter_buf));

    let mut aad50 = [0u8; 50];
    aad50[0] = cipher_id.as_byte();
    aad50[1] = page_kind.as_byte();
    aad50[2..10].copy_from_slice(&mk_epoch.to_le_bytes());
    aad50[10..18].copy_from_slice(&page_id.to_le_bytes());
    aad50[18..34].copy_from_slice(&realm_id.0);
    aad50[34..50].copy_from_slice(&crate::crypto::aad::MAIN_DB_SEGMENT_ID);

    let body_end = raw_page.len() - TAG_LEN;
    let mut tag = [0u8; TAG_LEN];
    tag.copy_from_slice(&raw_page[body_end..]);
    let mut body = raw_page[V0_1_HEADER_LEN..body_end].to_vec();
    cipher
        .decrypt_raw_aad(&nonce, &aad50, &mut body, &tag)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::RealmId;
    use crate::crypto::aad::{AadFields, MAIN_DB_SEGMENT_ID};
    use crate::crypto::kdf::{derive_dek, derive_ik, derive_mk};

    const TEST_FILE_ID: [u8; 16] = [0x7C; 16];

    const PAGE: usize = 4096;

    fn build_aead(
        realm: RealmId,
        page_id: u64,
        mk: &crate::crypto::MasterKey,
        kind: PageKind,
    ) -> (Cipher, Aad, Nonce) {
        let dek = derive_dek(mk, realm, &TEST_FILE_ID).unwrap();
        let cipher = Cipher::new_aes_gcm(&dek);
        let aad = Aad::from_fields(AadFields {
            cipher_id: cipher.id().as_byte(),
            page_kind: kind.as_byte(),
            mk_epoch: 0,
            page_id,
            realm_id: realm,
            segment_id: MAIN_DB_SEGMENT_ID,
            birth: 0,
        });
        let nonce = Nonce::from_parts([0xAB; 6], 7);
        (cipher, aad, nonce)
    }

    #[test]
    fn aead_round_trip() {
        let mk = derive_mk(&[1u8; 32], &[0u8; 16], 0).unwrap();
        let (cipher, aad, nonce) = build_aead(RealmId([3; 16]), 42, &mk, PageKind::BTreeLeaf);
        let mut buf = vec![0u8; PAGE];
        body_mut(&mut buf)[..5].copy_from_slice(b"hello");
        seal_data_page(&mut buf, PageKind::BTreeLeaf, 0, 0, &nonce, &aad, &cipher).unwrap();
        // Plaintext "hello" should NOT be visible at the body offset after seal under AEAD.
        assert_ne!(&buf[HEADER_LEN..HEADER_LEN + 5], b"hello");
        let page_kind = open_data_page(&mut buf, &aad, &cipher).unwrap();
        assert_eq!(page_kind, PageKind::BTreeLeaf);
        assert_eq!(&body(&buf)[..5], b"hello");
    }

    #[test]
    fn seal_stamp_reads_the_nonce_parts_and_ids_a_seal_wrote() {
        let mk = derive_mk(&[1u8; 32], &[0u8; 16], 0).unwrap();
        let (cipher, aad, _) = build_aead(RealmId([3; 16]), 42, &mk, PageKind::BTreeLeaf);
        let nonce = Nonce::from_parts([0xAB; 6], 0x0102_0304_0506);
        let mut buf = vec![0u8; PAGE];
        seal_data_page(&mut buf, PageKind::BTreeLeaf, 0, 0, &nonce, &aad, &cipher).unwrap();
        let stamp = read_seal_stamp(&buf).unwrap();
        assert_eq!(stamp.identity, [0xAB; 6]);
        assert_eq!(stamp.counter, 0x0102_0304_0506);
        assert_eq!(stamp.mk_epoch, 0);
        assert_eq!(stamp.cipher_id, cipher.id());
    }

    /// A counter edited in the cleartext envelope fails the tag under an AEAD.
    /// This is why a page must open before its counter counts as evidence.
    #[test]
    fn an_edited_counter_fails_the_tag_under_an_aead() {
        let mk = derive_mk(&[1u8; 32], &[0u8; 16], 0).unwrap();
        let (cipher, aad, nonce) = build_aead(RealmId([3; 16]), 42, &mk, PageKind::BTreeLeaf);
        let mut buf = vec![0u8; PAGE];
        seal_data_page(&mut buf, PageKind::BTreeLeaf, 0, 0, &nonce, &aad, &cipher).unwrap();
        buf[OFF_NONCE + 6] ^= 1;
        assert!(matches!(
            open_data_page(&mut buf, &aad, &cipher),
            Err(PagedbError::ChecksumFailure)
        ));
    }

    /// The MAC covers the AAD and body only, so an edited counter still opens.
    /// A `PlaintextMac` store therefore holds no evidence about seal order.
    #[test]
    fn an_edited_counter_still_opens_under_plaintext_mac() {
        let mk = derive_mk(&[1u8; 32], &[0u8; 16], 0).unwrap();
        let ik = derive_ik(&mk, RealmId([0; 16]), &TEST_FILE_ID).unwrap();
        let cipher = Cipher::new_plaintext_mac(ik);
        let aad = Aad::from_fields(AadFields {
            cipher_id: cipher.id().as_byte(),
            page_kind: PageKind::BTreeLeaf.as_byte(),
            mk_epoch: 0,
            page_id: 1,
            realm_id: RealmId([0; 16]),
            segment_id: MAIN_DB_SEGMENT_ID,
            birth: 0,
        });
        let nonce = Nonce::from_parts([0xCD; 6], 1);
        let mut buf = vec![0u8; PAGE];
        seal_data_page(&mut buf, PageKind::BTreeLeaf, 0, 0, &nonce, &aad, &cipher).unwrap();
        buf[OFF_NONCE + 6] ^= 1;
        assert!(open_data_page(&mut buf, &aad, &cipher).is_ok());
    }

    #[test]
    fn plaintext_mac_round_trip_leaves_body_clear() {
        let mk = derive_mk(&[1u8; 32], &[0u8; 16], 0).unwrap();
        let ik = derive_ik(&mk, RealmId([0; 16]), &TEST_FILE_ID).unwrap();
        let cipher = Cipher::new_plaintext_mac(ik);
        let aad = Aad::from_fields(AadFields {
            cipher_id: cipher.id().as_byte(),
            page_kind: PageKind::BTreeLeaf.as_byte(),
            mk_epoch: 0,
            page_id: 1,
            realm_id: RealmId([0; 16]),
            segment_id: MAIN_DB_SEGMENT_ID,
            birth: 0,
        });
        let nonce = Nonce::from_parts([0xCD; 6], 1);
        let mut buf = vec![0u8; PAGE];
        body_mut(&mut buf)[..5].copy_from_slice(b"plain");
        seal_data_page(&mut buf, PageKind::BTreeLeaf, 0, 0, &nonce, &aad, &cipher).unwrap();
        // Plaintext+MAC mode leaves the body untouched.
        assert_eq!(&buf[HEADER_LEN..HEADER_LEN + 5], b"plain");
        let _ = open_data_page(&mut buf, &aad, &cipher).unwrap();
        assert_eq!(&body(&buf)[..5], b"plain");
    }

    #[test]
    fn tag_tamper_rejected() {
        let mk = derive_mk(&[1u8; 32], &[0u8; 16], 0).unwrap();
        let (cipher, aad, nonce) = build_aead(RealmId([3; 16]), 42, &mk, PageKind::BTreeLeaf);
        let mut buf = vec![0u8; PAGE];
        body_mut(&mut buf)[..5].copy_from_slice(b"hello");
        seal_data_page(&mut buf, PageKind::BTreeLeaf, 0, 0, &nonce, &aad, &cipher).unwrap();
        let last = buf.len() - 1;
        buf[last] ^= 1;
        let err = open_data_page(&mut buf, &aad, &cipher).unwrap_err();
        assert!(matches!(err, PagedbError::ChecksumFailure));
    }

    #[test]
    fn wrong_aad_rejected() {
        let mk = derive_mk(&[1u8; 32], &[0u8; 16], 0).unwrap();
        let (cipher, aad, nonce) = build_aead(RealmId([3; 16]), 42, &mk, PageKind::BTreeLeaf);
        let mut buf = vec![0u8; PAGE];
        body_mut(&mut buf)[..5].copy_from_slice(b"hello");
        seal_data_page(&mut buf, PageKind::BTreeLeaf, 0, 0, &nonce, &aad, &cipher).unwrap();
        let bad_aad = Aad::from_fields(AadFields {
            cipher_id: cipher.id().as_byte(),
            page_kind: PageKind::BTreeLeaf.as_byte(),
            mk_epoch: 0,
            page_id: 99, // wrong page_id
            realm_id: RealmId([3; 16]),
            segment_id: MAIN_DB_SEGMENT_ID,
            birth: 0,
        });
        let err = open_data_page(&mut buf, &bad_aad, &cipher).unwrap_err();
        assert!(matches!(err, PagedbError::ChecksumFailure));
    }

    /// The header carries the birth the AAD names. An edited birth fails to
    /// open under the AAD a reader builds from it, under every cipher.
    #[test]
    fn birth_rides_in_the_header_and_an_edit_fails_the_tag() {
        let mk = derive_mk(&[1u8; 32], &[0u8; 16], 0).unwrap();
        let (cipher, aad, nonce) = build_aead(RealmId([3; 16]), 42, &mk, PageKind::BTreeLeaf);
        let born = Aad::from_fields(AadFields {
            birth: 0x0102_0304,
            ..aad_fields(&aad)
        });
        let mut buf = vec![0u8; PAGE];
        seal_data_page(&mut buf, PageKind::BTreeLeaf, 0, 0, &nonce, &born, &cipher).unwrap();
        assert_eq!(extract_page_birth(&buf).unwrap(), 0x0102_0304);
        let mut edited = buf.clone();
        edited[OFF_BIRTH] ^= 1;
        let edited_aad = Aad::from_fields(AadFields {
            birth: extract_page_birth(&edited).unwrap(),
            ..aad_fields(&aad)
        });
        assert!(matches!(
            open_data_page(&mut edited, &edited_aad, &cipher),
            Err(PagedbError::ChecksumFailure)
        ));
        // An AAD naming another birth than the header refuses before any tag work.
        assert!(matches!(
            open_data_page(&mut buf.clone(), &aad, &cipher),
            Err(PagedbError::ChecksumFailure)
        ));
        assert!(open_data_page(&mut buf, &born, &cipher).is_ok());

        let ik = derive_ik(&mk, RealmId([0; 16]), &TEST_FILE_ID).unwrap();
        let mac = Cipher::new_plaintext_mac(ik);
        let mac_aad = Aad::from_fields(AadFields {
            cipher_id: mac.id().as_byte(),
            birth: 9,
            ..aad_fields(&aad)
        });
        let mut page = vec![0u8; PAGE];
        seal_data_page(&mut page, PageKind::BTreeLeaf, 0, 0, &nonce, &mac_aad, &mac).unwrap();
        page[OFF_BIRTH] ^= 1;
        let forged = Aad::from_fields(AadFields {
            cipher_id: mac.id().as_byte(),
            birth: extract_page_birth(&page).unwrap(),
            ..aad_fields(&aad)
        });
        assert!(matches!(
            open_data_page(&mut page, &forged, &mac),
            Err(PagedbError::ChecksumFailure)
        ));
    }

    /// The fields `build_aead` used, recovered from its AAD bytes.
    fn aad_fields(aad: &Aad) -> AadFields {
        let mut epoch = [0u8; 8];
        epoch.copy_from_slice(&aad.0[2..10]);
        let mut page_id = [0u8; 8];
        page_id.copy_from_slice(&aad.0[10..18]);
        let mut realm = [0u8; 16];
        realm.copy_from_slice(&aad.0[18..34]);
        let mut segment_id = [0u8; 16];
        segment_id.copy_from_slice(&aad.0[34..50]);
        AadFields {
            cipher_id: aad.0[0],
            page_kind: aad.0[1],
            mk_epoch: u64::from_le_bytes(epoch),
            page_id: u64::from_le_bytes(page_id),
            realm_id: RealmId(realm),
            segment_id,
            birth: u64::from_le_bytes(aad.birth_bytes()),
        }
    }

    #[test]
    fn page_kind_byte_tamper_rejected() {
        let mk = derive_mk(&[1u8; 32], &[0u8; 16], 0).unwrap();
        let (cipher, aad, nonce) = build_aead(RealmId([3; 16]), 42, &mk, PageKind::BTreeLeaf);
        let mut buf = vec![0u8; PAGE];
        body_mut(&mut buf)[..5].copy_from_slice(b"hello");
        seal_data_page(&mut buf, PageKind::BTreeLeaf, 0, 0, &nonce, &aad, &cipher).unwrap();
        // Flip page_kind byte from 0x02 (BTreeLeaf) to 0x01 (BTreeInternal).
        buf[OFF_PAGE_KIND] = PageKind::BTreeInternal.as_byte();
        let err = open_data_page(&mut buf, &aad, &cipher).unwrap_err();
        // AAD on encrypt encoded page_kind=0x02; decode with header byte
        // 0x01 produces a mismatch via cipher binding (AAD includes
        // page_kind), so ChecksumFailure.
        assert!(matches!(err, PagedbError::ChecksumFailure));
    }

    #[test]
    fn unknown_page_kind_byte_rejected_at_parse() {
        let mut buf = vec![0u8; PAGE];
        buf[OFF_CIPHER_ID] = CipherId::Aes256Gcm.as_byte();
        buf[OFF_PAGE_KIND] = 0x77; // invalid
        let mk = derive_mk(&[1u8; 32], &[0u8; 16], 0).unwrap();
        let dek = derive_dek(&mk, RealmId([0; 16]), &TEST_FILE_ID).unwrap();
        let cipher = Cipher::new_aes_gcm(&dek);
        let aad = Aad::from_fields(AadFields {
            cipher_id: cipher.id().as_byte(),
            page_kind: 0x77,
            mk_epoch: 0,
            page_id: 0,
            realm_id: RealmId([0; 16]),
            segment_id: MAIN_DB_SEGMENT_ID,
            birth: 0,
        });
        let err = open_data_page(&mut buf, &aad, &cipher).unwrap_err();
        assert!(matches!(err, PagedbError::IllegalPageKind));
    }
}
