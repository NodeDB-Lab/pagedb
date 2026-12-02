//! Seal steps of [`SegmentWriter`]: the extent index block and the footer page.

use crate::Result;
use crate::crypto::CipherId;
use crate::crypto::aad::{Aad, AadFields, NO_BIRTH};
use crate::crypto::keys::DerivedKey;
use crate::errors::PagedbError;
use crate::pager::format::data_page::{ENVELOPE_OVERHEAD, body_mut, seal_data_page};
use crate::pager::format::page_kind::PageKind;
use crate::pager::format::segment_footer::{
    FORMAT_VERSION, SegmentFooterFields, encode_segment_footer,
};
use crate::segment::types::EXTENT_INDEX_ENTRY_LEN;
use crate::vfs::{Vfs, VfsFile, write_all_at};

use super::SegmentWriter;

impl<V: Vfs + Clone> SegmentWriter<V> {
    /// Write the extent index block. Returns `(index_start_page, index_page_count)`.
    pub(super) async fn write_extent_index(&mut self) -> Result<(u64, u32)> {
        if let Some((source_start, source_count)) = self.rekey_footer_layout {
            return self.rekey_index_layout(source_start, source_count);
        }
        if self.extents.is_empty() {
            return Ok((0, 0));
        }
        // Entries are in insertion order, which equals ascending start_page_id
        // because append_extent assigns monotonically increasing page ids.
        let entries_per_page = (self.page_size - ENVELOPE_OVERHEAD) / EXTENT_INDEX_ENTRY_LEN;
        let index_start_page = self.next_page_id;
        let pages_needed = self.extents.len().div_ceil(entries_per_page);
        let index_page_count =
            u32::try_from(pages_needed).map_err(|_| PagedbError::PayloadTooLarge)?;
        for page_idx in 0..pages_needed {
            self.write_index_page(page_idx, entries_per_page).await?;
        }
        Ok((index_start_page, index_page_count))
    }

    /// Check the copied rekey footer layout abuts the footer page.
    fn rekey_index_layout(&self, source_start: u64, source_count: u32) -> Result<(u64, u32)> {
        let footer_page_id = self.next_page_id;
        let invalid_layout = if source_count == 0 {
            source_start != 0
        } else {
            source_start == 0
                || source_start.checked_add(u64::from(source_count)) != Some(footer_page_id)
        };
        if invalid_layout {
            return Err(PagedbError::segment_geometry_invalid("rekey.index_layout"));
        }
        Ok((source_start, source_count))
    }

    /// Encrypt and write one page of extent index entries.
    async fn write_index_page(&mut self, page_idx: usize, entries_per_page: usize) -> Result<()> {
        let total_entries = self.extents.len();
        let page_id = self.next_page_id;
        let nonce = self.nonce_gen.next_nonce()?;
        let aad = Aad::from_fields(AadFields {
            cipher_id: self.cipher_id,
            page_kind: PageKind::SegmentIndex.as_byte(),
            mk_epoch: self.mk_epoch,
            page_id,
            realm_id: self.realm_id,
            segment_id: self.segment_id,
            birth: NO_BIRTH,
        });

        let body_cap = self.page_size - ENVELOPE_OVERHEAD;
        let mut body = vec![0u8; body_cap];

        let start_entry = page_idx * entries_per_page;
        let end_entry = (start_entry + entries_per_page).min(total_entries);
        for (i, entry) in self.extents[start_entry..end_entry].iter().enumerate() {
            let off = i * EXTENT_INDEX_ENTRY_LEN;
            body[off..off + EXTENT_INDEX_ENTRY_LEN].copy_from_slice(&entry.encode());
        }

        let mut buf = vec![0u8; self.page_size];
        body_mut(&mut buf)[..body_cap].copy_from_slice(&body);
        {
            let pager_mk_idx = self.pinned_master_key()?;
            let mut lru = self.pager.dek_lru().lock();
            let cipher = lru.get_or_derive(
                self.realm_id,
                self.segment_id,
                self.mk_epoch,
                CipherId::from_byte(self.cipher_id)?,
                &pager_mk_idx,
            )?;
            seal_data_page(
                &mut buf,
                PageKind::SegmentIndex,
                0,
                self.mk_epoch,
                &nonce,
                &aad,
                cipher,
            )?;
        }

        let offset = page_id
            .checked_mul(self.page_size as u64)
            .ok_or_else(|| PagedbError::Io(std::io::Error::other("offset overflow")))?;
        write_all_at(&mut self.file, offset, &buf).await?;
        self.next_page_id += 1;
        self.total_bytes = self.total_bytes.saturating_add(self.page_size as u64);
        Ok(())
    }

    /// Write the footer page, then sync the file and its directory.
    pub(super) async fn write_footer(
        &mut self,
        hk: &DerivedKey,
        index_start_page: u64,
        index_page_count: u32,
    ) -> Result<SegmentFooterFields> {
        let footer_page_id = self.next_page_id;
        let footer_fields = SegmentFooterFields {
            format_version: FORMAT_VERSION,
            cipher_id: self.cipher_id,
            segment_id: self.segment_id,
            parent_file_id: self.parent_file_id,
            realm_id: self.realm_id,
            mk_epoch: self.mk_epoch,
            page_count: footer_page_id + 1,
            total_bytes: self.total_bytes + self.page_size as u64,
            final_counter: self.nonce_gen.final_counter(),
            index_start_page,
            index_page_count,
        };
        let footer_bytes = {
            let pager_mk_footer = self.pinned_master_key()?;
            let mut lru = self.pager.dek_lru().lock();
            let cipher = lru.get_or_derive(
                self.realm_id,
                self.segment_id,
                self.mk_epoch,
                CipherId::from_byte(self.cipher_id)?,
                &pager_mk_footer,
            )?;
            encode_segment_footer(&footer_fields, &self.manifest, hk, cipher, self.page_size)?
        };
        let offset = footer_page_id
            .checked_mul(self.page_size as u64)
            .ok_or_else(|| PagedbError::Io(std::io::Error::other("offset overflow")))?;
        write_all_at(&mut self.file, offset, &footer_bytes).await?;
        self.file.sync().await?;
        self.pager.vfs().sync_dir(self.dir).await?;
        Ok(footer_fields)
    }
}
