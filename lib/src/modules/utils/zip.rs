#![allow(dead_code)]

use std::borrow::Cow;
use std::io::Read;

use protobuf::Enum;
use rustc_hash::FxHashMap;
use tinyzip::Archive;

use crate::modules::protos::zip::{Compression, Entry, Zip as ZipProto};

/// Maximum number of bytes inflated from a single compressed ZIP entry
/// (64 MiB). DEFLATE expands up to ~1032:1, so without this limit a few
/// megabytes of compressed data can inflate to gigabytes (ZIP bomb).
const MAX_INFLATED_SIZE: u64 = 64 * 1024 * 1024;

pub(crate) enum CachedZip<'a> {
    NotZip,
    Zip(Zip<'a>),
}

pub(crate) struct Zip<'a> {
    pub data: &'a [u8],
    pub archive: Archive<&'a [u8]>,
    pub cached_contents: FxHashMap<String, Cow<'a, [u8]>>,
}

/// Opens `data` as a [`tinyzip::Archive`] after verifying that it starts with
/// a valid 4-byte ZIP signature at offset 0.
///
/// Checking the magic header up front is necessary because
/// [`tinyzip::Archive::open`] locates the End of Central Directory (EOCD)
/// record by scanning backwards up to ~64 KiB from the end of the buffer, and
/// tolerates both prepended bytes (inferring a base offset before the Central
/// Directory) and trailing bytes after the EOCD. Without this header check:
///
/// 1. Non-ZIP containers that happen to embed a small ZIP stream within their
///    last ~64 KiB (for example, Word 97-2003 OLECF `.doc` documents that store
///    an OOXML Theme mini-ZIP inside the `1Table` stream, or CRX packages)
///    would be misidentified as top-level ZIP archives.
/// 2. Every non-ZIP file scanned by the extractor or `zip` module would pay the
///    cost of copying and scanning up to ~64 KiB from the end of the file.
pub(crate) fn open_archive(data: &[u8]) -> Option<Archive<&[u8]>> {
    let has_zip_magic = matches!(
        data.get(..4),
        // Local file header (`PK\x03\x04`), empty archive EOCD (`PK\x05\x06`),
        // or spanned archive marker (`PK\x07\x08`).
        Some(b"PK\x03\x04" | b"PK\x05\x06" | b"PK\x07\x08")
    );

    if !has_zip_magic {
        return None;
    }

    Archive::open(data).ok()
}

impl<'a> CachedZip<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        let Some(archive) = open_archive(data) else {
            return CachedZip::NotZip;
        };

        CachedZip::Zip(Zip {
            data,
            archive,
            cached_contents: FxHashMap::default(),
        })
    }
}

impl<'a> Zip<'a> {
    /// Returns the content of the file at `path`.
    ///
    /// For compressed entries, at most [`MAX_INFLATED_SIZE`] bytes are
    /// inflated; any data beyond that limit is discarded and the returned
    /// content is truncated.
    pub(crate) fn get_file_content(&mut self, path: &str) -> Option<&[u8]> {
        // Check if the content for the given path is already cached, it not,
        // put it into the cache.
        if !self.cached_contents.contains_key(path) {
            let entry = self.archive.find_file(path).ok()?;
            let data_range = entry.data_range().ok()?.data_range;
            let start = data_range.start as usize;
            let end = data_range.end as usize;
            let raw_bytes = self.data.get(start..end)?;

            let content = match entry.compression() {
                Ok(tinyzip::Compression::Stored) => Cow::Borrowed(raw_bytes),
                Ok(tinyzip::Compression::Deflated) => {
                    let decoder = flate2::read::DeflateDecoder::new(raw_bytes);
                    // Pre-allocate based on the compressed data we actually
                    // have, not the entry's `uncompressed_size` header field,
                    // which is attacker-controlled (up to u64::MAX via a Zip64
                    // extra field) and unvalidated -- trusting it makes
                    // `Vec::with_capacity` panic with "capacity overflow" or
                    // request a huge allocation. `read_to_end` grows the
                    // buffer as needed, up to `MAX_INFLATED_SIZE`.
                    let mut buf = Vec::with_capacity(
                        raw_bytes.len().min(MAX_INFLATED_SIZE as usize),
                    );
                    decoder
                        .take(MAX_INFLATED_SIZE)
                        .read_to_end(&mut buf)
                        .ok()?;
                    Cow::Owned(buf)
                }
                _ => return None,
            };

            self.cached_contents.insert(path.to_string(), content);
        }

        // At this point the content for the given path must be already in the
        // cache.
        Some(self.cached_contents.get(path).unwrap().as_ref())
    }
}

impl<'a> From<&Zip<'a>> for ZipProto {
    fn from(cached: &Zip<'a>) -> Self {
        let mut zip = ZipProto::new();
        zip.set_is_zip(true);

        let mut entries = Vec::new();
        let max_entries = 100000; // Guardrail: prevent DoS with huge entry counts

        let mut path_buf = vec![0u8; 65536];

        for entry in cached.archive.entries().filter_map(|entry| entry.ok()) {
            if entries.len() >= max_entries {
                break;
            }

            let path_bytes = match entry.read_path(&mut path_buf) {
                Ok(b) => b,
                Err(_) => continue,
            };

            let file_path = String::from_utf8_lossy(path_bytes).to_string();

            let mut proto_entry = Entry::new();
            proto_entry.set_file_path(file_path);
            proto_entry
                .set_uncompressed_size(entry.uncompressed_size() as i64);
            proto_entry.set_compressed_size(entry.compressed_size() as i64);

            let compression = match entry.compression() {
                Ok(tinyzip::Compression::Stored) => Compression::STORED,
                Ok(tinyzip::Compression::Deflated) => Compression::DEFLATED,
                Err(tinyzip::Error::UnsupportedCompression(raw)) => {
                    Compression::from_i32(raw as i32)
                        .unwrap_or(Compression::UNKNOWN)
                }
                Err(_) => Compression::UNKNOWN,
            };

            proto_entry.compression = Some(compression.into());
            entries.push(proto_entry);
        }

        zip.entries = entries;
        zip
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_zip_cache() {
        assert!(matches!(
            CachedZip::new(b"invalid zip data"),
            CachedZip::NotZip
        ));

        let eocd = [
            0x50, 0x4b, 0x05, 0x06, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
            0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        if let CachedZip::Zip(mut cached) = CachedZip::new(&eocd) {
            assert!(cached.get_file_content("missing.txt").is_none());
            let zip_proto: ZipProto = (&cached).into();
            assert!(zip_proto.is_zip());
            assert_eq!(zip_proto.entries.len(), 0);
        } else {
            panic!("expected valid empty ZIP");
        }
    }

    #[test]
    fn test_embedded_zip_rejected() {
        // OLECF `.doc` file that embeds an OOXML Theme mini-ZIP stream inside
        // `1Table`; must not be detected as a top-level ZIP archive.
        let doc_with_theme_zip =
            crate::modules::tests::create_binary_from_zipped_ihex(
                "src/modules/vba/tests/testdata/8d49551eaba3388c69538fde1ec51bb1528f6b029602b049a222bb2588487fc6.in.zip",
            );
        assert!(open_archive(&doc_with_theme_zip).is_none());
        assert!(matches!(
            CachedZip::new(&doc_with_theme_zip),
            CachedZip::NotZip
        ));
    }

    /// Builds a ZIP archive with a single DEFLATE-compressed entry that
    /// inflates to `size` zero bytes.
    fn zip_with_deflated_zeros(name: &str, size: u64) -> Vec<u8> {
        let mut encoder = flate2::write::DeflateEncoder::new(
            Vec::new(),
            flate2::Compression::fast(),
        );
        std::io::copy(&mut std::io::repeat(0).take(size), &mut encoder)
            .unwrap();
        let deflated = encoder.finish().unwrap();

        // Fields shared by the local file header and the central directory
        // header: version needed, flags, method (8 = DEFLATE), time, date,
        // CRC-32, compressed size, uncompressed size, name length, extra
        // field length.
        let mut fields = Vec::new();
        fields.extend_from_slice(&[20, 0, 0, 0, 8, 0, 0, 0, 0, 0]);
        fields.extend_from_slice(&[0; 4]);
        fields.extend_from_slice(&(deflated.len() as u32).to_le_bytes());
        fields.extend_from_slice(&(size as u32).to_le_bytes());
        fields.extend_from_slice(&(name.len() as u16).to_le_bytes());
        fields.extend_from_slice(&[0; 2]);

        let mut zip = Vec::new();
        // Local file header.
        zip.extend_from_slice(b"PK\x03\x04");
        zip.extend_from_slice(&fields);
        zip.extend_from_slice(name.as_bytes());
        zip.extend_from_slice(&deflated);
        // Central directory header.
        let cd_offset = zip.len() as u32;
        zip.extend_from_slice(b"PK\x01\x02");
        zip.extend_from_slice(&[20, 0]);
        zip.extend_from_slice(&fields);
        zip.extend_from_slice(&[0; 14]);
        zip.extend_from_slice(name.as_bytes());
        let cd_size = zip.len() as u32 - cd_offset;
        // End of central directory record.
        zip.extend_from_slice(b"PK\x05\x06");
        zip.extend_from_slice(&[0, 0, 0, 0, 1, 0, 1, 0]);
        zip.extend_from_slice(&cd_size.to_le_bytes());
        zip.extend_from_slice(&cd_offset.to_le_bytes());
        zip.extend_from_slice(&[0; 2]);
        zip
    }

    #[test]
    fn test_zip_inflated_size_limit() {
        // An entry below the limit is inflated completely.
        let zip = zip_with_deflated_zeros("small.bin", 1024);
        let CachedZip::Zip(mut cached) = CachedZip::new(&zip) else {
            panic!("not a ZIP")
        };
        assert_eq!(cached.get_file_content("small.bin").unwrap().len(), 1024);

        // An entry that inflates to more than `MAX_INFLATED_SIZE` bytes is
        // truncated at the limit.
        let zip = zip_with_deflated_zeros("bomb.bin", MAX_INFLATED_SIZE + 1);
        let CachedZip::Zip(mut cached) = CachedZip::new(&zip) else {
            panic!("not a ZIP")
        };
        assert_eq!(
            cached.get_file_content("bomb.bin").unwrap().len() as u64,
            MAX_INFLATED_SIZE
        );
    }
}
