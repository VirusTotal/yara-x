use md5::Md5;
use rustc_hash::FxHashMap;
use sha1::Sha1;
use sha2::{Digest, Sha256};

use crate::mods::prelude::*;
use crate::modules::protos::hash::*;

#[cfg(test)]
mod tests;

/// Results memoized by the module's functions for the current scan. Keys are
/// `(offset, size)` of the hashed slice in the scanned data.
#[derive(Default)]
struct Cache {
    sha256: FxHashMap<(i64, i64), String>,
    sha1: FxHashMap<(i64, i64), String>,
    md5: FxHashMap<(i64, i64), String>,
    crc32: FxHashMap<(i64, i64), i64>,
    checksum32: FxHashMap<(i64, i64), i64>,
}

fn main(_ctx: &mut ModuleContext, _data: &[u8]) -> Result<Hash, ModuleError> {
    Ok(Hash::new())
}

#[inline]
fn data_slice<'a>(
    ctx: &'a ScanContext,
    offset: i64,
    size: i64,
) -> Option<&'a [u8]> {
    let start = usize::try_from(offset).ok()?;
    let len = usize::try_from(size).ok()?;
    let end = start.checked_add(len)?;
    ctx.scanned_data()?.get(start..end)
}

/// Calculates the MD5 hash of a portion of the scanned data.
#[module_export(name = "md5")]
fn md5_data(
    ctx: &mut ScanContext,
    offset: i64,
    size: i64,
) -> Option<Lowercase<FixedLenString<32>>> {
    let cached =
        ctx.module_state::<Cache>().md5.get(&(offset, size)).map(|s| {
            Lowercase::<FixedLenString<32>>::from_slice(ctx, s.as_bytes())
        });

    if cached.is_some() {
        return cached;
    }

    let data = data_slice(ctx, offset, size)?;
    let mut hasher = Md5::new();

    hasher.update(data);

    let digest = hex::encode(hasher.finalize());

    ctx.module_state::<Cache>().md5.insert((offset, size), digest.clone());

    Some(Lowercase::<FixedLenString<32>>::new(digest))
}

/// Calculates the MD5 hash of a string.
#[module_export(name = "md5")]
fn md5_str(
    ctx: &mut ScanContext,
    s: RuntimeString,
) -> Option<Lowercase<FixedLenString<32>>> {
    let mut hasher = Md5::new();
    hasher.update(s.as_bstr(ctx));

    Some(Lowercase::<FixedLenString<32>>::new(hex::encode(
        hasher.finalize(),
    )))
}

/// Calculates the SHA-1 hash of a portion of the scanned data.
#[module_export(name = "sha1")]
fn sha1_data(
    ctx: &mut ScanContext,
    offset: i64,
    size: i64,
) -> Option<Lowercase<FixedLenString<40>>> {
    let cached =
        ctx.module_state::<Cache>().sha1.get(&(offset, size)).map(|s| {
            Lowercase::<FixedLenString<40>>::from_slice(ctx, s.as_bytes())
        });

    if cached.is_some() {
        return cached;
    }

    let data = data_slice(ctx, offset, size)?;
    let mut hasher = Sha1::new();

    hasher.update(data);

    let digest = hex::encode(hasher.finalize());

    ctx.module_state::<Cache>().sha1.insert((offset, size), digest.clone());

    Some(Lowercase::<FixedLenString<40>>::new(digest))
}

/// Calculates the SHA-1 hash of a string.
#[module_export(name = "sha1")]
fn sha1_str(
    ctx: &mut ScanContext,
    s: RuntimeString,
) -> Option<Lowercase<FixedLenString<40>>> {
    let mut hasher = Sha1::new();
    hasher.update(s.as_bstr(ctx));

    Some(Lowercase::<FixedLenString<40>>::new(hex::encode(
        hasher.finalize(),
    )))
}

/// Calculates the SHA-256 hash of a portion of the scanned data.
#[module_export(name = "sha256")]
fn sha256_data(
    ctx: &mut ScanContext,
    offset: i64,
    size: i64,
) -> Option<Lowercase<FixedLenString<64>>> {
    let cached =
        ctx.module_state::<Cache>().sha256.get(&(offset, size)).map(|s| {
            Lowercase::<FixedLenString<64>>::from_slice(ctx, s.as_bytes())
        });

    if cached.is_some() {
        return cached;
    }

    let data = data_slice(ctx, offset, size)?;
    let mut hasher = Sha256::new();

    hasher.update(data);

    let digest = hex::encode(hasher.finalize());

    ctx.module_state::<Cache>().sha256.insert((offset, size), digest.clone());

    Some(Lowercase::<FixedLenString<64>>::new(digest))
}

/// Calculates the SHA-256 hash of a string.
#[module_export(name = "sha256")]
fn sha256_str(
    ctx: &mut ScanContext,
    s: RuntimeString,
) -> Option<Lowercase<FixedLenString<64>>> {
    let mut hasher = Sha256::new();
    hasher.update(s.as_bstr(ctx));

    Some(Lowercase::<FixedLenString<64>>::new(hex::encode(
        hasher.finalize(),
    )))
}

/// Calculates the CRC32 checksum of a portion of the scanned data.
#[module_export(name = "crc32")]
fn crc_data(ctx: &ScanContext, offset: i64, size: i64) -> Option<i64> {
    let cached =
        ctx.module_state::<Cache>().crc32.get(&(offset, size)).copied();

    if cached.is_some() {
        return cached;
    }

    let data = data_slice(ctx, offset, size)?;
    let crc = crc32fast::hash(data);

    ctx.module_state::<Cache>().crc32.insert((offset, size), crc.into());

    Some(crc.into())
}

/// Calculates the CRC32 checksum of a string.
#[module_export(name = "crc32")]
fn crc_str(ctx: &ScanContext, s: RuntimeString) -> Option<i64> {
    let crc = crc32fast::hash(s.as_bstr(ctx));
    Some(crc.into())
}

#[inline]
fn checksum32(data: &[u8]) -> u32 {
    let mut sum = 0_u64;
    let (chunks, remainder) = data.as_chunks::<8>();

    for chunk in chunks {
        let x = u64::from_le_bytes(*chunk);
        let pairs =
            (x & 0x00ff_00ff_00ff_00ff) + ((x >> 8) & 0x00ff_00ff_00ff_00ff);
        let quads = (pairs & 0x0000_ffff_0000_ffff)
            + ((pairs >> 16) & 0x0000_ffff_0000_ffff);
        sum = sum.wrapping_add((quads & 0xffff_ffff) + (quads >> 32));
    }

    let mut checksum = sum as u32;
    for byte in remainder {
        checksum = checksum.wrapping_add(*byte as u32);
    }
    checksum
}

/// Calculates the 32-bit checksum of a portion of the scanned data.
#[module_export(name = "checksum32")]
fn checksum_data(ctx: &ScanContext, offset: i64, size: i64) -> Option<i64> {
    let cached =
        ctx.module_state::<Cache>().checksum32.get(&(offset, size)).copied();

    if cached.is_some() {
        return cached;
    }

    let data = data_slice(ctx, offset, size)?;
    let checksum = checksum32(data);

    ctx.module_state::<Cache>()
        .checksum32
        .insert((offset, size), checksum.into());

    Some(checksum.into())
}

/// Calculates the 32-bit checksum of a string.
#[module_export(name = "checksum32")]
fn checksum_str(ctx: &ScanContext, s: RuntimeString) -> Option<i64> {
    Some(checksum32(s.as_bstr(ctx).as_bytes()).into())
}

register_module!("hash", Hash, main);
