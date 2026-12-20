/*! YARA module that parses Chrome Browser Extension (CRX) files.

This allows creating YARA rules based on metadata extracted from those files.
 */
use sha2::{Digest, Sha256};

use crate::mods::prelude::*;
use crate::modules::crx::Crx;
use crate::modules::protos::crx::*;
mod parser;

#[cfg(test)]
mod tests;

/// Results memoized by the module's functions for the current scan.
#[derive(Default)]
struct Cache {
    permhash: Option<String>,
}

fn main(_ctx: &mut ModuleContext, data: &[u8]) -> Result<Crx, ModuleError> {
    match parser::Crx::parse(data) {
        Ok(crx) => Ok(crx.into()),
        Err(_) => {
            let mut crx = Crx::new();
            crx.set_is_crx(false);
            Ok(crx)
        }
    }
}

/// Returns the SHA-256 hash of the permissions in the manifest.
#[module_export]
fn permhash(ctx: &ScanContext) -> Option<Lowercase<FixedLenString<64>>> {
    let cached = ctx.module_state::<Cache>().permhash.as_deref().map(|s| {
        Lowercase::<FixedLenString<64>>::from_slice(ctx, s.as_bytes())
    });

    if cached.is_some() {
        return cached;
    }

    let crx = ctx.module_output::<Crx>()?;

    if !crx.is_crx() {
        return None;
    }

    let mut sha256_hash = Sha256::new();

    for permission in &crx.permissions {
        sha256_hash.update(permission.as_bytes());
    }

    let digest = hex::encode(sha256_hash.finalize());

    ctx.module_state::<Cache>().permhash = Some(digest.clone());

    Some(Lowercase::<FixedLenString<64>>::new(digest))
}

register_module!("crx", Crx, main);
