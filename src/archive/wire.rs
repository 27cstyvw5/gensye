use super::{Error, Hash, Result};
use sha2::{Digest, Sha256};
use std::io::Read;

pub(crate) fn add(a: u64, b: u64) -> Result<u64> {
    a.checked_add(b).ok_or(Error::Overflow)
}

pub(crate) fn mul(a: u64, b: u64) -> Result<u64> {
    a.checked_mul(b).ok_or(Error::Overflow)
}

pub(crate) fn read_array<const N: usize>(input: &mut impl Read) -> Result<[u8; N]> {
    let mut bytes = [0; N];
    input.read_exact(&mut bytes)?;
    Ok(bytes)
}

pub(crate) fn record<const N: usize>(input: &mut impl Read) -> Result<Option<[u8; N]>> {
    let mut bytes = [0; N];
    match input.read_exact(&mut bytes[..1]) {
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof => return Ok(None),
        result => result?,
    }
    input.read_exact(&mut bytes[1..])?;
    Ok(Some(bytes))
}

pub(crate) fn end(input: &mut impl Read) -> Result<()> {
    if record::<1>(input)?.is_some() {
        return Err(Error::Format("trailing bytes"));
    }
    Ok(())
}

pub(crate) fn digest(parts: &[&[u8]]) -> Hash {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

/// SHA-256 of exact bytes, independent of the container codecs.
pub fn digest_stream(mut input: impl Read) -> Result<Hash> {
    let mut hasher = Sha256::new();
    let mut buffer = [0; 32 * 1024];
    loop {
        let n = match input.read(&mut buffer) {
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            result => result?,
        };
        if n == 0 {
            return Ok(hasher.finalize().into());
        }
        hasher.update(&buffer[..n]);
    }
}

pub(crate) fn field<const N: usize>(bytes: &[u8], offset: usize) -> [u8; N] {
    bytes[offset..offset + N]
        .try_into()
        .expect("fixed wire layout")
}

pub(crate) fn u64_at(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(field(bytes, offset))
}

pub(crate) fn zeroed(length: usize) -> Result<Vec<u8>> {
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(length)
        .map_err(|_| Error::Resource("archive byte buffer"))?;
    bytes.resize(length, 0);
    Ok(bytes)
}

/// Atomically publish a verified, synchronized stage without replacing a file.
pub(crate) fn publish_new(staged: tempfile::NamedTempFile, path: &std::path::Path) -> Result<()> {
    #[cfg(windows)]
    crate::platform_fs::install_archive_file(staged.path(), path)?;
    #[cfg(not(windows))]
    staged
        .persist_noclobber(path)
        .map_err(|error| error.error)?;
    #[cfg(unix)]
    {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| std::path::Path::new("."));
        std::fs::File::open(parent)?.sync_all()?;
    }
    Ok(())
}
