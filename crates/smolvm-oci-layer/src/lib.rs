//! Extraction of a single OCI image layer into an overlayfs lowerdir.
//!
//! This crate owns exactly one slice of image assembly — *extracting one layer* —
//! and nothing about the container runtime. It decompresses a layer blob (gzip,
//! zstd, or plain), untars it into a destination directory, and translates OCI
//! whiteout markers (`.wh.<name>`, `.wh..wh..opq`) into the overlayfs on-disk
//! representation (a `mknod c 0 0` whiteout / a `trusted.overlay.opaque` xattr) —
//! the same conversion containerd / docker-overlay2 / containers-storage perform.
//!
//! What this crate deliberately does **not** do: it never *merges* layers,
//! *mounts* anything, or *executes* a process. Merging is the kernel's overlayfs;
//! mounting and execution are `crun`. Extracting a layer here is byte-level data
//! handling — `gunzip | tar -x` with a marker rename — not runtime.
//!
//! It is the single implementation shared by the host image cache (which fills
//! the cache once, at pull time) and the guest agent (which extracts on its own
//! in-VM pull path), so both callers share this one copy. gzip is decoded by
//! `flate2` (pure-Rust miniz_oxide), zstd by the reference libzstd through the
//! `zstd` crate, which the static-musl agent links with C fortification off
//! (see `.cargo/config.toml`).

use std::io::Read;
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use tracing::warn;

mod archive;

pub use archive::{inspect_oci_archive, OciArchivePlan, OciLayerDescriptor};

/// OCI/AUFS whiteout marker that deletes a single name from lower layers
/// (`.wh.<name>`).
const WHITEOUT_PREFIX: &str = ".wh.";
/// OCI/AUFS opaque-directory marker: the directory replaces, rather than merges
/// with, the same directory in lower layers (`.wh..wh..opq`).
const OPAQUE_WHITEOUT: &str = ".wh..wh..opq";

/// What an OCI layer tar entry means once its name is interpreted.
#[derive(Debug, PartialEq, Eq)]
pub enum LayerEntry<'a> {
    /// `.wh..wh..opq`: mark the parent directory opaque.
    OpaqueDir,
    /// `.wh.<name>`: delete `<name>` from lower layers (carries `<name>`).
    Whiteout(&'a str),
    /// An ordinary entry to extract as-is.
    Normal,
    /// A whiteout marker naming its own directory or its parent (`.wh..`,
    /// `.wh...`): skipped, never applied.
    Invalid,
}

/// Classify an entry by its file name. The opaque marker must be checked before
/// the generic `.wh.` prefix, since `.wh..wh..opq` also starts with `.wh.`.
pub fn classify_layer_entry(file_name: &str) -> LayerEntry<'_> {
    if file_name == OPAQUE_WHITEOUT {
        return LayerEntry::OpaqueDir;
    }
    match file_name.strip_prefix(WHITEOUT_PREFIX) {
        // A whiteout names one entry of its own directory: `.wh..` and
        // `.wh...` would name the directory itself and its parent.
        Some("." | "..") => LayerEntry::Invalid,
        Some(name) if !name.is_empty() => LayerEntry::Whiteout(name),
        _ => LayerEntry::Normal,
    }
}

/// Join `rel` under `base`, returning `None` if any component would escape the
/// base — lexically (`..`, a Windows-style prefix) **or** through a symlink
/// already on disk.
///
/// A leading `/` names the layer root, as Docker, containerd and
/// `tar::Entry::unpack_in` read it: some image builders (Nix's among them)
/// write every entry as `/nix/store/...`, and refusing those left whole layers
/// empty.
///
/// The symlink check is the load-bearing half. This path feeds the whiteout
/// branch, which performs *destructive* operations (`remove_file`,
/// `remove_dir_all`, `mknod`, `setxattr`) as root on the host when filling the
/// image cache. A purely lexical guard would let a hostile layer ship
/// `evil -> /` followed by `evil/etc/.wh.passwd` and delete host paths outside
/// the layer dir: `..` never appears, so the lexical check passes, and the
/// destructive call lands wherever the symlink points. Refusing to *traverse*
/// any symlinked component closes that, and matches what `tar::Entry::unpack_in`
/// already enforces for ordinary entries.
///
/// Each component is checked as the path is built, so a symlink planted earlier
/// in the very same layer is caught before anything is written through it.
pub fn jailed_join(base: &Path, rel: &Path) -> Option<PathBuf> {
    use std::path::Component;
    let mut out = base.to_path_buf();
    for component in rel.components() {
        match component {
            Component::Normal(part) => {
                out.push(part);
                // symlink_metadata does NOT follow the final component, so this
                // sees the link itself rather than its target.
                if let Ok(md) = std::fs::symlink_metadata(&out) {
                    if md.file_type().is_symlink() {
                        return None;
                    }
                }
            }
            Component::CurDir | Component::RootDir => {}
            Component::ParentDir | Component::Prefix(_) => return None,
        }
    }
    Some(out)
}

/// Create an overlayfs whiteout (a `mknod` character device with device number
/// 0/0) at `path`, replacing any existing entry. This is how the kernel's
/// overlayfs records "this name is deleted from lower layers" — the on-disk
/// representation that OCI's `.wh.<name>` marker must be translated into.
///
/// Linux-only: overlayfs whiteouts are a Linux concept. The non-Linux stub keeps
/// the crate compiling on the macOS/Windows host build (where `mknod`/`makedev`
/// signatures differ); the host cache-fill runs on the Linux node.
#[cfg(target_os = "linux")]
pub fn create_overlay_whiteout(path: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    // Clear any entry the layer may already have written at this name so mknod
    // doesn't fail with EEXIST.
    let _ = std::fs::remove_file(path);
    let _ = std::fs::remove_dir_all(path);
    let c_path = std::ffi::CString::new(path.as_os_str().as_bytes())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    // SAFETY: `c_path` is a valid NUL-terminated path; mode and dev are scalars.
    let rc = unsafe {
        libc::mknod(
            c_path.as_ptr(),
            libc::S_IFCHR as libc::mode_t,
            libc::makedev(0, 0),
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn create_overlay_whiteout(_path: &Path) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "overlayfs whiteouts are only created on Linux",
    ))
}

/// Mark `dir` opaque for overlayfs via the `trusted.overlay.opaque` xattr — the
/// representation of OCI's `.wh..wh..opq` marker. Linux-only (see
/// [`create_overlay_whiteout`]).
#[cfg(target_os = "linux")]
pub fn set_overlay_opaque(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let c_path = std::ffi::CString::new(dir.as_os_str().as_bytes())
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    let name = std::ffi::CString::new("trusted.overlay.opaque").expect("static xattr name");
    let value = b"y";
    // SAFETY: path/name are NUL-terminated; value/len describe a valid buffer.
    let rc = unsafe {
        libc::setxattr(
            c_path.as_ptr(),
            name.as_ptr(),
            value.as_ptr() as *const libc::c_void,
            value.len(),
            0,
        )
    };
    if rc != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

#[cfg(not(target_os = "linux"))]
pub fn set_overlay_opaque(_dir: &Path) -> std::io::Result<()> {
    Err(std::io::Error::new(
        std::io::ErrorKind::Unsupported,
        "overlayfs opaque dirs are only set on Linux",
    ))
}

/// Wrap `inner` in a transparent decompressor selected by peeking the leading
/// magic bytes — gzip (`1f 8b`) or zstd (`28 b5 2f fd`), else pass-through. Magic
/// sniffing is correct regardless of the manifest `mediaType` (which images
/// sometimes mislabel).
pub fn decompress_layer_reader<'a>(
    mut inner: impl Read + 'a,
) -> std::io::Result<Box<dyn Read + 'a>> {
    // Peek the compression magic without consuming it: read up to 4 bytes, then
    // chain them back in front of the rest of the stream.
    let mut magic = [0u8; 4];
    let mut n = 0;
    while n < magic.len() {
        match inner.read(&mut magic[n..])? {
            0 => break,
            k => n += k,
        }
    }
    let stream = std::io::Cursor::new(magic[..n].to_vec()).chain(inner);
    if n >= 2 && magic[0] == 0x1f && magic[1] == 0x8b {
        // MultiGzDecoder, not GzDecoder: gzip streams may carry several members
        // concatenated (pigz and some registry re-compressors emit them), and the
        // single-member decoder stops at the first boundary — silently truncating
        // the layer so tar then fails mid-entry.
        Ok(Box::new(flate2::read::MultiGzDecoder::new(stream)))
    } else if n >= 4
        && (magic[..4] == [0x28, 0xb5, 0x2f, 0xfd]
            // A skippable frame (0x184D2A50..=0x184D2A5F, little-endian) may
            // lead a zstd stream, e.g. zstd:chunked metadata.
            || (magic[0] & 0xf0 == 0x50 && magic[1..4] == [0x2a, 0x4d, 0x18]))
    {
        // The reference libzstd decoder reads every frame and skips skippable
        // frames, so a zstd:chunked layer (one frame per file, metadata in
        // skippable frames) is decoded whole rather than ending after its first
        // frame. It also decodes several times faster than a pure-Rust decoder.
        Ok(Box::new(zstd::stream::read::Decoder::new(stream)?))
    } else {
        // Uncompressed tar (or unrecognized) — pass through untouched.
        Ok(Box::new(stream))
    }
}

/// Bounded measurements of one decompressed OCI layer stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LayerPlan {
    /// Total decompressed tar bytes, including headers, metadata, padding and terminators.
    pub expanded_tar_bytes: u64,
    /// Logical bytes declared by regular files in the layer.
    pub expanded_file_bytes: u64,
    /// Number of tar entries, including metadata headers.
    pub entry_count: u64,
    pub expanded_sha256: String,
}

/// Measure one OCI layer without creating files. Sparse entries and metadata
/// records larger than 64 KiB are rejected so the result bounds logical files
/// and parser memory before activation effects begin.
pub fn plan_oci_layer<R: Read>(reader: R, max_expanded_bytes: u64) -> std::io::Result<LayerPlan> {
    const BLOCK_SIZE: u64 = 512;
    const MAX_ENTRIES: u64 = 1_000_000;
    const MAX_METADATA_BYTES: u64 = 64 * 1024;

    let mut reader = LimitedReader {
        inner: decompress_layer_reader(reader)?,
        limit: max_expanded_bytes,
        read: 0,
        digest: Sha256::new(),
    };
    let mut entry_count = 0u64;
    let mut expanded_file_bytes = 0u64;
    let mut local_size = None;
    // A pending extended header applies to the next yielded entry, matching
    // the extractor: a second extended header errors, and a yielded global
    // header voids the pending override instead of leaking it into a later
    // file.
    let mut pending_pax = false;
    let mut saw_end = false;
    loop {
        let mut raw = [0u8; BLOCK_SIZE as usize];
        match read_header_block(&mut reader, &mut raw)? {
            false => break,
            true if raw.iter().all(|byte| *byte == 0) => {
                saw_end = true;
                break;
            }
            true => {}
        }
        entry_count = entry_count.checked_add(1).ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "layer entry count overflow")
        })?;
        if entry_count > MAX_ENTRIES {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "layer exceeds the activation entry limit",
            ));
        }

        let header = tar::Header::from_byte_slice(&raw);
        let expected_checksum = header.cksum()?;
        let actual_checksum = raw[..148]
            .iter()
            .chain(&raw[156..])
            .fold(0u32, |sum, byte| sum + u32::from(*byte))
            + 8 * u32::from(b' ');
        if expected_checksum != actual_checksum {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "layer tar header checksum mismatch",
            ));
        }
        let typeflag = raw[156];
        if typeflag == b'S' {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "GNU sparse entries are outside the private activation profile",
            ));
        }
        let header_size = header.entry_size()?;
        if matches!(typeflag, b'x' | b'g' | b'L' | b'K') {
            if header_size > MAX_METADATA_BYTES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "layer tar metadata exceeds the activation limit",
                ));
            }
            let mut metadata = vec![0; header_size as usize];
            reader.read_exact(&mut metadata)?;
            skip_tar_padding(&mut reader, header_size)?;
            if matches!(typeflag, b'x' | b'g') {
                let size = parse_pax_metadata(&metadata)?;
                if typeflag == b'g' && size.is_some() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::Unsupported,
                        "global PAX size overrides are outside the private activation profile",
                    ));
                }
                if typeflag == b'x' {
                    if pending_pax {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            "consecutive PAX extended headers are outside the private activation profile",
                        ));
                    }
                    pending_pax = true;
                    local_size = size;
                } else {
                    pending_pax = false;
                    local_size = None;
                }
            }
            continue;
        }

        let size = local_size.take().unwrap_or(header_size);
        pending_pax = false;
        if matches!(typeflag, 0 | b'0' | b'7') {
            expanded_file_bytes = expanded_file_bytes.checked_add(size).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "layer size overflow")
            })?;
        } else if size != 0 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "non-file layer entries cannot carry payload bytes",
            ));
        }
        skip_tar_entry_data(&mut reader, size)?;
    }

    if pending_pax {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            "trailing PAX extended header describes no layer entry",
        ));
    }

    if saw_end {
        let mut buffer = [0u8; 8192];
        loop {
            match reader.read(&mut buffer) {
                Ok(0) => break,
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error),
            }
        }
    }

    Ok(LayerPlan {
        expanded_tar_bytes: reader.read,
        expanded_file_bytes,
        entry_count,
        expanded_sha256: format!("sha256:{:x}", reader.digest.finalize()),
    })
}

struct LimitedReader<R> {
    inner: R,
    limit: u64,
    read: u64,
    digest: Sha256,
}

impl<R: Read> Read for LimitedReader<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        if self.read == self.limit {
            let mut extra = [0u8; 1];
            return match self.inner.read(&mut extra)? {
                0 => Ok(0),
                _ => Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "layer exceeds the activation decompression limit",
                )),
            };
        }
        let allowed = buffer
            .len()
            .min(usize::try_from(self.limit - self.read).unwrap_or(usize::MAX));
        let count = self.inner.read(&mut buffer[..allowed])?;
        self.read += count as u64;
        self.digest.update(&buffer[..count]);
        Ok(count)
    }
}

fn read_header_block<R: Read>(reader: &mut R, block: &mut [u8; 512]) -> std::io::Result<bool> {
    let mut read = 0;
    while read < block.len() {
        match reader.read(&mut block[read..]) {
            Ok(0) if read == 0 => return Ok(false),
            Ok(0) => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::UnexpectedEof,
                    "truncated layer tar header",
                ));
            }
            Ok(count) => read += count,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    Ok(true)
}

fn skip_tar_padding<R: Read>(reader: &mut R, size: u64) -> std::io::Result<()> {
    let padded = size
        .checked_add(511)
        .map(|value| value & !511)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "layer size overflow"))?;
    let mut remaining = padded - size;
    let mut buffer = [0u8; 8192];
    while remaining > 0 {
        let amount = usize::try_from(remaining.min(buffer.len() as u64)).unwrap();
        reader.read_exact(&mut buffer[..amount])?;
        remaining -= amount as u64;
    }
    Ok(())
}

fn skip_tar_entry_data<R: Read>(reader: &mut R, size: u64) -> std::io::Result<()> {
    let padded = size
        .checked_add(511)
        .map(|value| value & !511)
        .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "layer size overflow"))?;
    let mut remaining = padded;
    let mut buffer = [0u8; 8192];
    while remaining > 0 {
        let amount = usize::try_from(remaining.min(buffer.len() as u64)).unwrap();
        reader.read_exact(&mut buffer[..amount])?;
        remaining -= amount as u64;
    }
    Ok(())
}

fn parse_pax_metadata(bytes: &[u8]) -> std::io::Result<Option<u64>> {
    let mut offset = 0usize;
    let mut size = None;
    while offset < bytes.len() {
        let separator = bytes[offset..]
            .iter()
            .position(|byte| *byte == b' ')
            .map(|index| offset + index)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid PAX record"))?;
        let record_len = std::str::from_utf8(&bytes[offset..separator])
            .ok()
            .and_then(|value| value.parse::<usize>().ok())
            .filter(|length| *length > separator - offset + 1)
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid PAX record length"))?;
        let end = offset.checked_add(record_len).filter(|end| *end <= bytes.len())
            .ok_or_else(|| std::io::Error::new(std::io::ErrorKind::InvalidData, "truncated PAX record"))?;
        let content = &bytes[separator + 1..end];
        let content = content.strip_suffix(b"\n").ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid PAX record terminator")
        })?;
        let equals = content.iter().position(|byte| *byte == b'=').ok_or_else(|| {
            std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid PAX key/value")
        })?;
        let key = &content[..equals];
        let value = &content[equals + 1..];
        if key.starts_with(b"GNU.sparse.") || (key == b"SCHILY.filetype" && value == b"sparse") {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "PAX sparse entries are outside the private activation profile",
            ));
        }
        if key == b"size" {
            if size.is_some() {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "duplicate PAX size records are unsupported",
                ));
            }
            size = Some(
                std::str::from_utf8(value)
                    .ok()
                    .and_then(|value| value.parse::<u64>().ok())
                    .ok_or_else(|| {
                        std::io::Error::new(std::io::ErrorKind::InvalidData, "invalid PAX size")
                    })?,
            );
        }
        offset = end;
    }
    Ok(size)
}

/// The `.smolmachine` sidecar members that identify a smolmachine pack blob
/// masquerading as an OCI layer: `agent-rootfs.tar` is the archive's first entry
/// (so the guard fires before anything large is written) and `storage.ext4` is
/// the multi-GiB disk template that would fill the disk. Only TOP-LEVEL entries
/// match — a real container image nesting a same-named file (e.g.
/// `/var/lib/foo/storage.ext4`) must not trip the guard.
fn pack_sidecar_sentinel(path: &Path) -> Option<&'static str> {
    const SENTINELS: [&str; 2] = ["agent-rootfs.tar", "storage.ext4"];
    let mut components = path
        .components()
        .filter(|c| !matches!(c, std::path::Component::CurDir));
    match (components.next(), components.next()) {
        (Some(std::path::Component::Normal(name)), None) => {
            SENTINELS.into_iter().find(|s| name.to_str() == Some(s))
        }
        _ => None,
    }
}

/// `e` followed by the error at the bottom of its chain. The tar crate reports a
/// failed entry as "failed to unpack `<path>`" and keeps the OS error (ENOSPC,
/// EACCES, EIO) only as a source, so printing `e` alone turned a full disk into
/// an unexplained "failed to unpack" with nothing to act on.
fn with_causes(e: &std::io::Error) -> String {
    let mut root = std::error::Error::source(e);
    while let Some(next) = root.and_then(|inner| inner.source()) {
        root = Some(next);
    }
    match root {
        Some(root) => format!("{e}: {root}"),
        None => e.to_string(),
    }
}

/// Extract one OCI layer blob into `dest`, applying OCI whiteout semantics so the
/// directory is a correct overlayfs lowerdir.
///
/// Each layer is extracted in isolation into its own directory (later stacked as
/// an overlayfs lowerdir). A plain `tar -x` does not give the kernel's overlayfs
/// what it needs, so this translates at unpack time:
/// - `.wh.<name>` (delete marker) → an overlayfs whiteout (`mknod c 0 0`), so the
///   stacked overlay hides `<name>` from lower layers.
/// - `.wh..wh..opq` (opaque marker) → the `trusted.overlay.opaque` xattr on the
///   parent dir.
///
/// `reader` yields the raw layer blob (gzip/zstd/plain — decompressed here). The
/// whiteout translation only takes effect on Linux; on other hosts the markers
/// would surface as `Unsupported` errors, so this is called on the Linux node.
pub fn extract_oci_layer<R: Read>(reader: R, dest: &Path) -> std::io::Result<()> {
    extract_oci_layer_with_size(reader, dest).map(|_| ())
}

/// Extract one OCI layer and return the logical bytes carried by regular file
/// entries. Computing this while tar headers are already in hand avoids a full
/// post-extraction directory walk, which is especially costly inside a VM for
/// package-heavy images containing hundreds of thousands of files.
pub fn extract_oci_layer_with_size<R: Read>(reader: R, dest: &Path) -> std::io::Result<u64> {
    extract_oci_layer_inner(reader, dest, None)
}

/// Extract an OCI layer while reserving every regular-file logical extent
/// against a shared finite byte budget before unpacking it.
pub fn extract_oci_layer_with_budget<R: Read>(
    reader: R,
    dest: &Path,
    budget: &smolvm_protocol::ByteBudget,
) -> std::io::Result<u64> {
    extract_oci_layer_inner(reader, dest, Some(budget))
}

const MAX_BUDGETED_LAYER_ENTRIES: u64 = 1_000_000;

fn extract_oci_layer_inner<R: Read>(
    reader: R,
    dest: &Path,
    budget: Option<&smolvm_protocol::ByteBudget>,
) -> std::io::Result<u64> {
    #[cfg(unix)]
    use std::collections::{HashMap, HashSet};
    #[cfg(unix)]
    use std::os::unix::fs::PermissionsExt;

    // Layers arrive gzip- or zstd-compressed (or, rarely, plain). Decompress
    // transparently so a zstd layer no longer breaks extraction.
    let reader = decompress_layer_reader(reader)?;
    let mut archive = tar::Archive::new(reader);
    archive.set_preserve_permissions(true);
    archive.set_preserve_mtime(true);
    // Preserve the archive's uid/gid. The caller runs as root (CAP_CHOWN) so this
    // chowns each entry to the image's intended owner; without it every file is
    // owned by root, breaking images that ship non-root-owned paths.
    archive.set_preserve_ownerships(true);
    archive.set_overwrite(true);

    // A layer can declare a read-only directory before its children. Relax each
    // such parent at most once, then restore its declared mode after extraction.
    // The old path chmodded the parent for every tar entry, which turned images
    // with large package trees into hundreds of thousands of redundant metadata
    // writes and also left restrictive directory modes changed to 0755.
    #[cfg(unix)]
    let mut checked_parents = HashSet::<PathBuf>::new();
    #[cfg(unix)]
    let mut relaxed_parents = HashMap::<PathBuf, u32>::new();
    let mut logical_bytes = 0u64;
    let mut entry_count = 0u64;

    for entry in archive.entries()? {
        let mut entry = entry?;
        if budget.is_some() {
            entry_count = entry_count.checked_add(1).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "layer entry count overflow")
            })?;
            if entry_count > MAX_BUDGETED_LAYER_ENTRIES {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "layer exceeds the activation entry limit",
                ));
            }
        }
        let path = entry.path()?.into_owned();
        let entry_type = entry.header().entry_type();
        if budget.is_some() && entry_type == tar::EntryType::GNUSparse {
            return Err(std::io::Error::new(
                std::io::ErrorKind::Unsupported,
                "GNU sparse entries are outside the private activation profile",
            ));
        }

        // A smolmachine PACK blob is not an OCI filesystem layer: it is a
        // .smolmachine sidecar carrying agent-rootfs.tar and a multi-GiB non-sparse
        // storage.ext4 disk template. Unpacking it here fills the disk before
        // failing, so detect its top-level sentinels and abort immediately.
        if let Some(sentinel) = pack_sidecar_sentinel(&path) {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "layer is a smolmachine pack (contains '{sentinel}') — pull it on the \
                     host via the smolmachine flow, not as a container image"
                ),
            ));
        }

        // Jail the on-disk path under the layer dir (defends against `..` and
        // absolute paths embedded in the archive).
        let Some(full_path) = jailed_join(dest, &path) else {
            warn!(path = %path.display(), "skipping layer entry that escapes the layer dir");
            continue;
        };

        // Whiteout markers are interpreted by name, before normal extraction.
        if let Some(file_name) = path.file_name().and_then(|n| n.to_str()) {
            match classify_layer_entry(file_name) {
                LayerEntry::OpaqueDir => {
                    if let Some(parent) = full_path.parent() {
                        std::fs::create_dir_all(parent)?;
                        set_overlay_opaque(parent)?;
                    }
                    continue;
                }
                LayerEntry::Whiteout(removed) => {
                    // The deleted name goes through the same jail as the marker:
                    // it is destroyed as root, so it must name an entry of the
                    // marker's own directory and nothing a link leads to.
                    let parent_rel = path.parent().unwrap_or(Path::new(""));
                    let Some(target) = jailed_join(dest, &parent_rel.join(removed)) else {
                        warn!(path = %path.display(), "skipping a whiteout that escapes the layer dir");
                        continue;
                    };
                    if let Some(parent) = target.parent() {
                        std::fs::create_dir_all(parent)?;
                    }
                    create_overlay_whiteout(&target)?;
                    continue;
                }
                LayerEntry::Invalid => {
                    warn!(path = %path.display(), "skipping a whiteout that names no entry");
                    continue;
                }
                LayerEntry::Normal => {}
            }
        }

        // A hardlink whose target wasn't extracted into this layer can't be
        // created here; skip it (overlayfs resolves the lower-layer file).
        if entry.header().entry_type() == tar::EntryType::Link {
            let target = entry.link_name()?.and_then(|link| jailed_join(dest, &link));
            if target.is_none_or(|t| !t.exists()) {
                continue;
            }
        }

        // Ensure the parent is writable before extracting children — OCI layers
        // can set restrictive directory modes before their contents. Unix-only:
        // real cache-fills run on the Linux node; the crate just needs to compile
        // on the macOS/Windows host builds of the main engine.
        #[cfg(unix)]
        if let Some(parent) = full_path.parent() {
            let parent = parent.to_path_buf();
            if checked_parents.insert(parent.clone()) {
                if let Ok(metadata) = std::fs::symlink_metadata(&parent) {
                    if metadata.is_dir() {
                        let mode = metadata.permissions().mode();
                        if mode & 0o300 != 0o300 {
                            std::fs::set_permissions(
                                &parent,
                                std::fs::Permissions::from_mode(mode | 0o700),
                            )?;
                            relaxed_parents.insert(parent, mode);
                        }
                    }
                }
            }
        }

        let entry_size = entry.size();
        if let Some(budget) = budget {
            if matches!(
                entry_type,
                tar::EntryType::Regular | tar::EntryType::GNUSparse | tar::EntryType::Continuous
            ) {
                budget.reserve(entry_size)?;
            }
        }
        if let Err(e) = entry.unpack_in(dest) {
            // Regular files and directories failing is a real error; non-regular
            // entries (symlinks, device nodes, fifos) can fail benignly — skip.
            match entry.header().entry_type() {
                tar::EntryType::Regular
                | tar::EntryType::GNUSparse
                | tar::EntryType::Continuous
                | tar::EntryType::Directory => {
                    return Err(std::io::Error::new(
                        e.kind(),
                        format!("failed to unpack '{}': {}", path.display(), with_causes(&e)),
                    ));
                }
                _ => {
                    warn!(path = %path.display(), error = %e, "skipping non-regular layer entry");
                }
            }
        } else if matches!(
            entry_type,
            tar::EntryType::Regular | tar::EntryType::GNUSparse | tar::EntryType::Continuous
        ) {
            logical_bytes = logical_bytes.checked_add(entry_size).ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::InvalidData, "layer size overflow")
            })?;
        }

        // A repeated directory entry may reset its own mode. Forget any earlier
        // relaxation so later children re-check the newly declared permissions.
        #[cfg(unix)]
        if entry_type == tar::EntryType::Directory {
            checked_parents.remove(&full_path);
            relaxed_parents.remove(&full_path);
        }
    }

    #[cfg(unix)]
    {
        let mut relaxed: Vec<_> = relaxed_parents.into_iter().collect();
        relaxed.sort_by_key(|(path, _)| std::cmp::Reverse(path.components().count()));
        for (path, mode) in relaxed {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))?;
        }
    }
    Ok(logical_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn extraction_preserves_pax_paths_and_link_targets_with_newlines() {
        use std::os::unix::fs::MetadataExt;

        let tmp = tempfile::tempdir().unwrap();
        let owner = std::fs::metadata(tmp.path()).unwrap();
        let name = "測試\nname.txt";
        let payload = b"preserved";
        let mut builder = tar::Builder::new(Vec::new());
        builder
            .append_pax_extensions([("path", name.as_bytes())])
            .unwrap();
        let mut header = tar::Header::new_ustar();
        header.set_size(payload.len() as u64);
        header.set_mode(0o640);
        header.set_uid(owner.uid() as u64);
        header.set_gid(owner.gid() as u64);
        builder
            .append_data(&mut header, "fallback.txt", &payload[..])
            .unwrap();
        for (path, kind) in [
            ("symlink", tar::EntryType::Symlink),
            ("hardlink", tar::EntryType::Link),
        ] {
            builder
                .append_pax_extensions([("linkpath", name.as_bytes())])
                .unwrap();
            let mut link = header.clone();
            link.set_size(0);
            link.set_entry_type(kind);
            link.set_link_name("fallback.txt").unwrap();
            builder
                .append_data(&mut link, path, std::io::empty())
                .unwrap();
        }
        let destination = tmp.path().join("layer");
        std::fs::create_dir(&destination).unwrap();
        let bytes =
            extract_oci_layer_with_size(&builder.into_inner().unwrap()[..], &destination).unwrap();
        assert_eq!(bytes, payload.len() as u64);
        assert_eq!(std::fs::read(destination.join(name)).unwrap(), payload);
        assert!(!destination.join("fallback.txt").exists());
        assert_eq!(
            std::fs::read_link(destination.join("symlink")).unwrap(),
            Path::new(name)
        );
        assert_eq!(std::fs::read(destination.join("symlink")).unwrap(), payload);
        assert_eq!(
            std::fs::metadata(destination.join("hardlink"))
                .unwrap()
                .ino(),
            std::fs::metadata(destination.join(name)).unwrap().ino()
        );
    }

    fn pax_record(key: &str, value: &str) -> Vec<u8> {
        let body = format!("{key}={value}\n");
        let mut length = body.len() + 2;
        loop {
            let next = body.len() + format!("{length} ").len();
            if next == length {
                return format!("{length} {body}").into_bytes();
            }
            length = next;
        }
    }

    fn append_pax_record(builder: &mut tar::Builder<Vec<u8>>, record: &[u8]) {
        let mut header = tar::Header::new_gnu();
        header.set_path("PaxHeaders/metadata").unwrap();
        header.set_entry_type(tar::EntryType::XHeader);
        header.set_size(record.len() as u64);
        header.set_mode(0o600);
        header.set_cksum();
        builder.append(&header, record).unwrap();
    }

    fn pax_size_override_layer(raw_size: u64, payload: &[u8]) -> Vec<u8> {
        let mut builder = tar::Builder::new(Vec::new());
        append_pax_record(&mut builder, &pax_record("size", &payload.len().to_string()));

        let mut header = tar::Header::new_gnu();
        header.set_path("size-override").unwrap();
        header.set_size(raw_size);
        header.set_mode(0o600);
        header.set_cksum();
        let bytes = builder.get_mut();
        bytes.extend_from_slice(header.as_bytes());
        bytes.extend_from_slice(payload);
        bytes.resize(bytes.len() + (512 - payload.len() % 512) % 512, 0);
        bytes.resize(bytes.len() + 1024, 0);
        builder.into_inner().unwrap()
    }

    #[test]
    fn layer_plan_bounds_stream_and_file_extents() {
        let mut builder = tar::Builder::new(Vec::new());
        let mut file = tar::Header::new_gnu();
        file.set_path("image/file").unwrap();
        file.set_size(5);
        file.set_mode(0o644);
        file.set_cksum();
        builder.append(&file, &b"hello"[..]).unwrap();
        let tar_bytes = builder.into_inner().unwrap();

        let plan = plan_oci_layer(&tar_bytes[..], tar_bytes.len() as u64).unwrap();
        assert_eq!(plan.expanded_tar_bytes, tar_bytes.len() as u64);
        assert_eq!(plan.expanded_file_bytes, 5);
        assert_eq!(plan.entry_count, 1);
        assert_eq!(plan.expanded_sha256, format!("sha256:{:x}", Sha256::digest(&tar_bytes)));
        assert!(plan_oci_layer(&tar_bytes[..], 1).is_err());
    }

    #[test]
    fn layer_plan_rejects_gnu_sparse_entries() {
        let mut builder = tar::Builder::new(Vec::new());
        let mut file = tar::Header::new_gnu();
        file.set_path("sparse").unwrap();
        file.set_entry_type(tar::EntryType::GNUSparse);
        file.set_size(0);
        file.set_mode(0o600);
        file.set_cksum();
        builder.append(&file, &[][..]).unwrap();

        let error = plan_oci_layer(&builder.into_inner().unwrap()[..], 1024).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
    }

    #[test]
    fn layer_plan_rejects_pax_sparse_metadata() {
        let record = b"24 GNU.sparse.size=8192\n";
        assert_eq!(record.len(), 24);
        let mut builder = tar::Builder::new(Vec::new());
        let mut extension = tar::Header::new_gnu();
        extension.set_path("PaxHeaders/file").unwrap();
        extension.set_entry_type(tar::EntryType::XHeader);
        extension.set_size(record.len() as u64);
        extension.set_mode(0o600);
        extension.set_cksum();
        builder.append(&extension, &record[..]).unwrap();
        let mut file = tar::Header::new_gnu();
        file.set_path("sparse").unwrap();
        file.set_size(1);
        file.set_mode(0o600);
        file.set_cksum();
        builder.append(&file, &b"x"[..]).unwrap();

        let error = plan_oci_layer(&builder.into_inner().unwrap()[..], 4096).unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::Unsupported);
    }

    #[test]
    fn consecutive_pax_headers_are_rejected_like_the_extractor() {
        use std::os::unix::fs::MetadataExt;

        let tmp = tempfile::tempdir().unwrap();
        let owner = std::fs::metadata(tmp.path()).unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        append_pax_record(&mut builder, &pax_record("comment", "first"));
        append_pax_record(&mut builder, &pax_record("comment", "second"));
        let mut file = tar::Header::new_gnu();
        file.set_path("real-file").unwrap();
        file.set_size(4);
        file.set_mode(0o644);
        file.set_uid(owner.uid() as u64);
        file.set_gid(owner.gid() as u64);
        file.set_cksum();
        builder.append(&file, &b"data"[..]).unwrap();
        let bytes = builder.into_inner().unwrap();

        assert!(plan_oci_layer(&bytes[..], bytes.len() as u64).is_err());
        assert!(extract_oci_layer_with_size(&bytes[..], tmp.path()).is_err());
    }

    #[test]
    fn yielded_global_header_voids_a_pending_pax_size() {
        use std::os::unix::fs::MetadataExt;

        let tmp = tempfile::tempdir().unwrap();
        let owner = std::fs::metadata(tmp.path()).unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        append_pax_record(&mut builder, &pax_record("size", "4096"));
        let mut global = tar::Header::new_gnu();
        global.set_path("pax_global_header").unwrap();
        global.set_entry_type(tar::EntryType::XGlobalHeader);
        global.set_size(pax_record("comment", "global").len() as u64);
        global.set_mode(0o600);
        global.set_uid(owner.uid() as u64);
        global.set_gid(owner.gid() as u64);
        global.set_cksum();
        builder
            .append(&global, &pax_record("comment", "global")[..])
            .unwrap();
        let mut file = tar::Header::new_gnu();
        file.set_path("real-file").unwrap();
        file.set_size(4);
        file.set_mode(0o644);
        file.set_uid(owner.uid() as u64);
        file.set_gid(owner.gid() as u64);
        file.set_cksum();
        builder.append(&file, &b"data"[..]).unwrap();
        let bytes = builder.into_inner().unwrap();

        let plan = plan_oci_layer(&bytes[..], bytes.len() as u64).unwrap();
        assert_eq!(plan.expanded_file_bytes, 4);
        let extracted = extract_oci_layer_with_size(&bytes[..], tmp.path()).unwrap();
        assert_eq!(extracted, 4);
    }

    #[test]
    fn trailing_pax_header_describes_no_entry() {
        let mut builder = tar::Builder::new(Vec::new());
        append_pax_record(&mut builder, &pax_record("comment", "dangling"));
        let bytes = builder.into_inner().unwrap();
        assert!(plan_oci_layer(&bytes[..], bytes.len() as u64).is_err());
    }

    #[test]
    fn layer_plan_reads_file_after_nonempty_pax_metadata() {
        let mut builder = tar::Builder::new(Vec::new());
        append_pax_record(&mut builder, &pax_record("path", "short-name"));
        let mut file = tar::Header::new_gnu();
        file.set_size(1);
        file.set_mode(0o600);
        builder.append_data(&mut file, "short-name", &b"x"[..]).unwrap();

        let bytes = builder.into_inner().unwrap();
        let plan = plan_oci_layer(&bytes[..], bytes.len() as u64).unwrap();
        assert_eq!(plan.expanded_file_bytes, 1);
    }

    #[test]
    fn layer_plan_reads_file_after_gnu_longname_metadata() {
        let mut builder = tar::Builder::new(Vec::new());
        let mut file = tar::Header::new_gnu();
        file.set_size(1);
        file.set_mode(0o600);
        builder
            .append_data(&mut file, "x".repeat(300), &b"x"[..])
            .unwrap();

        let bytes = builder.into_inner().unwrap();
        let plan = plan_oci_layer(&bytes[..], bytes.len() as u64).unwrap();
        assert_eq!(plan.expanded_file_bytes, 1);
    }

    #[test]
    fn layer_plan_uses_pax_size_override_for_file_extent() {
        let bytes = pax_size_override_layer(1, b"hello");
        let plan = plan_oci_layer(&bytes[..], bytes.len() as u64).unwrap();
        assert_eq!(plan.expanded_file_bytes, 5);
    }

    #[test]
    fn extraction_reserves_effective_pax_size_before_writing() {
        use std::num::NonZeroU64;

        let mismatched_header = pax_size_override_layer(1, b"hello");
        let destination = tempfile::tempdir().unwrap();
        let too_small = smolvm_protocol::ByteBudget::new(NonZeroU64::new(4).unwrap());
        let error = extract_oci_layer_with_budget(
            &mismatched_header[..],
            destination.path(),
            &too_small,
        )
        .unwrap_err();
        assert_eq!(error.kind(), std::io::ErrorKind::StorageFull);
        assert!(!destination.path().join("size-override").exists());
        assert_eq!(too_small.used(), 0);

    }

    #[test]
    fn classify_recognizes_markers_and_normals() {
        assert_eq!(classify_layer_entry(".wh..wh..opq"), LayerEntry::OpaqueDir);
        assert_eq!(
            classify_layer_entry(".wh.RPM-GPG-KEY-kojiv2"),
            LayerEntry::Whiteout("RPM-GPG-KEY-kojiv2")
        );
        // A bare ".wh." carries no name → treat as a normal file, not a whiteout.
        assert_eq!(classify_layer_entry(".wh."), LayerEntry::Normal);
        assert_eq!(classify_layer_entry("CERN.repo"), LayerEntry::Normal);
        assert_eq!(classify_layer_entry(".wherever"), LayerEntry::Normal);
        assert_eq!(classify_layer_entry(".wh.."), LayerEntry::Invalid);
        assert_eq!(classify_layer_entry(".wh..."), LayerEntry::Invalid);
    }

    /// `.wh...` named the layer dir's parent and `.wh..` the layer dir: their
    /// whiteouts deleted them, as root when the host fills the image cache.
    #[test]
    fn a_whiteout_naming_its_own_directory_or_parent_deletes_nothing() {
        let tmp = tempfile::tempdir().unwrap();
        let cache = tmp.path();
        let dest = cache.join("layerdir");
        std::fs::create_dir_all(&dest).unwrap();
        let victim = cache.join("victim");
        std::fs::write(&victim, b"outside the layer").unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        for marker in [".wh...", ".wh..", "sub/.wh..."] {
            let mut header = tar::Header::new_gnu();
            header.set_size(1);
            header.set_mode(0o644);
            header.set_cksum();
            builder.append_data(&mut header, marker, &b"x"[..]).unwrap();
        }
        let tar_bytes = builder.into_inner().unwrap();
        extract_oci_layer(&tar_bytes[..], &dest).unwrap();
        assert_eq!(std::fs::read(&victim).unwrap(), b"outside the layer");
        assert!(dest.is_dir(), "the layer dir itself survives");
    }

    #[test]
    fn jailed_join_blocks_lexical_escapes() {
        let tmp = tempfile::tempdir().unwrap();
        let base = tmp.path();
        assert_eq!(
            jailed_join(base, Path::new("etc/hosts")),
            Some(base.join("etc/hosts"))
        );
        assert_eq!(jailed_join(base, Path::new("../escape")), None);
        assert_eq!(jailed_join(base, Path::new("/../escape")), None);
        assert_eq!(jailed_join(base, Path::new("/abs")), Some(base.join("abs")));
    }

    // Nix-built images write every entry with a leading `/`. Each one lands in
    // the layer, as Docker places it, instead of being dropped.
    #[cfg(unix)]
    #[test]
    fn absolute_entry_paths_land_in_the_layer() {
        use std::os::unix::fs::MetadataExt;
        let tmp = tempfile::tempdir().unwrap();
        let dest = tmp.path().join("layer");
        std::fs::create_dir_all(&dest).unwrap();
        // Owned by whoever runs the test: extraction keeps owners.
        let me = std::fs::metadata(&dest).unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        for dir in [
            "/nix/",
            "/nix/store/",
            "/nix/store/abc-bash/",
            "/nix/store/abc-bash/bin/",
        ] {
            let mut header = tar::Header::new_gnu();
            header.set_entry_type(tar::EntryType::Directory);
            header.set_mode(0o755);
            header.set_size(0);
            header.set_uid(me.uid().into());
            header.set_gid(me.gid().into());
            builder
                .append_data(&mut header, dir.trim_start_matches('/'), &[][..])
                .unwrap();
        }
        let mut header = tar::Header::new_gnu();
        header.set_mode(0o755);
        header.set_size(4);
        header.set_uid(me.uid().into());
        header.set_gid(me.gid().into());
        builder
            .append_data(&mut header, "nix/store/abc-bash/bin/bash", &b"bash"[..])
            .unwrap();
        let mut tar_bytes = builder.into_inner().unwrap();
        // tar::Builder refuses to write absolute names, so prefix them in the
        // raw headers, as the image builders do.
        absolutize_names(&mut tar_bytes);
        let names: Vec<String> = tar::Archive::new(&tar_bytes[..])
            .entries()
            .unwrap()
            .map(|e| e.unwrap().path().unwrap().display().to_string())
            .collect();
        assert!(names.iter().all(|n| n.starts_with('/')), "{names:?}");

        extract_oci_layer(&tar_bytes[..], &dest).unwrap();
        assert_eq!(
            std::fs::read(dest.join("nix/store/abc-bash/bin/bash")).unwrap(),
            b"bash"
        );
    }

    /// Rewrite each ustar/GNU header's name to start with `/`, fixing up the
    /// checksum. Names here are short, so they fit the 100-byte field.
    fn absolutize_names(bytes: &mut [u8]) {
        let mut offset = 0;
        while offset + 512 <= bytes.len() {
            let header = &mut bytes[offset..offset + 512];
            if header.iter().all(|b| *b == 0) {
                break;
            }
            let len = header[..100].iter().position(|b| *b == 0).unwrap_or(100);
            header.copy_within(0..len, 1);
            header[0] = b'/';
            header[148..156].copy_from_slice(b"        ");
            let sum: u32 = header.iter().map(|b| *b as u32).sum();
            header[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
            let size = std::str::from_utf8(&header[124..135])
                .ok()
                .and_then(|s| u64::from_str_radix(s.trim_matches(char::from(0)).trim(), 8).ok())
                .unwrap_or(0);
            offset += 512 + size.div_ceil(512) as usize * 512;
        }
    }

    /// A hostile layer must not be able to reach outside the layer dir through a
    /// symlink it planted itself. This is the guard protecting the whiteout
    /// branch's destructive ops (`remove_dir_all`/`mknod`) when the host fills
    /// the image cache as root — a lexical-only check would pass `evil/etc/passwd`
    /// straight through to the symlink target.
    #[cfg(unix)]
    #[test]
    fn jailed_join_refuses_to_traverse_a_planted_symlink() {
        let tmp = tempfile::tempdir().unwrap();
        let layer = tmp.path().join("layer");
        let victim = tmp.path().join("victim");
        std::fs::create_dir_all(&layer).unwrap();
        std::fs::create_dir_all(&victim).unwrap();
        std::fs::write(victim.join("precious"), b"do not delete").unwrap();

        // The layer ships `evil -> <victim>` (tar-rs creates symlinks with
        // unrestricted targets), then an entry underneath it.
        std::os::unix::fs::symlink(&victim, layer.join("evil")).unwrap();

        assert_eq!(
            jailed_join(&layer, Path::new("evil/precious")),
            None,
            "must refuse to resolve THROUGH a symlinked component"
        );
        assert_eq!(
            jailed_join(&layer, Path::new("evil")),
            None,
            "the symlink itself is not a safe destination either"
        );
        // A sibling that never crosses the symlink still resolves.
        assert_eq!(
            jailed_join(&layer, Path::new("safe/file")),
            Some(layer.join("safe/file"))
        );
        assert!(victim.join("precious").exists(), "victim untouched");
    }

    /// The layer-specific piece is the magic-sniffing decompressor: confirm gzip,
    /// zstd, and plain tar blobs all round-trip to the identical tar stream (so a
    /// mislabeled or differently-compressed layer extracts the same). Runs
    /// portably — no filesystem ownership/whiteout ops, which require root+Linux
    /// and are covered by the guest's existing tests and the arch-box e2e.
    #[test]
    fn decompress_round_trips_gzip_zstd_and_plain() {
        use std::io::Write;
        // A minimal tar holding one file "hello" = "world".
        let tar_bytes = {
            let mut b = tar::Builder::new(Vec::new());
            let data = b"world";
            let mut h = tar::Header::new_gnu();
            h.set_path("hello").unwrap();
            h.set_size(data.len() as u64);
            h.set_mode(0o644);
            h.set_cksum();
            b.append(&h, &data[..]).unwrap();
            b.into_inner().unwrap()
        };

        let gzip = {
            let mut e = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(&tar_bytes).unwrap();
            e.finish().unwrap()
        };
        let zstd = zstd::stream::encode_all(&tar_bytes[..], 1).unwrap();

        // Two gzip members concatenated — what pigz/some registries emit. The
        // single-member decoder would stop after the first and truncate the layer.
        let gzip_multi = {
            let mid = tar_bytes.len() / 2;
            let mut out = Vec::new();
            for part in [&tar_bytes[..mid], &tar_bytes[mid..]] {
                let mut e =
                    flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
                e.write_all(part).unwrap();
                out.extend_from_slice(&e.finish().unwrap());
            }
            out
        };

        for (label, blob) in [
            ("plain", tar_bytes.clone()),
            ("gzip", gzip),
            ("gzip-multimember", gzip_multi),
            ("zstd", zstd),
        ] {
            let mut out = Vec::new();
            decompress_layer_reader(&blob[..])
                .unwrap_or_else(|e| panic!("{label} decompress init failed: {e}"))
                .read_to_end(&mut out)
                .unwrap_or_else(|e| panic!("{label} read failed: {e}"));
            assert_eq!(
                out, tar_bytes,
                "{label} did not round-trip to the tar stream"
            );
            // And the round-tripped stream is a valid tar carrying our one entry.
            let mut ar = tar::Archive::new(&out[..]);
            let names: Vec<_> = ar
                .entries()
                .unwrap()
                .map(|e| e.unwrap().path().unwrap().to_string_lossy().into_owned())
                .collect();
            assert_eq!(names, vec!["hello".to_string()], "{label} entry list");
        }
    }

    #[cfg(unix)]
    #[test]
    fn extraction_restores_restrictive_directory_modes() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};

        let tmp = tempfile::tempdir().unwrap();
        let owner = std::fs::metadata(tmp.path()).unwrap();
        let mut builder = tar::Builder::new(Vec::new());

        let mut directory = tar::Header::new_gnu();
        directory.set_entry_type(tar::EntryType::Directory);
        directory.set_size(0);
        directory.set_mode(0o555);
        directory.set_uid(owner.uid() as u64);
        directory.set_gid(owner.gid() as u64);
        directory.set_cksum();
        builder
            .append_data(&mut directory, "readonly", std::io::empty())
            .unwrap();

        let payload = b"still extracted";
        let mut file = tar::Header::new_gnu();
        file.set_size(payload.len() as u64);
        file.set_mode(0o644);
        file.set_uid(owner.uid() as u64);
        file.set_gid(owner.gid() as u64);
        file.set_cksum();
        builder
            .append_data(&mut file, "readonly/file", &payload[..])
            .unwrap();

        let layer = builder.into_inner().unwrap();
        let destination = tmp.path().join("layer");
        std::fs::create_dir(&destination).unwrap();
        extract_oci_layer(&layer[..], &destination).unwrap();

        assert_eq!(
            std::fs::read(destination.join("readonly/file")).unwrap(),
            payload
        );
        assert_eq!(
            std::fs::metadata(destination.join("readonly"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777,
            0o555
        );
    }

    #[cfg(unix)]
    #[test]
    fn extraction_reports_regular_file_bytes_without_a_directory_walk() {
        use std::os::unix::fs::MetadataExt;

        let tmp = tempfile::tempdir().unwrap();
        let owner = std::fs::metadata(tmp.path()).unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        for (path, payload) in [("one", &b"123"[..]), ("nested/two", &b"45678"[..])] {
            let mut file = tar::Header::new_gnu();
            file.set_size(payload.len() as u64);
            file.set_mode(0o644);
            file.set_uid(owner.uid() as u64);
            file.set_gid(owner.gid() as u64);
            file.set_cksum();
            builder.append_data(&mut file, path, payload).unwrap();
        }

        let destination = tmp.path().join("layer");
        std::fs::create_dir(&destination).unwrap();
        let bytes =
            extract_oci_layer_with_size(&builder.into_inner().unwrap()[..], &destination).unwrap();

        assert_eq!(bytes, 8);
        assert_eq!(
            std::fs::read(destination.join("nested/two")).unwrap(),
            b"45678"
        );
    }

    #[test]
    fn budget_rejects_a_file_extent_before_unpacking_it() {
        use std::num::NonZeroU64;

        let tmp = tempfile::tempdir().unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        let payload = b"too large";
        let mut file = tar::Header::new_gnu();
        file.set_path("large").unwrap();
        file.set_size(payload.len() as u64);
        file.set_mode(0o600);
        file.set_cksum();
        builder.append(&file, &payload[..]).unwrap();
        let destination = tmp.path().join("layer");
        std::fs::create_dir(&destination).unwrap();
        let budget = smolvm_protocol::ByteBudget::new(NonZeroU64::new(4).unwrap());

        let error = extract_oci_layer_with_budget(
            &builder.into_inner().unwrap()[..],
            &destination,
            &budget,
        )
        .unwrap_err();

        assert_eq!(error.kind(), std::io::ErrorKind::StorageFull);
        assert!(!destination.join("large").exists());
        assert_eq!(budget.used(), 0);
    }
}
