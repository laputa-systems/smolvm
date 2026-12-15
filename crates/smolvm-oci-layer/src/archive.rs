use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::io::{Read, Seek, SeekFrom};

use crate::{plan_oci_layer, LayerPlan};

const MAX_METADATA_BYTES: u64 = 16 * 1024 * 1024;
const MAX_ARCHIVE_MEMBERS: usize = 16_384;
const MAX_IMAGE_LAYERS: usize = 16_384;
const MAX_TOTAL_LAYER_ENTRIES: u64 = 4_000_000;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciLayerDescriptor {
    pub digest: String,
    pub size: u64,
    pub offset: u64,
    pub expanded_tar_bytes: u64,
    pub expanded_file_bytes: u64,
    pub entry_count: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OciArchivePlan {
    pub manifest_digest: String,
    pub config_digest: String,
    pub manifest: Vec<u8>,
    pub config: Vec<u8>,
    pub layers: Vec<OciLayerDescriptor>,
    pub expanded_tar_bytes: u64,
    pub expanded_file_bytes: u64,
    pub entry_count: u64,
    pub unique_layer_count: usize,
}

pub fn inspect_oci_archive<R: Read + Seek>(
    reader: &mut R,
    archive_bytes: u64,
    max_layer_tar_bytes: u64,
) -> std::io::Result<OciArchivePlan> {
    use std::io::{Error, ErrorKind};

    let actual_bytes = reader.seek(SeekFrom::End(0))?;
    if actual_bytes != archive_bytes {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "OCI archive size does not match the declared size",
        ));
    }
    reader.seek(SeekFrom::Start(0))?;
    let outer = plan_oci_layer(&mut *reader, archive_bytes)?;
    if outer.expanded_tar_bytes != archive_bytes {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "OCI archive is not an uncompressed tar layout",
        ));
    }
    reader.seek(SeekFrom::Start(0))?;

    let mut positions = HashMap::<String, (u64, u64)>::new();
    let mut blob_directories = HashSet::<String>::new();
    {
        let mut archive = tar::Archive::new(&mut *reader);
        for entry in archive.entries_with_seek()? {
            let entry = entry?;
            let name = String::from_utf8(entry.path_bytes().into_owned()).map_err(|error| {
                Error::new(ErrorKind::InvalidData, format!("invalid OCI path: {error}"))
            })?;
            let entry_type = entry.header().entry_type();
            if matches!(name.as_str(), "blobs/" | "blobs/sha256/") {
                if entry_type != tar::EntryType::Directory {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "OCI blob layout entries must be directories",
                    ));
                }
                if !blob_directories.insert(name.clone()) {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "duplicate OCI archive member",
                    ));
                }
                continue;
            }
            let is_blob_path = name
                .strip_prefix("blobs/sha256/")
                .is_some_and(is_lower_sha256_hex);
            if name.starts_with("blobs/sha256/") && !is_blob_path {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "OCI blob path must be a canonical SHA-256 path",
                ));
            }
            if name == "index.json" || is_blob_path {
                if entry_type != tar::EntryType::Regular {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "OCI metadata and blobs must be regular files",
                    ));
                }
                if positions
                    .insert(name, (entry.raw_file_position(), entry.size()))
                    .is_some()
                {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "duplicate OCI archive member",
                    ));
                }
                if positions.len() > MAX_ARCHIVE_MEMBERS {
                    return Err(Error::new(
                        ErrorKind::InvalidData,
                        "OCI archive contains too many members",
                    ));
                }
            }
        }
    }

    let mut read_metadata = |name: &str| -> std::io::Result<Vec<u8>> {
        let (offset, size) = positions.get(name).copied().ok_or_else(|| {
            Error::new(
                ErrorKind::NotFound,
                format!("OCI archive is missing {name}"),
            )
        })?;
        if size == 0 || size > MAX_METADATA_BYTES {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "OCI metadata exceeds the 16 MiB limit",
            ));
        }
        reader.seek(SeekFrom::Start(offset))?;
        let mut bytes = vec![0; size as usize];
        reader.read_exact(&mut bytes)?;
        Ok(bytes)
    };
    let index_bytes = read_metadata("index.json")?;
    let index: serde_json::Value = serde_json::from_slice(&index_bytes)
        .map_err(|error| Error::new(ErrorKind::InvalidData, error))?;
    if index["schemaVersion"].as_u64() != Some(2) {
        return Err(Error::new(ErrorKind::InvalidData, "invalid OCI index schema"));
    }
    let descriptors = index["manifests"].as_array().ok_or_else(|| {
        Error::new(ErrorKind::InvalidData, "OCI index has no manifest list")
    })?;
    if descriptors.len() != 1 {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "OCI archive must contain exactly one root image manifest",
        ));
    }
    let root = &descriptors[0];
    if root["mediaType"].as_str() != Some("application/vnd.oci.image.manifest.v1+json")
        || root["platform"]["os"].as_str() != Some("linux")
        || root["platform"]["architecture"].as_str() != Some(smolvm_protocol::NATIVE_GUEST_ARCHITECTURE)
        || root["platform"]["variant"]
            .as_str()
            .is_some_and(|variant| variant != "v8" || smolvm_protocol::NATIVE_GUEST_ARCHITECTURE != "arm64")
    {
        return Err(Error::new(
            ErrorKind::InvalidData,
            concat!("OCI archive must target ", smolvm_protocol::native_guest_platform!()),
        ));
    }
    let manifest_digest = descriptor_digest(root)?;
    let manifest_bytes = read_descriptor_blob(
        reader,
        &positions,
        &manifest_digest,
        descriptor_size(root)?,
    )?;
    let manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes)
        .map_err(|error| Error::new(ErrorKind::InvalidData, error))?;
    if manifest["schemaVersion"].as_u64() != Some(2)
        || manifest["mediaType"].as_str() != Some("application/vnd.oci.image.manifest.v1+json")
    {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "OCI image manifest is invalid",
        ));
    }

    let config_descriptor = manifest
        .get("config")
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "OCI config descriptor is missing"))?;
    let config_digest = descriptor_digest(config_descriptor)?;
    if config_descriptor["mediaType"].as_str()
        != Some("application/vnd.oci.image.config.v1+json")
    {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "OCI image config media type is invalid",
        ));
    }
    let config_bytes = read_descriptor_blob(
        reader,
        &positions,
        &config_digest,
        descriptor_size(config_descriptor)?,
    )?;
    let config: serde_json::Value = serde_json::from_slice(&config_bytes)
        .map_err(|error| Error::new(ErrorKind::InvalidData, error))?;
    if config["os"].as_str() != Some("linux")
        || config["architecture"].as_str() != Some(smolvm_protocol::NATIVE_GUEST_ARCHITECTURE)
    {
        return Err(Error::new(
            ErrorKind::InvalidData,
            concat!("OCI image config must target ", smolvm_protocol::native_guest_platform!()),
        ));
    }

    let layer_values = manifest["layers"]
        .as_array()
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "OCI layers are missing"))?;
    if layer_values.len() > MAX_IMAGE_LAYERS {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "OCI image contains too many layers",
        ));
    }
    let diff_ids = config["rootfs"]["diff_ids"]
        .as_array()
        .filter(|diff_ids| diff_ids.len() == layer_values.len())
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "OCI config layer diff IDs are invalid"))?;
    let mut layers = Vec::with_capacity(layer_values.len());
    let mut unique = HashMap::<String, (u64, u64, u64, u64, String)>::new();
    let mut remaining_layer_bytes = max_layer_tar_bytes;
    let mut expanded_tar_bytes = 0u64;
    let mut expanded_file_bytes = 0u64;
    let mut entry_count = 0u64;
    for (index, layer) in layer_values.iter().enumerate() {
        let digest = descriptor_digest(layer)?;
        let size = descriptor_size(layer)?;
        let media_type = layer["mediaType"].as_str().ok_or_else(|| {
            Error::new(ErrorKind::InvalidData, "OCI layer media type is missing")
        })?;
        if !media_type.starts_with("application/vnd.oci.image.layer.v1.tar") {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "OCI layer media type is unsupported",
            ));
        }
        let blob_path = blob_path(&digest);
        let (offset, blob_size) = positions.get(&blob_path).copied().ok_or_else(|| {
            Error::new(
                ErrorKind::NotFound,
                format!("OCI archive is missing {blob_path}"),
            )
        })?;
        if blob_size != size {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "OCI layer size does not match its descriptor",
            ));
        }
        if let Some((known_size, known_tar_bytes, known_file_bytes, known_entry_count, known_diff_id)) =
            unique.get(&digest).cloned()
        {
            if known_size != size {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "duplicate OCI layer digest has conflicting sizes",
                ));
            }
            if diff_ids[index].as_str() != Some(known_diff_id.as_str()) {
                return Err(Error::new(
                    ErrorKind::InvalidData,
                    "OCI config layer diff ID does not match the layer bytes",
                ));
            }
            layers.push(OciLayerDescriptor {
                digest,
                size,
                offset,
                expanded_tar_bytes: known_tar_bytes,
                expanded_file_bytes: known_file_bytes,
                entry_count: known_entry_count,
            });
            continue;
        }
        verify_blob_digest(reader, offset, size, &digest)?;
        let plan = plan_oci_layer_region(reader, offset, size, remaining_layer_bytes)?;
        if diff_ids[index].as_str() != Some(plan.expanded_sha256.as_str()) {
            return Err(Error::new(
                ErrorKind::InvalidData,
                "OCI config layer diff ID does not match the layer bytes",
            ));
        }
        remaining_layer_bytes = remaining_layer_bytes
            .checked_sub(plan.expanded_tar_bytes)
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "OCI layer budget overflow"))?;
        expanded_tar_bytes = expanded_tar_bytes
            .checked_add(plan.expanded_tar_bytes)
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "OCI expanded size overflow"))?;
        expanded_file_bytes = expanded_file_bytes
            .checked_add(plan.expanded_file_bytes)
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "OCI file size overflow"))?;
        entry_count = entry_count
            .checked_add(plan.entry_count)
            .filter(|count| *count <= MAX_TOTAL_LAYER_ENTRIES)
            .ok_or_else(|| Error::new(ErrorKind::InvalidData, "OCI layer entry limit exceeded"))?;
        unique.insert(
            digest.clone(),
            (
                size,
                plan.expanded_tar_bytes,
                plan.expanded_file_bytes,
                plan.entry_count,
                plan.expanded_sha256,
            ),
        );
        layers.push(OciLayerDescriptor {
            digest,
            size,
            offset,
            expanded_tar_bytes: plan.expanded_tar_bytes,
            expanded_file_bytes: plan.expanded_file_bytes,
            entry_count: plan.entry_count,
        });
    }

    Ok(OciArchivePlan {
        manifest_digest,
        config_digest,
        manifest: manifest_bytes,
        config: config_bytes,
        layers,
        expanded_tar_bytes,
        expanded_file_bytes,
        entry_count,
        unique_layer_count: unique.len(),
    })
}

fn descriptor_digest(value: &serde_json::Value) -> std::io::Result<String> {
    use std::io::{Error, ErrorKind};
    let digest = value["digest"].as_str().ok_or_else(|| {
        Error::new(ErrorKind::InvalidData, "OCI descriptor digest is missing")
    })?;
    let hex = digest.strip_prefix("sha256:").unwrap_or("");
    if !is_lower_sha256_hex(hex) {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "OCI descriptor digest must be lowercase SHA-256",
        ));
    }
    Ok(digest.to_string())
}

fn is_lower_sha256_hex(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn descriptor_size(value: &serde_json::Value) -> std::io::Result<u64> {
    use std::io::{Error, ErrorKind};
    value["size"]
        .as_u64()
        .ok_or_else(|| Error::new(ErrorKind::InvalidData, "OCI descriptor size is invalid"))
}

fn blob_path(digest: &str) -> String {
    format!("blobs/sha256/{}", &digest["sha256:".len()..])
}

fn read_descriptor_blob<R: Read + Seek>(
    reader: &mut R,
    positions: &HashMap<String, (u64, u64)>,
    digest: &str,
    expected_size: u64,
) -> std::io::Result<Vec<u8>> {
    use std::io::{Error, ErrorKind};
    if expected_size == 0 || expected_size > MAX_METADATA_BYTES {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "OCI metadata exceeds the 16 MiB limit",
        ));
    }
    let path = blob_path(digest);
    let (offset, size) = positions
        .get(&path)
        .copied()
        .ok_or_else(|| Error::new(ErrorKind::NotFound, format!("OCI archive is missing {path}")))?;
    if size != expected_size {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "OCI metadata size does not match its descriptor",
        ));
    }
    let mut bytes = vec![0; size as usize];
    reader.seek(SeekFrom::Start(offset))?;
    reader.read_exact(&mut bytes)?;
    if format!("sha256:{:x}", Sha256::digest(&bytes)) != digest {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "OCI metadata digest mismatch",
        ));
    }
    Ok(bytes)
}

fn verify_blob_digest<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    size: u64,
    expected: &str,
) -> std::io::Result<()> {
    use std::io::{Error, ErrorKind};
    reader.seek(SeekFrom::Start(offset))?;
    let mut remaining = size;
    let mut buffer = [0u8; 1024 * 1024];
    let mut digest = Sha256::new();
    while remaining > 0 {
        let amount = usize::try_from(remaining.min(buffer.len() as u64)).unwrap();
        reader.read_exact(&mut buffer[..amount])?;
        digest.update(&buffer[..amount]);
        remaining -= amount as u64;
    }
    if format!("sha256:{:x}", digest.finalize()) != expected {
        return Err(Error::new(
            ErrorKind::InvalidData,
            "OCI layer digest mismatch",
        ));
    }
    Ok(())
}

fn plan_oci_layer_region<R: Read + Seek>(
    reader: &mut R,
    offset: u64,
    size: u64,
    max_expanded_bytes: u64,
) -> std::io::Result<LayerPlan> {
    reader.seek(SeekFrom::Start(offset))?;
    plan_oci_layer((&mut *reader).take(size), max_expanded_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn digest(bytes: &[u8]) -> String {
        format!("sha256:{:x}", Sha256::digest(bytes))
    }

    fn tar_file(path: &str, bytes: &[u8], builder: &mut tar::Builder<Vec<u8>>) {
        let mut header = tar::Header::new_gnu();
        header.set_path(path).unwrap();
        header.set_size(bytes.len() as u64);
        header.set_mode(0o644);
        header.set_cksum();
        builder.append(&header, bytes).unwrap();
    }

    fn tar_directory(path: &str, builder: &mut tar::Builder<Vec<u8>>) {
        let mut header = tar::Header::new_gnu();
        header.set_path(path).unwrap();
        header.set_size(0);
        header.set_mode(0o755);
        header.set_entry_type(tar::EntryType::Directory);
        header.set_cksum();
        builder.append(&header, std::io::empty()).unwrap();
    }

    fn with_standard_blob_directories(bytes: Vec<u8>) -> Vec<u8> {
        let mut archive = tar::Archive::new(std::io::Cursor::new(bytes));
        let mut builder = tar::Builder::new(Vec::new());
        for entry in archive.entries().unwrap() {
            let mut entry = entry.unwrap();
            let name = String::from_utf8(entry.path_bytes().into_owned()).unwrap();
            let header = entry.header().clone();
            builder.append(&header, &mut entry).unwrap();
            if name == "index.json" {
                tar_file(
                    "oci-layout",
                    br#"{"imageLayoutVersion":"1.0.0"}"#,
                    &mut builder,
                );
                tar_directory("blobs/", &mut builder);
                tar_directory("blobs/sha256/", &mut builder);
            }
        }
        builder.into_inner().unwrap()
    }

    fn valid_archive() -> (Vec<u8>, String, String, u64, u64) {
        let mut layer_builder = tar::Builder::new(Vec::new());
        tar_file("bin/tool", b"tool", &mut layer_builder);
        let layer = layer_builder.into_inner().unwrap();
        let layer_digest = digest(&layer);
        let config = serde_json::to_vec(&serde_json::json!({
            "architecture": "arm64",
            "os": "linux",
            "rootfs": {"type": "layers", "diff_ids": [digest(&layer)]},
            "config": {"Entrypoint": ["/bin/tool"]}
        }))
        .unwrap();
        let config_digest = digest(&config);
        let manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": config.len()
            },
            "layers": [{
                "mediaType": "application/vnd.oci.image.layer.v1.tar",
                "digest": layer_digest,
                "size": layer.len()
            }]
        }))
        .unwrap();
        let manifest_digest = digest(&manifest);
        let index = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": manifest_digest,
                "size": manifest.len(),
                "platform": {"os": "linux", "architecture": "arm64", "variant": "v8"}
            }]
        }))
        .unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        tar_file("index.json", &index, &mut builder);
        tar_file(
            &format!("blobs/sha256/{}", &manifest_digest[7..]),
            &manifest,
            &mut builder,
        );
        tar_file(
            &format!("blobs/sha256/{}", &config_digest[7..]),
            &config,
            &mut builder,
        );
        tar_file(
            &format!("blobs/sha256/{}", &layer_digest[7..]),
            &layer,
            &mut builder,
        );
        let archive = builder.into_inner().unwrap();
        (
            archive,
            manifest_digest,
            config_digest,
            layer.len() as u64,
            4,
        )
    }

    #[test]
    fn rejects_oversized_candidate_blob_paths_before_indexing_them() {
        let (bytes, _, _, _, _) = valid_archive();
        let mut source = tar::Archive::new(std::io::Cursor::new(bytes));
        let mut builder = tar::Builder::new(Vec::new());
        for entry in source.entries().unwrap() {
            let mut entry = entry.unwrap();
            let header = entry.header().clone();
            builder.append(&header, &mut entry).unwrap();
        }
        let long_blob = format!("blobs/sha256/{}", "a".repeat(60_000));
        let mut header = tar::Header::new_gnu();
        header.set_size(0);
        header.set_mode(0o644);
        builder
            .append_data(&mut header, long_blob, &[][..])
            .unwrap();
        let bytes = builder.into_inner().unwrap();
        let mut archive = std::io::Cursor::new(bytes);
        let archive_bytes = archive.get_ref().len() as u64;

        assert!(inspect_oci_archive(&mut archive, archive_bytes, 1024 * 1024).is_err());
    }

    fn duplicate_blob_archive(repeats: usize, file_bytes: &[u8]) -> (Vec<u8>, String, String) {
        let mut layer_builder = tar::Builder::new(Vec::new());
        tar_file("bin/tool", file_bytes, &mut layer_builder);
        let layer = layer_builder.into_inner().unwrap();
        let layer_digest = digest(&layer);
        let diff = digest(&layer);
        let config = serde_json::to_vec(&serde_json::json!({
            "architecture": "arm64",
            "os": "linux",
            "rootfs": {"type": "layers", "diff_ids": vec![diff; repeats]},
            "config": {"Entrypoint": ["/bin/tool"]}
        }))
        .unwrap();
        let config_digest = digest(&config);
        let layers: Vec<_> = (0..repeats)
            .map(|_| {
                serde_json::json!({
                    "mediaType": "application/vnd.oci.image.layer.v1.tar",
                    "digest": layer_digest,
                    "size": layer.len()
                })
            })
            .collect();
        let manifest = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "mediaType": "application/vnd.oci.image.manifest.v1+json",
            "config": {
                "mediaType": "application/vnd.oci.image.config.v1+json",
                "digest": config_digest,
                "size": config.len()
            },
            "layers": layers
        }))
        .unwrap();
        let manifest_digest = digest(&manifest);
        let index = serde_json::to_vec(&serde_json::json!({
            "schemaVersion": 2,
            "manifests": [{
                "mediaType": "application/vnd.oci.image.manifest.v1+json",
                "digest": manifest_digest,
                "size": manifest.len(),
                "platform": {"os": "linux", "architecture": "arm64", "variant": "v8"}
            }]
        }))
        .unwrap();
        let mut builder = tar::Builder::new(Vec::new());
        tar_file("index.json", &index, &mut builder);
        tar_file(
            &format!("blobs/sha256/{}", &manifest_digest[7..]),
            &manifest,
            &mut builder,
        );
        tar_file(
            &format!("blobs/sha256/{}", &config_digest[7..]),
            &config,
            &mut builder,
        );
        tar_file(
            &format!("blobs/sha256/{}", &layer_digest[7..]),
            &layer,
            &mut builder,
        );
        (builder.into_inner().unwrap(), manifest_digest, config_digest)
    }

    #[test]
    fn repeated_layer_blob_counts_unique_bytes_once() {
        let (bytes, _, _) = duplicate_blob_archive(2, &vec![b'x'; 4096]);
        let mut file = std::io::Cursor::new(bytes);
        let archive_bytes = file.get_ref().len() as u64;
        let plan = inspect_oci_archive(&mut file, archive_bytes, 16 * 1024 * 1024).unwrap();
        assert_eq!(plan.unique_layer_count, 1);
        assert_eq!(plan.layers.len(), 2);
        assert_eq!(plan.layers[1].entry_count, plan.layers[0].entry_count);
        assert!(
            plan.expanded_file_bytes <= plan.expanded_tar_bytes,
            "duplicate blobs must not inflate reported file bytes past the unique tar extent: {} > {}",
            plan.expanded_file_bytes,
            plan.expanded_tar_bytes
        );
    }

    #[test]
    fn inspects_single_verified_arm64_image_and_unique_layer_budget() {
        let (bytes, manifest, config, _layer_bytes, file_bytes) = valid_archive();
        let mut file = std::io::Cursor::new(bytes);
        let archive_bytes = file.get_ref().len() as u64;
        let plan = inspect_oci_archive(&mut file, archive_bytes, 1024 * 1024).unwrap();
        assert_eq!(plan.manifest_digest, manifest);
        assert_eq!(plan.config_digest, config);
        assert_eq!(plan.expanded_file_bytes, file_bytes);
        assert_eq!(plan.unique_layer_count, 1);
        assert_eq!(plan.layers.len(), 1);
        assert!(plan.expanded_tar_bytes >= plan.expanded_file_bytes);
    }

    #[test]
    fn accepts_standard_oci_blob_directory_headers() {
        let (bytes, manifest, config, _, _) = valid_archive();
        let bytes = with_standard_blob_directories(bytes);
        let mut archive = std::io::Cursor::new(bytes);
        let archive_bytes = archive.get_ref().len() as u64;

        let plan = inspect_oci_archive(&mut archive, archive_bytes, 1024 * 1024).unwrap();

        assert_eq!(plan.manifest_digest, manifest);
        assert_eq!(plan.config_digest, config);
    }

    #[test]
    fn inspect_rejects_an_archive_that_exceeds_layer_budget() {
        let (bytes, _, _, _, _) = valid_archive();
        let mut file = std::io::Cursor::new(bytes);
        let archive_bytes = file.get_ref().len() as u64;
        let error = inspect_oci_archive(&mut file, archive_bytes, 1).unwrap_err();
        assert!(error.to_string().contains("activation decompression limit"));
    }
}
