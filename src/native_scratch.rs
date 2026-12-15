use crate::agent::{vm_cache_root, vm_data_dir, vm_dir_hash};
use crate::config::NativeScratchIdentity;
use crate::db::SmolvmDb;
use crate::error::{Error, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

pub(crate) const PROTOCOL_VERSION: u8 = 1;
pub(crate) const CONTROL_BYTES: u64 = 4096;
pub(crate) const AUXILIARY_BYTES: u64 = 2 * 1024 * 1024 + 4096;
const OWNER_MARKER_VERSION: u8 = 3;

const CONTROL_DIRECTORY: &str = ".native-scratch";
const MARKER_SUFFIX: &str = ".owner.json";
const LEGACY_MARKER_FILE: &str = ".native-scratch-owner.json";
const LEDGER_LIMIT: u64 = 4096;

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct ScratchMarker {
    schema: u8,
    machine_name: String,
    identity: NativeScratchIdentity,
    data_directory_device: Option<u64>,
    data_directory_inode: Option<u64>,
    data_directory_owner_uid: Option<u32>,
    data_directory_owner_gid: Option<u32>,
    payload_owner_transfer: Option<PayloadOwnerTransfer>,
    storage_disk_bytes: String,
    overlay_disk_bytes: String,
    ram_bytes: String,
    activation_effect_budget_bytes: String,
    capture_effect_budget_bytes: String,
    create_reservation: Option<CreateReservationIdentity>,
    launch: Option<ScratchLaunch>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct CreateReservationIdentity {
    token: String,
    pid: u32,
    kernel_birth: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct PayloadOwnerTransfer {
    uid: u32,
    gid: u32,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Retirement {
    incarnation: String,
    scratch_id: String,
    plan_digest: String,
    process: ProcessExit,
    #[serde(default)]
    data_directory_device: Option<u64>,
    #[serde(default)]
    data_directory_inode: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
struct Ledger {
    schema: u8,
    retired: Option<Retirement>,
    retiring: Option<Retirement>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScratchPlanReceipt {
    kind: &'static str,
    schema: u8,
    pub scratch_id: String,
    pub machine_name: String,
    disk_profile: &'static str,
    pub incarnation: String,
    pub plan_digest: String,
    state: ScratchPlanState,
    footprint: ScratchFootprint,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum ScratchPlanState {
    Absent,
    Owned,
    Foreign,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct ScratchFootprint {
    storage_disk_bytes: String,
    overlay_disk_bytes: String,
    ram_bytes: String,
    activation_effect_budget_bytes: String,
    capture_effect_budget_bytes: String,
    retained_input_checkpoint_bytes: String,
    native_auxiliary_bytes: String,
    retirement_control_bytes: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScratchInspection {
    kind: &'static str,
    schema: u8,
    pub scratch_id: String,
    pub machine_name: String,
    pub incarnation: String,
    pub plan_digest: String,
    state: ScratchState,
    launches: Vec<LaunchInspection>,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum ScratchState {
    Absent,
    Staging,
    Owned,
    ProducerActive,
    Retiring,
    Foreign,
    Unknown,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct LaunchInspection {
    launch_id: String,
    pid: Option<String>,
    kernel_birth: Option<String>,
    state: LaunchState,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum LaunchState {
    Pending,
    Running,
    Reaped,
    KernelExitConfirmed,
    Unknown,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ScratchLaunch {
    pub(crate) launch_id: String,
    pid: Option<u32>,
    kernel_birth: Option<u64>,
    pub(crate) state: LaunchState,
    exit_code: Option<i32>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct ScratchReleaseReceipt {
    kind: &'static str,
    schema: u8,
    pub scratch_id: String,
    pub machine_name: String,
    pub incarnation: String,
    pub plan_digest: String,
    process: ProcessExit,
    native_record: IncarnationAbsence,
    allocation: IncarnationAbsence,
    retirement_control: RetainedControl,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ProcessExit {
    NotStarted,
    Reaped,
    KernelExitConfirmed,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum IncarnationAbsence {
    AbsentForIncarnation,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
struct RetainedControl {
    kind: &'static str,
    byte_length: String,
}

#[derive(Debug, Clone)]
pub(crate) struct ScratchPlanInput<'a> {
    pub machine_name: &'a str,
    pub scratch_id: &'a str,
    pub storage_bytes: u64,
    pub overlay_bytes: u64,
    pub ram_bytes: u64,
    pub activation_effect_budget_bytes: u64,
    pub capture_effect_budget_bytes: u64,
    pub retained_input_checkpoint_bytes: u64,
    pub source_digest: Option<&'a str>,
}

pub(crate) struct ScratchProducer {
    pub identity: NativeScratchIdentity,
    activation_effect_budget_bytes: u64,
    capture_effect_budget_bytes: u64,
    lock: ScratchLock,
}

impl ScratchProducer {
    pub(crate) fn require_activation_budget(&self, requested: u64) -> Result<()> {
        require_planned_budget(
            "initialize native scratch image",
            requested,
            self.activation_effect_budget_bytes,
        )
    }

    pub(crate) fn require_capture_budget(&self, requested: u64) -> Result<()> {
        require_planned_budget(
            "capture native scratch checkpoint",
            requested,
            self.capture_effect_budget_bytes,
        )
    }

    pub(crate) fn downgrade_to_shared(&mut self) -> Result<()> {
        self.lock.downgrade_to_shared()
    }
}

#[cfg(unix)]
impl ScratchProducer {
    pub(crate) fn child_lock_fd(&self) -> std::os::fd::RawFd {
        self.lock.raw_fd()
    }
}

pub(crate) struct ScratchAllocation {
    lock: Option<ScratchLock>,
}

impl ScratchAllocation {
    pub(crate) fn retain(mut self) {
        self.lock.take();
    }
}

fn require_planned_budget(operation: &str, requested: u64, planned: u64) -> Result<()> {
    if requested > planned {
        return Err(Error::agent_conflict(operation, "requested effect budget exceeds the durable scratch claim"));
    }
    Ok(())
}

pub(crate) fn canonical_scratch_id(value: &str) -> bool {
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => byte.is_ascii_digit() || (b'a'..=b'f').contains(byte),
        })
}

pub(crate) fn canonical_sha256(value: &str) -> bool {
    value.strip_prefix("sha256:").is_some_and(|hex| {
        hex.len() == 64
            && hex
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    })
}

fn canonical_decimal(value: &str) -> bool {
    !value.is_empty()
        && !value.starts_with('0')
        && value.bytes().all(|byte| byte.is_ascii_digit())
        && value.parse::<u64>().is_ok()
}

pub(crate) fn plan(input: ScratchPlanInput<'_>) -> Result<ScratchPlanReceipt> {
    if !canonical_scratch_id(input.scratch_id) {
        return Err(Error::config("native scratch plan", "scratch id is not a canonical lowercase UUID"));
    }
    if let Some(digest) = input.source_digest {
        if !canonical_sha256(digest) {
            return Err(Error::config("native scratch plan", "source digest is not canonical SHA-256"));
        }
    }
    if input.storage_bytes == 0
        || input.overlay_bytes == 0
        || input.ram_bytes == 0
        || input.activation_effect_budget_bytes == 0
        || input.capture_effect_budget_bytes == 0
        || input.storage_bytes
            .checked_add(input.overlay_bytes)
            .and_then(|bytes| bytes.checked_add(input.activation_effect_budget_bytes))
            .and_then(|bytes| bytes.checked_add(input.capture_effect_budget_bytes))
            .and_then(|bytes| bytes.checked_add(input.retained_input_checkpoint_bytes))
            .and_then(|bytes| bytes.checked_add(AUXILIARY_BYTES))
            .and_then(|bytes| bytes.checked_add(CONTROL_BYTES))
            .is_none()
    {
        return Err(Error::config("native scratch plan", "allocation geometry or byte budget is invalid or overflows"));
    }
    let _lock = match ScratchLock::acquire(input.machine_name, true, false)? {
        LockAcquire::Held(lock) => Some(lock),
        LockAcquire::Busy => {
            return Err(Error::agent_conflict("native scratch plan", "a producer is active"));
        }
        LockAcquire::Missing => None,
    };
    let identity_path = canonical_future_path(&vm_data_dir(input.machine_name))?;
    let observed = observe_identity(input.machine_name, input.scratch_id)?;
    if read_ledger(input.machine_name)?.retiring.is_some() {
        return Err(Error::agent_conflict("native scratch plan", "a previous allocation is still retiring"));
    }
    let generation = match observed.state {
        ScratchState::Absent => observed.next_incarnation,
        ScratchState::Owned => observed.incarnation,
        ScratchState::Staging | ScratchState::Retiring | ScratchState::ProducerActive => {
            return Err(Error::agent_conflict("native scratch plan", "scratch allocation already has an active incarnation"));
        }
        ScratchState::Foreign | ScratchState::Unknown => {
            return Err(Error::agent_conflict("native scratch plan", "machine allocation is foreign or cannot be inspected"));
        }
    };
    let identity = plan_identity(&input, &identity_path, &generation)?;
    if matches!(observed.state, ScratchState::Owned) {
        let record = SmolvmDb::read_vm_if_exists(input.machine_name)?
            .ok_or_else(|| Error::agent_conflict("native scratch plan", "owned record disappeared while planning"))?;
        if record.native_scratch.as_ref() != Some(&identity) {
            return Err(Error::agent_conflict("native scratch plan", "requested geometry differs from the owned allocation"));
        }
    }
    let state = match observed.state {
        ScratchState::Absent => ScratchPlanState::Absent,
        ScratchState::Owned => ScratchPlanState::Owned,
        ScratchState::Foreign => ScratchPlanState::Foreign,
        ScratchState::Staging | ScratchState::ProducerActive | ScratchState::Retiring | ScratchState::Unknown => ScratchPlanState::Unknown,
    };
    Ok(ScratchPlanReceipt {
        kind: "smolvm-native-scratch-plan",
        schema: PROTOCOL_VERSION,
        scratch_id: input.scratch_id.to_owned(),
        machine_name: input.machine_name.to_owned(),
        disk_profile: "private-raw-v1",
        incarnation: generation,
        plan_digest: identity.plan_digest,
        state,
        footprint: ScratchFootprint {
            storage_disk_bytes: input.storage_bytes.to_string(),
            overlay_disk_bytes: input.overlay_bytes.to_string(),
            ram_bytes: input.ram_bytes.to_string(),
            activation_effect_budget_bytes: input.activation_effect_budget_bytes.to_string(),
            capture_effect_budget_bytes: input.capture_effect_budget_bytes.to_string(),
            retained_input_checkpoint_bytes: input.retained_input_checkpoint_bytes.to_string(),
            native_auxiliary_bytes: AUXILIARY_BYTES.to_string(),
            retirement_control_bytes: CONTROL_BYTES.to_string(),
        },
    })
}

#[derive(Debug)]
struct ObservedIdentity {
    state: ScratchState,
    incarnation: String,
    next_incarnation: String,
}

#[derive(Serialize)]
struct PlanDigestInput<'a> {
    schema: u8,
    machine_name: &'a str,
    scratch_id: &'a str,
    incarnation: &'a str,
    disk_profile: &'static str,
    data_directory: &'a str,
    storage_bytes: u64,
    overlay_bytes: u64,
    ram_bytes: u64,
    activation_effect_budget_bytes: u64,
    capture_effect_budget_bytes: u64,
    retained_input_checkpoint_bytes: u64,
    source_digest: Option<&'a str>,
}

fn plan_identity(
    input: &ScratchPlanInput<'_>,
    data_directory: &Path,
    incarnation: &str,
) -> Result<NativeScratchIdentity> {
    let data_directory = canonical_path_identity(data_directory)?;
    let digest_input = PlanDigestInput {
        schema: PROTOCOL_VERSION,
        machine_name: input.machine_name,
        scratch_id: input.scratch_id,
        incarnation,
        disk_profile: "private-raw-v1",
        data_directory: &data_directory,
        storage_bytes: input.storage_bytes,
        overlay_bytes: input.overlay_bytes,
        ram_bytes: input.ram_bytes,
        activation_effect_budget_bytes: input.activation_effect_budget_bytes,
        capture_effect_budget_bytes: input.capture_effect_budget_bytes,
        retained_input_checkpoint_bytes: input.retained_input_checkpoint_bytes,
        source_digest: input.source_digest,
    };
    let bytes = serde_json::to_vec(&digest_input)
        .map_err(|error| Error::agent("native scratch plan", error.to_string()))?;
    let hash = Sha256::digest(bytes);
    Ok(NativeScratchIdentity {
        scratch_id: input.scratch_id.to_owned(),
        incarnation: incarnation.to_owned(),
        plan_digest: format!("sha256:{}", hex::encode(hash)),
    })
}

fn canonical_path_identity(path: &Path) -> Result<String> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt;
        Ok(hex::encode(path.as_os_str().as_bytes()))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(Error::config(
            "native scratch plan",
            "managed scratch requires a Unix host",
        ))
    }
}

fn observe_identity(machine_name: &str, scratch_id: &str) -> Result<ObservedIdentity> {
    let record = SmolvmDb::read_vm_if_exists(machine_name)?;
    let ledger = read_ledger(machine_name)?;
    let next = next_incarnation(&ledger)?;
    let final_path = vm_data_dir(machine_name);
    let staging_path = staging_path(machine_name, scratch_id);
    let marker = read_marker(machine_name)?;
    let final_present = path_exists(&final_path)?;
    let staging_present = path_exists(&staging_path)?;
    if final_present && staging_present {
        return Err(Error::agent_conflict("native scratch inspect", "both final and staging allocations exist"));
    }
    if let Some(marker) = &marker {
        let actual_path = if final_present { &final_path } else { &staging_path };
        if final_present || staging_present {
            validate_data_directory(actual_path, marker)?;
        }
    }
    let retired = ledger.retired.as_ref();
    let state = match (&record, &marker) {
        (_, _) if ledger.retiring.as_ref().is_some_and(|retiring| retiring.scratch_id == scratch_id) => ScratchState::Retiring,
        (Some(record), Some(marker))
            if record.native_scratch.as_ref() == Some(&marker.identity)
                && marker.machine_name == machine_name
                && marker.identity.scratch_id == scratch_id => ScratchState::Owned,
        (None, Some(marker))
            if marker.machine_name == machine_name
                && marker.identity.scratch_id == scratch_id
                && marker.create_reservation.is_some() => ScratchState::Staging,
        (Some(record), None)
            if record.native_scratch.as_ref().is_some_and(|identity| identity.scratch_id == scratch_id)
                && retired.is_some_and(|retired| retired.scratch_id == scratch_id && record.native_scratch.as_ref().is_some_and(|identity| retired.incarnation == identity.incarnation)) => ScratchState::Retiring,
        (None, None) if retired.is_some_and(|retired| retired.scratch_id == scratch_id) => ScratchState::Absent,
        (None, None) if !path_exists(&final_path)? && !path_exists(&staging_path)? => ScratchState::Absent,
        (Some(_), _) | (_, Some(_)) => ScratchState::Foreign,
        (None, None) => ScratchState::Unknown,
    };
    let incarnation = marker
        .as_ref()
        .map(|marker| marker.identity.incarnation.clone())
        .or_else(|| record.as_ref().and_then(|record| record.native_scratch.as_ref().map(|identity| identity.incarnation.clone())))
        .or_else(|| retired.filter(|retired| retired.scratch_id == scratch_id).map(|retired| retired.incarnation.clone()))
        .unwrap_or_else(|| next.clone());
    Ok(ObservedIdentity {
        state,
        incarnation,
        next_incarnation: next,
    })
}

fn path_exists(path: &Path) -> Result<bool> {
    match fs::symlink_metadata(path) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(Error::agent("native scratch inspect", error.to_string())),
    }
}

fn staging_path(machine_name: &str, _scratch_id: &str) -> PathBuf {
    vm_cache_root().join(format!(".native-scratch-stage-{}", vm_dir_hash(machine_name)))
}

fn acquire_unclaimed_lock(machine_name: &str) -> Result<ScratchLock> {
    let lock = match ScratchLock::acquire(machine_name, false, true)? {
        LockAcquire::Held(lock) => lock,
        LockAcquire::Busy => return Err(Error::agent_conflict("open machine", "native scratch producer is active")),
        LockAcquire::Missing => return Err(Error::agent("open machine", "native scratch control lock is unavailable")),
    };
    if read_marker(machine_name)?.is_some() || legacy_marker_exists(machine_name)? {
        return Err(Error::agent_conflict("open machine", "claimed native scratch machine requires matching scratch identity"));
    }
    Ok(lock)
}

pub(crate) fn acquire_unclaimed_database_access(machine_name: &str) -> Result<ScratchLock> {
    acquire_unclaimed_lock(machine_name)
}

pub(crate) fn acquire_unclaimed_access(machine_name: &str) -> Result<ScratchLock> {
    let lock = acquire_unclaimed_lock(machine_name)?;
    let record_claimed = SmolvmDb::read_vm_if_exists(machine_name)?
        .is_some_and(|record| record.native_scratch.is_some());
    if record_claimed {
        return Err(Error::agent_conflict("open machine", "claimed native scratch machine requires matching scratch identity"));
    }
    Ok(lock)
}

pub(crate) fn require_unclaimed_record(
    record: &crate::config::VmRecord,
    operation: &'static str,
) -> Result<()> {
    if record.native_scratch.is_some() {
        return Err(Error::agent_conflict(
            operation,
            "claimed native scratch machine requires matching scratch identity",
        ));
    }
    Ok(())
}

fn legacy_marker_exists(machine_name: &str) -> Result<bool> {
    match fs::symlink_metadata(vm_data_dir(machine_name).join(LEGACY_MARKER_FILE)) {
        Ok(_) => Ok(true),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(error) => Err(Error::agent("inspect legacy native scratch marker", error.to_string())),
    }
}

fn read_marker(machine_name: &str) -> Result<Option<ScratchMarker>> {
    read_marker_with_unbound_path(machine_name, false)
}

fn read_marker_for_inspection(machine_name: &str) -> Result<Option<ScratchMarker>> {
    read_marker_with_unbound_path(machine_name, true)
}

fn read_marker_with_unbound_path(machine_name: &str, allow_unbound_path: bool) -> Result<Option<ScratchMarker>> {
    let marker_path = marker_path(machine_name);
    let marker_metadata = match fs::symlink_metadata(&marker_path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(Error::agent("native scratch inspect", error.to_string())),
    };
    validate_real_directory(&control_directory())?;
    if !marker_metadata.is_file() || marker_metadata.file_type().is_symlink() || marker_metadata.len() > 16 * 1024 {
        return Err(Error::agent_conflict("native scratch inspect", "allocation marker is not a bounded regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if marker_metadata.uid() != unsafe { libc::geteuid() } || marker_metadata.mode() & 0o077 != 0 {
            return Err(Error::agent_conflict("native scratch inspect", "allocation marker ownership or permissions are invalid"));
        }
    }
    let file = open_no_follow(&marker_path, false)?;
    let opened_metadata = file
        .metadata()
        .map_err(|error| Error::agent("inspect native scratch marker", error.to_string()))?;
    if !opened_metadata.is_file() || opened_metadata.len() != marker_metadata.len() {
        return Err(Error::agent_conflict("native scratch inspect", "allocation marker changed while opening"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if opened_metadata.dev() != marker_metadata.dev()
            || opened_metadata.ino() != marker_metadata.ino()
            || opened_metadata.uid() != unsafe { libc::geteuid() }
            || opened_metadata.mode() & 0o077 != 0
        {
            return Err(Error::agent_conflict("native scratch inspect", "allocation marker identity or permissions changed while opening"));
        }
    }
    let mut bytes = Vec::with_capacity(marker_metadata.len() as usize);
    file.take(16 * 1024 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| Error::agent("native scratch inspect", error.to_string()))?;
    if bytes.len() > 16 * 1024 {
        return Err(Error::agent_conflict("native scratch inspect", "allocation marker exceeds its bound"));
    }
    let marker: ScratchMarker = serde_json::from_slice(&bytes)
        .map_err(|error| Error::agent_conflict("native scratch inspect", format!("allocation marker is invalid: {error}")))?;
    if marker.schema != OWNER_MARKER_VERSION
        || marker.machine_name.is_empty()
        || !canonical_scratch_id(&marker.identity.scratch_id)
        || !canonical_sha256(&marker.identity.plan_digest)
        || !canonical_decimal(&marker.identity.incarnation)
        || !canonical_decimal(&marker.storage_disk_bytes)
        || !canonical_decimal(&marker.overlay_disk_bytes)
        || !canonical_decimal(&marker.ram_bytes)
        || !canonical_decimal(&marker.activation_effect_budget_bytes)
        || !canonical_decimal(&marker.capture_effect_budget_bytes)
        || marker.data_directory_device.is_some() != marker.data_directory_inode.is_some()
        || marker.data_directory_owner_uid.is_some() != marker.data_directory_owner_gid.is_some()
        || (marker.payload_owner_transfer.is_some()
            && marker.data_directory_owner_uid.is_none())
        || marker.create_reservation.as_ref().is_some_and(|reservation| {
            reservation.token.is_empty()
                || reservation.pid == 0
                || !canonical_decimal(&reservation.kernel_birth)
        })
        || marker.launch.as_ref().is_some_and(|launch| {
            !canonical_scratch_id(&launch.launch_id)
                || (launch.pid.is_some() != launch.kernel_birth.is_some())
                || launch.pid.is_some_and(|pid| pid == 0)
                || launch.kernel_birth.is_some_and(|birth| birth == 0)
        })
    {
        return Err(Error::agent_conflict("native scratch inspect", "allocation marker protocol is unsupported"));
    }
    let candidates = [
        vm_data_dir(machine_name),
        staging_path(machine_name, &marker.identity.scratch_id),
        quarantine_path(machine_name, &marker.identity.scratch_id, &marker.identity.incarnation),
    ];
    let mut existing = None;
    for candidate in candidates {
        if path_exists(&candidate)? {
            if existing.replace(candidate).is_some() {
                return Err(Error::agent_conflict("native scratch inspect", "multiple allocation paths exist for one marker"));
            }
        }
    }
    if let Some(path) = existing {
        if marker.data_directory_device.is_none() {
            if !allow_unbound_path {
                return Err(Error::agent_conflict(
                    "native scratch inspect",
                    "allocation path exists without a sealed directory identity",
                ));
            }
        } else {
            validate_data_directory(&path, &marker)?;
        }
    }
    Ok(Some(marker))
}

fn seal_new_data_directory(
    machine_name: &str,
    marker: &ScratchMarker,
    path: &Path,
) -> Result<ScratchMarker> {
    if path != staging_path(machine_name, &marker.identity.scratch_id)
        || marker.data_directory_device.is_some()
        || marker.data_directory_inode.is_some()
        || marker.data_directory_owner_uid.is_some()
        || marker.data_directory_owner_gid.is_some()
        || marker.payload_owner_transfer.is_some()
        || marker.create_reservation.is_none()
    {
        return Err(Error::agent_conflict("create native scratch allocation", "new allocation path is not an unsealed reserved staging directory"));
    }
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| Error::agent("inspect native scratch staging directory", error.to_string()))?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(Error::agent_conflict("create native scratch allocation", "staging path is not a real directory"));
    }
    #[cfg(unix)]
    let (device, inode, uid, gid) = {
        use std::os::unix::fs::MetadataExt;
        (metadata.dev(), metadata.ino(), metadata.uid(), metadata.gid())
    };
    #[cfg(not(unix))]
    let (device, inode, uid, gid) = (0, 0, 0, 0);
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if uid != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
            return Err(Error::agent_conflict("create native scratch allocation", "staging directory ownership or permissions are invalid"));
        }
    }
    let mut sealed = marker.clone();
    sealed.data_directory_device = Some(device);
    sealed.data_directory_inode = Some(inode);
    sealed.data_directory_owner_uid = Some(uid);
    sealed.data_directory_owner_gid = Some(gid);
    Ok(sealed)
}

fn validate_data_directory(path: &Path, marker: &ScratchMarker) -> Result<()> {
    if marker.data_directory_device.is_none() || marker.data_directory_inode.is_none() {
        return Err(Error::agent_conflict(
            "inspect native scratch allocation",
            "allocation path exists without a sealed directory identity",
        ));
    }
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| Error::agent("inspect native scratch allocation", error.to_string()))?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(Error::agent_conflict("inspect native scratch allocation", "allocation path is not a real directory"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if marker.data_directory_device.is_some_and(|device| device != metadata.dev())
            || marker.data_directory_inode.is_some_and(|inode| inode != metadata.ino())
        {
            return Err(Error::agent_conflict("inspect native scratch allocation", "allocation identity or owner changed"));
        }
        let recorded_owner = marker
            .data_directory_owner_uid
            .zip(marker.data_directory_owner_gid);
        let current_owner = (metadata.uid(), metadata.gid());
        let transfer_owner = marker.payload_owner_transfer.as_ref().map(|transfer| (transfer.uid, transfer.gid));
        if !recorded_owner.is_some_and(|owner| owner == current_owner || transfer_owner == Some(current_owner)) {
            return Err(Error::agent_conflict("inspect native scratch allocation", "allocation owner changed outside its recorded transfer"));
        }
    }
    Ok(())
}

fn sealed_directory_identity(marker: &ScratchMarker) -> Result<(u64, u64)> {
    marker
        .data_directory_device
        .zip(marker.data_directory_inode)
        .ok_or_else(|| Error::agent_conflict("inspect native scratch allocation", "allocation directory identity is not sealed"))
}

pub(crate) fn begin_payload_owner_transfer(
    machine_name: &str,
    identity: &NativeScratchIdentity,
    uid: u32,
    gid: u32,
) -> Result<()> {
    let mut marker = read_marker(machine_name)?
        .ok_or_else(|| Error::agent_conflict("begin native scratch owner transfer", "allocation marker is absent"))?;
    if marker.machine_name != machine_name || marker.identity != *identity {
        return Err(Error::agent_conflict("begin native scratch owner transfer", "allocation identity changed"));
    }
    let path = vm_data_dir(machine_name);
    let metadata = fs::symlink_metadata(&path)
        .map_err(|error| Error::agent("inspect native scratch owner transfer", error.to_string()))?;
    let (device, inode) = sealed_directory_identity(&marker)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || metadata.dev() != device
            || metadata.ino() != inode
        {
            return Err(Error::agent_conflict("begin native scratch owner transfer", "allocation directory identity changed"));
        }
        let old_owner = marker.data_directory_owner_uid.zip(marker.data_directory_owner_gid);
        let current_owner = (metadata.uid(), metadata.gid());
        match marker.payload_owner_transfer.as_ref() {
            Some(transfer)
                if transfer.uid == uid
                    && transfer.gid == gid
                    && old_owner.is_some_and(|owner| owner == current_owner || owner == (uid, gid)) => {}
            Some(_) => {
                return Err(Error::agent_conflict("begin native scratch owner transfer", "another payload owner transfer is recorded"));
            }
            None if old_owner == Some(current_owner) => {
                marker.payload_owner_transfer = Some(PayloadOwnerTransfer { uid, gid });
                replace_marker(machine_name, &marker)?;
            }
            None => {
                return Err(Error::agent_conflict("begin native scratch owner transfer", "payload owner differs from the recorded owner"));
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = (metadata, device, inode, uid, gid);
    }
    Ok(())
}

pub(crate) fn record_payload_owner(machine_name: &str, identity: &NativeScratchIdentity, uid: u32, gid: u32) -> Result<()> {
    let mut marker = read_marker(machine_name)?
        .ok_or_else(|| Error::agent_conflict("record native scratch owner", "allocation marker is absent"))?;
    if marker.machine_name != machine_name || marker.identity != *identity {
        return Err(Error::agent_conflict("record native scratch owner", "allocation identity changed"));
    }
    let path = vm_data_dir(machine_name);
    let metadata = fs::symlink_metadata(&path)
        .map_err(|error| Error::agent("inspect native scratch owner", error.to_string()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let (device, inode) = sealed_directory_identity(&marker)?;
        if !metadata.is_dir()
            || metadata.file_type().is_symlink()
            || metadata.dev() != device
            || metadata.ino() != inode
            || metadata.uid() != uid
            || metadata.gid() != gid
            || marker.payload_owner_transfer.as_ref() != Some(&PayloadOwnerTransfer { uid, gid })
        {
            return Err(Error::agent_conflict("record native scratch owner", "payload owner or allocation identity does not match"));
        }
    }
    marker.data_directory_owner_uid = Some(uid);
    marker.data_directory_owner_gid = Some(gid);
    marker.payload_owner_transfer = None;
    replace_marker(machine_name, &marker)
}

fn open_no_follow(path: &Path, create: bool) -> Result<File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        let mut options = OpenOptions::new();
        options.read(true);
        if create {
            options.write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW);
        } else {
            options.custom_flags(libc::O_NOFOLLOW);
        }
        return options.open(path).map_err(|error| Error::agent("open native scratch file", error.to_string()));
    }
    #[cfg(not(unix))]
    {
        let _ = create;
        File::open(path).map_err(|error| Error::agent("open native scratch file", error.to_string()))
    }
}

fn read_ledger(machine_name: &str) -> Result<Ledger> {
    let path = ledger_path(machine_name);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok(Ledger { schema: PROTOCOL_VERSION, retired: None, retiring: None });
        }
        Err(error) => return Err(Error::agent("inspect native scratch retirement", error.to_string())),
        Ok(_) => {}
    }
    let file = open_no_follow(&path, false)?;
    let metadata = file
        .metadata()
        .map_err(|error| Error::agent("inspect native scratch retirement", error.to_string()))?;
    if !metadata.is_file() || metadata.len() > LEDGER_LIMIT {
        return Err(Error::agent_conflict("native scratch retirement", "retirement control is not a bounded regular file"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
            return Err(Error::agent_conflict("native scratch retirement", "retirement control ownership or permissions are invalid"));
        }
    }
    let mut bytes = Vec::with_capacity(metadata.len() as usize);
    file.take(LEDGER_LIMIT + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| Error::agent("read native scratch retirement", error.to_string()))?;
    if bytes.len() as u64 > LEDGER_LIMIT {
        return Err(Error::agent_conflict("native scratch retirement", "retirement control exceeds its byte bound"));
    }
    let ledger: Ledger = serde_json::from_slice(&bytes)
        .map_err(|error| Error::agent_conflict("native scratch retirement", format!("retirement control is invalid: {error}")))?;
    if ledger.schema != PROTOCOL_VERSION {
        return Err(Error::agent_conflict("native scratch retirement", "retirement control protocol is unsupported"));
    }
    if let Some(retired) = &ledger.retired {
        if !canonical_scratch_id(&retired.scratch_id)
            || !canonical_sha256(&retired.plan_digest)
            || !canonical_decimal(&retired.incarnation)
            || retired.data_directory_device.is_some() != retired.data_directory_inode.is_some()
        {
            return Err(Error::agent_conflict("native scratch retirement", "retirement control identity is invalid"));
        }
    }
    if let Some(retiring) = &ledger.retiring {
        if !canonical_scratch_id(&retiring.scratch_id)
            || !canonical_sha256(&retiring.plan_digest)
            || !canonical_decimal(&retiring.incarnation)
            || retiring.data_directory_device.is_some() != retiring.data_directory_inode.is_some()
        {
            return Err(Error::agent_conflict("native scratch retirement", "retiring control identity is invalid"));
        }
    }
    Ok(ledger)
}

fn next_incarnation(ledger: &Ledger) -> Result<String> {
    let next = ledger
        .retired
        .as_ref()
        .and_then(|retired| retired.incarnation.parse::<u64>().ok())
        .unwrap_or(0)
        .checked_add(1)
        .ok_or_else(|| Error::agent_conflict("native scratch plan", "allocation incarnation exhausted"))?;
    Ok(next.to_string())
}

pub(crate) fn create_allocation(
    input: ScratchPlanInput<'_>,
    identity: NativeScratchIdentity,
    reservation_token: String,
    lock: ScratchLock,
) -> Result<ScratchAllocation> {
    if !canonical_scratch_id(&identity.scratch_id)
        || identity.scratch_id != input.scratch_id
        || !canonical_sha256(&identity.plan_digest)
        || reservation_token.is_empty()
    {
        return Err(Error::config("create native scratch allocation", "invalid plan identity or create reservation"));
    }
    let ledger = read_ledger(input.machine_name)?;
    if ledger.retiring.is_some() {
        return Err(Error::agent_conflict("create native scratch allocation", "a previous allocation is still retiring"));
    }
    let observed = observe_identity(input.machine_name, input.scratch_id)?;
    if !matches!(observed.state, ScratchState::Absent) || observed.next_incarnation != identity.incarnation {
        return Err(Error::agent_conflict("create native scratch allocation", "allocation path or incarnation changed after planning"));
    }
    let final_path = vm_data_dir(input.machine_name);
    let expected_digest = plan_identity(
        &input,
        &canonical_future_path(&final_path)?,
        &identity.incarnation,
    )?;
    if expected_digest != identity {
        return Err(Error::agent_conflict("create native scratch allocation", "plan digest changed after planning"));
    }
    let staging = staging_path(input.machine_name, input.scratch_id);
    if read_marker(input.machine_name)?.is_some() || path_exists(&staging)? || path_exists(&final_path)? {
        return Err(Error::agent_conflict("create native scratch allocation", "staging or final allocation path already exists"));
    }
    fs::create_dir_all(vm_cache_root())
        .map_err(|error| Error::agent("create native scratch root", error.to_string()))?;
    if !validate_cache_root()? {
        return Err(Error::agent("create native scratch allocation", "native cache root disappeared"));
    }
    let control = control_directory();
    validate_real_directory(&control)?;
    let birth = crate::process::process_start_time(std::process::id() as crate::process::Pid)
        .ok_or_else(|| Error::agent("create native scratch allocation", "creator kernel birth identity is unavailable"))?;
    let marker = ScratchMarker {
        schema: OWNER_MARKER_VERSION,
        machine_name: input.machine_name.to_owned(),
        identity: identity.clone(),
        data_directory_device: None,
        data_directory_inode: None,
        data_directory_owner_uid: None,
        data_directory_owner_gid: None,
        payload_owner_transfer: None,
        storage_disk_bytes: input.storage_bytes.to_string(),
        overlay_disk_bytes: input.overlay_bytes.to_string(),
        ram_bytes: input.ram_bytes.to_string(),
        activation_effect_budget_bytes: input.activation_effect_budget_bytes.to_string(),
        capture_effect_budget_bytes: input.capture_effect_budget_bytes.to_string(),
        create_reservation: Some(CreateReservationIdentity {
            token: reservation_token,
            pid: std::process::id(),
            kernel_birth: birth.to_string(),
        }),
        launch: None,
    };
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        let mut builder = fs::DirBuilder::new();
        builder.mode(0o700);
        builder.create(&staging)
            .map_err(|error| Error::agent("create native scratch staging directory", error.to_string()))?;
    }
    #[cfg(not(unix))]
    fs::create_dir(&staging)
        .map_err(|error| Error::agent("create native scratch staging directory", error.to_string()))?;
    let marker = seal_new_data_directory(input.machine_name, &marker, &staging)?;
    write_new_json(&marker_path(input.machine_name), &marker)?;
    sync_directory(&control)?;
    sync_directory(&staging)?;
    rename_noreplace(&staging, &final_path)?;
    sync_directory(final_path.parent().ok_or_else(|| Error::agent("create native scratch allocation", "machine data path has no parent"))?)?;
    validate_data_directory(&final_path, &marker)?;
    Ok(ScratchAllocation { lock: Some(lock) })
}

pub(crate) fn acquire_producer(
    machine_name: &str,
    scratch_id: &str,
    plan_digest: &str,
) -> Result<ScratchProducer> {
    acquire_producer_with_lock(machine_name, scratch_id, plan_digest, false)
}

pub(crate) fn acquire_supervised_start(
    machine_name: &str,
    scratch_id: &str,
    plan_digest: &str,
) -> Result<ScratchProducer> {
    acquire_producer_with_lock(machine_name, scratch_id, plan_digest, true)
}

fn acquire_producer_with_lock(
    machine_name: &str,
    scratch_id: &str,
    plan_digest: &str,
    exclusive: bool,
) -> Result<ScratchProducer> {
    validate_request_identity(scratch_id, plan_digest)?;
    let lock = match ScratchLock::acquire(machine_name, exclusive, false)? {
        LockAcquire::Held(lock) => lock,
        LockAcquire::Busy => return Err(Error::agent_conflict("native scratch producer", "another producer or release is active")),
        LockAcquire::Missing => return Err(Error::agent_conflict("native scratch producer", "machine is not a claimed native allocation")),
    };
    let db = SmolvmDb::open()?;
    let record = db.get_vm(machine_name)?
        .ok_or_else(|| Error::agent_conflict("native scratch producer", "machine record is absent"))?;
    let identity = NativeScratchIdentity {
        scratch_id: scratch_id.to_owned(),
        incarnation: record.native_scratch.as_ref().map(|identity| identity.incarnation.clone()).unwrap_or_default(),
        plan_digest: plan_digest.to_owned(),
    };
    if record.native_scratch.as_ref() != Some(&identity) {
        return Err(Error::agent_conflict("native scratch producer", "machine record does not match the scratch claim"));
    }
    let marker = read_marker(machine_name)?
        .ok_or_else(|| Error::agent_conflict("native scratch producer", "allocation marker is absent"))?;
    if marker.machine_name != machine_name || marker.identity != identity || read_ledger(machine_name)?.retiring.is_some() {
        return Err(Error::agent_conflict("native scratch producer", "allocation marker does not match the active claim"));
    }
    Ok(ScratchProducer {
        identity,
        activation_effect_budget_bytes: marker.activation_effect_budget_bytes.parse().map_err(|error| Error::agent("read native scratch activation budget", format!("invalid bound: {error}")))?,
        capture_effect_budget_bytes: marker.capture_effect_budget_bytes.parse().map_err(|error| Error::agent("read native scratch capture budget", format!("invalid bound: {error}")))?,
        lock,
    })
}

pub(crate) fn acquire_create_lock(machine_name: &str) -> Result<ScratchLock> {
    match ScratchLock::acquire(machine_name, true, true)? {
        LockAcquire::Held(lock) => Ok(lock),
        LockAcquire::Busy => Err(Error::agent_conflict("create native scratch allocation", "another producer is active")),
        LockAcquire::Missing => Err(Error::agent("create native scratch allocation", "control lock is unavailable")),
    }
}

pub(crate) fn validate_allocation(machine_name: &str, identity: &NativeScratchIdentity) -> Result<()> {
    validate_request_identity(&identity.scratch_id, &identity.plan_digest)?;
    if !canonical_decimal(&identity.incarnation) {
        return Err(Error::config("native scratch allocation", "incarnation is not canonical"));
    }
    let marker = read_marker(machine_name)?
        .ok_or_else(|| Error::agent_conflict("native scratch allocation", "allocation marker is absent"))?;
    if marker.machine_name != machine_name || marker.identity != *identity {
        return Err(Error::agent_conflict("native scratch allocation", "allocation marker identity does not match"));
    }
    Ok(())
}

pub(crate) fn publish_launch(
    machine_name: &str,
    identity: &NativeScratchIdentity,
    launch: ScratchLaunch,
) -> Result<()> {
    validate_request_identity(&identity.scratch_id, &identity.plan_digest)?;
    let mut marker = read_marker(machine_name)?
        .ok_or_else(|| Error::agent_conflict("supervise native scratch start", "allocation marker is absent"))?;
    if marker.machine_name != machine_name || marker.identity != *identity {
        return Err(Error::agent_conflict("supervise native scratch start", "allocation identity changed"));
    }
    marker.launch = Some(launch);
    replace_marker(machine_name, &marker)?;
    Ok(())
}

pub(crate) fn publish_spawned_launch(
    machine_name: &str,
    identity: &NativeScratchIdentity,
    launch_id: &str,
    pid: u32,
    kernel_birth: u64,
) -> Result<()> {
    if pid == 0 || kernel_birth == 0 || !canonical_scratch_id(launch_id) {
        return Err(Error::config("supervise native scratch start", "spawn identity is invalid"));
    }
    let mut marker = read_marker(machine_name)?
        .ok_or_else(|| Error::agent_conflict("supervise native scratch start", "allocation marker is absent"))?;
    if marker.machine_name != machine_name || marker.identity != *identity {
        return Err(Error::agent_conflict("supervise native scratch start", "allocation identity changed"));
    }
    let launch = marker.launch.as_mut()
        .filter(|launch| launch.launch_id == launch_id && launch.state == LaunchState::Pending && launch.pid.is_none())
        .ok_or_else(|| Error::agent_conflict("supervise native scratch start", "launch attempt is no longer pending"))?;
    launch.pid = Some(pid);
    launch.kernel_birth = Some(kernel_birth);
    launch.state = LaunchState::Running;
    replace_marker(machine_name, &marker)
}

pub(crate) fn new_launch() -> Result<ScratchLaunch> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|error| Error::agent("create native scratch launch", error.to_string()))?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex = hex::encode(bytes);
    let launch_id = format!("{}-{}-{}-{}-{}", &hex[..8], &hex[8..12], &hex[12..16], &hex[16..20], &hex[20..]);
    Ok(ScratchLaunch {
        launch_id,
        pid: None,
        kernel_birth: None,
        state: LaunchState::Pending,
        exit_code: None,
    })
}

pub(crate) fn verify_relaunch_allowed(machine_name: &str, identity: &NativeScratchIdentity) -> Result<()> {
    let marker = read_marker(machine_name)?
        .ok_or_else(|| Error::agent_conflict("start native scratch machine", "allocation marker is absent"))?;
    if marker.machine_name != machine_name || marker.identity != *identity {
        return Err(Error::agent_conflict("start native scratch machine", "allocation identity changed"));
    }
    match marker.launch.as_ref() {
        None => Ok(()),
        Some(launch) if matches!(launch_state(launch), LaunchState::Reaped | LaunchState::KernelExitConfirmed) => Ok(()),
        Some(_) => Err(Error::agent_conflict("start native scratch machine", "previous launch exit is not confirmed")),
    }
}

pub(crate) fn write_start_ready(
    result: &mut File,
    machine_name: &str,
    identity: &NativeScratchIdentity,
    launch: &ScratchLaunch,
) -> Result<()> {
    let pid = launch.pid.ok_or_else(|| Error::agent("native scratch start receipt", "launch PID is unavailable"))?;
    let kernel_birth = launch.kernel_birth.ok_or_else(|| Error::agent("native scratch start receipt", "launch kernel birth is unavailable"))?;
    if crate::process::process_start_time(pid as crate::process::Pid) != Some(kernel_birth)
        || !crate::process::is_alive(pid as crate::process::Pid)
    {
        return Err(Error::agent_conflict("native scratch start receipt", "launch process identity is no longer live"));
    }
    let receipt = StartReadyReceipt {
        kind: "smolvm-native-scratch-start-ready",
        schema: PROTOCOL_VERSION,
        scratch_id: &identity.scratch_id,
        machine_name,
        incarnation: &identity.incarnation,
        plan_digest: &identity.plan_digest,
        launch_id: &launch.launch_id,
        pid: pid.to_string(),
        kernel_birth: kernel_birth.to_string(),
    };
    let mut bytes = serde_json::to_vec(&receipt)
        .map_err(|error| Error::agent("serialize native scratch start receipt", error.to_string()))?;
    bytes.push(b'\n');
    if bytes.len() > 4096 {
        return Err(Error::agent("native scratch start receipt", "receipt exceeds 4096 bytes"));
    }
    result.write_all(&bytes)
        .and_then(|_| result.flush())
        .map_err(|error| Error::agent("write native scratch start receipt", error.to_string()))
}

pub(crate) fn finish_launch(
    machine_name: &str,
    identity: &NativeScratchIdentity,
    launch_id: &str,
    exit_code: Option<i32>,
) -> Result<()> {
    let mut marker = read_marker(machine_name)?
        .ok_or_else(|| Error::agent_conflict("finish native scratch launch", "allocation marker is absent"))?;
    if marker.machine_name != machine_name || marker.identity != *identity {
        return Err(Error::agent_conflict("finish native scratch launch", "allocation identity changed"));
    }
    let launch = marker.launch.as_mut()
        .filter(|launch| launch.launch_id == launch_id)
        .ok_or_else(|| Error::agent_conflict("finish native scratch launch", "launch attempt identity changed"))?;
    launch.state = LaunchState::Reaped;
    launch.exit_code = exit_code;
    replace_marker(machine_name, &marker)
}

pub(crate) fn launch_for_identity(
    machine_name: &str,
    identity: &NativeScratchIdentity,
) -> Result<ScratchLaunch> {
    let marker = read_marker(machine_name)?
        .ok_or_else(|| Error::agent_conflict("read native scratch launch", "allocation marker is absent"))?;
    if marker.machine_name != machine_name || marker.identity != *identity {
        return Err(Error::agent_conflict("read native scratch launch", "allocation identity changed"));
    }
    marker.launch.ok_or_else(|| Error::agent_conflict("read native scratch launch", "launch attempt is absent"))
}

pub(crate) fn inspect(
    machine_name: &str,
    scratch_id: &str,
    plan_digest: &str,
) -> Result<ScratchInspection> {
    validate_request_identity(scratch_id, plan_digest)?;
    if let Some(marker) = read_marker_for_inspection(machine_name)? {
        let paths = [
            vm_data_dir(machine_name),
            staging_path(machine_name, &marker.identity.scratch_id),
            quarantine_path(machine_name, &marker.identity.scratch_id, &marker.identity.incarnation),
        ];
        let mut present = None;
        for path in paths {
            if path_exists(&path)? {
                if present.replace(path).is_some() {
                    return Err(Error::agent_conflict("native scratch inspect", "multiple allocation paths exist for one marker"));
                }
            }
        }
        if present.is_some() && marker.data_directory_device.is_none() {
            let state = if marker.identity.scratch_id == scratch_id
                && marker.identity.plan_digest == plan_digest
            {
                ScratchState::Unknown
            } else {
                ScratchState::Foreign
            };
            let launches = marker
                .launch
                .map(|launch| {
                    let state = launch_state(&launch);
                    vec![LaunchInspection {
                        launch_id: launch.launch_id,
                        pid: launch.pid.map(|pid| pid.to_string()),
                        kernel_birth: launch.kernel_birth.map(|birth| birth.to_string()),
                        state,
                    }]
                })
                .unwrap_or_default();
            return Ok(ScratchInspection {
                kind: "smolvm-native-scratch-inspection",
                schema: PROTOCOL_VERSION,
                scratch_id: scratch_id.to_owned(),
                machine_name: machine_name.to_owned(),
                incarnation: marker.identity.incarnation,
                plan_digest: marker.identity.plan_digest,
                state,
                launches,
            });
        }
    }
    let lock_active = match ScratchLock::acquire(machine_name, true, false)? {
        LockAcquire::Held(_lock) => false,
        LockAcquire::Busy => true,
        LockAcquire::Missing => false,
    };
    let observed = observe_identity(machine_name, scratch_id)?;
    let record = SmolvmDb::read_vm_if_exists(machine_name)?;
    let marker = read_marker(machine_name)?;
    let ledger = read_ledger(machine_name)?;
    let identity = marker
        .as_ref()
        .map(|marker| marker.identity.clone())
        .or_else(|| record.as_ref().and_then(|record| record.native_scratch.clone()))
        .or_else(|| ledger.retiring.or(ledger.retired).filter(|entry| entry.scratch_id == scratch_id).map(|entry| NativeScratchIdentity { scratch_id: entry.scratch_id, incarnation: entry.incarnation, plan_digest: entry.plan_digest }))
        .unwrap_or(NativeScratchIdentity {
            scratch_id: scratch_id.to_owned(),
            incarnation: observed.incarnation,
            plan_digest: plan_digest.to_owned(),
        });
    let mut state = match observed.state {
        ScratchState::Absent => ScratchState::Absent,
        ScratchState::Staging => ScratchState::Staging,
        ScratchState::Owned => ScratchState::Owned,
        ScratchState::Retiring => ScratchState::Retiring,
        ScratchState::Foreign => ScratchState::Foreign,
        ScratchState::ProducerActive => ScratchState::ProducerActive,
        ScratchState::Unknown => ScratchState::Unknown,
    };
    let record_matches = record.as_ref().and_then(|record| record.native_scratch.as_ref()) == Some(&identity);
    if lock_active && record_matches {
        state = ScratchState::ProducerActive;
    }
    if identity.plan_digest != plan_digest {
        state = ScratchState::Foreign;
    }
    let launches = marker
        .and_then(|marker| marker.launch)
        .map(|launch| {
            let state = launch_state(&launch);
            vec![LaunchInspection {
                launch_id: launch.launch_id,
                pid: launch.pid.map(|pid| pid.to_string()),
                kernel_birth: launch.kernel_birth.map(|birth| birth.to_string()),
                state,
            }]
        })
        .unwrap_or_default();
    Ok(ScratchInspection {
        kind: "smolvm-native-scratch-inspection",
        schema: PROTOCOL_VERSION,
        scratch_id: scratch_id.to_owned(),
        machine_name: machine_name.to_owned(),
        incarnation: identity.incarnation,
        plan_digest: identity.plan_digest,
        state,
        launches,
    })
}

fn launch_state(launch: &ScratchLaunch) -> LaunchState {
    match launch.state {
        LaunchState::Reaped => LaunchState::Reaped,
        LaunchState::KernelExitConfirmed => LaunchState::KernelExitConfirmed,
        LaunchState::Pending if launch.pid.is_none() => LaunchState::Pending,
        _ => match (launch.pid, launch.kernel_birth) {
            (Some(pid), Some(birth)) => match crate::process::process_start_time(pid as crate::process::Pid) {
                Some(actual) if actual == birth => LaunchState::Running,
                Some(_) => LaunchState::KernelExitConfirmed,
                None if !crate::process::is_alive(pid as crate::process::Pid) => LaunchState::KernelExitConfirmed,
                None => LaunchState::Unknown,
            },
            _ => LaunchState::Unknown,
        },
    }
}

pub(crate) fn release(
    machine_name: &str,
    scratch_id: &str,
    plan_digest: &str,
) -> Result<ScratchReleaseReceipt> {
    validate_request_identity(scratch_id, plan_digest)?;
    let _lock = match ScratchLock::acquire(machine_name, true, true)? {
        LockAcquire::Held(lock) => lock,
        LockAcquire::Busy => return Err(Error::agent_conflict("release native scratch", "a producer is still active")),
        LockAcquire::Missing => return Err(Error::agent("release native scratch", "control lock is unavailable")),
    };
    let mut ledger = read_ledger(machine_name)?;
    let db = SmolvmDb::open()?;
    let record = db.get_vm(machine_name)?;
    let final_path = vm_data_dir(machine_name);
    let stage_path = staging_path(machine_name, scratch_id);
    let identity = read_marker(machine_name)?
        .as_ref()
        .map(|marker| marker.identity.clone())
        .or_else(|| record.as_ref().and_then(|record| record.native_scratch.clone()))
        .or_else(|| ledger.retiring.as_ref().or(ledger.retired.as_ref()).filter(|entry| entry.scratch_id == scratch_id).map(|entry| NativeScratchIdentity { scratch_id: entry.scratch_id.clone(), incarnation: entry.incarnation.clone(), plan_digest: entry.plan_digest.clone() }))
        .ok_or_else(|| Error::agent_conflict("release native scratch", "allocation identity is unavailable"))?;
    if identity.scratch_id != scratch_id || identity.plan_digest != plan_digest {
        return Err(Error::agent_conflict("release native scratch", "stale release does not match the current allocation"));
    }
    if let Some(retiring) = &ledger.retiring {
        if retiring.scratch_id != scratch_id || retiring.incarnation != identity.incarnation || retiring.plan_digest != plan_digest {
            return Err(Error::agent_conflict("release native scratch", "another incarnation is being retired"));
        }
    }
    let marker = read_marker(machine_name)?;
    let process = if let Some(marker) = marker.as_ref() {
        if marker.machine_name != machine_name || marker.identity != identity {
            return Err(Error::agent_conflict("release native scratch", "allocation marker belongs to another incarnation"));
        }
        process_exit(marker)?
    } else if let Some(retiring) = &ledger.retiring {
        retiring.process
    } else if let Some(retired) = &ledger.retired {
        if retired.scratch_id == scratch_id && retired.incarnation == identity.incarnation && retired.plan_digest == plan_digest {
            retired.process
        } else {
            ProcessExit::NotStarted
        }
    } else if record.as_ref().and_then(|record| record.native_scratch.as_ref()) == Some(&identity) {
        return Err(Error::agent_conflict("release native scratch", "claimed record has no allocation marker"));
    } else {
        ProcessExit::NotStarted
    };
    if let Some(record) = &record {
        if record.native_scratch.as_ref() != Some(&identity) {
            return Err(Error::agent_conflict("release native scratch", "machine record belongs to another allocation"));
        }
    }
    let quarantine = quarantine_path(machine_name, scratch_id, &identity.incarnation);
    let paths = [&final_path, &stage_path, &quarantine];
    let mut present_path = None;
    for path in paths {
        if path_exists(path)? {
            if present_path.replace(path).is_some() {
                return Err(Error::agent_conflict("release native scratch", "multiple allocation paths exist for one incarnation"));
            }
        }
    }
    let already_retired = marker.is_none()
        && ledger.retiring.is_none()
        && ledger.retired.as_ref().is_some_and(|retired| {
            retired.scratch_id == identity.scratch_id
                && retired.incarnation == identity.incarnation
                && retired.plan_digest == identity.plan_digest
        });
    if already_retired {
        if record.is_some() || present_path.is_some() {
            return Err(Error::agent_conflict("release native scratch", "retired allocation identity has a present record or path"));
        }
        return Ok(release_receipt(machine_name, &identity, process));
    }
    let marker_for_path = marker.clone();
    if let (Some(path), Some(owned_marker)) = (present_path, marker_for_path.as_ref()) {
        if owned_marker.machine_name != machine_name || owned_marker.identity != identity {
            return Err(Error::agent_conflict("release native scratch", "allocation marker belongs to another incarnation"));
        }
        validate_data_directory(path, owned_marker)?;
        let (device, inode) = sealed_directory_identity(owned_marker)?;
        if ledger.retiring.as_ref().is_some_and(|retiring| {
            retiring.data_directory_device.is_some_and(|expected| expected != device)
                || retiring.data_directory_inode.is_some_and(|expected| expected != inode)
        }) {
            return Err(Error::agent_conflict("release native scratch", "retirement directory identity changed"));
        }
    }
    let (data_directory_device, data_directory_inode) = marker
        .as_ref()
        .map(|marker| (marker.data_directory_device, marker.data_directory_inode))
        .or_else(|| ledger.retiring.as_ref().map(|retiring| (retiring.data_directory_device, retiring.data_directory_inode)))
        .unwrap_or((None, None));
    let retirement = Retirement {
        incarnation: identity.incarnation.clone(),
        scratch_id: identity.scratch_id.clone(),
        plan_digest: identity.plan_digest.clone(),
        process,
        data_directory_device,
        data_directory_inode,
    };
    if ledger.retiring.as_ref() != Some(&retirement) {
        ledger.retiring = Some(retirement.clone());
        replace_json(&ledger_path(machine_name), &ledger)?;
    }
    if record.is_some() {
        if db.remove_vm_if_native_scratch(machine_name, &identity)?.is_none() {
            return Err(Error::agent_conflict("release native scratch", "machine record changed during retirement"));
        }
    }
    if path_exists(&quarantine)? && (path_exists(&final_path)? || path_exists(&stage_path)?) {
        return Err(Error::agent_conflict("release native scratch", "allocation and retirement paths both exist"));
    }
    for source in [&final_path, &stage_path] {
        if path_exists(source)? {
            let metadata = fs::symlink_metadata(source)
                .map_err(|error| Error::agent("inspect native scratch retirement path", error.to_string()))?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if Some(metadata.dev()) != retirement.data_directory_device
                    || Some(metadata.ino()) != retirement.data_directory_inode
                {
                    return Err(Error::agent_conflict("release native scratch", "allocation directory identity changed before retirement"));
                }
            }
            if path_exists(&quarantine)? {
                return Err(Error::agent_conflict("release native scratch", "retirement destination already exists"));
            }
            rename_noreplace(source, &quarantine)?;
            sync_directory(source.parent().ok_or_else(|| Error::agent("release native scratch", "allocation path has no parent"))?)?;
            break;
        }
    }
    if path_exists(&quarantine)? {
        let metadata = fs::symlink_metadata(&quarantine)
            .map_err(|error| Error::agent("inspect native scratch retirement path", error.to_string()))?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(Error::agent_conflict("release native scratch", "retirement path is not a real directory"));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            if Some(metadata.dev()) != retirement.data_directory_device
                || Some(metadata.ino()) != retirement.data_directory_inode
            {
                return Err(Error::agent_conflict("release native scratch", "retirement directory identity changed"));
            }
        }
        fs::remove_dir_all(&quarantine)
            .map_err(|error| Error::agent("remove native scratch allocation", error.to_string()))?;
        sync_directory(quarantine.parent().ok_or_else(|| Error::agent("release native scratch", "retirement path has no parent"))?)?;
    }
    if path_exists(&final_path)? || path_exists(&stage_path)? || path_exists(&quarantine)? || db.get_vm(machine_name)?.is_some() {
        return Err(Error::agent_conflict("release native scratch", "exact allocation absence could not be confirmed"));
    }
    match fs::remove_file(marker_path(machine_name)) {
        Ok(()) => sync_directory(&control_directory())?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(Error::agent("remove native scratch ownership marker", error.to_string())),
    }
    ledger.retired = Some(retirement);
    ledger.retiring = None;
    replace_json(&ledger_path(machine_name), &ledger)?;
    Ok(release_receipt(machine_name, &identity, process))
}

fn process_exit(marker: &ScratchMarker) -> Result<ProcessExit> {
    let Some(launch) = &marker.launch else {
        if let Some(created) = &marker.create_reservation {
            let pid = created.pid as crate::process::Pid;
            let expected_birth = created.kernel_birth.parse::<u64>()
                .map_err(|error| Error::agent("release native scratch", error.to_string()))?;
            match crate::process::process_start_time(pid) {
                Some(birth) if birth == expected_birth => {
                    return Err(Error::agent_conflict("release native scratch", "create owner is still active"));
                }
                None if crate::process::is_alive(pid) => {
                    return Err(Error::agent_conflict("release native scratch", "create owner identity is unknown"));
                }
                _ => {}
            }
        }
        return Ok(ProcessExit::NotStarted);
    };
    match launch_state(launch) {
        LaunchState::Reaped => Ok(ProcessExit::Reaped),
        LaunchState::KernelExitConfirmed => Ok(ProcessExit::KernelExitConfirmed),
        LaunchState::Running => Err(Error::agent_conflict("release native scratch", "exact VMM process is still running")),
        LaunchState::Pending if launch.pid.is_none() => Ok(ProcessExit::NotStarted),
        LaunchState::Pending | LaunchState::Unknown => Err(Error::agent_conflict("release native scratch", "VMM process exit is unknown")),
    }
}

fn quarantine_path(machine_name: &str, scratch_id: &str, incarnation: &str) -> PathBuf {
    vm_cache_root().join(format!(".native-scratch-retire-{}-{scratch_id}-{incarnation}", vm_dir_hash(machine_name)))
}

fn release_receipt(machine_name: &str, identity: &NativeScratchIdentity, process: ProcessExit) -> ScratchReleaseReceipt {
    ScratchReleaseReceipt {
        kind: "smolvm-native-scratch-release",
        schema: PROTOCOL_VERSION,
        scratch_id: identity.scratch_id.clone(),
        machine_name: machine_name.to_owned(),
        incarnation: identity.incarnation.clone(),
        plan_digest: identity.plan_digest.clone(),
        process,
        native_record: IncarnationAbsence::AbsentForIncarnation,
        allocation: IncarnationAbsence::AbsentForIncarnation,
        retirement_control: RetainedControl { kind: "retained", byte_length: "4096".to_owned() },
    }
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct StartReadyReceipt<'a> {
    kind: &'static str,
    schema: u8,
    scratch_id: &'a str,
    machine_name: &'a str,
    incarnation: &'a str,
    plan_digest: &'a str,
    launch_id: &'a str,
    pid: String,
    kernel_birth: String,
}

fn validate_request_identity(scratch_id: &str, plan_digest: &str) -> Result<()> {
    if !canonical_scratch_id(scratch_id) || !canonical_sha256(plan_digest) {
        return Err(Error::config("native scratch", "scratch id and plan digest must be canonical"));
    }
    Ok(())
}

fn canonical_future_path(path: &Path) -> Result<PathBuf> {
    let mut missing = Vec::new();
    let mut ancestor = path;
    loop {
        match fs::symlink_metadata(ancestor) {
            Ok(metadata) => {
                if metadata.file_type().is_symlink() || !metadata.is_dir() {
                    return Err(Error::agent("native scratch plan", "machine data path has a non-directory ancestor"));
                }
                let mut canonical = ancestor
                    .canonicalize()
                    .map_err(|error| Error::agent("native scratch plan", error.to_string()))?;
                for component in missing.iter().rev() {
                    canonical.push(component);
                }
                return Ok(canonical);
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let component = ancestor.file_name().ok_or_else(|| {
                    Error::agent("native scratch plan", "machine data path has no existing ancestor")
                })?;
                missing.push(component.to_os_string());
                ancestor = ancestor.parent().ok_or_else(|| {
                    Error::agent("native scratch plan", "machine data path has no existing ancestor")
                })?;
            }
            Err(error) => return Err(Error::agent("native scratch plan", error.to_string())),
        }
    }
}

fn validate_real_directory(path: &Path) -> Result<()> {
    let metadata = fs::symlink_metadata(path)
        .map_err(|error| Error::agent("inspect native scratch directory", error.to_string()))?;
    if !metadata.is_dir() || metadata.file_type().is_symlink() {
        return Err(Error::agent_conflict("inspect native scratch directory", "path is not a real directory"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
            return Err(Error::agent_conflict("inspect native scratch directory", "directory ownership or permissions are invalid"));
        }
    }
    Ok(())
}

fn validate_cache_root() -> Result<bool> {
    let path = vm_cache_root();
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(Error::agent("inspect native scratch root", error.to_string())),
    };
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(Error::agent_conflict("inspect native scratch root", "cache root is not a real directory"));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o022 != 0 {
            return Err(Error::agent_conflict("inspect native scratch root", "cache root ownership or write permissions are invalid"));
        }
    }
    Ok(true)
}

fn sync_directory(path: &Path) -> Result<()> {
    File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| Error::agent("sync native scratch directory", error.to_string()))
}

fn write_new_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let bytes = serde_json::to_vec(value)
        .map_err(|error| Error::agent("serialize native scratch control", error.to_string()))?;
    if bytes.len() > 16 * 1024 {
        return Err(Error::agent("write native scratch control", "control file exceeds its byte bound"));
    }
    #[cfg(unix)]
    let mut file = {
        use std::os::unix::fs::OpenOptionsExt;
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|error| Error::agent("create native scratch control", error.to_string()))?
    };
    #[cfg(not(unix))]
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(path)
        .map_err(|error| Error::agent("create native scratch control", error.to_string()))?;
    file.write_all(&bytes)
        .and_then(|_| file.sync_all())
        .map_err(|error| Error::agent("write native scratch control", error.to_string()))
}

fn replace_json(path: &Path, value: &impl Serialize) -> Result<()> {
    let parent = path.parent().ok_or_else(|| Error::agent("replace native scratch control", "control file has no parent"))?;
    validate_real_directory(parent)?;
    match fs::symlink_metadata(path) {
        Ok(metadata) if !metadata.is_file() || metadata.file_type().is_symlink() => {
            return Err(Error::agent_conflict("replace native scratch control", "existing control path is not a regular file"));
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(Error::agent("inspect native scratch control", error.to_string())),
        Ok(_) => {}
    }
    let temp = parent.join(format!(".native-scratch-write-{}", random_token()?));
    let result = (|| {
        write_new_json(&temp, value)?;
        fs::rename(&temp, path)
            .map_err(|error| Error::agent("publish native scratch control", error.to_string()))?;
        sync_directory(parent)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temp);
    }
    result
}

fn random_token() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|error| Error::agent("create native scratch identity", error.to_string()))?;
    Ok(hex::encode(bytes))
}

#[cfg(unix)]
fn rename_noreplace(source: &Path, destination: &Path) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    let source = std::ffi::CString::new(source.as_os_str().as_bytes())
        .map_err(|_| Error::config("rename native scratch path", "source path contains a null byte"))?;
    let destination = std::ffi::CString::new(destination.as_os_str().as_bytes())
        .map_err(|_| Error::config("rename native scratch path", "destination path contains a null byte"))?;
    #[cfg(target_os = "linux")]
    let result = unsafe {
        libc::syscall(
            libc::SYS_renameat2,
            libc::AT_FDCWD,
            source.as_ptr(),
            libc::AT_FDCWD,
            destination.as_ptr(),
            1u32,
        )
    };
    #[cfg(target_os = "macos")]
    let result = unsafe {
        libc::renameatx_np(
            libc::AT_FDCWD,
            source.as_ptr(),
            libc::AT_FDCWD,
            destination.as_ptr(),
            libc::RENAME_EXCL,
        )
    };
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    let result = return Err(Error::config("rename native scratch path", "no-replace rename is unsupported on this host"));
    if result == 0 {
        Ok(())
    } else {
        let error = std::io::Error::last_os_error();
        if error.kind() == std::io::ErrorKind::AlreadyExists {
            Err(Error::agent_conflict("rename native scratch path", "destination already exists"))
        } else {
            Err(Error::agent("rename native scratch path", error.to_string()))
        }
    }
}

#[cfg(not(unix))]
fn rename_noreplace(_source: &Path, _destination: &Path) -> Result<()> {
    Err(Error::config("rename native scratch path", "managed scratch requires a Unix host"))
}

fn control_directory() -> PathBuf {
    vm_cache_root().join(CONTROL_DIRECTORY)
}

fn marker_path(machine_name: &str) -> PathBuf {
    control_directory().join(format!("{}{}", vm_dir_hash(machine_name), MARKER_SUFFIX))
}

fn replace_marker(machine_name: &str, marker: &ScratchMarker) -> Result<()> {
    replace_json(&marker_path(machine_name), marker)
}

fn lock_path(machine_name: &str) -> PathBuf {
    control_directory().join(format!("{}.lock", vm_dir_hash(machine_name)))
}

fn ledger_path(machine_name: &str) -> PathBuf {
    control_directory().join(format!("{}.json", vm_dir_hash(machine_name)))
}

#[cfg(unix)]
pub(crate) struct ScratchLock {
    file: File,
}

pub(crate) enum LockAcquire {
    Missing,
    Busy,
    Held(ScratchLock),
}

#[cfg(unix)]
impl ScratchLock {
    pub(crate) fn acquire(machine_name: &str, exclusive: bool, create: bool) -> Result<LockAcquire> {
        use std::os::unix::fs::OpenOptionsExt;
        let path = lock_path(machine_name);
        if create {
            fs::create_dir_all(vm_cache_root())
                .map_err(|error| Error::agent("create native scratch root", error.to_string()))?;
            if !validate_cache_root()? {
                return Err(Error::agent("create native scratch control", "native cache root disappeared"));
            }
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700);
            match builder.create(control_directory()) {
                Ok(()) => {}
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {}
                Err(error) => return Err(Error::agent("create native scratch control directory", error.to_string())),
            }
            validate_real_directory(&control_directory())?;
        } else {
            if !validate_cache_root()? {
                return Ok(LockAcquire::Missing);
            }
            match fs::symlink_metadata(control_directory()) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(LockAcquire::Missing),
                Err(error) => return Err(Error::agent("inspect native scratch control directory", error.to_string())),
                Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_dir() => {
                    return Err(Error::agent_conflict("inspect native scratch control directory", "control path is not a real directory"));
                }
                Ok(_) => validate_real_directory(&control_directory())?,
            }
            match fs::symlink_metadata(&path) {
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(LockAcquire::Missing),
                Err(error) => return Err(Error::agent("inspect native scratch lock", error.to_string())),
                Ok(_) => {}
            }
        }
        let mut options = OpenOptions::new();
        options.read(true).write(true);
        if create {
            options.create(true).mode(0o600).custom_flags(libc::O_NOFOLLOW);
        } else {
            options.custom_flags(libc::O_NOFOLLOW);
        }
        let file = options
            .open(&path)
            .map_err(|error| Error::agent("open native scratch lock", error.to_string()))?;
        let metadata = file
            .metadata()
            .map_err(|error| Error::agent("inspect native scratch lock", error.to_string()))?;
        if !metadata.is_file() || metadata.len() != 0 {
            return Err(Error::agent("inspect native scratch lock", "lock path is not a regular file"));
        }
        use std::os::unix::fs::MetadataExt;
        if metadata.uid() != unsafe { libc::geteuid() } || metadata.mode() & 0o077 != 0 {
            return Err(Error::agent_conflict("inspect native scratch lock", "lock ownership or permissions are invalid"));
        }
        let operation = if exclusive { libc::LOCK_EX } else { libc::LOCK_SH };
        let result = unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&file), operation | libc::LOCK_NB) };
        if result != 0 {
            let error = std::io::Error::last_os_error();
            if error.raw_os_error() == Some(libc::EWOULDBLOCK) {
                return Ok(LockAcquire::Busy);
            }
            return Err(Error::agent("acquire native scratch lock", error.to_string()));
        }
        Ok(LockAcquire::Held(Self { file }))
    }

    pub(crate) fn raw_fd(&self) -> std::os::fd::RawFd {
        use std::os::fd::AsRawFd;
        self.file.as_raw_fd()
    }

    pub(crate) fn downgrade_to_shared(&mut self) -> Result<()> {
        let result = unsafe { libc::flock(std::os::fd::AsRawFd::as_raw_fd(&self.file), libc::LOCK_SH | libc::LOCK_NB) };
        if result != 0 {
            return Err(Error::agent("downgrade native scratch producer lock", std::io::Error::last_os_error().to_string()));
        }
        Ok(())
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;
    use crate::config::VmRecord;
    use std::sync::{Mutex, MutexGuard};
    use std::os::unix::fs::MetadataExt;

    static ENVIRONMENT: Mutex<()> = Mutex::new(());

    struct PrivateDirectories {
        _guard: MutexGuard<'static, ()>,
        _root: tempfile::TempDir,
        old_home: Option<std::ffi::OsString>,
        old_cache: Option<std::ffi::OsString>,
        old_data: Option<std::ffi::OsString>,
    }

    impl PrivateDirectories {
        fn new() -> Self {
            let guard = ENVIRONMENT.lock().unwrap();
            let work = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.work/tmp");
            fs::create_dir_all(&work).unwrap();
            let root = tempfile::tempdir_in(work).unwrap();
            let cache = root.path().join("cache");
            let data = root.path().join("data");
            fs::create_dir_all(&cache).unwrap();
            fs::create_dir_all(&data).unwrap();
            let old_home = std::env::var_os("HOME");
            let old_cache = std::env::var_os("XDG_CACHE_HOME");
            let old_data = std::env::var_os("XDG_DATA_HOME");
            std::env::set_var("HOME", root.path());
            std::env::set_var("XDG_CACHE_HOME", cache);
            std::env::set_var("XDG_DATA_HOME", data);
            Self {
                _guard: guard,
                _root: root,
                old_home,
                old_cache,
                old_data,
            }
        }
    }

    impl Drop for PrivateDirectories {
        fn drop(&mut self) {
            match self.old_home.take() {
                Some(value) => std::env::set_var("HOME", value),
                None => std::env::remove_var("HOME"),
            }
            match self.old_cache.take() {
                Some(value) => std::env::set_var("XDG_CACHE_HOME", value),
                None => std::env::remove_var("XDG_CACHE_HOME"),
            }
            match self.old_data.take() {
                Some(value) => std::env::set_var("XDG_DATA_HOME", value),
                None => std::env::remove_var("XDG_DATA_HOME"),
            }
        }
    }

    fn input<'a>(machine_name: &'a str, scratch_id: &'a str) -> ScratchPlanInput<'a> {
        ScratchPlanInput {
            machine_name,
            scratch_id,
            storage_bytes: 16 * 1024 * 1024,
            overlay_bytes: 8 * 1024 * 1024,
            ram_bytes: 1024 * 1024,
            activation_effect_budget_bytes: 64 * 1024 * 1024,
            capture_effect_budget_bytes: 64 * 1024 * 1024,
            retained_input_checkpoint_bytes: 0,
            source_digest: None,
        }
    }

    fn allocation_identity(receipt: &ScratchPlanReceipt) -> NativeScratchIdentity {
        NativeScratchIdentity {
            scratch_id: receipt.scratch_id.clone(),
            incarnation: receipt.incarnation.clone(),
            plan_digest: receipt.plan_digest.clone(),
        }
    }

    fn allocate(
        input: ScratchPlanInput<'_>,
        identity: &NativeScratchIdentity,
    ) -> ScratchAllocation {
        let lock = acquire_create_lock(input.machine_name).unwrap();
        create_allocation(input, identity.clone(), "reservation-token".into(), lock).unwrap()
    }

    fn insert_claim(machine_name: &str, identity: &NativeScratchIdentity) {
        let mut record = VmRecord::new(machine_name.to_owned(), 1, 1, vec![], vec![], false);
        record.native_scratch = Some(identity.clone());
        let db = SmolvmDb::open().unwrap();
        let token = SmolvmDb::create_reservation_token();
        assert!(db.reserve_vm_create(machine_name, &token).unwrap());
        assert!(db.commit_reserved_vm(machine_name, &token, &record).unwrap());
    }

    fn retire_creator_marker(machine_name: &str) {
        let mut marker = read_marker(machine_name).unwrap().unwrap();
        marker.create_reservation = None;
        replace_marker(machine_name, &marker).unwrap();
    }

    #[test]
    fn owned_scratch_fences_producers_foreign_paths_and_stale_retirement() {
        let _directories = PrivateDirectories::new();
        let scratch_id = "123e4567-e89b-42d3-a456-426614174000";
        let machine_name = "active-producer";
        let planned = plan(input(machine_name, scratch_id)).unwrap();
        assert!(matches!(planned.state, ScratchPlanState::Absent));
        let identity = allocation_identity(&planned);
        let allocation = allocate(input(machine_name, scratch_id), &identity);
        let payload_path = vm_data_dir(machine_name);
        assert!(marker_path(machine_name).exists());
        assert!(!payload_path.join(".native-scratch-owner.json").exists());
        let durable_marker = read_marker(machine_name).unwrap().unwrap();
        assert_eq!(durable_marker.activation_effect_budget_bytes, (64 * 1024 * 1024u64).to_string());
        assert_eq!(durable_marker.capture_effect_budget_bytes, (64 * 1024 * 1024u64).to_string());
        insert_claim(machine_name, &identity);
        allocation.retain();
        retire_creator_marker(machine_name);

        let producer = acquire_supervised_start(machine_name, scratch_id, &identity.plan_digest).unwrap();
        assert!(acquire_unclaimed_access(machine_name).is_err());
        assert!(producer.require_activation_budget(64 * 1024 * 1024).is_ok());
        assert!(producer.require_activation_budget(64 * 1024 * 1024 + 1).is_err());
        assert!(producer.require_capture_budget(64 * 1024 * 1024).is_ok());
        assert!(producer.require_capture_budget(64 * 1024 * 1024 + 1).is_err());
        let launch = new_launch().unwrap();
        publish_launch(machine_name, &identity, launch.clone()).unwrap();
        assert!(matches!(
            inspect(machine_name, scratch_id, &identity.plan_digest).unwrap().state,
            ScratchState::ProducerActive
        ));
        assert!(release(machine_name, scratch_id, &identity.plan_digest).is_err());
        let birth = crate::process::process_start_time(std::process::id() as crate::process::Pid).unwrap();
        publish_spawned_launch(
            machine_name,
            &identity,
            &launch.launch_id,
            std::process::id(),
            birth.saturating_add(1),
        )
        .unwrap();
        drop(producer);
        assert!(crate::process::is_alive(std::process::id() as crate::process::Pid));
        assert!(matches!(
            inspect(machine_name, scratch_id, &identity.plan_digest).unwrap().launches[0].state,
            LaunchState::KernelExitConfirmed
        ));
        release(machine_name, scratch_id, &identity.plan_digest).unwrap();
        assert!(!vm_data_dir(machine_name).exists());
        assert!(!marker_path(machine_name).exists());

        let next_plan = plan(input(machine_name, scratch_id)).unwrap();
        assert!(matches!(next_plan.state, ScratchPlanState::Absent));
        assert_eq!(next_plan.incarnation, "2");
        let next_identity = allocation_identity(&next_plan);
        let next_allocation = allocate(input(machine_name, scratch_id), &next_identity);
        insert_claim(machine_name, &next_identity);
        next_allocation.retain();
        retire_creator_marker(machine_name);
        assert!(release(machine_name, scratch_id, &identity.plan_digest).is_err());
        assert!(vm_data_dir(machine_name).exists());
        release(machine_name, scratch_id, &next_identity.plan_digest).unwrap();

        let foreign_name = "foreign-allocation";
        let foreign_path = vm_data_dir(foreign_name);
        fs::create_dir_all(&foreign_path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&foreign_path, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let sentinel = foreign_path.join("user-data");
        fs::write(&sentinel, b"preserve").unwrap();
        assert!(plan(input(foreign_name, scratch_id)).is_err());
        assert!(release(foreign_name, scratch_id, &identity.plan_digest).is_err());
        assert_eq!(fs::read(sentinel).unwrap(), b"preserve");
    }

    #[test]
    fn stale_release_on_retired_claim_preserves_foreign_path_and_ledger() {
        let _directories = PrivateDirectories::new();
        let machine_name = "retired-foreign-release";
        let scratch_id = "123e4567-e89b-42d3-a456-426614174010";
        let planned = plan(input(machine_name, scratch_id)).unwrap();
        let identity = allocation_identity(&planned);
        let allocation = allocate(input(machine_name, scratch_id), &identity);
        insert_claim(machine_name, &identity);
        allocation.retain();
        retire_creator_marker(machine_name);
        release(machine_name, scratch_id, &identity.plan_digest).unwrap();

        let path = vm_data_dir(machine_name);
        fs::create_dir_all(&path).unwrap();
        let sentinel = path.join("user-data");
        fs::write(&sentinel, b"preserve").unwrap();
        let directory = fs::symlink_metadata(&path).unwrap();
        #[cfg(unix)]
        let directory_identity = {
            use std::os::unix::fs::MetadataExt;
            (directory.dev(), directory.ino())
        };
        let retired_ledger = fs::read(ledger_path(machine_name)).unwrap();

        assert!(release(machine_name, scratch_id, &identity.plan_digest).is_err());
        assert_eq!(fs::read(sentinel).unwrap(), b"preserve");
        assert_eq!(fs::read(ledger_path(machine_name)).unwrap(), retired_ledger);
        #[cfg(unix)]
        {
            use std::os::unix::fs::MetadataExt;
            let after = fs::symlink_metadata(&path).unwrap();
            assert_eq!((after.dev(), after.ino()), directory_identity);
        }

        fs::remove_dir_all(&path).unwrap();
        let next_id = "123e4567-e89b-42d3-a456-426614174011";
        let next_plan = plan(input(machine_name, next_id)).unwrap();
        assert!(matches!(next_plan.state, ScratchPlanState::Absent));
        let next_identity = allocation_identity(&next_plan);
        let next_allocation = allocate(input(machine_name, next_id), &next_identity);
        insert_claim(machine_name, &next_identity);
        next_allocation.retain();
        retire_creator_marker(machine_name);
        release(machine_name, next_id, &next_identity.plan_digest).unwrap();
    }

    #[test]
    fn orphaned_staging_allocation_without_record_is_recovered_exactly() {
        let _directories = PrivateDirectories::new();
        let machine_name = "orphaned-staging";
        let scratch_id = "123e4567-e89b-42d3-a456-426614174001";
        let planned = plan(input(machine_name, scratch_id)).unwrap();
        let identity = allocation_identity(&planned);
        let lock = acquire_create_lock(machine_name).unwrap();
        let path = staging_path(machine_name, scratch_id);
        #[cfg(unix)]
        {
            use std::os::unix::fs::DirBuilderExt;
            let mut builder = fs::DirBuilder::new();
            builder.mode(0o700).create(&path).unwrap();
        }
        #[cfg(not(unix))]
        fs::create_dir(&path).unwrap();
        let metadata = fs::symlink_metadata(&path).unwrap();
        #[cfg(unix)]
        let (device, inode) = {
            use std::os::unix::fs::MetadataExt;
            (metadata.dev(), metadata.ino())
        };
        #[cfg(not(unix))]
        let (device, inode) = (0, 0);
        let marker = ScratchMarker {
            schema: OWNER_MARKER_VERSION,
            machine_name: machine_name.to_owned(),
            identity: identity.clone(),
            data_directory_device: Some(device),
            data_directory_inode: Some(inode),
            data_directory_owner_uid: Some(metadata.uid()),
            data_directory_owner_gid: Some(metadata.gid()),
            payload_owner_transfer: None,
            storage_disk_bytes: input(machine_name, scratch_id).storage_bytes.to_string(),
            overlay_disk_bytes: input(machine_name, scratch_id).overlay_bytes.to_string(),
            ram_bytes: input(machine_name, scratch_id).ram_bytes.to_string(),
            activation_effect_budget_bytes: input(machine_name, scratch_id).activation_effect_budget_bytes.to_string(),
            capture_effect_budget_bytes: input(machine_name, scratch_id).capture_effect_budget_bytes.to_string(),
            create_reservation: Some(CreateReservationIdentity {
                token: "crashed-creator".into(),
                pid: 2_147_483_647,
                kernel_birth: "1".into(),
            }),
            launch: None,
        };
        write_new_json(&marker_path(machine_name), &marker).unwrap();
        drop(lock);

        let released = release(machine_name, scratch_id, &identity.plan_digest).unwrap();
        assert!(matches!(released.process, ProcessExit::NotStarted));
        assert!(!path.exists());
        assert!(SmolvmDb::open().unwrap().get_vm(machine_name).unwrap().is_none());
    }

    #[test]
    fn legacy_directory_permissions_do_not_create_a_scratch_claim() {
        let _directories = PrivateDirectories::new();
        let machine_name = "legacy-readable";
        let path = vm_data_dir(machine_name);
        fs::create_dir_all(&path).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o755)).unwrap();
        }
        assert!(read_marker(machine_name).unwrap().is_none());
        drop(acquire_unclaimed_access(machine_name).unwrap());
        assert!(path.exists());
        let legacy_marker = path.join(LEGACY_MARKER_FILE);
        fs::write(&legacy_marker, b"unrecognized owner state").unwrap();
        assert!(acquire_unclaimed_access(machine_name).is_err());
        assert_eq!(fs::read(&legacy_marker).unwrap(), b"unrecognized owner state");
    }

    #[test]
    fn legacy_access_holds_shared_lock_until_the_effect_finishes() {
        let _directories = PrivateDirectories::new();
        let machine_name = "legacy-access-lock";
        let guard = acquire_unclaimed_access(machine_name).unwrap();
        assert!(matches!(
            ScratchLock::acquire(machine_name, true, false).unwrap(),
            LockAcquire::Busy
        ));
        drop(guard);
        assert!(matches!(
            ScratchLock::acquire(machine_name, true, false).unwrap(),
            LockAcquire::Held(_)
        ));
    }

    #[test]
    fn planning_an_absent_machine_does_not_create_database_or_data_directories() {
        let _directories = PrivateDirectories::new();
        let machine_name = "read-only-plan";
        let database = SmolvmDb::default_path().unwrap();
        let planned = plan(input(
            machine_name,
            "123e4567-e89b-42d3-a456-426614174004",
        ))
        .unwrap();
        assert!(matches!(planned.state, ScratchPlanState::Absent));
        assert!(!database.exists());
        assert!(!database.parent().unwrap().exists());
        assert!(!vm_data_dir(machine_name).exists());
        assert!(!control_directory().exists());
    }

    #[test]
    fn claimed_marker_without_a_database_record_fences_legacy_open_without_initializing_db() {
        let _directories = PrivateDirectories::new();
        let machine_name = "claimed-before-record";
        let scratch_id = "123e4567-e89b-42d3-a456-426614174006";
        let planned = plan(input(machine_name, scratch_id)).unwrap();
        let identity = allocation_identity(&planned);
        drop(allocate(input(machine_name, scratch_id), &identity));
        let database = SmolvmDb::default_path().unwrap();
        assert!(!database.exists());
        assert!(crate::agent::AgentManager::for_vm(machine_name).is_err());
        assert!(!database.exists());
        assert!(marker_path(machine_name).exists());
        assert!(vm_data_dir(machine_name).exists());
        fs::remove_file(marker_path(machine_name)).unwrap();
        insert_claim(machine_name, &identity);
        assert!(acquire_unclaimed_access(machine_name).is_err());
        assert!(vm_data_dir(machine_name).exists());
    }

    #[test]
    fn dropping_failed_create_retains_owned_payload_for_strict_release() {
        let _directories = PrivateDirectories::new();
        let machine_name = "failed-create-retained";
        let scratch_id = "123e4567-e89b-42d3-a456-426614174002";
        let planned = plan(input(machine_name, scratch_id)).unwrap();
        let identity = allocation_identity(&planned);
        let payload = vm_data_dir(machine_name);
        drop(allocate(input(machine_name, scratch_id), &identity));
        assert!(payload.exists());
        assert!(marker_path(machine_name).exists());
        retire_creator_marker(machine_name);
        release(machine_name, scratch_id, &identity.plan_digest).unwrap();
        assert!(!payload.exists());
        assert!(!marker_path(machine_name).exists());
    }

    #[test]
    fn release_preserves_an_unbound_staging_directory() {
        let _directories = PrivateDirectories::new();
        let machine_name = "unbound-staging";
        let scratch_id = "123e4567-e89b-42d3-a456-426614174007";
        let planned = plan(input(machine_name, scratch_id)).unwrap();
        let identity = allocation_identity(&planned);
        let lock = acquire_create_lock(machine_name).unwrap();
        let marker = ScratchMarker {
            schema: OWNER_MARKER_VERSION,
            machine_name: machine_name.to_owned(),
            identity: identity.clone(),
            data_directory_device: None,
            data_directory_inode: None,
            data_directory_owner_uid: None,
            data_directory_owner_gid: None,
            payload_owner_transfer: None,
            storage_disk_bytes: input(machine_name, scratch_id).storage_bytes.to_string(),
            overlay_disk_bytes: input(machine_name, scratch_id).overlay_bytes.to_string(),
            ram_bytes: input(machine_name, scratch_id).ram_bytes.to_string(),
            activation_effect_budget_bytes: input(machine_name, scratch_id).activation_effect_budget_bytes.to_string(),
            capture_effect_budget_bytes: input(machine_name, scratch_id).capture_effect_budget_bytes.to_string(),
            create_reservation: Some(CreateReservationIdentity {
                token: "interrupted-creator".into(),
                pid: 2_147_483_647,
                kernel_birth: "1".into(),
            }),
            launch: None,
        };
        write_new_json(&marker_path(machine_name), &marker).unwrap();
        let path = staging_path(machine_name, scratch_id);
        fs::create_dir(&path).unwrap();
        let sentinel = path.join("foreign-data");
        fs::write(&sentinel, b"preserve").unwrap();
        drop(lock);

        let inspected = inspect(machine_name, scratch_id, &identity.plan_digest).unwrap();
        assert!(matches!(inspected.state, ScratchState::Unknown));
        assert!(release(machine_name, scratch_id, &identity.plan_digest).is_err());
        assert_eq!(fs::read(sentinel).unwrap(), b"preserve");
        assert!(marker_path(machine_name).exists());
    }

    #[test]
    fn payload_owner_recording_accepts_only_the_marked_target_owner() {
        let _directories = PrivateDirectories::new();
        let machine_name = "payload-owner-transfer";
        let scratch_id = "123e4567-e89b-42d3-a456-426614174008";
        let planned = plan(input(machine_name, scratch_id)).unwrap();
        let identity = allocation_identity(&planned);
        let allocation = allocate(input(machine_name, scratch_id), &identity);
        let path = vm_data_dir(machine_name);
        let metadata = fs::symlink_metadata(&path).unwrap();
        begin_payload_owner_transfer(machine_name, &identity, metadata.uid(), metadata.gid()).unwrap();
        let mut marker = read_marker(machine_name).unwrap().unwrap();
        assert_eq!(marker.payload_owner_transfer, Some(PayloadOwnerTransfer { uid: metadata.uid(), gid: metadata.gid() }));
        marker.data_directory_owner_uid = Some(metadata.uid() ^ 1);
        replace_marker(machine_name, &marker).unwrap();

        assert!(record_payload_owner(machine_name, &identity, metadata.uid(), metadata.gid()).is_ok());
        let recorded = read_marker(machine_name).unwrap().unwrap();
        assert_eq!(recorded.data_directory_owner_uid, Some(metadata.uid()));
        assert_eq!(recorded.data_directory_owner_gid, Some(metadata.gid()));
        assert!(recorded.payload_owner_transfer.is_none());

        let mut unauthorized = recorded.clone();
        unauthorized.payload_owner_transfer = Some(PayloadOwnerTransfer {
            uid: metadata.uid() ^ 1,
            gid: metadata.gid(),
        });
        replace_marker(machine_name, &unauthorized).unwrap();
        assert!(record_payload_owner(
            machine_name,
            &identity,
            metadata.uid() ^ 1,
            metadata.gid(),
        )
        .is_err());
        let mut wrong_old_owner = recorded;
        wrong_old_owner.data_directory_owner_uid = Some(metadata.uid() ^ 1);
        wrong_old_owner.payload_owner_transfer = None;
        replace_marker(machine_name, &wrong_old_owner).unwrap();
        assert!(begin_payload_owner_transfer(
            machine_name,
            &identity,
            metadata.uid(),
            metadata.gid(),
        )
        .is_err());
        drop(allocation);
    }

    #[test]
    fn generic_upsert_obeys_create_reservations_and_claim_markers() {
        let _directories = PrivateDirectories::new();
        let db = SmolvmDb::open().unwrap();
        let reserved_name = "reserved-upsert";
        let reserved_token = SmolvmDb::create_reservation_token();
        assert!(db.reserve_vm_create(reserved_name, &reserved_token).unwrap());
        let reserved = VmRecord::new(reserved_name.to_owned(), 1, 1, vec![], vec![], false);
        assert!(db.insert_vm(reserved_name, &reserved).is_err());
        assert!(db.get_vm(reserved_name).unwrap().is_none());
        db.release_vm_create_reservation(reserved_name, &reserved_token).unwrap();

        let machine_name = "claimed-marker-upsert";
        let scratch_id = "123e4567-e89b-42d3-a456-426614174009";
        let planned = plan(input(machine_name, scratch_id)).unwrap();
        let identity = allocation_identity(&planned);
        let token = SmolvmDb::create_reservation_token();
        assert!(db.reserve_vm_create(machine_name, &token).unwrap());
        let lock = acquire_create_lock(machine_name).unwrap();
        let allocation = create_allocation(input(machine_name, scratch_id), identity.clone(), token.clone(), lock).unwrap();
        db.release_vm_create_reservation(machine_name, &token).unwrap();
        drop(allocation);
        let stale_unclaimed = VmRecord::new(machine_name.to_owned(), 1, 1, vec![], vec![], false);
        assert!(db.insert_vm(machine_name, &stale_unclaimed).is_err());
        assert!(db.get_vm(machine_name).unwrap().is_none());
        retire_creator_marker(machine_name);
        release(machine_name, scratch_id, &identity.plan_digest).unwrap();
    }

    #[test]
    fn retirement_fence_recovers_after_payload_rename() {
        let _directories = PrivateDirectories::new();
        let machine_name = "retire-after-rename";
        let scratch_id = "123e4567-e89b-42d3-a456-426614174003";
        let planned = plan(input(machine_name, scratch_id)).unwrap();
        let identity = allocation_identity(&planned);
        let allocation = allocate(input(machine_name, scratch_id), &identity);
        insert_claim(machine_name, &identity);
        allocation.retain();
        retire_creator_marker(machine_name);
        let marker = read_marker(machine_name).unwrap().unwrap();
        let process = process_exit(&marker).unwrap();
        let retirement = Retirement {
            incarnation: identity.incarnation.clone(),
            scratch_id: identity.scratch_id.clone(),
            plan_digest: identity.plan_digest.clone(),
            process,
            data_directory_device: marker.data_directory_device,
            data_directory_inode: marker.data_directory_inode,
        };
        let mut ledger = read_ledger(machine_name).unwrap();
        ledger.retiring = Some(retirement);
        replace_json(&ledger_path(machine_name), &ledger).unwrap();
        let final_path = vm_data_dir(machine_name);
        let quarantine = quarantine_path(machine_name, scratch_id, &identity.incarnation);
        rename_noreplace(&final_path, &quarantine).unwrap();
        release(machine_name, scratch_id, &identity.plan_digest).unwrap();
        assert!(!quarantine.exists());
        assert!(!marker_path(machine_name).exists());
    }

    #[test]
    fn pending_launch_cannot_be_released_while_supervisor_owns_the_gate() {
        let _directories = PrivateDirectories::new();
        let machine_name = "pending-launch-gate";
        let scratch_id = "123e4567-e89b-42d3-a456-426614174005";
        let planned = plan(input(machine_name, scratch_id)).unwrap();
        let identity = allocation_identity(&planned);
        let allocation = allocate(input(machine_name, scratch_id), &identity);
        insert_claim(machine_name, &identity);
        allocation.retain();
        retire_creator_marker(machine_name);
        let producer = acquire_supervised_start(machine_name, scratch_id, &identity.plan_digest).unwrap();
        let launch = new_launch().unwrap();
        publish_launch(machine_name, &identity, launch).unwrap();
        assert!(release(machine_name, scratch_id, &identity.plan_digest).is_err());
        drop(producer);
        release(machine_name, scratch_id, &identity.plan_digest).unwrap();
        assert!(!vm_data_dir(machine_name).exists());
    }
}

#[cfg(unix)]
impl Drop for ScratchLock {
    fn drop(&mut self) {
        use std::os::fd::AsRawFd;
        unsafe {
            libc::flock(self.file.as_raw_fd(), libc::LOCK_UN);
        }
    }
}

#[cfg(not(unix))]
pub(crate) struct ScratchLock;

#[cfg(not(unix))]
impl ScratchLock {
    pub(crate) fn acquire(_machine_name: &str, _exclusive: bool, _create: bool) -> Result<LockAcquire> {
        Err(Error::config("native scratch", "managed scratch requires a Unix host"))
    }

    pub(crate) fn downgrade_to_shared(&mut self) -> Result<()> {
        Err(Error::config("native scratch", "managed scratch requires a Unix host"))
    }
}
