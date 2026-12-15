use clap::Args;
use sha2::{Digest, Sha256};
use smolvm::{Error, Result};
use smolvm_protocol::{StrictFileReadOutcome, StrictFileReadSpec};
use std::{fs::{File, OpenOptions}, io::Write, path::PathBuf};

/// Export one bounded regular file with a private trusted terminal result.
#[derive(Args, Debug)]
pub struct ReadFileCmd {
    #[arg(long)]
    name: String,
    #[arg(long)]
    execution_session: String,
    #[arg(long)]
    scratch_id: String,
    #[arg(long)]
    scratch_plan_digest: String,
    #[arg(long)]
    root: String,
    #[arg(long)]
    path: String,
    #[arg(long)]
    max_bytes: u64,
    #[arg(long)]
    execution_request: String,
    #[arg(long)]
    result_fd: i32,
    #[arg(long)]
    output: PathBuf,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct Witness<'a> {
    version: u8,
    kind: &'static str,
    request_id: &'a str,
    machine_name: &'a str,
    invocation_digest: String,
    outcome: StrictFileReadOutcome,
}

fn invalid(reason: &str) -> Error { Error::config("strict file read", reason) }

fn validate_output_name(output: &std::path::Path, request: &str) -> Result<()> {
    let name = output.file_name().ok_or_else(|| invalid("output requires a filename"))?;
    if name == std::ffi::OsStr::new(&format!(".niceforge-read-{request}.pending")) { return Err(invalid("output cannot use its reserved pending basename")); }
    Ok(())
}


impl ReadFileCmd {
    /// Execute the required-session file read and publish only a verified complete file.
    pub fn run(self) -> Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let spec = StrictFileReadSpec { root: self.root, path: self.path, max_bytes: self.max_bytes };
        spec.validate().map_err(|_| invalid("invalid canonical root, relative path or byte budget"))?;
        if !super::exec_result::canonical_request(&self.execution_request) { return Err(invalid("requires canonical lowercase request UUID")); }
        let parent = self.output.parent().filter(|path| !path.as_os_str().is_empty()).ok_or_else(|| invalid("output requires an explicit private parent directory"))?;
        validate_output_name(&self.output, &self.execution_request)?;
        let pending = parent.join(format!(".niceforge-read-{}.pending", self.execution_request));
        for path in [&self.output, &pending] {
            match std::fs::symlink_metadata(path) {
                Ok(_) => return Err(invalid("output or pending path already exists")),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {},
                Err(error) => return Err(error.into()),
            }
        }
        let mut result = super::exec_result::open_result_fd(self.result_fd)?;
        let (manager, mut client, _scratch_producer) = super::vm_common::connect_required_claimed(
            &Some(self.name.clone()),
            &self.execution_session,
            &self.scratch_id,
            &self.scratch_plan_digest,
        )?;
        manager.detach();
        let mut output = OpenOptions::new().write(true).create_new(true).mode(0o600).custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC).open(&pending)?;
        let record = smolvm::db::SmolvmDb::open()?.get_vm(&self.name)?.ok_or_else(|| Error::vm_not_found(&self.name))?;
        let outcome = client.read_file_strict(spec.clone(), smolvm::workload::machine_target(&record), &mut output)?;
        let parent_directory = File::open(parent)?;
        if matches!(&outcome, StrictFileReadOutcome::File { .. }) {
            output.flush()?; output.sync_all()?;
            std::fs::hard_link(&pending, &self.output)?;
            parent_directory.sync_all()?;
        }
        drop(output);
        std::fs::remove_file(&pending)?;
        parent_directory.sync_all()?;
        let invocation = serde_json::to_vec(&("native-read-file-v1", &spec.root, &spec.path, spec.max_bytes)).map_err(std::io::Error::other)?;
        let witness = Witness { version: 1, kind: "file-read", request_id: &self.execution_request, machine_name: &self.name, invocation_digest: format!("sha256:{:x}", Sha256::digest(invocation)), outcome };
        let mut bytes = serde_json::to_vec(&witness).map_err(std::io::Error::other)?; bytes.push(b'\n');
        if bytes.len() > 4096 { return Err(invalid("result exceeds 4096 bytes")); }
        result.write_all(&bytes)?; result.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reserved_pending_basename_cannot_become_visible_as_final_output() {
        let request = "01928b7a-1111-7000-8000-000000000001";
        let pending = PathBuf::from("private").join(format!(".niceforge-read-{request}.pending"));
        assert!(matches!(validate_output_name(&pending, request), Err(Error::Config { .. })));
        assert!(validate_output_name(std::path::Path::new("private/result"), request).is_ok());
    }
}
