use clap::Args;
use smolvm::{Error, Result};
use smolvm_protocol::{CpuStatus, MemoryStatus};
use std::io::Write;

#[derive(Args, Debug)]
pub struct GuestUsageCmd {
    #[arg(long)]
    name: String,
    #[arg(long)]
    execution_session: String,
    #[arg(long)]
    scratch_id: String,
    #[arg(long)]
    scratch_plan_digest: String,
}

#[derive(serde::Serialize)]
#[serde(rename_all = "camelCase")]
struct GuestUsage<'a> {
    kind: &'static str,
    schema: u8,
    machine_name: &'a str,
    memory_used_bytes: String,
    cpu_busy_ns: String,
}

fn render(machine_name: &str, memory: &MemoryStatus, cpu: &CpuStatus) -> Result<Vec<u8>> {
    let usage = GuestUsage {
        kind: "smolvm-guest-usage",
        schema: 1,
        machine_name,
        memory_used_bytes: memory.used_bytes().to_string(),
        cpu_busy_ns: cpu.busy_ns.to_string(),
    };
    let mut bytes = serde_json::to_vec(&usage).map_err(|error| Error::config("guest usage", error.to_string()))?;
    bytes.push(b'\n');
    Ok(bytes)
}

impl GuestUsageCmd {
    pub fn run(self) -> Result<()> {
        let (manager, mut client, _scratch_producer) = super::vm_common::connect_required_claimed(
            &Some(self.name.clone()),
            &self.execution_session,
            &self.scratch_id,
            &self.scratch_plan_digest,
        )?;
        manager.detach();
        let memory = client.memory_status()?;
        let cpu = client.cpu_status()?;
        let bytes = render(&self.name, &memory, &cpu)?;
        let mut stdout = std::io::stdout().lock();
        stdout.write_all(&bytes)?;
        stdout.flush()?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_one_canonical_line_of_decimal_strings() {
        let memory = MemoryStatus {
            total_bytes: 1000,
            available_bytes: 400,
            ..MemoryStatus::default()
        };
        let cpu = CpuStatus { busy_ns: 18_446_744_073_709_551_615 };
        let bytes = render("nf-0123456789abcdef", &memory, &cpu).expect("renders");
        assert_eq!(
            String::from_utf8(bytes).expect("utf8"),
            "{\"kind\":\"smolvm-guest-usage\",\"schema\":1,\"machineName\":\"nf-0123456789abcdef\",\"memoryUsedBytes\":\"600\",\"cpuBusyNs\":\"18446744073709551615\"}\n"
        );
    }

    #[test]
    fn requires_the_exact_claim_and_session() {
        use clap::Parser;
        #[derive(Parser, Debug)]
        struct Wrapper {
            #[command(flatten)]
            command: GuestUsageCmd,
        }
        assert!(Wrapper::try_parse_from(["wrapper", "--name", "nf-0123456789abcdef"]).is_err());
        assert!(Wrapper::try_parse_from([
            "wrapper",
            "--name",
            "nf-0123456789abcdef",
            "--execution-session",
            "00000000000000000000000000000001",
            "--scratch-id",
            "00000000-0000-4000-8000-000000000001",
            "--scratch-plan-digest",
            "sha256:11",
        ])
        .is_ok());
    }
}
