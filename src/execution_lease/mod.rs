mod clock;
mod state;
#[cfg(unix)]
pub(crate) mod monitor;
mod stream;

pub(crate) use stream::AgentStream;
#[cfg(unix)]
pub(crate) use monitor::{install_from_environment, current};

#[derive(Clone, Copy, Debug)]
pub struct LeaseSpec {
    pub window_ms: u64,
    pub limit_ms: u64,
}

#[derive(Debug, thiserror::Error)]
pub(crate) enum LeaseError {
    #[error("native execution authority is missing, expired, or unacknowledged")]
    Denied,
    #[error("invalid native execution admission response")]
    InvalidResponse,
    #[error("native execution control transport failed")]
    Transport(#[source] std::io::Error),
    #[error("native execution continuous clock failed")]
    Clock(#[source] std::io::Error),
}
