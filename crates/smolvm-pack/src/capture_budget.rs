//! Cumulative logical-byte accounting for one checkpoint capture.

use std::io::{self, Write};

pub use smolvm_protocol::ByteBudget as CaptureBudget;

/// A writer that reserves each requested write before forwarding it.
pub struct BudgetWriter<W> {
    inner: W,
    budget: CaptureBudget,
}

impl<W> BudgetWriter<W> {
    /// Account writes to `inner` against `budget`.
    pub fn new(inner: W, budget: CaptureBudget) -> Self {
        Self { inner, budget }
    }

    /// Recover the wrapped writer after the writes complete.
    pub fn into_inner(self) -> W {
        self.inner
    }
}

#[cfg(test)]
mod tests {
    use super::{BudgetWriter, CaptureBudget};
    use std::io::Write;
    use std::num::NonZeroU64;

    #[test]
    fn writer_accepts_the_exact_limit_and_rejects_before_overflow_write() {
        let budget = CaptureBudget::new(NonZeroU64::new(5).unwrap());
        let mut writer = BudgetWriter::new(Vec::new(), budget.clone());
        writer.write_all(b"12345").unwrap();
        assert_eq!(writer.write(b"x").unwrap_err().kind(), std::io::ErrorKind::StorageFull);
        assert_eq!(writer.into_inner(), b"12345");
        assert_eq!(budget.used(), 5);
    }
}

impl<W: Write> Write for BudgetWriter<W> {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.budget.reserve(bytes.len() as u64)?;
        self.inner.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
