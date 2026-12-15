//! A cloneable cumulative counter for producer-created logical file extents.

use std::io;
use std::num::NonZeroU64;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

/// A finite allowance shared by a sequence of bounded write operations.
#[derive(Clone, Debug)]
pub struct ByteBudget {
    limit: NonZeroU64,
    used: Arc<AtomicU64>,
}

impl ByteBudget {
    /// Create a budget with a positive finite limit.
    pub fn new(limit: NonZeroU64) -> Self {
        Self {
            limit,
            used: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Reserve bytes before creating or extending a file.
    pub fn reserve(&self, bytes: u64) -> io::Result<()> {
        let mut used = self.used.load(Ordering::Relaxed);
        loop {
            let Some(next) = used.checked_add(bytes).filter(|next| *next <= self.limit.get())
            else {
                return Err(self.exceeded());
            };
            match self.used.compare_exchange_weak(
                used,
                next,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => return Ok(()),
                Err(current) => used = current,
            }
        }
    }

    /// Check an upcoming extent without consuming the allowance.
    pub fn ensure_available(&self, bytes: u64) -> io::Result<()> {
        let used = self.used.load(Ordering::Acquire);
        if used
            .checked_add(bytes)
            .is_some_and(|next| next <= self.limit.get())
        {
            Ok(())
        } else {
            Err(self.exceeded())
        }
    }

    /// Return the logical bytes already reserved.
    pub fn used(&self) -> u64 {
        self.used.load(Ordering::Acquire)
    }

    /// Return the positive finite limit.
    pub fn limit(&self) -> NonZeroU64 {
        self.limit
    }

    fn exceeded(&self) -> io::Error {
        io::Error::new(
            io::ErrorKind::StorageFull,
            format!("cumulative byte budget exceeds {} bytes", self.limit),
        )
    }
}

#[cfg(test)]
mod tests {
    use super::ByteBudget;
    use std::num::NonZeroU64;

    #[test]
    fn budget_accepts_exact_limit_and_does_not_refund() {
        let budget = ByteBudget::new(NonZeroU64::new(5).unwrap());
        budget.reserve(3).unwrap();
        budget.reserve(2).unwrap();
        assert_eq!(budget.reserve(1).unwrap_err().kind(), std::io::ErrorKind::StorageFull);
        assert_eq!(budget.used(), 5);
    }

    #[test]
    fn available_check_does_not_reserve() {
        let budget = ByteBudget::new(NonZeroU64::new(5).unwrap());
        budget.reserve(3).unwrap();
        budget.ensure_available(2).unwrap();
        assert!(budget.ensure_available(3).is_err());
        assert_eq!(budget.used(), 3);
    }
}
