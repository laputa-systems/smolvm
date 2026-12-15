#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct Challenge {
    pub session: [u8; 16],
    pub sequence: u64,
    pub token: [u8; 32],
    pub deadline_ns: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum StopReason {
    Expired,
    Revoked,
    Disconnected,
    InvalidFrame,
    ClockFailed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum AdmissionDenied {
    Unacknowledged,
    WrongSession,
    Stopped(StopReason),
}

#[derive(Debug)]
enum Authority {
    Initial(Challenge),
    Active {
        deadline_ns: u64,
        challenge_at_ns: u64,
        pending: Option<Challenge>,
    },
    Terminal(StopReason),
}

#[derive(Debug)]
pub(crate) struct Lease {
    session: [u8; 16],
    window_ns: u64,
    hard_deadline_ns: u64,
    next_sequence: u64,
    last_now_ns: u64,
    authority: Authority,
}

impl Lease {
    pub fn new(now_ns: u64, window_ms: u64, limit_ms: u64, session: [u8; 16], token: [u8; 32]) -> Option<(Self, Challenge)> {
        let window_ns = window_ms.checked_mul(1_000_000).filter(|value| *value >= 2)?;
        let hard_deadline_ns = now_ns.checked_add(limit_ms.checked_mul(1_000_000).filter(|value| *value > 0)?)?;
        let deadline_ns = now_ns.checked_add(window_ns)?.min(hard_deadline_ns);
        let challenge = Challenge { session, sequence: 0, token, deadline_ns };
        Some((Self { session, window_ns, hard_deadline_ns, next_sequence: 1, last_now_ns: now_ns, authority: Authority::Initial(challenge) }, challenge))
    }

    pub fn stop(&mut self, reason: StopReason) -> StopReason {
        if let Authority::Terminal(previous) = self.authority {
            return previous;
        }
        self.authority = Authority::Terminal(reason);
        reason
    }

    pub fn observe(&mut self, now_ns: u64) -> Result<(), StopReason> {
        if let Authority::Terminal(reason) = self.authority {
            return Err(reason);
        }
        if now_ns < self.last_now_ns {
            return Err(self.stop(StopReason::ClockFailed));
        }
        self.last_now_ns = now_ns;
        let deadline = match self.authority {
            Authority::Initial(challenge) => challenge.deadline_ns,
            Authority::Active { deadline_ns, .. } => deadline_ns,
            Authority::Terminal(reason) => return Err(reason),
        };
        if now_ns >= deadline {
            return Err(self.stop(StopReason::Expired));
        }
        Ok(())
    }

    pub fn acknowledge(&mut self, now_ns: u64, response: Challenge) -> Result<(), StopReason> {
        self.observe(now_ns)?;
        let expected = match self.authority {
            Authority::Initial(challenge) => Some(challenge),
            Authority::Active { pending, .. } => pending,
            Authority::Terminal(reason) => return Err(reason),
        };
        if expected != Some(response) {
            return Err(self.stop(StopReason::InvalidFrame));
        }
        self.authority = Authority::Active {
            deadline_ns: response.deadline_ns,
            challenge_at_ns: response.deadline_ns.saturating_sub(self.window_ns / 2),
            pending: None,
        };
        Ok(())
    }

    pub fn issue(&mut self, now_ns: u64, token: [u8; 32]) -> Result<Option<Challenge>, StopReason> {
        self.observe(now_ns)?;
        if let Authority::Active { deadline_ns, challenge_at_ns, pending: None } = self.authority {
            if now_ns >= challenge_at_ns && deadline_ns < self.hard_deadline_ns {
                let Some(sequence) = self.next_sequence.checked_add(1) else {
                    return Err(self.stop(StopReason::InvalidFrame));
                };
                let deadline_ns = now_ns.saturating_add(self.window_ns).min(self.hard_deadline_ns);
                let challenge = Challenge { session: self.session, sequence: self.next_sequence, token, deadline_ns };
                self.next_sequence = sequence;
                if let Authority::Active { ref mut pending, .. } = self.authority {
                    *pending = Some(challenge);
                }
                return Ok(Some(challenge));
            }
        }
        Ok(None)
    }

    pub fn admit(&mut self, now_ns: u64, session: [u8; 16]) -> Result<u64, AdmissionDenied> {
        self.observe(now_ns).map_err(AdmissionDenied::Stopped)?;
        if session != self.session {
            return Err(AdmissionDenied::WrongSession);
        }
        match self.authority {
            Authority::Initial(_) => Err(AdmissionDenied::Unacknowledged),
            Authority::Active { deadline_ns, .. } => Ok(deadline_ns),
            Authority::Terminal(reason) => Err(AdmissionDenied::Stopped(reason)),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lease() -> (Lease, Challenge) {
        Lease::new(0, 100, 1000, [1; 16], [2; 32]).unwrap()
    }

    #[test]
    fn unacknowledged_and_parent_authority_cannot_admit_a_command() {
        let (mut lease, challenge) = lease();
        assert_eq!(lease.admit(0, [1; 16]), Err(AdmissionDenied::Unacknowledged));
        lease.acknowledge(1, challenge).unwrap();
        assert_eq!(lease.admit(2, [9; 16]), Err(AdmissionDenied::WrongSession));
        let (mut child, _) = Lease::new(0, 100, 1000, [3; 16], [4; 32]).unwrap();
        assert_eq!(child.acknowledge(1, challenge), Err(StopReason::InvalidFrame));
    }

    #[test]
    fn queued_acknowledgement_cannot_rescue_expired_authority() {
        let (mut lease, first) = lease();
        lease.acknowledge(1, first).unwrap();
        let next = lease.issue(50_000_000, [3; 32]).unwrap().unwrap();
        assert_eq!(next.deadline_ns, 150_000_000);
        assert_eq!(lease.acknowledge(100_000_000, next), Err(StopReason::Expired));
        assert_eq!(lease.admit(100_000_001, [1; 16]), Err(AdmissionDenied::Stopped(StopReason::Expired)));
    }

    #[test]
    fn delayed_acknowledgement_keeps_the_native_issued_deadline() {
        let (mut lease, first) = lease();
        lease.acknowledge(1, first).unwrap();
        let next = lease.issue(50_000_000, [3; 32]).unwrap().unwrap();
        assert!(lease.issue(60_000_000, [4; 32]).unwrap().is_none());
        lease.acknowledge(90_000_000, next).unwrap();
        assert_eq!(lease.admit(149_999_999, [1; 16]), Ok(150_000_000));
        assert_eq!(lease.admit(150_000_000, [1; 16]), Err(AdmissionDenied::Stopped(StopReason::Expired)));
    }

    #[test]
    fn duplicate_or_guessed_future_acknowledgement_stops_the_lease() {
        let (mut lease, first) = lease();
        lease.acknowledge(1, first).unwrap();
        assert_eq!(lease.acknowledge(2, first), Err(StopReason::InvalidFrame));
        assert_eq!(lease.acknowledge(3, first), Err(StopReason::InvalidFrame));
    }

    #[test]
    fn revoke_and_clock_failure_are_irrevocable() {
        let (mut revoked, first) = lease();
        revoked.stop(StopReason::Revoked);
        assert_eq!(revoked.acknowledge(1, first), Err(StopReason::Revoked));
        let (mut clock, first) = lease();
        clock.acknowledge(5, first).unwrap();
        assert_eq!(clock.observe(4), Err(StopReason::ClockFailed));
        assert_eq!(clock.observe(6), Err(StopReason::ClockFailed));
    }

    #[test]
    fn hard_execution_deadline_cannot_be_renewed() {
        let (mut lease, first) = Lease::new(0, 100, 120, [1; 16], [2; 32]).unwrap();
        lease.acknowledge(1, first).unwrap();
        let next = lease.issue(50_000_000, [3; 32]).unwrap().unwrap();
        assert_eq!(next.deadline_ns, 120_000_000);
        lease.acknowledge(60_000_000, next).unwrap();
        assert!(lease.issue(70_000_000, [7; 32]).unwrap().is_none());
        assert_eq!(lease.admit(120_000_000, [1; 16]), Err(AdmissionDenied::Stopped(StopReason::Expired)));
    }
}
