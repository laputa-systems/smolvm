use std::io;

pub(crate) fn now_ns() -> io::Result<u64> {
    #[cfg(target_os = "linux")]
    {
        let mut value = libc::timespec { tv_sec: 0, tv_nsec: 0 };
        if unsafe { libc::clock_gettime(libc::CLOCK_BOOTTIME, &mut value) } != 0 {
            return Err(io::Error::last_os_error());
        }
        u64::try_from(value.tv_sec).ok().and_then(|seconds| seconds.checked_mul(1_000_000_000))
            .and_then(|base| u64::try_from(value.tv_nsec).ok().and_then(|nanos| base.checked_add(nanos)))
            .ok_or_else(|| io::Error::other("continuous clock overflow"))
    }
    #[cfg(target_os = "macos")]
    {
        #[repr(C)]
        struct Timebase { numer: u32, denom: u32 }
        unsafe extern "C" {
            fn mach_continuous_time() -> u64;
            fn mach_timebase_info(info: *mut Timebase) -> i32;
        }
        let mut scale = Timebase { numer: 0, denom: 0 };
        if unsafe { mach_timebase_info(&mut scale) } != 0 || scale.denom == 0 {
            return Err(io::Error::other("continuous clock unavailable"));
        }
        let nanos = u128::from(unsafe { mach_continuous_time() }) * u128::from(scale.numer) / u128::from(scale.denom);
        u64::try_from(nanos).map_err(|_| io::Error::other("continuous clock overflow"))
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    Err(io::Error::other("execution leases require a suspend-inclusive clock"))
}
