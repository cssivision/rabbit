pub mod addr;
pub mod cipher;
pub mod client;
pub mod config;
pub mod ffi;
pub mod server;

mod consts;
mod net;
mod resolver;
mod tcp;
mod tun;
mod udp;

use std::sync::Once;

use cfg_if::cfg_if;

/// Best-effort lift of the soft `RLIMIT_NOFILE` ceiling to `rlim_max` (or the largest
/// kernel-accepted target when `rlim_max == RLIM_INFINITY` / Darwin `kern.maxfilesperproc`).
pub(crate) fn raise_nofile_limit() {
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        // SAFETY: `rlim` is zero-initialized and passed to `getrlimit`/`setrlimit` for `RLIMIT_NOFILE`.
        unsafe {
            let mut rlim: libc::rlimit = std::mem::zeroed();
            if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) != 0 {
                return;
            }

            let try_raise = |desired: libc::rlim_t| -> bool {
                let capped = if rlim.rlim_max == libc::RLIM_INFINITY {
                    desired
                } else {
                    desired.min(rlim.rlim_max)
                };
                if rlim.rlim_cur >= capped {
                    return true;
                }
                let keep_max = libc::rlimit {
                    rlim_cur: capped,
                    rlim_max: rlim.rlim_max,
                };
                let clamp_max = libc::rlimit {
                    rlim_cur: capped,
                    rlim_max: capped,
                };
                if libc::setrlimit(libc::RLIMIT_NOFILE, &keep_max) == 0
                    || (rlim.rlim_max == libc::RLIM_INFINITY
                        && libc::setrlimit(libc::RLIMIT_NOFILE, &clamp_max) == 0)
                {
                    log::debug!("raised RLIMIT_NOFILE from {} to {capped}", rlim.rlim_cur);
                    return true;
                }
                false
            };

            if let Some(target) = preferred_nofile_target(rlim.rlim_max)
                && try_raise(target)
            {
                return;
            }

            for &target in consts::NOFILE_TARGETS {
                if try_raise(target as libc::rlim_t) {
                    return;
                }
            }
        }
    });
}

cfg_if! {
    if #[cfg(target_vendor = "apple")] {
        fn preferred_nofile_target(rlim_max: libc::rlim_t) -> Option<libc::rlim_t> {
            unsafe extern "C" {
                fn sysctlbyname(
                    name: *const libc::c_char,
                    oldp: *mut libc::c_void,
                    oldlenp: *mut libc::size_t,
                    newp: *mut libc::c_void,
                    newlen: libc::size_t,
                ) -> libc::c_int;
            }

            let mut nfile: libc::c_int = 0;
            let mut len: libc::size_t = std::mem::size_of_val(&nfile);
            let rc = unsafe {
                sysctlbyname(
                    c"kern.maxfilesperproc".as_ptr(),
                    (&raw mut nfile).cast(),
                    &raw mut len,
                    std::ptr::null_mut(),
                    0,
                )
            };
            if rc != 0 {
                return None;
            }
            let maxfiles = libc::rlim_t::try_from(nfile).ok().filter(|&n| n > 0)?;
            Some(if rlim_max == libc::RLIM_INFINITY {
                maxfiles
            } else {
                maxfiles.min(rlim_max)
            })
        }
    } else {
        fn preferred_nofile_target(rlim_max: libc::rlim_t) -> Option<libc::rlim_t> {
            (rlim_max != libc::RLIM_INFINITY).then_some(rlim_max)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn raise_nofile_limit_is_idempotent_and_valid() {
        raise_nofile_limit();
        raise_nofile_limit();
        // SAFETY: `rlim` is zero-initialized and read via `getrlimit`.
        unsafe {
            let mut rlim: libc::rlimit = std::mem::zeroed();
            assert_eq!(libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim), 0);
            assert!(rlim.rlim_cur > 0);
            cfg_if! {
                if #[cfg(target_os = "linux")] {
                    if rlim.rlim_max != libc::RLIM_INFINITY {
                        assert_eq!(rlim.rlim_cur, rlim.rlim_max);
                    }
                }
            }
        }
    }
}
