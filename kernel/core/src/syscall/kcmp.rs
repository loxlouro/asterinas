// SPDX-License-Identifier: MPL-2.0

use super::SyscallReturn;
use crate::{
    prelude::*,
    process::{Pid, UserNamespace, posix_thread::AsPosixThread, credentials::capabilities::CapSet},
    security::lsm::hooks as lsm_hooks,
};

const KCMP_VM: i32 = 1;

pub(super) fn sys_kcmp(
    pid1: Pid,
    pid2: Pid,
    type_: i32,
    _idx1: u64,
    _idx2: u64,
    ctx: &Context,
) -> Result<SyscallReturn> {
    debug!("pid1 = {}, pid2 = {}, type = {}", pid1, pid2, type_);

    if type_ != KCMP_VM {
        return Err(errno!(EINVAL, "unsupported kcmp type"));
    }

    if pid1 <= 0 || pid2 <= 0 {
        return Err(errno!(EINVAL, "invalid pid"));
    }

    let p1 = crate::process::pid_table::pid_table_mut()
        .get_process(pid1)
        .ok_or_else(|| errno!(ESRCH, "process not found"))?;
    let p2 = crate::process::pid_table::pid_table_mut()
        .get_process(pid2)
        .ok_or_else(|| errno!(ESRCH, "process not found"))?;

    // Permission check (simplified): allow if same uid or CAP_SYS_PTRACE.
    let caller_euid = ctx.posix_thread.credentials().euid();
    let t1 = p1.main_thread();
    let tp1 = t1.as_posix_thread().unwrap();
    let target1_uid = tp1.credentials().ruid();
    let t2 = p2.main_thread();
    let tp2 = t2.as_posix_thread().unwrap();
    let target2_uid = tp2.credentials().ruid();
    if (target1_uid != caller_euid || target2_uid != caller_euid)
        && lsm_hooks::on_capable(lsm_hooks::CapableContext::new(
            UserNamespace::get_init_singleton().as_ref(),
            ctx.posix_thread,
            CapSet::SYS_PTRACE,
        ))
        .is_err()
    {
        return Err(errno!(EPERM, "permission denied"));
    }

    let snap1 = p1.lock_vmar().snapshot();
    let snap2 = p2.lock_vmar().snapshot();

    if snap1.ptr_eq(&snap2) {
        Ok(SyscallReturn::Return(0))
    } else {
        Ok(SyscallReturn::Return(1))
    }
}
