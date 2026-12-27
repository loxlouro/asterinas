// SPDX-License-Identifier: MPL-2.0

use super::SyscallReturn;
use ostd::mm::VmIo;
use crate::{
    prelude::*,
    process::{
        Pid,
        posix_thread::AsPosixThread,
        kill::check_signal_perm,
        signal::{
            c_types::siginfo_t,
            sig_num::SigNum,
            signals::{Signal, user::QueuedSignal},
        },
    },
};

pub(super) fn sys_rt_sigqueueinfo(
    tgid: Pid,
    sig: u8,
    uinfo_addr: Vaddr,
    ctx: &Context,
) -> Result<SyscallReturn> {
    debug!("tgid = {}, sig = {}, uinfo = {:#x}", tgid, sig, uinfo_addr);

    if tgid <= 0 {
        return Err(errno!(EINVAL, "invalid tgid"));
    }

    let sig_num = SigNum::try_from(sig)?;

    let process = crate::process::pid_table::pid_table_mut()
        .get_process(tgid)
        .ok_or_else(|| errno!(ESRCH, "the target process does not exist"))?;

    let target_thread = process.main_thread();
    let target_posix_thread = target_thread.as_posix_thread().unwrap();

    // Read the siginfo from user space.
    let mut info: siginfo_t = ctx.user_space().read_val(uinfo_addr)?;

    // Kernel-generated codes are not allowed from userspace.
    if info.si_code >= 0 {
        return Err(errno!(EPERM, "invalid si_code"));
    }

    check_signal_perm(target_posix_thread, ctx, Some(sig_num))?;

    // Normalize the siginfo.
    info.si_signo = sig_num.as_u8() as i32;
    info.si_code = -1; // SI_QUEUE
    info.set_pid_uid(ctx.process.pid(), ctx.posix_thread.credentials().ruid());

    let signal = Box::new(QueuedSignal::new(sig_num, info)) as Box<dyn Signal>;

    if process.pid() == ctx.process.pid() {
        ctx.posix_thread.enqueue_signal(signal);
    } else {
        target_posix_thread.enqueue_signal(signal);
    }

    Ok(SyscallReturn::Return(0))
}
