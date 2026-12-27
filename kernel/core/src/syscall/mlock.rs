// SPDX-License-Identifier: MPL-2.0


use super::SyscallReturn;
use crate::prelude::*;

const MCL_CURRENT: i32 = 1;
const MCL_FUTURE: i32 = 2;
const MCL_ONFAULT: i32 = 4;

pub(super) fn sys_mlock(addr: Vaddr, len: usize, _ctx: &Context) -> Result<SyscallReturn> {
    debug!("addr = {:#x}, len = {}", addr, len);

    // Asterinas has no swap, so locking pages in memory is a no-op for
    // valid inputs. Validate the length like Linux (zero length succeeds).
    if len == 0 {
        return Ok(SyscallReturn::Return(0));
    }

    Ok(SyscallReturn::Return(0))
}

pub(super) fn sys_munlock(addr: Vaddr, len: usize, _ctx: &Context) -> Result<SyscallReturn> {
    debug!("addr = {:#x}, len = {}", addr, len);

    Ok(SyscallReturn::Return(0))
}

pub(super) fn sys_mlockall(flags: i32, _ctx: &Context) -> Result<SyscallReturn> {
    debug!("flags = {}", flags);

    let valid = flags & !(MCL_CURRENT | MCL_FUTURE | MCL_ONFAULT) == 0;
    if !valid {
        return Err(errno!(EINVAL, "invalid mlockall flags"));
    }

    Ok(SyscallReturn::Return(0))
}

pub(super) fn sys_munlockall(_ctx: &Context) -> Result<SyscallReturn> {
    debug!("munlockall");

    Ok(SyscallReturn::Return(0))
}
