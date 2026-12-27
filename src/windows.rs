//! Windows stand-ins for the Unix features rbw relies on.
//!
//! The agent listens on a named pipe instead of a Unix socket. The default pipe permissions let other users read,
//! so the pipe is created with an ACL for the current user only, and the client checks who owns it before talking.
use std::io::{Error, Result};
use std::os::windows::{ffi::OsStrExt as _, fs::OpenOptionsExt as _, io::AsRawHandle as _};
use windows_sys::Win32::{
    Foundation::{CloseHandle, LocalFree, SetHandleInformation, ERROR_PIPE_BUSY, HANDLE, HANDLE_FLAG_INHERIT},
    Security::{
        Authorization::{ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1, SE_KERNEL_OBJECT},
        GetTokenInformation, SetKernelObjectSecurity, TokenUser, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
        SECURITY_ATTRIBUTES, TOKEN_QUERY, TOKEN_USER,
    },
    Storage::FileSystem::SECURITY_IDENTIFICATION,
    System::{
        Console::{GetStdHandle, STD_ERROR_HANDLE, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE},
        Diagnostics::Debug::{SetErrorMode, SEM_NOGPFAULTERRORBOX},
        Memory::SetProcessWorkingSetSizeEx,
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
};

fn wide(s: &std::ffi::OsStr) -> Vec<u16> {
    s.encode_wide().chain([0]).collect()
}

fn sid_string(sid: PSID) -> Result<String> {
    let mut p: *mut u16 = std::ptr::null_mut();
    // safety: sid is valid for the call, and p is freed below
    unsafe {
        if ConvertSidToStringSidW(sid, &mut p) == 0 {
            return Err(Error::last_os_error());
        }
        let len = (0..).take_while(|i| *p.add(*i) != 0).count();
        let s = String::from_utf16_lossy(std::slice::from_raw_parts(p, len));
        LocalFree(p.cast());
        Ok(s)
    }
}

pub fn current_sid() -> Result<String> {
    let mut token: HANDLE = std::ptr::null_mut();
    // u64 keeps the buffer aligned for TOKEN_USER
    let mut buf = [0_u64; 32];
    let mut len = 0;
    // safety: the buffer outlives the pointer read from it
    unsafe {
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return Err(Error::last_os_error());
        }
        let size = u32::try_from(std::mem::size_of_val(&buf)).unwrap();
        let ok = GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast(), size, &mut len);
        let e = Error::last_os_error();
        CloseHandle(token);
        if ok == 0 {
            return Err(e);
        }
        sid_string((*buf.as_ptr().cast::<TOKEN_USER>()).User.Sid)
    }
}

/// A security descriptor built from SDDL text.
struct Descriptor(PSECURITY_DESCRIPTOR);
impl Descriptor {
    fn new(sddl: &str) -> Result<Self> {
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        let text = wide(sddl.as_ref());
        // safety: text is null terminated; sd is freed on drop
        if unsafe { ConvertStringSecurityDescriptorToSecurityDescriptorW(text.as_ptr(), SDDL_REVISION_1, &mut sd, std::ptr::null_mut()) } == 0 {
            return Err(Error::last_os_error());
        }
        Ok(Self(sd))
    }
}
impl Drop for Descriptor {
    fn drop(&mut self) {
        // safety: allocated by ConvertStringSecurityDescriptorToSecurityDescriptorW
        unsafe { LocalFree(self.0.cast()) };
    }
}

fn pipe_name() -> Result<String> {
    Ok(format!(r"\\.\pipe\{}-{}", crate::dirs::profile(), current_sid()?))
}

/// Creates one waiting end of the agent's pipe. `first` fails if anything already uses the name.
pub fn serve(first: bool) -> Result<tokio::net::windows::named_pipe::NamedPipeServer> {
    let sid = current_sid()?;
    let sd = Descriptor::new(&format!("O:{sid}D:P(A;;GA;;;{sid})"))?;
    let mut attrs = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(std::mem::size_of::<SECURITY_ATTRIBUTES>()).unwrap(),
        lpSecurityDescriptor: sd.0.cast(),
        bInheritHandle: 0,
    };
    // safety: attrs and sd are valid for the duration of the call
    unsafe {
        tokio::net::windows::named_pipe::ServerOptions::new()
            .first_pipe_instance(first)
            .reject_remote_clients(true)
            .create_with_security_attributes_raw(pipe_name()?, (&raw mut attrs).cast())
    }
}

/// Connects to the agent, refusing a pipe that another user created.
pub fn connect() -> Result<std::fs::File> {
    let name = pipe_name()?;
    let start = std::time::Instant::now();
    let pipe = loop {
        // SECURITY_IDENTIFICATION stops whoever is on the other end from acting as us
        match std::fs::OpenOptions::new().read(true).write(true).security_qos_flags(SECURITY_IDENTIFICATION).open(&name) {
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY.cast_signed()) && start.elapsed().as_secs() < 5 => {
                std::thread::sleep(std::time::Duration::from_millis(1));
            }
            r => break r?,
        }
    };
    let (mut owner, mut sd): (PSID, PSECURITY_DESCRIPTOR) = (std::ptr::null_mut(), std::ptr::null_mut());
    // safety: owner points into sd, which is freed after use
    let owner = unsafe {
        let e = GetSecurityInfo(pipe.as_raw_handle(), SE_KERNEL_OBJECT, OWNER_SECURITY_INFORMATION, &mut owner, std::ptr::null_mut(), std::ptr::null_mut(), std::ptr::null_mut(), &mut sd);
        if e != 0 {
            return Err(Error::from_raw_os_error(e.cast_signed()));
        }
        let s = sid_string(owner);
        LocalFree(sd.cast());
        s?
    };
    if owner != current_sid()? {
        return Err(Error::new(std::io::ErrorKind::PermissionDenied, "the agent's pipe belongs to another user"));
    }
    Ok(pipe)
}

/// Stops the background agent from holding on to the caller's output pipes, which would make the caller wait forever.
pub fn keep_stdio_private() {
    for h in [STD_INPUT_HANDLE, STD_OUTPUT_HANDLE, STD_ERROR_HANDLE] {
        // safety: harmless on null or invalid handles
        unsafe { SetHandleInformation(GetStdHandle(h), HANDLE_FLAG_INHERIT, 0) };
    }
}

/// Lets the user's other programs end or look up this process, but not read its memory.
pub fn protect_process() -> Result<()> {
    let sid = current_sid()?;
    // SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_TERMINATE. The OW entry removes the owner's implied right to undo this.
    let sd = Descriptor::new(&format!("D:P(A;;0x101001;;;{sid})(A;;0x101001;;;OW)"))?;
    // safety: sd is a valid descriptor
    unsafe {
        SetErrorMode(SEM_NOGPFAULTERRORBOX);
        if SetKernelObjectSecurity(GetCurrentProcess(), DACL_SECURITY_INFORMATION, sd.0) == 0 {
            return Err(Error::last_os_error());
        }
    }
    Ok(())
}

/// Windows only lets a process lock about 200 kB into memory unless it asks for more.
pub fn allow_locked_memory() -> Result<()> {
    // safety: plain call on our own process; flags 0 keeps the default limits soft
    if unsafe { SetProcessWorkingSetSizeEx(GetCurrentProcess(), 16 << 20, 256 << 20, 0) } == 0 {
        return Err(Error::last_os_error());
    }
    Ok(())
}
