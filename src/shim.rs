//! Shared helper of the sandbox session: the ConPTY engine used by `code-sbx shell`.
//! (The desktop shims were removed in M009 Step 5.)

use std::io::Write;
use std::mem::size_of;
use std::ptr::null_mut;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use windows_sys::Win32::Foundation::{HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, S_OK, SetHandleInformation};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::Console::{
    COORD, ClosePseudoConsole, CreatePseudoConsole, DISABLE_NEWLINE_AUTO_RETURN,
    ENABLE_ECHO_INPUT, ENABLE_LINE_INPUT, ENABLE_PROCESSED_INPUT, ENABLE_VIRTUAL_TERMINAL_INPUT,
    ENABLE_VIRTUAL_TERMINAL_PROCESSING, GetConsoleMode, GetConsoleScreenBufferInfo, GetStdHandle,
    HPCON, ResizePseudoConsole, CONSOLE_SCREEN_BUFFER_INFO, STD_INPUT_HANDLE, STD_OUTPUT_HANDLE,
    SetConsoleMode,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{GetExitCodeProcess, WaitForSingleObject};

use crate::{OwnedHandle, format_win32_error, last_win32_error};

struct OwnedPseudoConsole(HPCON);

impl Drop for OwnedPseudoConsole {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe {
                ClosePseudoConsole(self.0);
            }
        }
    }
}

struct ConsoleModeGuard {
    handle: HANDLE,
    original_mode: u32,
}

impl ConsoleModeGuard {
    fn enable(std_handle_id: u32, add_flags: u32, remove_flags: u32) -> Option<Self> {
        let h = unsafe { GetStdHandle(std_handle_id) };
        if h.is_null() || h == INVALID_HANDLE_VALUE {
            return None;
        }
        let mut mode = 0u32;
        if unsafe { GetConsoleMode(h, &raw mut mode) } == 0 {
            return None;
        }
        let new_mode = (mode | add_flags) & !remove_flags;
        if unsafe { SetConsoleMode(h, new_mode) } == 0 {
            return None;
        }
        Some(Self {
            handle: h,
            original_mode: mode,
        })
    }
}

impl Drop for ConsoleModeGuard {
    fn drop(&mut self) {
        unsafe {
            SetConsoleMode(self.handle, self.original_mode);
        }
    }
}

fn create_inheritable_pipe(inherit_read: bool, inherit_write: bool) -> Result<(OwnedHandle, OwnedHandle), String> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: null_mut(),
        bInheritHandle: 1,
    };
    let mut r: HANDLE = null_mut();
    let mut w: HANDLE = null_mut();
    if unsafe { CreatePipe(&raw mut r, &raw mut w, &raw const sa, 0) } == 0 {
        return Err(format!("CreatePipe failed: {}", last_win32_error()));
    }
    let read_h = OwnedHandle::from_raw(r).ok_or("CreatePipe returned null read handle")?;
    let write_h = OwnedHandle::from_raw(w).ok_or("CreatePipe returned null write handle")?;

    if !inherit_read {
        unsafe { SetHandleInformation(read_h.as_raw(), HANDLE_FLAG_INHERIT, 0) };
    }
    if !inherit_write {
        unsafe { SetHandleInformation(write_h.as_raw(), HANDLE_FLAG_INHERIT, 0) };
    }
    Ok((read_h, write_h))
}

fn strip_xterm_focus_events(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut i = 0usize;
    while i < input.len() {
        if i + 2 < input.len()
            && input[i] == 0x1B
            && input[i + 1] == b'['
            && (input[i + 2] == b'I' || input[i + 2] == b'O')
        {
            i += 3;
            continue;
        }
        out.push(input[i]);
        i += 1;
    }
    out
}

/// The ConPTY engine: creates the pseudo console in the current console, lets `spawn` start the
/// root process attached to it, forwards input and output, and tears down in the strict order.
/// `spawn` must create the child with `CREATE_NEW_PROCESS_GROUP` and the given pseudo console.
pub fn run_conpty_with(
    spawn: impl FnOnce(HPCON) -> Result<crate::appcontainer::SpawnedProcess, String>,
) -> Result<i32, String> {
    let _in_guard = ConsoleModeGuard::enable(
        STD_INPUT_HANDLE,
        ENABLE_VIRTUAL_TERMINAL_INPUT,
        ENABLE_PROCESSED_INPUT | ENABLE_LINE_INPUT | ENABLE_ECHO_INPUT,
    );
    let _out_guard = ConsoleModeGuard::enable(
        STD_OUTPUT_HANDLE,
        ENABLE_VIRTUAL_TERMINAL_PROCESSING | DISABLE_NEWLINE_AUTO_RETURN,
        0,
    );

    let (pty_in_read, pty_in_write) = create_inheritable_pipe(false, false)?;
    let (pty_out_read, pty_out_write) = create_inheritable_pipe(false, false)?;

    let mut csbi: CONSOLE_SCREEN_BUFFER_INFO = unsafe { std::mem::zeroed() };
    let mut size = COORD { X: 120, Y: 30 };
    let std_out_h = unsafe { GetStdHandle(STD_OUTPUT_HANDLE) };
    if unsafe { GetConsoleScreenBufferInfo(std_out_h, &raw mut csbi) } != 0 {
        let cols = (csbi.srWindow.Right - csbi.srWindow.Left + 1).max(20);
        let rows = (csbi.srWindow.Bottom - csbi.srWindow.Top + 1).max(5);
        size = COORD { X: cols, Y: rows };
    }

    let mut raw_hpc: HPCON = 0;
    let hr = unsafe {
        CreatePseudoConsole(
            size,
            pty_in_read.as_raw(),
            pty_out_write.as_raw(),
            0,
            &raw mut raw_hpc,
        )
    };
    if hr != S_OK || raw_hpc == 0 {
        return Err(format!(
            "CreatePseudoConsole failed: {}",
            format_win32_error(hr as u32)
        ));
    }
    let owned_hpc = OwnedPseudoConsole(raw_hpc);

    let spawned = spawn(owned_hpc.0)?;

    // Step 1: Close child-side pty_in_read and pty_out_write immediately after spawn.
    drop(pty_in_read);
    drop(pty_out_write);

    // Step 2: Start pty_out reader thread before waiting.
    let out_raw = pty_out_read.as_raw() as usize;
    let out_thread = std::thread::spawn(move || {
        let mut buf = [0u8; 4096];
        let mut stdout = std::io::stdout().lock();
        loop {
            let mut n = 0u32;
            let ok = unsafe {
                ReadFile(
                    out_raw as HANDLE,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &raw mut n,
                    null_mut(),
                )
            };
            if ok == 0 || n == 0 {
                break;
            }
            let _ = stdout.write_all(&buf[..n as usize]);
            let _ = stdout.flush();
        }
    });

    // Forward stdin (including 0x03 Ctrl+C) & resize ConPTY while child is alive.
    let stop_flag = Arc::new(AtomicBool::new(false));
    let stop_clone = Arc::clone(&stop_flag);
    let in_raw = pty_in_write.as_raw() as usize;
    let _in_thread = std::thread::spawn(move || {
        let std_in = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
        let mut buf = [0u8; 256];
        while !stop_clone.load(Ordering::Relaxed) {
            let mut n = 0u32;
            let ok = unsafe {
                ReadFile(
                    std_in,
                    buf.as_mut_ptr(),
                    buf.len() as u32,
                    &raw mut n,
                    null_mut(),
                )
            };
            if ok == 0 || n == 0 {
                break;
            }
            let cleaned = strip_xterm_focus_events(&buf[..n as usize]);
            if cleaned.is_empty() {
                continue;
            }
            let mut written = 0u32;
            let _ = unsafe {
                WriteFile(
                    in_raw as HANDLE,
                    cleaned.as_ptr(),
                    cleaned.len() as u32,
                    &raw mut written,
                    null_mut(),
                )
            };
        }
    });

    // Resize monitor loop while waiting for child exit.
    let mut last_size = size;
    loop {
        let wait_rc = unsafe { WaitForSingleObject(spawned.process.as_raw(), 100) };
        if wait_rc == 0 {
            break;
        }
        let mut cur_csbi: CONSOLE_SCREEN_BUFFER_INFO = unsafe { std::mem::zeroed() };
        if unsafe { GetConsoleScreenBufferInfo(std_out_h, &raw mut cur_csbi) } != 0 {
            let cols = (cur_csbi.srWindow.Right - cur_csbi.srWindow.Left + 1).max(20);
            let rows = (cur_csbi.srWindow.Bottom - cur_csbi.srWindow.Top + 1).max(5);
            if cols != last_size.X || rows != last_size.Y {
                last_size = COORD { X: cols, Y: rows };
                let _ = unsafe { ResizePseudoConsole(owned_hpc.0, last_size) };
            }
        }
    }

    // Step 3 done: child exited. Read exit code.
    let mut exit_code = 0u32;
    unsafe {
        GetExitCodeProcess(spawned.process.as_raw(), &raw mut exit_code);
    }
    stop_flag.store(true, Ordering::Relaxed);
    drop(pty_in_write);

    // Step 4: ClosePseudoConsole(hPC) to signal EOF on pty_out_read.
    drop(owned_hpc);

    // Step 5: join() the reader thread.
    let _ = out_thread.join();
    drop(pty_out_read);

    Ok(exit_code as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_xterm_focus_in_and_out_sequences() {
        assert_eq!(
            strip_xterm_focus_events(b"\x1b[Ipython --version\x1b[O\r"),
            b"python --version\r"
        );
        assert_eq!(strip_xterm_focus_events(b"\x1b[I"), b"");
        assert_eq!(strip_xterm_focus_events(b"\x1b[A"), b"\x1b[A");
    }
}
