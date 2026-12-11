//! File identity helper (128-bit `FILE_ID_INFO`), used to check that two paths are hardlinks of one file.

use std::mem::size_of;
use std::path::Path;
use std::ptr::{null, null_mut};

use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_ATTRIBUTE_NORMAL, FILE_FLAG_BACKUP_SEMANTICS, FILE_GENERIC_READ, FILE_ID_INFO,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileIdInfo, GetFileInformationByHandleEx,
    OPEN_EXISTING,
};

use crate::{OwnedHandle, last_win32_error, to_wide};

/// Query 128-bit `FILE_ID_INFO` (`VolumeSerialNumber` + 128-bit `FileId`) for ReFS & NTFS hardlink checks.
pub fn file_id_128(path: &Path) -> Result<(u64, [u8; 16]), String> {
    let wide = to_wide(&path.to_string_lossy());
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_GENERIC_READ,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            null(),
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL | FILE_FLAG_BACKUP_SEMANTICS,
            null_mut(),
        )
    };
    let handle = OwnedHandle::from_raw(raw)
        .ok_or_else(|| format!("CreateFileW(`{}`) failed: {}", path.display(), last_win32_error()))?;

    let mut info: FILE_ID_INFO = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle.as_raw(),
            FileIdInfo,
            (&raw mut info).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    };
    if ok == 0 {
        return Err(format!(
            "GetFileInformationByHandleEx(FileIdInfo, `{}`) failed: {}",
            path.display(),
            last_win32_error()
        ));
    }
    Ok((info.VolumeSerialNumber, info.FileId.Identifier))
}
