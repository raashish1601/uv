use std::io::{self, Read, Seek};
use std::path::{Path, PathBuf};
use std::str::Utf8Error;

use fs_err::File;
use thiserror::Error;

use uv_fs::Simplified;

#[cfg(all(windows, target_arch = "x86"))]
const LAUNCHER_I686_GUI: &[u8] = include_bytes!("../trampolines/uv-trampoline-i686-gui.exe");

#[cfg(all(windows, target_arch = "x86"))]
const LAUNCHER_I686_CONSOLE: &[u8] =
    include_bytes!("../trampolines/uv-trampoline-i686-console.exe");

#[cfg(all(windows, target_arch = "x86_64"))]
const LAUNCHER_X86_64_GUI: &[u8] = include_bytes!("../trampolines/uv-trampoline-x86_64-gui.exe");

#[cfg(all(windows, target_arch = "x86_64"))]
const LAUNCHER_X86_64_CONSOLE: &[u8] =
    include_bytes!("../trampolines/uv-trampoline-x86_64-console.exe");

#[cfg(all(windows, target_arch = "aarch64"))]
const LAUNCHER_AARCH64_GUI: &[u8] = include_bytes!("../trampolines/uv-trampoline-aarch64-gui.exe");

#[cfg(all(windows, target_arch = "aarch64"))]
const LAUNCHER_AARCH64_CONSOLE: &[u8] =
    include_bytes!("../trampolines/uv-trampoline-aarch64-console.exe");

const PATH_LENGTH_SIZE: usize = std::mem::size_of::<u32>();
const MAX_PATH_LENGTH: u32 = 32 * 1024;
const MAGIC_NUMBER_SIZE: usize = 4;
const WIN32_ERROR_NOT_SUPPORTED_CODE: i32 = 50;
const WIN32_ERROR_CALL_NOT_IMPLEMENTED_CODE: i32 = 120;

// https://learn.microsoft.com/en-us/windows/win32/menurc/resource-types
#[cfg(windows)]
const RT_RCDATA: u16 = 10;

// Resource IDs matching uv-trampoline
#[cfg(windows)]
const RESOURCE_TRAMPOLINE_KIND: windows::core::PCWSTR = windows::core::w!("UV_TRAMPOLINE_KIND");
#[cfg(windows)]
const RESOURCE_PYTHON_PATH: windows::core::PCWSTR = windows::core::w!("UV_PYTHON_PATH");
// Note: This does not need to be looked up as a resource, as we rely on `zipimport`
// to do the loading work. Still, keeping the content under a resource means that it
// sits nicely under the PE format.
#[cfg(windows)]
const RESOURCE_SCRIPT_DATA: windows::core::PCWSTR = windows::core::w!("UV_SCRIPT_DATA");

#[derive(Debug)]
pub struct Launcher {
    pub kind: LauncherKind,
    pub python_path: PathBuf,
    pub script_data: Option<Vec<u8>>,
}

impl Launcher {
    /// Attempt to read [`Launcher`] metadata from a trampoline executable file.
    ///
    /// On Unix, this always returns [`None`]. Trampolines are a Windows-specific feature and cannot
    /// be read on other platforms.
    #[cfg(not(windows))]
    pub fn try_from_path(_path: &Path) -> Result<Option<Self>, Error> {
        Ok(None)
    }

    /// Read [`Launcher`] metadata from a trampoline executable file.
    ///
    /// Returns `Ok(None)` if the file is not a trampoline executable.
    /// Returns `Err` if the file looks like a trampoline executable but is formatted incorrectly.
    #[cfg(windows)]
    pub fn try_from_path(path: &Path) -> Result<Option<Self>, Error> {
        if let Some(launcher) = try_read_resource_launcher(path)? {
            return Ok(Some(launcher));
        }

        try_read_legacy_launcher(path)
    }

    /// Write this trampoline launcher to a file.
    ///
    /// On Unix, this always returns [`Error::NotWindows`]. Trampolines are a Windows-specific
    /// feature and cannot be written on other platforms.
    #[cfg(not(windows))]
    pub fn write_to_file(self, _file: &mut File, _is_gui: bool) -> Result<(), Error> {
        Err(Error::NotWindows)
    }

    /// Write this trampoline launcher to a file.
    #[cfg(windows)]
    pub fn write_to_file(self, file: &mut File, is_gui: bool) -> Result<(), Error> {
        use std::io::Write;
        let python_path = self.python_path.simplified_display().to_string();
        let launcher =
            launcher_bytes(self.kind, &python_path, self.script_data.as_deref(), is_gui)?;
        file.write_all(&launcher)?;
        Ok(())
    }

    #[must_use]
    pub fn with_python_path(self, path: PathBuf) -> Self {
        Self {
            kind: self.kind,
            python_path: path,
            script_data: self.script_data,
        }
    }
}

/// The kind of trampoline launcher to create.
///
/// See [`uv-trampoline::bounce::TrampolineKind`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LauncherKind {
    /// The trampoline should execute itself, it's a zipped Python script.
    Script,
    /// The trampoline should just execute Python, it's a proxy Python executable.
    Python,
}

impl LauncherKind {
    fn magic_number(self) -> &'static [u8; MAGIC_NUMBER_SIZE] {
        match self {
            Self::Script => b"UVSC",
            Self::Python => b"UVPY",
        }
    }

    fn try_from_bytes(bytes: [u8; MAGIC_NUMBER_SIZE]) -> Option<Self> {
        if &bytes == Self::Script.magic_number() {
            return Some(Self::Script);
        }
        if &bytes == Self::Python.magic_number() {
            return Some(Self::Python);
        }
        None
    }

    #[allow(clippy::cast_possible_wrap)]
    fn try_from_file(file: &mut File) -> Result<Option<Self>, Error> {
        let Ok(_) = file.seek(io::SeekFrom::End(-(MAGIC_NUMBER_SIZE as i64))) else {
            return Ok(None);
        };

        let mut buffer = [0; MAGIC_NUMBER_SIZE];
        file.read_exact(&mut buffer)
            .map_err(|err| Error::InvalidLauncherRead("magic number".to_string(), err))?;

        Ok(Self::try_from_bytes(buffer))
    }

    #[cfg(windows)]
    fn to_resource_value(self) -> u8 {
        match self {
            Self::Script => 1,
            Self::Python => 2,
        }
    }

    #[cfg(windows)]
    fn from_resource_value(value: u8) -> Option<Self> {
        match value {
            1 => Some(Self::Script),
            2 => Some(Self::Python),
            _ => None,
        }
    }
}

/// Note: The caller is responsible for adding the path of the wheel we're installing.
#[derive(Error, Debug)]
pub enum Error {
    #[error(transparent)]
    Io(#[from] io::Error),
    #[error("Only paths with a length up to 32KB are supported but found a length of {0} bytes")]
    InvalidPathLength(u32),
    #[error("Only data with a length up to usize is supported but found a length of {0} bytes")]
    InvalidDataLength(u64),
    #[error("Failed to parse executable path")]
    InvalidPath(#[source] Utf8Error),
    #[error("Failed to seek to {0} at offset {1}")]
    InvalidLauncherSeek(String, i64, #[source] io::Error),
    #[error("Failed to read launcher {0}")]
    InvalidLauncherRead(String, #[source] io::Error),
    #[error(
        "Unable to create Windows launcher for: {0} (only x86_64, x86, and arm64 are supported)"
    )]
    UnsupportedWindowsArch(&'static str),
    #[error("Unable to create Windows launcher on non-Windows platform")]
    NotWindows,
    #[error("Cannot process launcher metadata from resource")]
    UnprocessableMetadata,
    #[error("Resources over 2^32 bytes are not supported")]
    ResourceTooLarge,
    #[error("Failed to update Windows PE resources: {}", path.user_display())]
    WriteResources {
        path: PathBuf,
        #[source]
        err: io::Error,
    },
}

#[allow(clippy::unnecessary_wraps, unused_variables)]
#[cfg(windows)]
fn get_launcher_bin(gui: bool) -> Result<&'static [u8], Error> {
    Ok(match std::env::consts::ARCH {
        #[cfg(all(windows, target_arch = "x86"))]
        "x86" => {
            if gui {
                LAUNCHER_I686_GUI
            } else {
                LAUNCHER_I686_CONSOLE
            }
        }
        #[cfg(all(windows, target_arch = "x86_64"))]
        "x86_64" => {
            if gui {
                LAUNCHER_X86_64_GUI
            } else {
                LAUNCHER_X86_64_CONSOLE
            }
        }
        #[cfg(all(windows, target_arch = "aarch64"))]
        "aarch64" => {
            if gui {
                LAUNCHER_AARCH64_GUI
            } else {
                LAUNCHER_AARCH64_CONSOLE
            }
        }
        #[cfg(windows)]
        arch => {
            return Err(Error::UnsupportedWindowsArch(arch));
        }
    })
}

#[cfg(windows)]
fn launcher_bytes(
    kind: LauncherKind,
    python_path: &str,
    script_data: Option<&[u8]>,
    is_gui: bool,
) -> Result<Vec<u8>, Error> {
    let launcher_bin = get_launcher_bin(is_gui)?;
    let script_data = match kind {
        LauncherKind::Script => Some(script_data.ok_or(Error::UnprocessableMetadata)?),
        LauncherKind::Python => None,
    };

    let temp_dir = tempfile::TempDir::new()?;
    let temp_file = temp_dir
        .path()
        .join(format!("uv-trampoline-{}.exe", std::process::id()));
    fs_err::write(&temp_file, launcher_bin)?;

    let kind_data = [kind.to_resource_value()];
    let mut resources = vec![
        (RESOURCE_TRAMPOLINE_KIND, kind_data.as_slice()),
        (RESOURCE_PYTHON_PATH, python_path.as_bytes()),
    ];
    if let Some(script_data) = script_data {
        resources.push((RESOURCE_SCRIPT_DATA, script_data));
    }

    match write_resources(&temp_file, &resources) {
        Ok(()) => Ok(fs_err::read(&temp_file)?),
        Err(err) if is_unsupported_resource_write_error(&err) => {
            legacy_launcher_bytes(kind, python_path, script_data, launcher_bin)
        }
        Err(err) => Err(err),
    }
}

#[cfg(windows)]
fn legacy_launcher_bytes(
    kind: LauncherKind,
    python_path: &str,
    script_data: Option<&[u8]>,
    launcher_bin: &[u8],
) -> Result<Vec<u8>, Error> {
    let Some(path_length) = u32::try_from(python_path.len()).ok() else {
        return Err(Error::InvalidPathLength(u32::MAX));
    };
    if path_length > MAX_PATH_LENGTH {
        return Err(Error::InvalidPathLength(path_length));
    }

    let mut launcher = Vec::with_capacity(
        launcher_bin.len()
            + script_data.map_or(0, <[u8]>::len)
            + python_path.len()
            + PATH_LENGTH_SIZE
            + MAGIC_NUMBER_SIZE,
    );
    launcher.extend_from_slice(launcher_bin);
    if let LauncherKind::Script = kind {
        launcher.extend_from_slice(script_data.ok_or(Error::UnprocessableMetadata)?);
    }
    launcher.extend_from_slice(python_path.as_bytes());
    launcher.extend_from_slice(&path_length.to_le_bytes());
    launcher.extend_from_slice(kind.magic_number());
    Ok(launcher)
}

#[cfg(windows)]
const fn hresult_from_win32(code: i32) -> i32 {
    ((code as u32) & 0x0000_FFFF | 0x8007_0000) as i32
}

#[cfg(windows)]
fn is_unsupported_resource_write_error(error: &Error) -> bool {
    let Error::WriteResources { err, .. } = error else {
        return false;
    };

    matches!(
        err.raw_os_error(),
        Some(code)
            if code == WIN32_ERROR_NOT_SUPPORTED_CODE
                || code == WIN32_ERROR_CALL_NOT_IMPLEMENTED_CODE
                || code == hresult_from_win32(WIN32_ERROR_NOT_SUPPORTED_CODE)
                || code == hresult_from_win32(WIN32_ERROR_CALL_NOT_IMPLEMENTED_CODE)
    )
}

/// Helper to write Windows PE resources
#[cfg(windows)]
fn write_resources(path: &Path, resources: &[(windows::core::PCWSTR, &[u8])]) -> Result<(), Error> {
    // SAFETY: winapi calls; null-terminated strings
    #[allow(unsafe_code)]
    unsafe {
        use std::os::windows::ffi::OsStrExt;
        use windows::Win32::System::LibraryLoader::{
            BeginUpdateResourceW, EndUpdateResourceW, UpdateResourceW,
        };

        let map_err = |err: windows::core::Error| Error::WriteResources {
            path: path.to_path_buf(),
            err: io::Error::from_raw_os_error(err.code().0),
        };

        let path_str = path
            .as_os_str()
            .encode_wide()
            .chain(std::iter::once(0))
            .collect::<Vec<_>>();
        let handle = BeginUpdateResourceW(windows::core::PCWSTR(path_str.as_ptr()), false)
            .map_err(map_err)?;

        for (name, data) in resources {
            let data_len = match u32::try_from(data.len()) {
                Ok(data_len) => data_len,
                Err(_) => {
                    let _ = EndUpdateResourceW(handle, true);
                    return Err(Error::ResourceTooLarge);
                }
            };

            if let Err(err) = UpdateResourceW(
                handle,
                windows::core::PCWSTR(RT_RCDATA as *const _),
                *name,
                0,
                Some(data.as_ptr().cast()),
                data_len,
            ) {
                let _ = EndUpdateResourceW(handle, true);
                return Err(map_err(err));
            }
        }

        EndUpdateResourceW(handle, false).map_err(map_err)?;
    }

    Ok(())
}

/// Safely reads a resource from a PE file
#[cfg(windows)]
fn read_resource(
    handle: windows::Win32::Foundation::HMODULE,
    name: windows::core::PCWSTR,
) -> Option<Vec<u8>> {
    // SAFETY: winapi calls; null-terminated strings; all pointers are checked.
    #[allow(unsafe_code)]
    unsafe {
        use windows::Win32::System::LibraryLoader::{
            FindResourceW, LoadResource, LockResource, SizeofResource,
        };
        // Find the resource
        let resource = FindResourceW(
            Some(handle),
            name,
            windows::core::PCWSTR(RT_RCDATA as *const _),
        );
        if resource.is_invalid() {
            return None;
        }

        // Get resource size and data
        let size = SizeofResource(Some(handle), resource);
        if size == 0 {
            return None;
        }
        let data = LoadResource(Some(handle), resource).ok()?;
        let ptr = LockResource(data) as *const u8;
        if ptr.is_null() {
            return None;
        }

        // Copy the resource data into a Vec
        Some(std::slice::from_raw_parts(ptr, size as usize).to_vec())
    }
}

#[cfg(windows)]
fn try_read_resource_launcher(path: &Path) -> Result<Option<Launcher>, Error> {
    use std::os::windows::ffi::OsStrExt;
    use windows::Win32::System::LibraryLoader::LOAD_LIBRARY_AS_DATAFILE;
    use windows::Win32::System::LibraryLoader::LoadLibraryExW;

    let path_str = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect::<Vec<_>>();

    // SAFETY: winapi call; null-terminated strings
    #[allow(unsafe_code)]
    let Some(module) = (unsafe {
        LoadLibraryExW(
            windows::core::PCWSTR(path_str.as_ptr()),
            None,
            LOAD_LIBRARY_AS_DATAFILE,
        )
        .ok()
    }) else {
        return Ok(None);
    };

    let result = (|| {
        let Some(kind_data) = read_resource(module, RESOURCE_TRAMPOLINE_KIND) else {
            return Ok(None);
        };
        let Some(kind) = kind_data
            .first()
            .and_then(|value| LauncherKind::from_resource_value(*value))
        else {
            return Err(Error::UnprocessableMetadata);
        };

        let Some(path_data) = read_resource(module, RESOURCE_PYTHON_PATH) else {
            return Err(Error::UnprocessableMetadata);
        };
        let python_path = PathBuf::from(
            String::from_utf8(path_data).map_err(|err| Error::InvalidPath(err.utf8_error()))?,
        );

        let script_data = match kind {
            LauncherKind::Script => Some(
                read_resource(module, RESOURCE_SCRIPT_DATA).ok_or(Error::UnprocessableMetadata)?,
            ),
            LauncherKind::Python => None,
        };

        Ok(Some(Launcher {
            kind,
            python_path,
            script_data,
        }))
    })();

    // SAFETY: winapi call; handle is known to be valid.
    #[allow(unsafe_code)]
    unsafe {
        windows::Win32::Foundation::FreeLibrary(module)
            .map_err(|err| Error::Io(io::Error::from_raw_os_error(err.code().0)))?;
    };

    result
}

#[cfg(windows)]
#[allow(clippy::cast_possible_wrap)]
fn try_read_legacy_launcher(path: &Path) -> Result<Option<Launcher>, Error> {
    let mut file = File::open(path)?;

    let Some(kind) = LauncherKind::try_from_file(&mut file)? else {
        return Ok(None);
    };

    let path_length_offset = (MAGIC_NUMBER_SIZE + PATH_LENGTH_SIZE) as i64;
    file.seek(io::SeekFrom::End(-path_length_offset))
        .map_err(|err| {
            Error::InvalidLauncherSeek("path length".to_string(), path_length_offset, err)
        })?;

    let mut buffer = [0; PATH_LENGTH_SIZE];
    file.read_exact(&mut buffer)
        .map_err(|err| Error::InvalidLauncherRead("path length".to_string(), err))?;

    let path_length = {
        let raw_length = u32::from_le_bytes(buffer);
        if raw_length > MAX_PATH_LENGTH {
            return Err(Error::InvalidPathLength(raw_length));
        }
        raw_length as usize
    };

    let path_offset = (MAGIC_NUMBER_SIZE + PATH_LENGTH_SIZE + path_length) as i64;
    file.seek(io::SeekFrom::End(-path_offset)).map_err(|err| {
        Error::InvalidLauncherSeek("executable path".to_string(), path_offset, err)
    })?;

    let mut buffer = vec![0; path_length];
    file.read_exact(&mut buffer)
        .map_err(|err| Error::InvalidLauncherRead("executable path".to_string(), err))?;

    let python_path = PathBuf::from(
        String::from_utf8(buffer).map_err(|err| Error::InvalidPath(err.utf8_error()))?,
    );

    let file_size = file
        .seek(io::SeekFrom::End(0))
        .map_err(|err| Error::InvalidLauncherSeek("size probe".to_string(), 0, err))?;
    let file_size = usize::try_from(file_size).map_err(|_| Error::InvalidDataLength(file_size))?;

    file.seek(io::SeekFrom::Start(0))
        .map_err(|err| Error::InvalidLauncherSeek("rewind".to_string(), 0, err))?;
    let payload_len = file_size.saturating_sub(MAGIC_NUMBER_SIZE + PATH_LENGTH_SIZE + path_length);
    let mut payload = vec![0; payload_len];
    file.read_exact(&mut payload)
        .map_err(|err| Error::InvalidLauncherRead("payload".to_string(), err))?;

    let script_data = match kind {
        LauncherKind::Script => Some(strip_script_data(&payload)?),
        LauncherKind::Python => None,
    };

    Ok(Some(Launcher {
        kind,
        python_path,
        script_data,
    }))
}

#[cfg(windows)]
fn strip_script_data(payload: &[u8]) -> Result<Vec<u8>, Error> {
    for launcher_bin in [get_launcher_bin(false)?, get_launcher_bin(true)?] {
        if let Some(script_data) = payload.strip_prefix(launcher_bin) {
            return Ok(script_data.to_vec());
        }
    }

    Err(Error::UnprocessableMetadata)
}

/// Construct a Windows script launcher.
///
/// On Unix, this always returns [`Error::NotWindows`]. Trampolines are a Windows-specific feature
/// and cannot be created on other platforms.
#[cfg(not(windows))]
pub fn windows_script_launcher(
    _launcher_python_script: &str,
    _is_gui: bool,
    _python_executable: impl AsRef<Path>,
) -> Result<Vec<u8>, Error> {
    Err(Error::NotWindows)
}

/// Construct a Windows script launcher.
///
/// A Windows script is a minimal .exe launcher binary with the python entrypoint script appended as
/// stored zip file.
///
/// <https://github.com/pypa/pip/blob/fd0ea6bc5e8cb95e518c23d901c26ca14db17f89/src/pip/_vendor/distlib/scripts.py#L248-L262>
#[cfg(windows)]
pub fn windows_script_launcher(
    launcher_python_script: &str,
    is_gui: bool,
    python_executable: impl AsRef<Path>,
) -> Result<Vec<u8>, Error> {
    use std::io::{Cursor, Write};

    use zip::ZipWriter;
    use zip::write::SimpleFileOptions;

    use uv_fs::Simplified;

    let mut payload: Vec<u8> = Vec::new();
    {
        // We're using the zip writer, but with stored compression
        // https://github.com/njsmith/posy/blob/04927e657ca97a5e35bb2252d168125de9a3a025/src/trampolines/mod.rs#L75-L82
        // https://github.com/pypa/distlib/blob/8ed03aab48add854f377ce392efffb79bb4d6091/PC/launcher.c#L259-L271
        let stored =
            SimpleFileOptions::default().compression_method(zip::CompressionMethod::Stored);
        let mut archive = ZipWriter::new(Cursor::new(&mut payload));
        let error_msg = "Writing to Vec<u8> should never fail";
        archive.start_file("__main__.py", stored).expect(error_msg);
        archive
            .write_all(launcher_python_script.as_bytes())
            .expect(error_msg);
        archive.finish().expect(error_msg);
    }

    let python = python_executable.as_ref();
    let python_path = python.simplified_display().to_string();
    launcher_bytes(
        LauncherKind::Script,
        &python_path,
        Some(payload.as_slice()),
        is_gui,
    )
}

/// Construct a Windows Python launcher.
///
/// On Unix, this always returns [`Error::NotWindows`]. Trampolines are a Windows-specific feature
/// and cannot be created on other platforms.
#[cfg(not(windows))]
pub fn windows_python_launcher(
    _python_executable: impl AsRef<Path>,
    _is_gui: bool,
) -> Result<Vec<u8>, Error> {
    Err(Error::NotWindows)
}

/// Construct a Windows Python launcher.
///
/// A minimal .exe launcher binary for Python.
///
/// Sort of equivalent to a `python` symlink on Unix.
#[cfg(windows)]
pub fn windows_python_launcher(
    python_executable: impl AsRef<Path>,
    is_gui: bool,
) -> Result<Vec<u8>, Error> {
    use uv_fs::Simplified;

    let python = python_executable.as_ref();
    let python_path = python.simplified_display().to_string();
    launcher_bytes(LauncherKind::Python, &python_path, None, is_gui)
}

#[cfg(all(test, windows))]
#[expect(clippy::print_stdout)]
mod test {
    use std::io;
    use std::io::Write;
    use std::path::Path;
    use std::path::PathBuf;
    use std::process::Command;

    use anyhow::Result;
    use assert_cmd::prelude::OutputAssertExt;
    use assert_fs::prelude::PathChild;
    use fs_err::File;
    use uv_fs::Simplified;

    use which::which;

    use super::{Launcher, LauncherKind, windows_python_launcher, windows_script_launcher};

    #[test]
    #[cfg(all(windows, target_arch = "x86", feature = "production"))]
    fn test_launchers_are_small() {
        // At time of writing, they are ~40kb.
        assert!(
            super::LAUNCHER_I686_GUI.len() < 50 * 1024,
            "GUI launcher: {}",
            super::LAUNCHER_I686_GUI.len()
        );
        assert!(
            super::LAUNCHER_I686_CONSOLE.len() < 50 * 1024,
            "CLI launcher: {}",
            super::LAUNCHER_I686_CONSOLE.len()
        );
    }

    #[test]
    #[cfg(all(windows, target_arch = "x86_64", feature = "production"))]
    fn test_launchers_are_small() {
        // At time of writing, they are ~45kb.
        assert!(
            super::LAUNCHER_X86_64_GUI.len() < 50 * 1024,
            "GUI launcher: {}",
            super::LAUNCHER_X86_64_GUI.len()
        );
        assert!(
            super::LAUNCHER_X86_64_CONSOLE.len() < 50 * 1024,
            "CLI launcher: {}",
            super::LAUNCHER_X86_64_CONSOLE.len()
        );
    }

    #[test]
    #[cfg(all(windows, target_arch = "aarch64", feature = "production"))]
    fn test_launchers_are_small() {
        // At time of writing, they are ~45kb.
        assert!(
            super::LAUNCHER_AARCH64_GUI.len() < 50 * 1024,
            "GUI launcher: {}",
            super::LAUNCHER_AARCH64_GUI.len()
        );
        assert!(
            super::LAUNCHER_AARCH64_CONSOLE.len() < 50 * 1024,
            "CLI launcher: {}",
            super::LAUNCHER_AARCH64_CONSOLE.len()
        );
    }

    /// Utility script for the test.
    fn get_script_launcher(shebang: &str, is_gui: bool) -> String {
        if is_gui {
            format!(
                r#"{shebang}
# -*- coding: utf-8 -*-
import re
import sys

def make_gui() -> None:
    from tkinter import Tk, ttk
    root = Tk()
    root.title("uv Test App")
    frm = ttk.Frame(root, padding=10)
    frm.grid()
    ttk.Label(frm, text="Hello from uv-trampoline-gui.exe").grid(column=0, row=0)
    root.mainloop()

if __name__ == "__main__":
    sys.argv[0] = re.sub(r"(-script\.pyw|\.exe)?$", "", sys.argv[0])
    sys.exit(make_gui())
"#
            )
        } else {
            format!(
                r#"{shebang}
# -*- coding: utf-8 -*-
import re
import sys

def main_console() -> None:
    print("Hello from uv-trampoline-console.exe", file=sys.stdout)
    print("Hello from uv-trampoline-console.exe", file=sys.stderr)
    for arg in sys.argv[1:]:
        print(arg, file=sys.stderr)

if __name__ == "__main__":
    sys.argv[0] = re.sub(r"(-script\.pyw|\.exe)?$", "", sys.argv[0])
    sys.exit(main_console())
"#
            )
        }
    }

    /// See [`uv-install-wheel::wheel::format_shebang`].
    fn format_shebang(executable: impl AsRef<Path>) -> String {
        // Convert the executable to a simplified path.
        let executable = executable.as_ref().display().to_string();
        format!("#!{executable}")
    }

    /// Creates a self-signed certificate and returns its path.
    fn create_temp_certificate(temp_dir: &tempfile::TempDir) -> Result<(PathBuf, PathBuf)> {
        use rcgen::{
            CertificateParams, DnType, ExtendedKeyUsagePurpose, KeyPair, KeyUsagePurpose, SanType,
        };

        let mut params = CertificateParams::default();
        params.key_usages.push(KeyUsagePurpose::DigitalSignature);
        params
            .extended_key_usages
            .push(ExtendedKeyUsagePurpose::CodeSigning);
        params
            .distinguished_name
            .push(DnType::OrganizationName, "Astral Software Inc.");
        params
            .distinguished_name
            .push(DnType::CommonName, "uv-test-signer");
        params
            .subject_alt_names
            .push(SanType::DnsName("uv-test-signer".try_into()?));

        let private_key = KeyPair::generate()?;
        let public_cert = params.self_signed(&private_key)?;

        let public_cert_path = temp_dir.path().join("uv-trampoline-test.crt");
        let private_key_path = temp_dir.path().join("uv-trampoline-test.key");
        fs_err::write(public_cert_path.as_path(), public_cert.pem())?;
        fs_err::write(private_key_path.as_path(), private_key.serialize_pem())?;

        Ok((public_cert_path, private_key_path))
    }

    /// Signs the given binary using `PowerShell`'s `Set-AuthenticodeSignature` with a temporary certificate.
    fn sign_authenticode(bin_path: impl AsRef<Path>) {
        let temp_dir = tempfile::TempDir::new().expect("Failed to create temporary directory");
        let (public_cert, private_key) =
            create_temp_certificate(&temp_dir).expect("Failed to create self-signed certificate");

        // Instead of powershell, we rely on pwsh which supports CreateFromPemFile.
        Command::new("pwsh")
            .args([
                "-NoProfile",
                "-NonInteractive",
                "-Command",
                &format!(
                    r"
                    $ErrorActionPreference = 'Stop'
                    Import-Module Microsoft.PowerShell.Security
                    $cert = [System.Security.Cryptography.X509Certificates.X509Certificate2]::CreateFromPemFile('{}', '{}')
                    Set-AuthenticodeSignature -FilePath '{}' -Certificate $cert;
                    ",
                    public_cert.display().to_string().replace('\'', "''"),
                    private_key.display().to_string().replace('\'', "''"),
                    bin_path.as_ref().display().to_string().replace('\'', "''"),
                ),
            ])
            .env_remove("PSModulePath")
            .assert()
            .success();

        println!("Signed binary: {}", bin_path.as_ref().display());
    }

    #[test]
    fn console_script_launcher() -> Result<()> {
        // Create Temp Dirs
        let temp_dir = assert_fs::TempDir::new()?;
        let console_bin_path = temp_dir.child("launcher.console.exe");

        // Locate an arbitrary python installation from PATH
        let python_executable_path = which("python")?;

        // Generate Launcher Script
        let launcher_console_script =
            get_script_launcher(&format_shebang(&python_executable_path), false);

        // Generate Launcher Payload
        let console_launcher =
            windows_script_launcher(&launcher_console_script, false, &python_executable_path)?;

        // Create Launcher
        File::create(console_bin_path.path())?.write_all(console_launcher.as_ref())?;

        println!(
            "Wrote Console Launcher in {}",
            console_bin_path.path().display()
        );

        let stdout_predicate = "Hello from uv-trampoline-console.exe\r\n";
        let stderr_predicate = "Hello from uv-trampoline-console.exe\r\n";

        // Test Console Launcher
        #[cfg(windows)]
        Command::new(console_bin_path.path())
            .assert()
            .success()
            .stdout(stdout_predicate)
            .stderr(stderr_predicate);

        let args_to_test = vec!["foo", "bar", "foo bar", "foo \"bar\"", "foo 'bar'"];
        let stderr_predicate = format!("{}{}\r\n", stderr_predicate, args_to_test.join("\r\n"));

        // Test Console Launcher (with args)
        Command::new(console_bin_path.path())
            .args(args_to_test)
            .assert()
            .success()
            .stdout(stdout_predicate)
            .stderr(stderr_predicate);

        let launcher = Launcher::try_from_path(console_bin_path.path())
            .expect("We should succeed at reading the launcher")
            .expect("The launcher should be valid");

        assert!(launcher.kind == LauncherKind::Script);
        assert!(launcher.python_path == python_executable_path);

        // Now code-sign the launcher and verify that it still works.
        sign_authenticode(console_bin_path.path());

        let stdout_predicate = "Hello from uv-trampoline-console.exe\r\n";
        let stderr_predicate = "Hello from uv-trampoline-console.exe\r\n";
        Command::new(console_bin_path.path())
            .assert()
            .success()
            .stdout(stdout_predicate)
            .stderr(stderr_predicate);

        Ok(())
    }

    #[test]
    fn console_python_launcher() -> Result<()> {
        // Create Temp Dirs
        let temp_dir = assert_fs::TempDir::new()?;
        let console_bin_path = temp_dir.child("launcher.console.exe");

        // Locate an arbitrary python installation from PATH
        let python_executable_path = which("python")?;

        // Generate Launcher Payload
        let console_launcher = windows_python_launcher(&python_executable_path, false)?;

        // Create Launcher
        {
            File::create(console_bin_path.path())?.write_all(console_launcher.as_ref())?;
        }

        println!(
            "Wrote Python Launcher in {}",
            console_bin_path.path().display()
        );

        // Test Console Launcher
        Command::new(console_bin_path.path())
            .arg("-c")
            .arg("print('Hello from Python Launcher')")
            .assert()
            .success()
            .stdout("Hello from Python Launcher\r\n");

        let launcher = Launcher::try_from_path(console_bin_path.path())
            .expect("We should succeed at reading the launcher")
            .expect("The launcher should be valid");

        assert!(launcher.kind == LauncherKind::Python);
        assert!(launcher.python_path == python_executable_path);

        // Now code-sign the launcher and verify that it still works.
        sign_authenticode(console_bin_path.path());
        Command::new(console_bin_path.path())
            .arg("-c")
            .arg("print('Hello from Python Launcher')")
            .assert()
            .success()
            .stdout("Hello from Python Launcher\r\n");

        Ok(())
    }

    #[test]
    fn legacy_script_launcher_is_readable() -> Result<()> {
        let temp_dir = assert_fs::TempDir::new()?;
        let launcher_path = temp_dir.child("launcher.legacy.exe");
        let expected_path = PathBuf::from(r"C:\Python312\python.exe");
        let python_path = expected_path.simplified_display().to_string();
        let expected_script_data = b"fake-zip-payload".to_vec();
        let launcher = super::legacy_launcher_bytes(
            LauncherKind::Script,
            &python_path,
            Some(expected_script_data.as_slice()),
            super::get_launcher_bin(false)?,
        )?;
        File::create(launcher_path.path())?.write_all(&launcher)?;

        let launcher = Launcher::try_from_path(launcher_path.path())?
            .expect("legacy launcher should be readable");

        assert_eq!(launcher.kind, LauncherKind::Script);
        assert_eq!(launcher.python_path, expected_path);
        assert_eq!(
            launcher.script_data.as_deref(),
            Some(expected_script_data.as_slice())
        );

        Ok(())
    }

    #[test]
    fn legacy_python_launcher_is_readable() -> Result<()> {
        let temp_dir = assert_fs::TempDir::new()?;
        let launcher_path = temp_dir.child("launcher.legacy.exe");
        let expected_path = PathBuf::from(r"C:\Python312\python.exe");
        let python_path = expected_path.simplified_display().to_string();
        let launcher = super::legacy_launcher_bytes(
            LauncherKind::Python,
            &python_path,
            None,
            super::get_launcher_bin(false)?,
        )?;
        File::create(launcher_path.path())?.write_all(&launcher)?;

        let launcher = Launcher::try_from_path(launcher_path.path())?
            .expect("legacy launcher should be readable");

        assert_eq!(launcher.kind, LauncherKind::Python);
        assert_eq!(launcher.python_path, expected_path);
        assert_eq!(launcher.script_data, None);

        Ok(())
    }

    #[test]
    fn unsupported_resource_write_hresult_is_recognized() {
        let error = super::Error::WriteResources {
            path: PathBuf::from("launcher.exe"),
            err: io::Error::from_raw_os_error(super::hresult_from_win32(
                super::WIN32_ERROR_CALL_NOT_IMPLEMENTED_CODE,
            )),
        };

        assert!(super::is_unsupported_resource_write_error(&error));
    }

    #[test]
    #[ignore = "This test will spawn a GUI and wait until you close the window."]
    fn gui_launcher() -> Result<()> {
        // Create Temp Dirs
        let temp_dir = assert_fs::TempDir::new()?;
        let gui_bin_path = temp_dir.child("launcher.gui.exe");

        // Locate an arbitrary pythonw installation from PATH
        let pythonw_executable_path = which("pythonw")?;

        // Generate Launcher Script
        let launcher_gui_script =
            get_script_launcher(&format_shebang(&pythonw_executable_path), true);

        // Generate Launcher Payload
        let gui_launcher =
            windows_script_launcher(&launcher_gui_script, true, &pythonw_executable_path)?;

        // Create Launcher
        {
            File::create(gui_bin_path.path())?.write_all(gui_launcher.as_ref())?;
        }

        println!("Wrote GUI Launcher in {}", gui_bin_path.path().display());

        // Test GUI Launcher
        // NOTICE: This will spawn a GUI and will wait until you close the window.
        Command::new(gui_bin_path.path()).assert().success();

        Ok(())
    }
}
