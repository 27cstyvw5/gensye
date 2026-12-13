//! Small cross-platform filesystem primitives for sensitive local files.
//!
//! Wallets, wallet backups, restore candidates, and offline payment files must
//! not inherit a permissive Windows directory ACL. Replacement also needs a
//! real replace operation on Windows: `std::fs::rename` refuses to overwrite
//! an existing destination there.

use std::{fs::File, io, path::Path};

#[cfg(not(windows))]
use std::fs::{self, OpenOptions};

/// Creates a new sensitive file and refuses to overwrite an existing path.
///
/// Unix creates the file with mode `0600`. Windows supplies a protected DACL
/// at creation time that grants full control only to the calling token's user.
pub fn create_new_private(path: &Path) -> io::Result<File> {
    create_new_private_impl(path)
}

#[cfg(unix)]
fn create_new_private_impl(path: &Path) -> io::Result<File> {
    use std::os::unix::fs::OpenOptionsExt;

    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
}

#[cfg(windows)]
fn create_new_private_impl(path: &Path) -> io::Result<File> {
    windows::create_new_private(path)
}

#[cfg(not(any(unix, windows)))]
fn create_new_private_impl(path: &Path) -> io::Result<File> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(path)
}

/// Atomically installs `from` at `to` when the platform provides a replace
/// primitive. Both paths must be on the same filesystem.
pub fn replace_file(from: &Path, to: &Path) -> io::Result<()> {
    replace_file_impl(from, to)
}

#[cfg(not(windows))]
fn replace_file_impl(from: &Path, to: &Path) -> io::Result<()> {
    fs::rename(from, to)
}

#[cfg(windows)]
fn replace_file_impl(from: &Path, to: &Path) -> io::Result<()> {
    windows::replace_file(from, to)
}

/// Move a synchronized archive stage into place without replacing a file.
#[cfg(all(windows, feature = "archive"))]
pub(crate) fn install_archive_file(from: &Path, to: &Path) -> io::Result<()> {
    windows::install_archive_file(from, to)
}

#[cfg(windows)]
mod windows {
    use std::{
        ffi::c_void,
        fs::{self, File},
        io,
        mem::size_of,
        os::windows::{ffi::OsStrExt, io::FromRawHandle},
        path::{Path, PathBuf},
        ptr::{null, null_mut},
    };

    use windows_sys::Win32::{
        Foundation::{
            CloseHandle, ERROR_INSUFFICIENT_BUFFER, ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE,
            HANDLE, INVALID_HANDLE_VALUE, LocalFree,
        },
        Security::{
            ACCESS_ALLOWED_ACE, ACL,
            Authorization::{
                EXPLICIT_ACCESS_W, GRANT_ACCESS, GetSecurityInfo, NO_MULTIPLE_TRUSTEE,
                SE_FILE_OBJECT, SetEntriesInAclW, TRUSTEE_IS_SID, TRUSTEE_IS_USER, TRUSTEE_W,
            },
            DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetSecurityDescriptorControl,
            GetTokenInformation, InitializeSecurityDescriptor, NO_INHERITANCE,
            OWNER_SECURITY_INFORMATION, PSID, SE_DACL_PROTECTED, SECURITY_ATTRIBUTES,
            SECURITY_DESCRIPTOR, SetSecurityDescriptorControl, SetSecurityDescriptorDacl,
            TOKEN_QUERY, TOKEN_USER, TokenUser,
        },
        Storage::FileSystem::{
            CREATE_NEW, CreateFileW, FILE_ALL_ACCESS, FILE_ATTRIBUTE_NORMAL, FILE_SHARE_NONE,
            MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
        },
        System::{
            SystemServices::{ACCESS_ALLOWED_ACE_TYPE, SECURITY_DESCRIPTOR_REVISION},
            Threading::{GetCurrentProcess, OpenProcessToken},
        },
    };

    #[cfg(feature = "archive")]
    use windows_sys::Win32::Storage::FileSystem::SetFileAttributesW;

    #[cfg(test)]
    use windows_sys::Win32::Security::Authorization::GetNamedSecurityInfoW;

    struct OwnedHandle(HANDLE);

    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            // SAFETY: `OwnedHandle` is constructed only from a successful
            // `OpenProcessToken` call and owns that handle exactly once.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    struct OwnedAcl(*mut ACL);

    impl Drop for OwnedAcl {
        fn drop(&mut self) {
            // SAFETY: `SetEntriesInAclW` returns a LocalAlloc allocation that
            // callers release with `LocalFree`.
            unsafe {
                LocalFree(self.0.cast());
            }
        }
    }

    struct PrivateSecurity {
        descriptor: SECURITY_DESCRIPTOR,
        _acl: OwnedAcl,
    }

    impl PrivateSecurity {
        fn new() -> io::Result<Self> {
            let mut token = null_mut();
            // SAFETY: the pseudo process handle is valid and `token` points to
            // writable storage for the returned token handle.
            if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
                return Err(io::Error::last_os_error());
            }
            let token = OwnedHandle(token);

            let mut needed = 0_u32;
            // SAFETY: this documented sizing call intentionally supplies no
            // output buffer and asks Windows for the required length.
            let sizing =
                unsafe { GetTokenInformation(token.0, TokenUser, null_mut(), 0, &mut needed) };
            if sizing != 0
                || needed == 0
                || io::Error::last_os_error().raw_os_error()
                    != Some(ERROR_INSUFFICIENT_BUFFER as i32)
            {
                return Err(io::Error::last_os_error());
            }

            // A `usize` backing allocation provides sufficient alignment for
            // the variable-length `TOKEN_USER` result and its trailing SID.
            let word = size_of::<usize>();
            let words = (needed as usize).div_ceil(word);
            let mut token_information = vec![0_usize; words];
            // SAFETY: the buffer is aligned, writable, and at least `needed`
            // bytes long. Windows initializes a `TOKEN_USER` in it.
            if unsafe {
                GetTokenInformation(
                    token.0,
                    TokenUser,
                    token_information.as_mut_ptr().cast(),
                    needed,
                    &mut needed,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: the successful call above initialized `TOKEN_USER` at
            // the start of this suitably aligned buffer.
            let user = unsafe { &*token_information.as_ptr().cast::<TOKEN_USER>() };

            let entry = EXPLICIT_ACCESS_W {
                grfAccessPermissions: FILE_ALL_ACCESS,
                grfAccessMode: GRANT_ACCESS,
                grfInheritance: NO_INHERITANCE,
                Trustee: TRUSTEE_W {
                    pMultipleTrustee: null_mut(),
                    MultipleTrusteeOperation: NO_MULTIPLE_TRUSTEE,
                    TrusteeForm: TRUSTEE_IS_SID,
                    TrusteeType: TRUSTEE_IS_USER,
                    ptstrName: user.User.Sid.cast(),
                },
            };
            let mut acl = null_mut();
            // SAFETY: `entry` and the token-user SID remain live for the call;
            // Windows copies the SID into a new LocalAlloc ACL.
            let status = unsafe { SetEntriesInAclW(1, &entry, null(), &mut acl) };
            if status != ERROR_SUCCESS {
                return Err(io::Error::from_raw_os_error(status as i32));
            }
            let acl = OwnedAcl(acl);

            let mut descriptor = SECURITY_DESCRIPTOR::default();
            // SAFETY: `descriptor` is writable for both initialization calls,
            // and `acl` outlives the descriptor's use by `CreateFileW`.
            if unsafe {
                InitializeSecurityDescriptor(
                    (&mut descriptor as *mut SECURITY_DESCRIPTOR).cast::<c_void>(),
                    SECURITY_DESCRIPTOR_REVISION,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            // SAFETY: the initialized descriptor and valid ACL remain live.
            if unsafe {
                SetSecurityDescriptorDacl(
                    (&mut descriptor as *mut SECURITY_DESCRIPTOR).cast::<c_void>(),
                    1,
                    acl.0,
                    0,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }
            // Prevent the parent directory from adding broader inherited ACEs.
            // SAFETY: the descriptor was initialized above.
            if unsafe {
                SetSecurityDescriptorControl(
                    (&mut descriptor as *mut SECURITY_DESCRIPTOR).cast::<c_void>(),
                    SE_DACL_PROTECTED,
                    SE_DACL_PROTECTED,
                )
            } == 0
            {
                return Err(io::Error::last_os_error());
            }

            Ok(Self {
                descriptor,
                _acl: acl,
            })
        }

        fn attributes(&mut self) -> SECURITY_ATTRIBUTES {
            SECURITY_ATTRIBUTES {
                nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
                lpSecurityDescriptor: (&mut self.descriptor as *mut SECURITY_DESCRIPTOR).cast(),
                bInheritHandle: 0,
            }
        }
    }

    pub(super) fn create_new_private(path: &Path) -> io::Result<File> {
        let path = new_file_path(path)?;
        let wide_path = wide(&path)?;
        let mut security = PrivateSecurity::new()?;
        let attributes = security.attributes();
        // SAFETY: the UTF-16 path and security descriptor are live for this
        // call. `CREATE_NEW` prevents replacement or symlink traversal at the
        // final path component.
        let handle = unsafe {
            CreateFileW(
                wide_path.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                FILE_SHARE_NONE,
                &attributes,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        let security_result = handle_dacl_is_owner_only(handle);
        if !matches!(security_result, Ok(true)) {
            // SAFETY: the successful `CreateFileW` returned this one owned
            // handle, which has not yet been wrapped in `File`.
            unsafe {
                CloseHandle(handle);
            }
            let security_error = match security_result {
                Ok(false) => io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    "filesystem did not apply the protected owner-only ACL",
                ),
                Ok(true) => unreachable!(),
                Err(error) => error,
            };
            if let Err(cleanup_error) = fs::remove_file(&path) {
                return Err(io::Error::other(format!(
                    "{security_error}; could not remove insecure empty file: {cleanup_error}"
                )));
            }
            return Err(security_error);
        }
        // SAFETY: a successful `CreateFileW` returns one owned file handle.
        Ok(unsafe { File::from_raw_handle(handle.cast()) })
    }

    pub(super) fn replace_file(from: &Path, to: &Path) -> io::Result<()> {
        reject_final_symlink(from)?;
        reject_final_symlink(to)?;
        let from = wide(&fs::canonicalize(from)?)?;
        let to = wide(&new_file_path(to)?)?;

        // The restore candidate lives beside its destination, so this is a
        // same-volume rename. Its protected ACL moves with it instead of
        // preserving a potentially permissive legacy destination ACL.
        // SAFETY: both UTF-16 strings are terminated and live for the call.
        if unsafe {
            MoveFileExW(
                from.as_ptr(),
                to.as_ptr(),
                MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    #[cfg(feature = "archive")]
    pub(super) fn install_archive_file(from: &Path, to: &Path) -> io::Result<()> {
        reject_final_symlink(from)?;
        let from = wide(&fs::canonicalize(from)?)?;
        let to = wide(&new_file_path(to)?)?;
        // Clear tempfile's temporary attribute before the durable same-volume
        // installation. With no REPLACE_EXISTING flag an occupied path fails.
        // SAFETY: both terminated UTF-16 paths remain valid for these calls.
        if unsafe { SetFileAttributesW(from.as_ptr(), FILE_ATTRIBUTE_NORMAL) } == 0
            || unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_WRITE_THROUGH) } == 0
        {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }

    fn handle_dacl_is_owner_only(handle: HANDLE) -> io::Result<bool> {
        let mut owner: PSID = null_mut();
        let mut dacl: *mut ACL = null_mut();
        let mut descriptor = null_mut();
        // SAFETY: all output pointers are valid and `handle` is an open file
        // handle. Windows returns one LocalAlloc descriptor containing the
        // owner and DACL storage.
        let status = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let descriptor = OwnedDescriptor(descriptor);
        descriptor_is_owner_only(descriptor.0, owner, dacl)
    }

    fn new_file_path(path: &Path) -> io::Result<PathBuf> {
        let parent = path
            .parent()
            .filter(|parent| !parent.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let name = path.file_name().ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidInput,
                "file path has no final component",
            )
        })?;
        Ok(fs::canonicalize(parent)?.join(name))
    }

    fn reject_final_symlink(path: &Path) -> io::Result<()> {
        match fs::symlink_metadata(path) {
            Ok(metadata) if metadata.file_type().is_symlink() => Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "refusing to replace a symbolic link",
            )),
            Ok(_) => Ok(()),
            Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
            Err(error) => Err(error),
        }
    }

    fn wide(path: &Path) -> io::Result<Vec<u16>> {
        let mut wide = path.as_os_str().encode_wide().collect::<Vec<_>>();
        if wide.contains(&0) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Windows path contains a NUL character",
            ));
        }
        wide.push(0);
        Ok(wide)
    }

    struct OwnedDescriptor(*mut c_void);

    impl Drop for OwnedDescriptor {
        fn drop(&mut self) {
            // SAFETY: the security APIs return this LocalAlloc descriptor and
            // its nested pointers share the allocation.
            unsafe {
                LocalFree(self.0);
            }
        }
    }

    fn descriptor_is_owner_only(
        descriptor: *mut c_void,
        owner: PSID,
        dacl: *mut ACL,
    ) -> io::Result<bool> {
        if owner.is_null() || dacl.is_null() {
            return Ok(false);
        }
        // SAFETY: `dacl` points inside the live returned descriptor.
        if unsafe { (*dacl).AceCount } != 1 {
            return Ok(false);
        }
        let mut raw_ace = null_mut();
        // SAFETY: the ACL has one entry and `raw_ace` receives its address.
        if unsafe { GetAce(dacl, 0, &mut raw_ace) } == 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the only ACE was created as an access-allowed ACE by
        // `SetEntriesInAclW` and remains inside the live descriptor.
        let ace = unsafe { &*raw_ace.cast::<ACCESS_ALLOWED_ACE>() };
        let sid = (&ace.SidStart as *const u32).cast_mut().cast();
        let mut control = 0_u16;
        let mut revision = 0_u32;
        // SAFETY: the returned descriptor remains live and both outputs are
        // writable scalars.
        if unsafe { GetSecurityDescriptorControl(descriptor, &mut control, &mut revision) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(u32::from(ace.Header.AceType) == ACCESS_ALLOWED_ACE_TYPE
            && ace.Mask == FILE_ALL_ACCESS
            && unsafe { EqualSid(owner, sid) } != 0
            && control & SE_DACL_PROTECTED != 0)
    }

    #[cfg(test)]
    pub(super) fn private_dacl_is_owner_only(path: &Path) -> io::Result<bool> {
        let path = wide(&fs::canonicalize(path)?)?;
        let mut owner: PSID = null_mut();
        let mut dacl: *mut ACL = null_mut();
        let mut descriptor = null_mut();
        // SAFETY: all output pointers are valid and the path is a terminated
        // UTF-16 string. Windows returns one LocalAlloc descriptor containing
        // the owner and DACL storage.
        let status = unsafe {
            GetNamedSecurityInfoW(
                path.as_ptr(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor,
            )
        };
        if status != ERROR_SUCCESS {
            return Err(io::Error::from_raw_os_error(status as i32));
        }
        let descriptor = OwnedDescriptor(descriptor);
        descriptor_is_owner_only(descriptor.0, owner, dacl)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, io::Write};

    fn temp_file(name: &str) -> std::path::PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "gensye-private-file-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock after epoch")
                .as_nanos()
        ));
        fs::create_dir(&directory).expect("reserve temp directory");
        directory.join("private.dat")
    }

    #[test]
    fn private_creation_is_exclusive_and_writable() {
        let path = temp_file("exclusive");
        let mut file = create_new_private(&path).expect("create private file");
        file.write_all(b"secret").expect("write private file");
        file.sync_all().expect("sync private file");
        // The Windows implementation intentionally keeps this handle
        // exclusive.  Reopen only after the writer has been closed.
        drop(file);
        assert_eq!(fs::read(&path).expect("read private file"), b"secret");
        assert_eq!(
            create_new_private(&path)
                .expect_err("existing file must not be replaced")
                .kind(),
            io::ErrorKind::AlreadyExists
        );
        fs::remove_dir_all(path.parent().expect("temp parent")).expect("cleanup");
    }

    #[test]
    fn replacement_installs_the_complete_new_file() {
        let destination = temp_file("replace");
        let source = destination.with_file_name("replacement.dat");
        fs::write(&destination, b"old").expect("write destination");
        let mut source_file = create_new_private(&source).expect("create replacement");
        source_file.write_all(b"new").expect("write replacement");
        source_file.sync_all().expect("sync replacement");
        drop(source_file);

        replace_file(&source, &destination).expect("replace destination");
        assert_eq!(fs::read(&destination).expect("read destination"), b"new");
        assert!(!source.exists());
        fs::remove_dir_all(destination.parent().expect("temp parent")).expect("cleanup");
    }

    #[cfg(windows)]
    #[test]
    fn private_creation_uses_one_protected_owner_ace_on_windows() {
        let path = temp_file("windows-acl");
        create_new_private(&path).expect("create private file");
        assert!(
            windows::private_dacl_is_owner_only(&path).expect("inspect private file ACL"),
            "the file must have one protected full-control ACE for its owner"
        );
        fs::remove_dir_all(path.parent().expect("temp parent")).expect("cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn private_creation_is_owner_only_on_unix() {
        use std::os::unix::fs::PermissionsExt;

        let path = temp_file("mode");
        create_new_private(&path).expect("create private file");
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        fs::remove_dir_all(path.parent().expect("temp parent")).expect("cleanup");
    }
}
