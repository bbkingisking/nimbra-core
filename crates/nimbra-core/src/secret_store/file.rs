//! A Linux credential store with one owner-only file per keyring entry.
//! Files are not encrypted; their protection is the user's filesystem permissions.

use std::any::Any;
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use keyring_core::api::CredentialApi;
use sha2::{Digest, Sha256};

#[derive(Debug)]
struct Item {
    data: PathBuf,
    name: String,
}

fn platform(error: io::Error) -> keyring_core::Error {
    keyring_core::Error::PlatformFailure(Box::new(error))
}

fn missing(error: io::Error) -> keyring_core::Error {
    if error.kind() == io::ErrorKind::NotFound {
        keyring_core::Error::NoEntry
    } else {
        platform(error)
    }
}

fn denied() -> io::Error {
    io::Error::new(
        io::ErrorKind::PermissionDenied,
        "unsafe Nimbra credential path or permissions",
    )
}

fn owned(meta: &Metadata) -> bool {
    meta.uid() == unsafe { libc::geteuid() }
}

// Length-prefix the components and distinguish no target from an empty target.
// Neither the service nor the username can introduce a path component.
fn filename(target: Option<&str>, service: &str, user: &str) -> String {
    let mut hash = Sha256::new();
    hash.update([u8::from(target.is_some())]);
    for value in [target.unwrap_or(""), service, user] {
        hash.update((value.len() as u64).to_be_bytes());
        hash.update(value.as_bytes());
    }
    URL_SAFE_NO_PAD.encode(&hash.finalize()[..])
}

#[cfg(not(any(test, feature = "test-support")))]
pub(super) fn entry(service: &str, user: &str) -> keyring_core::Result<keyring_core::Entry> {
    let data = crate::paths::data_dir().ok_or_else(|| {
        platform(io::Error::new(
            io::ErrorKind::NotFound,
            "Nimbra data directory not set",
        ))
    })?;
    Ok(entry_at(data, service, user))
}

fn entry_at(data: &Path, service: &str, user: &str) -> keyring_core::Entry {
    keyring_core::Entry::new_with_credential(std::sync::Arc::new(Item {
        data: data.to_path_buf(),
        name: filename(None, service, user),
    }))
}

impl Item {
    fn directory(&self) -> io::Result<PathBuf> {
        fs::create_dir_all(&self.data)?;
        let meta = fs::symlink_metadata(&self.data)?;
        if !meta.is_dir() || !owned(&meta) || meta.mode() & 0o022 != 0 {
            return Err(denied());
        }
        let dir = self.data.join("secrets");
        match DirBuilder::new().mode(0o700).create(&dir) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => {}
            Err(error) => return Err(error),
        }
        let meta = fs::symlink_metadata(&dir)?;
        if !meta.is_dir() || !owned(&meta) || meta.mode() & 0o7777 != 0o700 {
            return Err(denied());
        }
        Ok(dir)
    }

    fn check_file(meta: &Metadata) -> io::Result<()> {
        if !meta.is_file() || !owned(meta) || meta.mode() & 0o7777 != 0o600 || meta.nlink() != 1 {
            return Err(denied());
        }
        Ok(())
    }

    fn sync_dir(dir: &Path) -> keyring_core::Result<()> {
        File::open(dir).and_then(|f| f.sync_all()).map_err(platform)
    }
}

impl CredentialApi for Item {
    fn set_secret(&self, secret: &[u8]) -> keyring_core::Result<()> {
        let dir = self.directory().map_err(platform)?;
        let path = dir.join(&self.name);
        // Never truncate an existing secret or follow a destination symlink.
        match fs::symlink_metadata(&path) {
            Ok(meta) => Self::check_file(&meta).map_err(platform)?,
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(platform(error)),
        }
        let mut tmp = tempfile::NamedTempFile::new_in(&dir).map_err(platform)?;
        tmp.as_file()
            .set_permissions(Permissions::from_mode(0o600))
            .map_err(platform)?;
        tmp.write_all(secret).map_err(platform)?;
        tmp.as_file().sync_all().map_err(platform)?;
        tmp.persist(&path).map_err(|error| platform(error.error))?;
        Self::sync_dir(&dir)
    }

    fn get_secret(&self) -> keyring_core::Result<Vec<u8>> {
        let dir = self.directory().map_err(platform)?;
        let mut file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(dir.join(&self.name))
            .map_err(missing)?;
        Self::check_file(&file.metadata().map_err(platform)?).map_err(platform)?;
        let mut secret = Vec::new();
        file.read_to_end(&mut secret).map_err(platform)?;
        Ok(secret)
    }

    fn delete_credential(&self) -> keyring_core::Result<()> {
        let dir = self.directory().map_err(platform)?;
        let path = dir.join(&self.name);
        Self::check_file(&fs::symlink_metadata(&path).map_err(missing)?).map_err(platform)?;
        fs::remove_file(path).map_err(missing)?;
        Self::sync_dir(&dir)
    }

    fn get_credential(
        &self,
    ) -> keyring_core::Result<Option<std::sync::Arc<keyring_core::Credential>>> {
        let path = self.directory().map_err(platform)?.join(&self.name);
        let meta = fs::symlink_metadata(path).map_err(missing)?;
        Self::check_file(&meta).map_err(platform)?;
        // This item already wraps exactly one credential.
        Ok(None)
    }

    fn get_specifiers(&self) -> Option<(String, String)> {
        None
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn item(data: &Path) -> Item {
        Item {
            data: data.to_path_buf(),
            name: filename(None, "test", "user"),
        }
    }

    #[test]
    fn reads_existing_fork_credentials_via_keyring_core_entry() {
        let root = tempfile::tempdir().unwrap();
        let directory = root.path().join("secrets");
        DirBuilder::new().mode(0o700).create(&directory).unwrap();
        // Fixed filename from the 0.1.81 fork's hashing scheme.
        let legacy = directory.join("VRPfLc6RQS0baqUqcv3w4frLnDYatHmaUkerf6dVm5Y");
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(&legacy)
            .unwrap();
        file.write_all(b"old synthetic credential").unwrap();
        let entry = entry_at(root.path(), "nimbra-test", "legacy-user");
        assert_eq!(entry.get_password().unwrap(), "old synthetic credential");
        entry.set_password("replacement").unwrap();
        assert_eq!(fs::read_to_string(&legacy).unwrap(), "replacement");
        entry.delete_credential().unwrap();
        assert!(!legacy.exists());
    }

    #[test]
    fn roundtrip_permissions_and_delete() {
        let root = tempfile::tempdir().unwrap();
        let entry = item(root.path());
        assert!(matches!(
            entry.get_secret(),
            Err(keyring_core::Error::NoEntry)
        ));
        entry.set_secret(b"first").unwrap();
        entry.set_secret(b"second").unwrap();
        assert_eq!(item(root.path()).get_secret().unwrap(), b"second");
        let dir = root.path().join("secrets");
        assert_eq!(fs::metadata(&dir).unwrap().mode() & 0o777, 0o700);
        assert_eq!(
            fs::metadata(dir.join(&entry.name)).unwrap().mode() & 0o777,
            0o600
        );
        entry.delete_credential().unwrap();
        assert!(matches!(
            entry.get_secret(),
            Err(keyring_core::Error::NoEntry)
        ));
    }

    #[test]
    fn refuses_unsafe_files() {
        let root = tempfile::tempdir().unwrap();
        let entry = item(root.path());
        let path = entry.directory().unwrap().join(&entry.name);
        fs::write(&path, b"public").unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o644)).unwrap();
        assert!(entry.get_secret().is_err());
        assert!(entry.set_secret(b"replacement").is_err());
        fs::remove_file(&path).unwrap();
        let target = root.path().join("target");
        fs::write(&target, b"unchanged").unwrap();
        std::os::unix::fs::symlink(&target, &path).unwrap();
        assert!(entry.get_secret().is_err());
        assert!(entry.set_secret(b"replacement").is_err());
        assert!(entry.delete_credential().is_err());
        assert_eq!(fs::read(target).unwrap(), b"unchanged");
    }

    #[test]
    fn names_distinguish_components() {
        assert_ne!(filename(None, "ab", "c"), filename(None, "a", "bc"));
        assert_ne!(filename(None, "s", "u"), filename(Some(""), "s", "u"));
    }
}
