//! A Linux credential store with one owner-only file per keyring entry.
//! Files are not encrypted; their protection is the user's filesystem permissions.

use std::any::Any;
use std::fs::{self, DirBuilder, File, Metadata, OpenOptions, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use keyring::credential::CredentialApi;
#[cfg(not(test))]
use keyring::credential::{Credential, CredentialBuilderApi};
use sha2::{Digest, Sha256};

#[cfg(not(test))]
pub(super) struct Builder;

#[derive(Debug)]
struct Item {
    data: PathBuf,
    name: String,
}

fn platform(error: io::Error) -> keyring::Error {
    keyring::Error::PlatformFailure(Box::new(error))
}

fn missing(error: io::Error) -> keyring::Error {
    if error.kind() == io::ErrorKind::NotFound {
        keyring::Error::NoEntry
    } else {
        platform(error)
    }
}

fn denied() -> io::Error {
    io::Error::new(io::ErrorKind::PermissionDenied, "unsafe Nimbra credential path or permissions")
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

#[cfg(not(test))]
impl CredentialBuilderApi for Builder {
    fn build(
        &self,
        target: Option<&str>,
        service: &str,
        user: &str,
    ) -> keyring::Result<Box<Credential>> {
        let data = crate::paths::data_dir().ok_or_else(|| {
            platform(io::Error::new(io::ErrorKind::NotFound, "Nimbra data directory not set"))
        })?;
        Ok(Box::new(Item {
            data: data.to_path_buf(),
            name: filename(target, service, user),
        }))
    }

    fn as_any(&self) -> &dyn Any {
        self
    }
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

    fn sync_dir(dir: &Path) -> keyring::Result<()> {
        File::open(dir).and_then(|f| f.sync_all()).map_err(platform)
    }
}

impl CredentialApi for Item {
    fn set_secret(&self, secret: &[u8]) -> keyring::Result<()> {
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

    fn get_secret(&self) -> keyring::Result<Vec<u8>> {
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

    fn delete_credential(&self) -> keyring::Result<()> {
        let dir = self.directory().map_err(platform)?;
        let path = dir.join(&self.name);
        Self::check_file(&fs::symlink_metadata(&path).map_err(missing)?).map_err(platform)?;
        fs::remove_file(path).map_err(missing)?;
        Self::sync_dir(&dir)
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
    fn roundtrip_permissions_and_delete() {
        let root = tempfile::tempdir().unwrap();
        let entry = item(root.path());
        assert!(matches!(entry.get_secret(), Err(keyring::Error::NoEntry)));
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
        assert!(matches!(entry.get_secret(), Err(keyring::Error::NoEntry)));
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
        assert_ne!(
            filename(None, "s", "u"),
            filename(Some(""), "s", "u")
        );
    }
}
