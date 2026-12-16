//! Platform credential entry points. The Linux fork uses owner-only files with the
//! original fork's path and filename scheme, without starting Secret Service.

#[cfg(all(target_os = "linux", any(test, not(feature = "test-support"))))]
mod file;

/// Compatibility marker for callers that distinguish Secret Service startup errors.
#[derive(Debug)]
pub struct Unavailable;

impl std::fmt::Display for Unavailable {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("the system keyring (Secret Service) did not start")
    }
}

impl std::error::Error for Unavailable {}

/// Whether `error` is the secret store not starting (`Unavailable`), for an app to say so
/// in its own words.
pub fn unavailable(error: &anyhow::Error) -> bool {
    error.chain().any(|cause| cause.is::<Unavailable>())
}

/// The credential `user` of `service`, without a system keyring on production Linux.
pub(crate) fn entry(service: &str, user: &str) -> keyring_core::Result<keyring_core::Entry> {
    #[cfg(all(target_os = "linux", not(any(test, feature = "test-support"))))]
    {
        file::entry(service, user)
    }
    #[cfg(not(all(target_os = "linux", not(any(test, feature = "test-support")))))]
    {
        use_system_store()?;
        keyring_core::Entry::new(service, user)
    }
}

/// Makes the system's own store the one every entry goes to, the first time one is needed,
/// unless there already is one: the app's (`SecretStore` on iOS and Android) or the tests'
/// in memory (`testing::keychain_in_memory`), which may also replace it later.
#[cfg(not(all(target_os = "linux", not(any(test, feature = "test-support")))))]
fn use_system_store() -> keyring_core::Result<()> {
    static SET: std::sync::Mutex<bool> = std::sync::Mutex::new(false);
    let mut set = SET
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    if !*set {
        if keyring_core::get_default_store().is_none() {
            keyring_core::set_default_store(system_store()?);
        }
        *set = true;
    }
    Ok(())
}

/// The login Keychain, as keyring 3 used it: generic passwords, by service and account.
#[cfg(target_os = "macos")]
fn system_store() -> keyring_core::Result<std::sync::Arc<keyring_core::CredentialStore>> {
    Ok(apple_native_keyring_store::keychain::Store::new()?)
}

/// The Keychain, by service and account, for an app that gives no `SecretStore`.
#[cfg(target_os = "ios")]
fn system_store() -> keyring_core::Result<std::sync::Arc<keyring_core::CredentialStore>> {
    Ok(apple_native_keyring_store::protected::Store::new()?)
}

/// Credential Manager: generic credentials named `{user}.{service}`, as keyring 3 named
/// them, at most 2560 bytes each (`PART`).
#[cfg(target_os = "windows")]
fn system_store() -> keyring_core::Result<std::sync::Arc<keyring_core::CredentialStore>> {
    Ok(windows_native_keyring_store::Store::new()?)
}

#[cfg(all(
    not(any(target_os = "macos", target_os = "ios", target_os = "windows")),
    any(not(target_os = "linux"), test, feature = "test-support")
))]
fn system_store() -> keyring_core::Result<std::sync::Arc<keyring_core::CredentialStore>> {
    Err(keyring_core::Error::NoDefaultStore)
}

/// The most a secret takes in one credential, in UTF-16 units. Windows' Credential Manager
/// keeps at most 2560 bytes a credential, and keyring writes a password there as UTF-16 (two
/// bytes a character), so a Microsoft 365 work account's refresh token, longer than 1280
/// characters, is refused ("longer than platform limit of 2560 chars"). Elsewhere a secret
/// fits whole; tests split as Windows does, so the parts are tested everywhere.
const PART: usize = 1200;

/// Whether secrets longer than `PART` go in parts here.
fn splits() -> bool {
    cfg!(any(target_os = "windows", test))
}

/// What the credential of a secret saved in parts holds: how many there are, each in a
/// credential of its own (`part`). A secret that fits is saved whole, as it always was.
const PARTS: &str = "nimbra-parts:";

fn part(service: &str, user: &str, at: usize) -> keyring_core::Result<keyring_core::Entry> {
    entry(service, &format!("{user}.part{at}"))
}

/// How many parts the secret saved as `user` is in (0 when it is whole or there is none).
fn parts_of(split: bool, read: impl FnOnce() -> keyring_core::Result<String>) -> usize {
    // Only Windows writes multiple parts. Reading the old password just to
    // count them can trigger a separate macOS Keychain authorization prompt.
    if !split {
        return 0;
    }
    read()
        .ok()
        .and_then(|saved| saved.strip_prefix(PARTS)?.parse().ok())
        .unwrap_or(0)
}

/// Saves `secret` as `user` of `service`, in parts when it is too long for one credential.
pub(crate) fn save(service: &str, user: &str, secret: &str) -> keyring_core::Result<()> {
    let entry = entry(service, user)?;
    if !splits() {
        return entry.set_password(secret);
    }
    let before = parts_of(true, || entry.get_password());
    let mut parts: Vec<String> = vec![String::new()];
    for c in secret.chars() {
        let last = parts.last_mut().expect("one part at least");
        if last.encode_utf16().count() + c.len_utf16() > PART {
            parts.push(String::new());
        }
        parts.last_mut().expect("one part at least").push(c);
    }
    let count = if parts.len() == 1 {
        entry.set_password(secret)?;
        0
    } else {
        // The parts first, then what names them: a sign-in read meanwhile is the old one.
        for (at, text) in parts.iter().enumerate() {
            part(service, user, at + 1)?.set_password(text)?;
        }
        entry.set_password(&format!("{PARTS}{}", parts.len()))?;
        parts.len()
    };
    // Parts an older, longer secret left behind.
    for at in count + 1..=before {
        let _ = part(service, user, at)?.delete_credential();
    }
    Ok(())
}

/// The secret saved as `user` of `service` (`save`), whole or put back together from its
/// parts. `Error::NoEntry` when there is none, or a part is missing.
pub(crate) fn load(service: &str, user: &str) -> keyring_core::Result<String> {
    let saved = entry(service, user)?.get_password()?;
    let Some(count) = saved
        .strip_prefix(PARTS)
        .and_then(|n| n.parse::<usize>().ok())
    else {
        return Ok(saved);
    };
    (1..=count)
        .map(|at| part(service, user, at)?.get_password())
        .collect()
}

/// Forgets the secret saved as `user` of `service`, with its parts. Nothing when there is
/// none.
pub(crate) fn forget(service: &str, user: &str) {
    let Ok(entry) = entry(service, user) else {
        return;
    };
    for at in 1..=parts_of(splits(), || entry.get_password()) {
        if let Ok(part) = part(service, user, at) {
            let _ = part.delete_credential();
        }
    }
    let _ = entry.delete_credential();
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn its_not_starting_is_told_apart_through_the_context_given_it() {
        let error =
            anyhow::Error::from(keyring_core::Error::NoStorageAccess(Box::new(Unavailable)))
                .context("saving the password to the system keychain");
        assert!(unavailable(&error));
        assert!(!unavailable(&anyhow::anyhow!("refused")));
    }

    #[test]
    fn whole_credentials_need_no_read_to_clean_up_parts() {
        assert_eq!(parts_of(false, || panic!("unexpected keychain read")), 0);
        assert_eq!(parts_of(true, || Ok("nimbra-parts:3".into())), 3);
    }

    #[test]
    fn a_secret_too_long_for_one_credential_is_saved_in_parts() {
        crate::testing::keychain_in_memory();
        let (service, user) = ("nimbra-test", "parts");
        let long = "x".repeat(PART * 2 + 7);
        save(service, user, &long).unwrap();
        assert_eq!(load(service, user).unwrap(), long);
        assert_eq!(
            part(service, user, 3)
                .unwrap()
                .get_password()
                .unwrap()
                .len(),
            7
        );

        // A shorter one leaves no part behind, and a short one is whole, as before.
        save(service, user, &"y".repeat(PART + 1)).unwrap();
        assert_eq!(load(service, user).unwrap(), "y".repeat(PART + 1));
        assert!(part(service, user, 3).unwrap().get_password().is_err());
        save(service, user, "short").unwrap();
        assert_eq!(
            keyring_core::Entry::new(service, user)
                .unwrap()
                .get_password()
                .unwrap(),
            "short"
        );
        assert!(part(service, user, 1).unwrap().get_password().is_err());

        // Forgetting takes the parts with it.
        save(service, user, &long).unwrap();
        forget(service, user);
        assert!(matches!(
            load(service, user),
            Err(keyring_core::Error::NoEntry)
        ));
        assert!(part(service, user, 1).unwrap().get_password().is_err());
    }

    #[test]
    fn a_secret_is_cut_between_characters_never_inside_one() {
        crate::testing::keychain_in_memory();
        let (service, user) = ("nimbra-test", "wide");
        let wide = "é😀".repeat(PART);
        save(service, user, &wide).unwrap();
        assert_eq!(load(service, user).unwrap(), wide);
    }
}
