//! The system's secret store, made ready before its first use.
//!
//! Linux uses private files in the application's data directory. Other platforms keep
//! their native stores; tests continue to install their in-memory credential builder.

#[cfg(all(target_os = "linux", any(test, not(feature = "test-support"))))]
mod file;

/// Installs the Linux file-backed credential builder once, before the first entry.
pub(crate) fn prepare() {
    #[cfg(all(target_os = "linux", not(any(test, feature = "test-support"))))]
    {
        static PREPARED: std::sync::Once = std::sync::Once::new();
        PREPARED.call_once(|| {
            keyring::set_default_credential_builder(Box::new(file::Builder));
        });
    }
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

fn part(service: &str, user: &str, at: usize) -> keyring::Result<keyring::Entry> {
    keyring::Entry::new(service, &format!("{user}.part{at}"))
}

/// How many parts the secret saved as `user` is in (0 when it is whole or there is none).
fn parts_of(split: bool, read: impl FnOnce() -> keyring::Result<String>) -> usize {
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
pub(crate) fn save(service: &str, user: &str, secret: &str) -> keyring::Result<()> {
    prepare();
    let entry = keyring::Entry::new(service, user)?;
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
pub(crate) fn load(service: &str, user: &str) -> keyring::Result<String> {
    prepare();
    let saved = keyring::Entry::new(service, user)?.get_password()?;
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
    prepare();
    let Ok(entry) = keyring::Entry::new(service, user) else {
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
            keyring::Entry::new(service, user)
                .unwrap()
                .get_password()
                .unwrap(),
            "short"
        );
        assert!(part(service, user, 1).unwrap().get_password().is_err());

        // Forgetting takes the parts with it.
        save(service, user, &long).unwrap();
        forget(service, user);
        assert!(matches!(load(service, user), Err(keyring::Error::NoEntry)));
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
