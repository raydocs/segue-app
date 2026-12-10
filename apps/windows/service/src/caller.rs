//! Who may use a pipe. The pipe's DACL already limits opens to SYSTEM,
//! Administrators and the installing user, and the pipe rejects remote
//! clients. On top of that every connection is checked here, from facts the
//! service reads about the connected process while it holds a handle to it
//! (`win::pipe::client_facts`):
//!
//! 1. its token's user SID is one listed in `allowed-sid`;
//! 2. its image is the installed `Segue.exe`;
//! 3. that image's Authenticode publisher equals the service's own.
//!
//! Each check fails closed: an empty list, a missing pointer, or an unsigned
//! service denies everyone.

use std::path::Path;

/// What the service read about the connected process.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallerFacts {
    /// `S-1-5-21-…` of the process token's user.
    pub sid: String,
    /// `QueryFullProcessImageNameW`.
    pub image: String,
    /// Subject of the image's verified signer, `None` when unsigned or the
    /// signature does not verify.
    pub publisher: Option<String>,
    /// Process token holds an elevated security context (`TokenElevation`).
    pub elevated: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerRole {
    /// Installed `Segue.exe` of an allowed user: full pipe access.
    App,
    /// Elevated or `LocalSystem` `segue-update.exe` carrying the service's own
    /// publisher: read-only `status_read` health check during install/update.
    StatusReader,
}

/// What a caller must match.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CallerPolicy {
    pub allowed_sids: Vec<String>,
    /// The installed `Segue.exe`, `None` when the install pointer is missing.
    pub app_image: Option<String>,
    /// The service's own publisher.
    pub publisher: Option<String>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Deny {
    Sid,
    Image,
    Publisher,
}

impl Deny {
    pub fn as_str(self) -> &'static str {
        match self {
            Deny::Sid => "sid",
            Deny::Image => "image",
            Deny::Publisher => "publisher",
        }
    }
}

pub fn authorize(facts: &CallerFacts, policy: &CallerPolicy) -> Result<(), Deny> {
    if !policy
        .allowed_sids
        .iter()
        .any(|sid| sid.eq_ignore_ascii_case(&facts.sid))
    {
        return Err(Deny::Sid);
    }
    match &policy.app_image {
        Some(app) if same_image(app, &facts.image) => {}
        _ => return Err(Deny::Image),
    }
    if !same_publisher(&policy.publisher, &facts.publisher) {
        return Err(Deny::Publisher);
    }
    Ok(())
}

/// Authorizes a caller on `\\.\pipe\segue-service`: either the installed UI
/// ([`CallerRole::App`]) or an elevated / `LocalSystem` `segue-update.exe`
/// signed by the same publisher ([`CallerRole::StatusReader`], restricted to
/// `status_read`).
pub fn authorize_role(facts: &CallerFacts, policy: &CallerPolicy) -> Result<CallerRole, Deny> {
    match authorize(facts, policy) {
        Ok(()) => Ok(CallerRole::App),
        Err(app_deny) => {
            if is_privileged_updater(facts, policy) {
                Ok(CallerRole::StatusReader)
            } else {
                Err(app_deny)
            }
        }
    }
}

fn same_publisher(ours: &Option<String>, theirs: &Option<String>) -> bool {
    matches!((ours, theirs), (Some(a), Some(b)) if !a.trim().is_empty() && a == b)
}

fn is_privileged_updater(facts: &CallerFacts, policy: &CallerPolicy) -> bool {
    let privileged = facts.sid.eq_ignore_ascii_case("S-1-5-18") || facts.elevated;
    let norm = normalize(&facts.image);
    let is_updater_exe = norm
        .rsplit('\\')
        .next()
        .is_some_and(|name| name == "segue-update.exe");
    privileged && is_updater_exe && same_publisher(&policy.publisher, &facts.publisher)
}

/// Lines of string SIDs; blank lines and `#` comments are skipped, and so is
/// anything that is not `S-1-` followed by digits and dashes. A bad line is
/// never "allow everyone".
pub fn parse_allowed_sids(text: &str) -> Vec<String> {
    text.lines()
        .map(str::trim)
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .filter(|line| {
            line.len() > 4
                && line[..4].eq_ignore_ascii_case("S-1-")
                && line[4..].chars().all(|c| c.is_ascii_digit() || c == '-')
                && !line.ends_with('-')
        })
        .map(str::to_owned)
        .collect()
}

/// Windows paths compare without case, with either slash, and with or
/// without the `\\?\` prefix.
pub fn same_image(a: &str, b: &str) -> bool {
    normalize(a) == normalize(b)
}

fn normalize(path: &str) -> String {
    let path = path.strip_prefix(r"\\?\").unwrap_or(path);
    path.replace('/', "\\").to_lowercase()
}

/// `app_image` as the policy wants it.
pub fn image_text(path: &Path) -> String {
    path.display().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    const USER: &str = "S-1-5-21-1004336348-1177238915-682003330-1001";
    const APP: &str = r"C:\Program Files\Segue\app\7\Segue.exe";
    const PUB: &str = "CN=Segue Example Inc, O=Segue Example Inc, C=US";

    fn policy() -> CallerPolicy {
        CallerPolicy {
            allowed_sids: vec![USER.to_owned()],
            app_image: Some(APP.to_owned()),
            publisher: Some(PUB.to_owned()),
        }
    }

    fn facts() -> CallerFacts {
        CallerFacts {
            sid: USER.to_owned(),
            image: r"\\?\c:\program files\segue\APP\7\segue.exe".to_owned(),
            publisher: Some(PUB.to_owned()),
            elevated: false,
        }
    }

    #[test]
    fn the_installed_signed_app_of_the_installing_user_is_allowed() {
        assert_eq!(authorize(&facts(), &policy()), Ok(()));
        assert_eq!(authorize_role(&facts(), &policy()), Ok(CallerRole::App));
    }

    #[test]
    fn only_an_elevated_or_system_signed_updater_gets_status_reader() {
        let system_updater = CallerFacts {
            sid: "S-1-5-18".into(),
            image: r"C:\Program Files\Segue\bin\6\segue-update.exe".into(),
            publisher: Some(PUB.into()),
            elevated: false,
        };
        assert_eq!(
            authorize_role(&system_updater, &policy()),
            Ok(CallerRole::StatusReader)
        );
        assert_eq!(
            authorize(&system_updater, &policy()),
            Err(Deny::Sid),
            "release pipe still rejects the updater"
        );

        let elevated_installer_updater = CallerFacts {
            sid: USER.into(),
            image: r"C:\Windows\Temp\nsd123.tmp\payload\bin\segue-update.exe".into(),
            publisher: Some(PUB.into()),
            elevated: true,
        };
        assert_eq!(
            authorize_role(&elevated_installer_updater, &policy()),
            Ok(CallerRole::StatusReader)
        );

        // Medium-integrity user running segue-update.exe is denied.
        let mut unprivileged = elevated_installer_updater.clone();
        unprivileged.elevated = false;
        assert_eq!(authorize_role(&unprivileged, &policy()), Err(Deny::Image));

        // Elevated binary with a different executable name or publisher is denied.
        let mut wrong_exe = elevated_installer_updater.clone();
        wrong_exe.image = r"C:\Users\x\Downloads\Segue.exe".into();
        assert_eq!(authorize_role(&wrong_exe, &policy()), Err(Deny::Image));

        let mut unsigned = system_updater;
        unsigned.publisher = None;
        assert_eq!(authorize_role(&unsigned, &policy()), Err(Deny::Sid));
    }

    #[test]
    fn each_check_fails_on_its_own() {
        let mut other_user = facts();
        other_user.sid = "S-1-5-21-1-2-3-1002".into();
        assert_eq!(authorize(&other_user, &policy()), Err(Deny::Sid));

        let mut other_image = facts();
        other_image.image = r"C:\Users\x\Downloads\Segue.exe".into();
        assert_eq!(authorize(&other_image, &policy()), Err(Deny::Image));

        let mut old_build = facts();
        old_build.image = r"C:\Program Files\Segue\app\6\Segue.exe".into();
        assert_eq!(authorize(&old_build, &policy()), Err(Deny::Image));

        let mut unsigned = facts();
        unsigned.publisher = None;
        assert_eq!(authorize(&unsigned, &policy()), Err(Deny::Publisher));

        let mut other_publisher = facts();
        other_publisher.publisher = Some("CN=Someone Else".into());
        assert_eq!(authorize(&other_publisher, &policy()), Err(Deny::Publisher));
    }

    #[test]
    fn missing_policy_parts_deny_everyone() {
        let mut no_pointer = policy();
        no_pointer.app_image = None;
        assert_eq!(authorize(&facts(), &no_pointer), Err(Deny::Image));

        let mut unsigned_service = policy();
        unsigned_service.publisher = None;
        let mut also_unsigned = facts();
        also_unsigned.publisher = None;
        assert_eq!(
            authorize(&also_unsigned, &unsigned_service),
            Err(Deny::Publisher),
            "two unsigned binaries do not share a publisher"
        );

        let mut blank = policy();
        blank.publisher = Some(" ".into());
        let mut blank_caller = facts();
        blank_caller.publisher = Some(" ".into());
        assert_eq!(authorize(&blank_caller, &blank), Err(Deny::Publisher));

        assert_eq!(
            authorize(&facts(), &CallerPolicy::default()),
            Err(Deny::Sid)
        );
    }

    #[test]
    fn allowed_sid_file_skips_anything_that_is_not_a_sid() {
        let text =
            format!("# installer\n\n{USER}\n*\nS-1-\nS-1-5-x\nEveryone\n  s-1-5-18  \nS-1-5-\n");
        assert_eq!(
            parse_allowed_sids(&text),
            vec![USER.to_owned(), "s-1-5-18".to_owned()]
        );
    }
}
