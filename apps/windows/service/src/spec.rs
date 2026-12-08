//! How the two services are registered with the SCM. `win::scm::install`
//! applies these; `segue-update` (lane W4) calls the same function.

/// One service's SCM registration. Both run as LocalSystem, start
/// automatically, depend on BFE (they read and write WFP), and are restarted
/// by the SCM after a crash.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceSpec {
    pub name: &'static str,
    pub display_name: &'static str,
    pub description: &'static str,
    /// Executable name inside the build's `bin` folder.
    pub binary: &'static str,
    pub dependencies: &'static [&'static str],
    /// SCM recovery: restart after each delay, for the first, second and
    /// every later failure.
    pub restart_delays_ms: [u32; 3],
    /// Seconds without a failure after which the SCM resets the count.
    pub reset_period_s: u32,
}

pub const SEGUE_SERVICE: ServiceSpec = ServiceSpec {
    name: "SegueService",
    display_name: "Segue",
    description: "Holds Segue's AI lock and runs the Segue tunnel.",
    binary: "SegueService.exe",
    dependencies: &["BFE"],
    restart_delays_ms: [5_000, 10_000, 30_000],
    reset_period_s: 86_400,
};

pub const SEGUE_RELEASE: ServiceSpec = ServiceSpec {
    name: "SegueRelease",
    display_name: "Segue Restore",
    description: "Restores the network when Segue's main service cannot.",
    binary: "SegueRelease.exe",
    dependencies: &["BFE"],
    restart_delays_ms: [5_000, 10_000, 30_000],
    reset_period_s: 86_400,
};

impl ServiceSpec {
    /// The quoted `ImagePath`, with `extra` arguments after it.
    pub fn image_path(&self, bin_dir: &std::path::Path, extra: &[&str]) -> String {
        let mut path = format!("\"{}\"", bin_dir.join(self.binary).display());
        for arg in extra {
            path.push(' ');
            path.push_str(arg);
        }
        path
    }

    /// `lpDependencies`: each name NUL-terminated, then one more NUL.
    pub fn dependencies_multi_sz(&self) -> Vec<u16> {
        let mut out = Vec::new();
        for dep in self.dependencies {
            out.extend(dep.encode_utf16());
            out.push(0);
        }
        out.push(0);
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_services_depend_on_bfe_and_restart_at_5_10_30_seconds() {
        for spec in [SEGUE_SERVICE, SEGUE_RELEASE] {
            assert_eq!(spec.dependencies, &["BFE"]);
            assert_eq!(spec.restart_delays_ms, [5_000, 10_000, 30_000]);
            let deps = spec.dependencies_multi_sz();
            assert_eq!(String::from_utf16(&deps).unwrap(), "BFE\0\0");
        }
        assert_ne!(SEGUE_SERVICE.name, SEGUE_RELEASE.name);
    }

    #[test]
    fn image_path_is_quoted() {
        let path = SEGUE_SERVICE.image_path(
            std::path::Path::new("C:/Program Files/Segue/bin/7"),
            &["--dev"],
        );
        assert!(path.starts_with('"'));
        assert!(path.ends_with("SegueService.exe\" --dev"), "{path}");
    }
}
