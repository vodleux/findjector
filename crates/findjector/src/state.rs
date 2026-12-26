use std::io;
use std::path::Path;

use serde::{Deserialize, Serialize};

use crate::fsio;
use crate::messages;
use crate::report::model::{AddressReport, HostReport, SubdomainSection};
use crate::sanitize::SafeText;

const STATE_VERSION: u32 = 1;
const MAX_STATE_BYTES: u64 = 256 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Checkpoint {
    pub version: u32,
    pub target: SafeText,
    pub completed: bool,
    #[serde(default)]
    pub session: bool,
    pub subdomains: Option<SubdomainSection>,
    #[serde(default)]
    pub ports: Vec<AddressReport>,
    pub hosts: Vec<HostReport>,
}

impl Checkpoint {
    pub fn new(target: &str, session: bool) -> Self {
        Self {
            version: STATE_VERSION,
            target: SafeText::from_untrusted(target),
            completed: false,
            session,
            subdomains: None,
            ports: Vec::new(),
            hosts: Vec::new(),
        }
    }

    pub fn has_host(&self, origin: &str) -> bool {
        self.hosts.iter().any(|host| host.origin.as_str() == origin)
    }

    pub fn save(&self, path: &Path) -> io::Result<()> {
        let bytes = serde_json::to_vec(self)
            .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
        fsio::write_atomic(path, &bytes)
    }
}

pub enum Loaded {
    Fresh(Checkpoint),
    Resumed(Checkpoint),
}

pub fn load_or_start(path: &Path, target: &str, session: bool) -> io::Result<Loaded> {
    if !path.exists() {
        return Ok(Loaded::Fresh(Checkpoint::new(target, session)));
    }
    let bytes = fsio::read_bounded(path, MAX_STATE_BYTES)?;
    let checkpoint: Checkpoint = serde_json::from_slice(&bytes)
        .map_err(|error| io::Error::new(io::ErrorKind::InvalidData, error.to_string()))?;
    if checkpoint.version != STATE_VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            messages::RESUME_VERSION_MISMATCH,
        ));
    }
    if checkpoint.target.as_str() != SafeText::from_untrusted(target).as_str() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            messages::resume_target_mismatch(checkpoint.target.as_str(), target),
        ));
    }
    if checkpoint.completed {
        return Ok(Loaded::Fresh(Checkpoint::new(target, session)));
    }
    if checkpoint.session != session {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            messages::RESUME_SESSION_MISMATCH,
        ));
    }
    Ok(Loaded::Resumed(checkpoint))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path() -> std::path::PathBuf {
        std::env::temp_dir().join(format!("findjector-state-{}.json", fastrand::u64(..)))
    }

    #[test]
    fn missing_file_starts_fresh_and_saved_state_resumes() {
        let path = temp_path();
        let Loaded::Fresh(mut checkpoint) = load_or_start(&path, "example.com", false).unwrap()
        else {
            panic!("expected fresh state");
        };
        checkpoint.subdomains = Some(SubdomainSection::default());
        checkpoint.save(&path).unwrap();
        let Loaded::Resumed(resumed) = load_or_start(&path, "example.com", false).unwrap() else {
            panic!("expected resumed state");
        };
        assert!(resumed.subdomains.is_some());
        assert!(load_or_start(&path, "example.com", true).is_err());
        assert!(load_or_start(&path, "other.example", false).is_err());
        let mut done = resumed;
        done.completed = true;
        done.save(&path).unwrap();
        assert!(matches!(
            load_or_start(&path, "example.com", false).unwrap(),
            Loaded::Fresh(_)
        ));
        let _ = std::fs::remove_file(path);
    }

    #[test]
    fn corrupt_state_is_rejected() {
        let path = temp_path();
        std::fs::write(&path, b"{\"version\":1,").unwrap();
        assert!(load_or_start(&path, "example.com", false).is_err());
        let _ = std::fs::remove_file(path);
    }
}
