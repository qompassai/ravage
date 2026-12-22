//! The engagement workspace: one directory tree per engagement
//! (upstream file conventions, census §3.3), plus the estate's
//! `events.jsonl`.
//!
//! Isolation is physical — a workspace holds everything an
//! engagement produces: `plan/`, the phase directories,
//! `findings/` + `findings/evidence/`, `report/`,
//! `timeline.jsonl`, and the hash-chained `events.jsonl`.
//!
//! Initialisation is **create-or-refuse**: an existing workspace
//! is never overwritten. That is the same discipline as RoE
//! provisioning (ADR-0020): restoring a tree must not silently
//! restore — or destroy — an authorization's context.

use std::fs;
use std::path::{Path, PathBuf};

use crate::eventlog::{EventLog, StoreError};

/// Directories every workspace carries from birth.
pub const WORKSPACE_DIRS: &[&str] = &[
    "plan",
    "recon",
    "exploit",
    "exploit/creds",
    "post-exploit",
    "findings",
    "findings/evidence",
    "report",
];

/// An opened engagement workspace.
#[derive(Debug)]
pub struct Workspace {
    root: PathBuf,
}

impl Workspace {
    /// Create a fresh workspace at `root`. Refuses if `root`
    /// already holds a workspace (an `events.jsonl`), or if the
    /// directory exists and is not empty.
    pub fn init(root: &Path) -> Result<Workspace, StoreError> {
        if root.join("events.jsonl").exists() {
            return Err(StoreError::AlreadyExists(root.to_path_buf()));
        }
        if root.exists() {
            let mut entries = fs::read_dir(root)?;
            if entries.next().is_some() {
                return Err(StoreError::AlreadyExists(root.to_path_buf()));
            }
        }
        fs::create_dir_all(root)?;
        for dir in WORKSPACE_DIRS {
            fs::create_dir_all(root.join(dir))?;
        }
        // Birth the logs empty; EventLog::open creates and
        // verifies them.
        EventLog::open(&root.join("events.jsonl"))?;
        if !root.join("timeline.jsonl").exists() {
            fs::write(root.join("timeline.jsonl"), b"")?;
        }
        Ok(Workspace {
            root: root.to_path_buf(),
        })
    }

    /// Open an existing workspace. Refuses a tree that is not one.
    pub fn open(root: &Path) -> Result<Workspace, StoreError> {
        if !root.join("events.jsonl").exists() || !root.join("plan").is_dir() {
            return Err(StoreError::NotAWorkspace(root.to_path_buf()));
        }
        Ok(Workspace {
            root: root.to_path_buf(),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn plan_dir(&self) -> PathBuf {
        self.root.join("plan")
    }

    /// Where the provisioned RoE lives: `plan/roe.json`. Only the
    /// operator's import path writes it (Phase 4); the store
    /// names the home, it does not grant the write.
    pub fn roe_path(&self) -> PathBuf {
        self.plan_dir().join("roe.json")
    }

    pub fn opplan_path(&self) -> PathBuf {
        self.plan_dir().join("opplan.json")
    }

    pub fn findings_dir(&self) -> PathBuf {
        self.root.join("findings")
    }

    pub fn report_dir(&self) -> PathBuf {
        self.root.join("report")
    }

    pub fn events_path(&self) -> PathBuf {
        self.root.join("events.jsonl")
    }

    /// Open this workspace's decision log (verifying the chain).
    pub fn event_log(&self) -> Result<EventLog, StoreError> {
        EventLog::open(&self.events_path())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_root(name: &str) -> PathBuf {
        let dir = std::env::temp_dir()
            .join(format!("ravage-ws-test-{}-{name}", std::process::id()))
            .join("engagement");
        let _ = std::fs::remove_dir_all(dir.parent().unwrap());
        dir
    }

    #[test]
    fn init_creates_the_layout_and_refuses_twice() {
        let root = temp_root("init");
        let ws = Workspace::init(&root).unwrap();
        for dir in WORKSPACE_DIRS {
            assert!(root.join(dir).is_dir(), "{dir}");
        }
        assert!(ws.events_path().exists());
        assert_eq!(ws.roe_path(), root.join("plan").join("roe.json"));
        // Create-or-refuse.
        assert!(matches!(
            Workspace::init(&root),
            Err(StoreError::AlreadyExists(_))
        ));
        // And it opens as a workspace.
        assert!(Workspace::open(&root).is_ok());
    }

    #[test]
    fn open_refuses_a_plain_directory() {
        let root = temp_root("plain");
        std::fs::create_dir_all(&root).unwrap();
        assert!(matches!(
            Workspace::open(&root),
            Err(StoreError::NotAWorkspace(_))
        ));
    }
}
