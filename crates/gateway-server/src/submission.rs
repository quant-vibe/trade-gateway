//! A pending submission survives client disconnects, process restarts and delayed broker indexing.
//! The key contains no account information. Never expire it on a timer or a negative lookup.
use gateway_core::GatewayError;
use sha2::{Digest, Sha256};
use std::fs;
use std::path::{Path, PathBuf};

pub(crate) struct Submission {
    path: PathBuf,
    reserved: bool,
}

impl Submission {
    pub(crate) fn new(vault: &Path, plugin: &str, client_id: &str) -> Self {
        let mut digest = Sha256::new();
        digest.update((plugin.len() as u64).to_be_bytes());
        digest.update(plugin.as_bytes());
        digest.update(client_id.trim().as_bytes());
        Self {
            path: vault.join(format!("pending-submit-{:x}", digest.finalize())),
            reserved: false,
        }
    }

    fn unresolved() -> GatewayError {
        GatewayError::Unavailable("submission unresolved, reconcile client order ID".into())
    }

    pub(crate) fn check_absent(&self) -> Result<(), GatewayError> {
        match fs::symlink_metadata(&self.path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            _ => Err(Self::unresolved()),
        }
    }

    // Exclusive creation also protects against another process using the same vault.
    pub(crate) fn reserve(&mut self) -> Result<(), GatewayError> {
        let mut options = fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        options
            .open(&self.path)
            .and_then(|file| file.sync_all())
            .map_err(|_| Self::unresolved())?;
        #[cfg(unix)]
        fs::File::open(self.path.parent().expect("vault path"))
            .and_then(|dir| dir.sync_all())
            .map_err(|_| Self::unresolved())?;
        self.reserved = true;
        Ok(())
    }

    // Never remove another attempt's reservation on a replay or a preflight failure.
    pub(crate) fn resolve(&mut self) {
        if self.reserved {
            self.reserved = false;
            if fs::remove_file(&self.path).is_err() {
                tracing::warn!("retaining submission reservation after storage failure");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::Submission;

    #[test]
    fn pending_ids_are_exclusive_by_plugin_and_only_the_owner_can_release() {
        let vault = tempfile::tempdir().unwrap();
        let mut first = Submission::new(vault.path(), "paper", "order");
        let mut other = Submission::new(vault.path(), "paper", " order ");
        let separate = Submission::new(vault.path(), "other", "order");
        first.check_absent().unwrap();
        first.reserve().unwrap();
        assert!(other.reserve().is_err());
        other.resolve();
        assert!(other.check_absent().is_err());
        separate.check_absent().unwrap();
        first.resolve();
        other.check_absent().unwrap();
        other.reserve().unwrap();
        assert!(first.check_absent().is_err());
        let mut invalid = Submission::new(&first.path, "paper", "order");
        assert!(invalid.check_absent().is_err());
        assert!(invalid.reserve().is_err());
    }
}
