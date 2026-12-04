//! `nos-configd --reset-admin` (#1917): the admin password reset for a stopped router.

use std::path::Path;

use crate::{persistence, ConfigError, ConfigStore};

/// Why the offline reset must not run, if so: not root, or a router is up (use
/// `nos-watchdogd --reset-admin` then).
pub fn refusal(euid: u32, socket_live: bool) -> Option<&'static str> {
    if euid != 0 {
        Some("must run as root")
    } else if socket_live {
        Some("nos-configd is running: use `nos-watchdogd --reset-admin` instead")
    } else {
        None
    }
}

/// Sets `admin`'s password hash in the config file at `path` (creating `admin`
/// when missing), through the same store path as the online reset.
pub async fn reset_admin(path: &Path, hash: String) -> Result<(), ConfigError> {
    let store = ConfigStore::new(persistence::load_or_default(path), Some(path.to_path_buf()));
    store.reset_user_password("admin", hash, "offline").await?;
    // Root wrote the file, history and backup: hand them back to the directory's
    // owner, or the unprivileged `nos-configd` could not read its config at boot.
    if let Some(dir) = path.parent() {
        chown_like(dir, dir)?;
    }
    Ok(())
}

/// Gives every entry below `dir` the owner and group of `dir` itself.
fn chown_like(dir: &Path, owner_of: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(owner_of)?;
    for entry in std::fs::read_dir(dir)? {
        let path = entry?.path();
        std::os::unix::fs::lchown(&path, Some(m.uid()), Some(m.gid()))?;
        if path.is_dir() {
            chown_like(&path, owner_of)?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn refuses_non_root_and_a_live_router() {
        assert!(refusal(1000, false).unwrap().contains("root"));
        assert!(refusal(0, true).unwrap().contains("running"));
        assert!(refusal(0, false).is_none());
    }

    #[tokio::test]
    async fn writes_the_hash_and_keeps_the_rest() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        let c = nos_proto::Config {
            hostname: "keep-me".into(),
            users: vec![nos_proto::User {
                name: "admin".into(),
                password: nos_password::hash("old"),
                ..Default::default()
            }],
            ..Default::default()
        };
        crate::persistence::save_to_disk(&c, &path).unwrap();
        reset_admin(&path, nos_password::hash("new")).await.unwrap();
        let back = persistence::load_or_default(&path);
        assert_eq!(back.hostname, "keep-me");
        assert!(nos_password::verify("new", &back.users[0].password));
        assert!(!nos_password::verify("old", &back.users[0].password));
    }

    #[tokio::test]
    async fn creates_a_missing_admin() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("config.yaml");
        reset_admin(&path, nos_password::hash("pw")).await.unwrap();
        let back = persistence::load_or_default(&path);
        assert!(nos_password::verify("pw", &back.users[0].password));
        assert_eq!(back.users[0].name, "admin");
    }
}
