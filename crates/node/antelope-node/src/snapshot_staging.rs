//! Directory policy for snapshot files that will be reopened by pathname.

use std::fs;
use std::path::Path;

use anyhow::{Context, Result};

/// Call before any sweep or file creation. A private leaf alone is insufficient:
/// a writer in the operator-selected parent could rename the entire leaf.
pub(crate) fn prepare(dir: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;

        let owner = rustix::process::geteuid().as_raw();
        let base = dir
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        for path in [base, dir] {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(path)
                .with_context(|| {
                    format!("creating snapshot staging directory {}", path.display())
                })?;
            validate(path, owner)?;
        }
    }
    #[cfg(not(unix))]
    fs::create_dir_all(dir)
        .with_context(|| format!("creating snapshot staging directory {}", dir.display()))?;
    Ok(())
}

#[cfg(unix)]
fn validate(path: &Path, owner: u32) -> Result<()> {
    use std::os::unix::fs::MetadataExt;

    let meta = fs::symlink_metadata(path)
        .with_context(|| format!("checking snapshot staging directory {}", path.display()))?;
    anyhow::ensure!(
        meta.is_dir() && meta.uid() == owner && meta.mode() & 0o022 == 0,
        "unsafe snapshot staging directory {} (uid {}, mode {:o}): select a non-symlink directory owned by uid {owner} with no group or other write permission",
        path.display(),
        meta.uid(),
        meta.mode() & 0o7777,
    );
    Ok(())
}

#[cfg(all(unix, test))]
pub(crate) async fn assert_rejected_before_sweep<T>(
    stale: &Path,
    request: impl Future<Output = Result<T>>,
) {
    use std::os::unix::fs::PermissionsExt;

    let dir = stale.parent().unwrap();
    let original = fs::metadata(dir).unwrap().permissions();
    fs::set_permissions(dir, fs::Permissions::from_mode(0o770)).unwrap();
    let result = request.await;
    fs::set_permissions(dir, original).unwrap();
    let err = result
        .err()
        .expect("must refuse a shared staging directory");
    assert!(
        err.to_string().contains("unsafe snapshot staging"),
        "{err:#}"
    );
    assert!(stale.exists(), "validation must precede cleanup");
}

#[cfg(all(unix, test))]
mod tests {
    use std::os::unix::fs::{MetadataExt, PermissionsExt, symlink};

    use super::*;

    #[test]
    fn snapshot_staging_creates_private_paths_and_checks_effective_owner() {
        let root = tempfile::tempdir().unwrap();
        let base = root.path().join("operator");
        let leaf = base.join(".snapshot-downloads");
        prepare(&leaf).unwrap();
        for path in [&base, &leaf] {
            let meta = fs::metadata(path).unwrap();
            assert_eq!(meta.mode() & 0o077, 0);
            assert!(validate(path, meta.uid().wrapping_add(1)).is_err());
        }
        // Read access alone must not prevent use. Never chmod operator paths.
        fs::set_permissions(&base, fs::Permissions::from_mode(0o750)).unwrap();
        prepare(&leaf).unwrap();
        assert_eq!(fs::metadata(&base).unwrap().mode() & 0o777, 0o750);
    }

    #[test]
    fn snapshot_staging_refuses_shared_parent_or_leaf_without_repairing_it() {
        let root = tempfile::tempdir().unwrap();
        let base = root.path().join("operator");
        fs::create_dir(&base).unwrap();
        let leaf = base.join(".shadow-downloads");
        for mode in [0o770, 0o707, 0o1777] {
            fs::set_permissions(&base, fs::Permissions::from_mode(mode)).unwrap();
            assert!(prepare(&leaf).is_err());
            assert!(!leaf.exists());
            assert_eq!(fs::metadata(&base).unwrap().mode() & 0o7777, mode);
        }
        fs::set_permissions(&base, fs::Permissions::from_mode(0o700)).unwrap();
        fs::create_dir(&leaf).unwrap();
        fs::set_permissions(&leaf, fs::Permissions::from_mode(0o720)).unwrap();
        assert!(prepare(&leaf).is_err());
    }

    #[test]
    fn snapshot_staging_refuses_symlinks_at_both_levels() {
        let root = tempfile::tempdir().unwrap();
        let base = root.path().join("operator");
        let target = root.path().join("target");
        fs::create_dir(&target).unwrap();
        symlink(&target, &base).unwrap();
        assert!(prepare(&base.join(".replay-tmp")).is_err());
        assert!(!target.join(".replay-tmp").exists());
        assert!(prepare(&base).is_err());
    }
}
