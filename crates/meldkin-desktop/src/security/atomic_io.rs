//! Atomic file writes via same-directory temporary file and rename.

use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

use uuid::Uuid;

/// Writes `content` to `path` atomically by writing to a sibling `.tmp` file,
/// syncing to disk, and renaming into place.
pub fn write_file_atomic(path: &Path, content: &[u8]) -> std::io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;

    let file_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("file");
    let tmp_name = format!(".{file_name}.tmp.{}.{}", std::process::id(), Uuid::new_v4());
    let tmp_path = parent.join(tmp_name);

    let write_result = (|| -> std::io::Result<()> {
        let mut file = File::create(&tmp_path)?;
        file.write_all(content)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_result {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn writes_and_overwrites_without_leaving_temp_files() {
        let dir = tempfile::tempdir().expect("tempdir");
        let target = dir.path().join("nested").join("spec.md");

        write_file_atomic(&target, b"first version").expect("initial atomic write");
        assert_eq!(fs::read_to_string(&target).expect("read"), "first version");

        write_file_atomic(&target, b"second version").expect("overwrite atomic write");
        assert_eq!(fs::read_to_string(&target).expect("read"), "second version");

        let entries: Vec<_> = fs::read_dir(target.parent().expect("parent"))
            .expect("read_dir")
            .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["spec.md"]);
    }
}
