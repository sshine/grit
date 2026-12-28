//! Deterministic, safe archive format for cache payloads.
//!
//! The format is deliberately small and dependency-free so cache archives are
//! reproducible and can be checked in tests without shelling out to `tar`.
//! Layout:
//!
//! - magic `GRITCACHE1\n`
//! - repeated entries until an `E` entry:
//!   - `kind`: `F` file, `D` directory, `L` symlink or `E` end
//!   - `flags`: bit 0 means the stored path is absolute
//!   - `mode`: big-endian `u32` Unix permission bits (0 for non-Unix)
//!   - `path_len`: big-endian `u32`
//!   - `data_len`: big-endian `u64` (file bytes or symlink target)
//!   - path bytes, then data bytes

use std::collections::BTreeMap;
use std::collections::btree_map::Entry as BTreeEntry;
use std::ffi::OsString;
use std::fs;
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};

const MAGIC: &[u8] = b"GRITCACHE1\n";
const KIND_FILE: u8 = b'F';
const KIND_DIR: u8 = b'D';
const KIND_SYMLINK: u8 = b'L';
const KIND_END: u8 = b'E';
const FLAG_ABSOLUTE: u8 = 1;
const HEADER_LEN: usize = 18;
const MAX_PATH_LEN: u32 = 16 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum ArchiveError {
    #[error("io error: {0}")]
    Io(#[from] io::Error),
    #[error("invalid cache archive: {0}")]
    Invalid(String),
    #[error("cannot archive path `{path}`: {message}")]
    Missing { path: String, message: String },
    #[error("unsafe path in cache archive: {0}")]
    UnsafePath(String),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct PackSummary {
    pub files: u64,
    pub directories: u64,
    pub symlinks: u64,
    pub file_bytes: u64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct UnpackSummary {
    pub files: u64,
    pub directories: u64,
    pub symlinks: u64,
    pub file_bytes: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct ArchiveKey {
    absolute: bool,
    path: Vec<u8>,
}

#[derive(Clone, Debug)]
enum EntryKind {
    File { source: PathBuf, len: u64 },
    Directory,
    Symlink { target: Vec<u8> },
}

#[derive(Clone, Debug)]
struct EntrySource {
    kind: EntryKind,
    mode: u32,
}

/// Pack the given paths into a deterministic archive written to `writer`.
///
/// Relative input paths are resolved against `base` and stored relative to it;
/// absolute input paths are stored with the absolute flag set and restored to
/// the same absolute location. Directory entries are sorted by path bytes and
/// no timestamps or ownership metadata are recorded, so identical trees yield
/// byte-identical archives.
pub fn pack_paths<W: Write>(
    base: &Path,
    inputs: &[String],
    writer: &mut W,
) -> Result<PackSummary, ArchiveError> {
    let mut entries: BTreeMap<ArchiveKey, EntrySource> = BTreeMap::new();
    let mut summary = PackSummary::default();

    for raw in inputs {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            continue;
        }
        let input_path = Path::new(trimmed);
        let absolute = input_path.is_absolute();
        let full = if absolute {
            input_path.to_path_buf()
        } else {
            base.join(input_path)
        };
        let relative = if absolute {
            strip_root(input_path)?
        } else {
            match normalize_relative(input_path) {
                Ok(path) => path,
                Err(ArchiveError::UnsafePath(_)) if trimmed == "." || trimmed == "./" => {
                    PathBuf::new()
                }
                Err(error) => return Err(error),
            }
        };
        let archive_rel = path_bytes(&relative)?;
        if archive_rel.is_empty() && !path_is_directory(&full)? {
            return Err(ArchiveError::Missing {
                path: trimmed.to_string(),
                message: "cannot archive the base directory as a single file".to_string(),
            });
        }
        collect_entry(
            &full,
            archive_rel,
            absolute,
            trimmed,
            &mut entries,
            &mut summary,
        )?;
    }

    writer.write_all(MAGIC)?;
    let mut file_bytes = 0u64;
    for (key, entry) in &entries {
        match &entry.kind {
            EntryKind::File { source, len } => {
                write_header(
                    writer,
                    KIND_FILE,
                    key.absolute,
                    entry.mode,
                    key.path.len() as u32,
                    *len,
                )?;
                writer.write_all(&key.path)?;
                let mut file = fs::File::open(source)?;
                let copied = io::copy(&mut Read::by_ref(&mut file).take(*len), writer)?;
                if copied != *len {
                    return Err(ArchiveError::Missing {
                        path: String::from_utf8_lossy(&key.path).into_owned(),
                        message: format!(
                            "file changed while archiving (expected {len} bytes, read {copied})"
                        ),
                    });
                }
                file_bytes = file_bytes.saturating_add(*len);
            }
            EntryKind::Directory => {
                write_header(
                    writer,
                    KIND_DIR,
                    key.absolute,
                    entry.mode,
                    key.path.len() as u32,
                    0,
                )?;
                writer.write_all(&key.path)?;
            }
            EntryKind::Symlink { target } => {
                write_header(
                    writer,
                    KIND_SYMLINK,
                    key.absolute,
                    entry.mode,
                    key.path.len() as u32,
                    target.len() as u64,
                )?;
                writer.write_all(&key.path)?;
                writer.write_all(target)?;
            }
        }
    }
    write_header(writer, KIND_END, false, 0, 0, 0)?;
    writer.flush()?;
    summary.file_bytes = file_bytes;
    Ok(summary)
}

fn write_header<W: Write>(
    writer: &mut W,
    kind: u8,
    absolute: bool,
    mode: u32,
    path_len: u32,
    data_len: u64,
) -> io::Result<()> {
    writer.write_all(&[kind, if absolute { FLAG_ABSOLUTE } else { 0 }])?;
    writer.write_all(&mode.to_be_bytes())?;
    writer.write_all(&path_len.to_be_bytes())?;
    writer.write_all(&data_len.to_be_bytes())?;
    Ok(())
}

fn collect_entry(
    full: &Path,
    archive_rel: Vec<u8>,
    absolute: bool,
    display: &str,
    entries: &mut BTreeMap<ArchiveKey, EntrySource>,
    summary: &mut PackSummary,
) -> Result<(), ArchiveError> {
    let metadata = fs::symlink_metadata(full).map_err(|error| ArchiveError::Missing {
        path: display.to_string(),
        message: error.to_string(),
    })?;
    let file_type = metadata.file_type();
    let mode = file_mode(&metadata);

    if file_type.is_dir() {
        if !archive_rel.is_empty() {
            let key = ArchiveKey {
                absolute,
                path: archive_rel.clone(),
            };
            if let BTreeEntry::Vacant(entry) = entries.entry(key) {
                entry.insert(EntrySource {
                    kind: EntryKind::Directory,
                    mode,
                });
                summary.directories += 1;
            }
        }
        let mut children = Vec::new();
        for child in fs::read_dir(full).map_err(|error| ArchiveError::Missing {
            path: display.to_string(),
            message: error.to_string(),
        })? {
            let child = child.map_err(|error| ArchiveError::Missing {
                path: display.to_string(),
                message: error.to_string(),
            })?;
            let name = child.file_name();
            children.push((path_bytes(Path::new(&name))?, child.path()));
        }
        children.sort_by(|left, right| left.0.cmp(&right.0));
        for (name_bytes, child_path) in children {
            let child_rel = join_archive_path(&archive_rel, &name_bytes);
            collect_entry(&child_path, child_rel, absolute, display, entries, summary)?;
        }
    } else if file_type.is_symlink() {
        let key = ArchiveKey {
            absolute,
            path: archive_rel,
        };
        if let BTreeEntry::Vacant(entry) = entries.entry(key) {
            let target = fs::read_link(full).map_err(|error| ArchiveError::Missing {
                path: display.to_string(),
                message: error.to_string(),
            })?;
            let target = path_bytes(&target)?;
            entry.insert(EntrySource {
                kind: EntryKind::Symlink { target },
                mode,
            });
            summary.symlinks += 1;
        }
    } else if file_type.is_file() {
        if archive_rel.is_empty() {
            return Err(ArchiveError::Missing {
                path: display.to_string(),
                message: "cannot archive a file without a relative name".to_string(),
            });
        }
        let key = ArchiveKey {
            absolute,
            path: archive_rel,
        };
        if let BTreeEntry::Vacant(entry) = entries.entry(key) {
            entry.insert(EntrySource {
                kind: EntryKind::File {
                    source: full.to_path_buf(),
                    len: metadata.len(),
                },
                mode,
            });
            summary.files += 1;
        }
    } else {
        return Err(ArchiveError::Invalid(format!(
            "unsupported file type at `{display}`"
        )));
    }
    Ok(())
}

fn join_archive_path(parent: &[u8], child: &[u8]) -> Vec<u8> {
    if parent.is_empty() {
        child.to_vec()
    } else {
        let mut joined = Vec::with_capacity(parent.len() + 1 + child.len());
        joined.extend_from_slice(parent);
        joined.push(b'/');
        joined.extend_from_slice(child);
        joined
    }
}

/// Extract an archive produced by [`pack_paths`] into `base` (for relative
/// entries) or onto the filesystem root (for entries flagged absolute).
pub fn unpack_paths<R: Read>(reader: &mut R, base: &Path) -> Result<UnpackSummary, ArchiveError> {
    let mut magic = [0u8; MAGIC.len()];
    reader
        .read_exact(&mut magic)
        .map_err(|error| ArchiveError::Invalid(format!("missing archive magic: {error}")))?;
    if magic != MAGIC {
        return Err(ArchiveError::Invalid(
            "unrecognized archive magic".to_string(),
        ));
    }
    let mut summary = UnpackSummary::default();
    let mut directory_modes: Vec<(PathBuf, u32)> = Vec::new();
    let mut saw_end = false;
    loop {
        let mut header = [0u8; HEADER_LEN];
        match read_header(reader, &mut header)? {
            HeaderRead::Eof => break,
            HeaderRead::Short => {
                return Err(ArchiveError::Invalid("truncated entry header".to_string()));
            }
            HeaderRead::Full => {}
        }
        let kind = header[0];
        if kind == KIND_END {
            saw_end = true;
            break;
        }
        let flags = header[1];
        if flags & !FLAG_ABSOLUTE != 0 {
            return Err(ArchiveError::Invalid(format!(
                "unsupported archive entry flags {flags}"
            )));
        }
        let absolute = flags & FLAG_ABSOLUTE != 0;
        let mode = u32::from_be_bytes([header[2], header[3], header[4], header[5]]);
        let path_len = u32::from_be_bytes([header[6], header[7], header[8], header[9]]);
        let data_len = u64::from_be_bytes([
            header[10], header[11], header[12], header[13], header[14], header[15], header[16],
            header[17],
        ]);
        if path_len == 0 || path_len > MAX_PATH_LEN {
            return Err(ArchiveError::Invalid(format!(
                "invalid entry path length {path_len}"
            )));
        }
        let mut path_buf = vec![0u8; path_len as usize];
        reader
            .read_exact(&mut path_buf)
            .map_err(|error| ArchiveError::Invalid(format!("truncated entry path: {error}")))?;
        let relative = validate_archive_path(&path_buf)?;
        let destination = if absolute {
            PathBuf::from("/").join(&relative)
        } else {
            base.join(&relative)
        };
        match kind {
            KIND_DIR => {
                if data_len != 0 {
                    return Err(ArchiveError::Invalid(
                        "directory entry has payload bytes".to_string(),
                    ));
                }
                fs::create_dir_all(&destination)?;
                directory_modes.push((destination, mode));
                summary.directories += 1;
            }
            KIND_SYMLINK => {
                if data_len > MAX_PATH_LEN as u64 {
                    return Err(ArchiveError::Invalid(
                        "symlink target is too long".to_string(),
                    ));
                }
                let mut target = vec![0u8; data_len as usize];
                reader.read_exact(&mut target).map_err(|error| {
                    ArchiveError::Invalid(format!("truncated symlink target: {error}"))
                })?;
                let target_path = path_from_bytes(&target)?;
                if let Some(parent) = destination.parent() {
                    fs::create_dir_all(parent)?;
                }
                remove_existing(&destination)?;
                symlink(&target_path, &destination)?;
                summary.symlinks += 1;
            }
            KIND_FILE => {
                if let Some(parent) = destination.parent() {
                    fs::create_dir_all(parent)?;
                }
                let temp = parent_temp_path(&destination);
                let write_result = (|| -> io::Result<()> {
                    let mut file = fs::File::create(&temp)?;
                    let copied = io::copy(&mut reader.take(data_len), &mut file)?;
                    if copied != data_len {
                        return Err(io::Error::new(
                            io::ErrorKind::UnexpectedEof,
                            format!(
                                "truncated file entry: expected {data_len} bytes, read {copied}"
                            ),
                        ));
                    }
                    file.flush()?;
                    Ok(())
                })();
                if let Err(error) = write_result {
                    let _ = fs::remove_file(&temp);
                    return Err(match error.kind() {
                        io::ErrorKind::UnexpectedEof => ArchiveError::Invalid(error.to_string()),
                        _ => ArchiveError::Io(error),
                    });
                }
                set_file_mode(&temp, mode)?;
                remove_existing(&destination)?;
                fs::rename(&temp, &destination)?;
                summary.files += 1;
                summary.file_bytes = summary.file_bytes.saturating_add(data_len);
            }
            other => {
                return Err(ArchiveError::Invalid(format!(
                    "unknown archive entry kind {:?}",
                    other as char
                )));
            }
        }
    }
    if !saw_end {
        return Err(ArchiveError::Invalid(
            "archive is missing its end marker".to_string(),
        ));
    }
    directory_modes.sort_by_key(|(path, _)| std::cmp::Reverse(path.components().count()));
    for (path, mode) in directory_modes {
        set_dir_mode(&path, mode)?;
    }
    Ok(summary)
}

enum HeaderRead {
    Eof,
    Short,
    Full,
}

fn read_header<R: Read>(
    reader: &mut R,
    header: &mut [u8; HEADER_LEN],
) -> Result<HeaderRead, ArchiveError> {
    let mut offset = 0;
    while offset < header.len() {
        match reader.read(&mut header[offset..]) {
            Ok(0) if offset == 0 => return Ok(HeaderRead::Eof),
            Ok(0) => return Ok(HeaderRead::Short),
            Ok(n) => offset += n,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(ArchiveError::Io(error)),
        }
    }
    Ok(HeaderRead::Full)
}

fn validate_archive_path(bytes: &[u8]) -> Result<PathBuf, ArchiveError> {
    if bytes.is_empty() {
        return Err(ArchiveError::UnsafePath("empty path".to_string()));
    }
    if bytes.contains(&0) {
        return Err(ArchiveError::UnsafePath(
            String::from_utf8_lossy(bytes).into_owned(),
        ));
    }
    let path = path_from_bytes(bytes)?;
    for component in path.components() {
        match component {
            Component::Normal(_) => {}
            _ => {
                return Err(ArchiveError::UnsafePath(
                    String::from_utf8_lossy(bytes).into_owned(),
                ));
            }
        }
    }
    Ok(path)
}

fn remove_existing(path: &Path) -> Result<(), ArchiveError> {
    match fs::symlink_metadata(path) {
        Ok(metadata) => {
            if metadata.file_type().is_dir() {
                fs::remove_dir_all(path)?;
            } else {
                fs::remove_file(path)?;
            }
            Ok(())
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(ArchiveError::Io(error)),
    }
}

fn parent_temp_path(destination: &Path) -> PathBuf {
    let name = format!(
        ".grit-archive-{}-{}",
        std::process::id(),
        uuid::Uuid::new_v4()
    );
    match destination.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.join(name),
        _ => PathBuf::from(name),
    }
}

fn normalize_relative(path: &Path) -> Result<PathBuf, ArchiveError> {
    let mut output = PathBuf::new();
    for component in path.components() {
        match component {
            Component::Normal(part) => output.push(part),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(ArchiveError::UnsafePath(format!(
                    "path `{}` escapes the base directory",
                    path.display()
                )));
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(ArchiveError::UnsafePath(format!(
                    "path `{}` must be relative here",
                    path.display()
                )));
            }
        }
    }
    Ok(output)
}

fn strip_root(path: &Path) -> Result<PathBuf, ArchiveError> {
    let mut output = PathBuf::new();
    for component in path.components() {
        match component {
            Component::RootDir => {}
            Component::Normal(part) => output.push(part),
            Component::CurDir => {}
            Component::ParentDir => {
                return Err(ArchiveError::UnsafePath(format!(
                    "path `{}` contains `..`",
                    path.display()
                )));
            }
            Component::Prefix(_) => {
                return Err(ArchiveError::UnsafePath(format!(
                    "path `{}` has an unsupported prefix",
                    path.display()
                )));
            }
        }
    }
    Ok(output)
}

fn path_is_directory(path: &Path) -> Result<bool, ArchiveError> {
    let metadata = fs::symlink_metadata(path).map_err(|error| ArchiveError::Missing {
        path: path.display().to_string(),
        message: error.to_string(),
    })?;
    Ok(metadata.file_type().is_dir())
}

fn path_bytes(path: &Path) -> Result<Vec<u8>, ArchiveError> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStrExt as _;
        Ok(path.as_os_str().as_bytes().to_vec())
    }
    #[cfg(not(unix))]
    {
        Ok(path.to_string_lossy().as_bytes().to_vec())
    }
}

fn path_from_bytes(bytes: &[u8]) -> Result<PathBuf, ArchiveError> {
    #[cfg(unix)]
    {
        use std::os::unix::ffi::OsStringExt as _;
        Ok(PathBuf::from(OsString::from_vec(bytes.to_vec())))
    }
    #[cfg(not(unix))]
    {
        String::from_utf8(bytes.to_vec())
            .map(PathBuf::from)
            .map_err(|_| ArchiveError::UnsafePath("non-UTF-8 path".to_string()))
    }
}

#[cfg(unix)]
fn file_mode(metadata: &fs::Metadata) -> u32 {
    use std::os::unix::fs::PermissionsExt as _;
    metadata.permissions().mode() & 0o7777
}

#[cfg(not(unix))]
fn file_mode(_metadata: &fs::Metadata) -> u32 {
    0
}

#[cfg(unix)]
fn set_file_mode(path: &Path, mode: u32) -> Result<(), ArchiveError> {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(mode & 0o7777))?;
    Ok(())
}

#[cfg(not(unix))]
fn set_file_mode(_path: &Path, _mode: u32) -> Result<(), ArchiveError> {
    Ok(())
}

#[cfg(unix)]
fn set_dir_mode(path: &Path, mode: u32) -> Result<(), ArchiveError> {
    use std::os::unix::fs::PermissionsExt as _;
    let mut permissions = fs::metadata(path)?.permissions();
    permissions.set_mode((mode & 0o7777) | 0o700);
    fs::set_permissions(path, permissions)?;
    Ok(())
}

#[cfg(not(unix))]
fn set_dir_mode(_path: &Path, _mode: u32) -> Result<(), ArchiveError> {
    Ok(())
}

#[cfg(unix)]
fn symlink(target: &Path, destination: &Path) -> Result<(), ArchiveError> {
    std::os::unix::fs::symlink(target, destination)?;
    Ok(())
}

#[cfg(not(unix))]
fn symlink(_target: &Path, _destination: &Path) -> Result<(), ArchiveError> {
    Err(ArchiveError::Invalid(
        "symlinks are not supported on this platform".to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{Duration, SystemTime};

    fn write_file(path: &Path, bytes: &[u8]) {
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).unwrap();
        }
        fs::write(path, bytes).unwrap();
    }

    #[test]
    fn pack_and_unpack_round_trip_preserves_files_dirs_symlinks_and_modes() {
        let source = tempfile::tempdir().unwrap();
        let workspace = source.path();
        write_file(&workspace.join("build/app"), b"binary");
        write_file(&workspace.join("build/nested/data.txt"), b"hello");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            fs::set_permissions(
                workspace.join("build/app"),
                fs::Permissions::from_mode(0o755),
            )
            .unwrap();
            std::os::unix::fs::symlink("app", workspace.join("build/current")).unwrap();
        }

        let inputs = vec!["build".to_string()];
        let mut archive = Vec::new();
        let packed = pack_paths(workspace, &inputs, &mut archive).unwrap();
        assert_eq!(packed.files, 2);
        assert!(packed.directories >= 2);

        let target = tempfile::tempdir().unwrap();
        let unpacked = unpack_paths(&mut archive.as_slice(), target.path()).unwrap();
        assert_eq!(unpacked.files, 2);
        assert_eq!(
            fs::read(target.path().join("build/app")).unwrap(),
            b"binary"
        );
        assert_eq!(
            fs::read(target.path().join("build/nested/data.txt")).unwrap(),
            b"hello"
        );
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt as _;
            let mode = fs::metadata(target.path().join("build/app"))
                .unwrap()
                .permissions()
                .mode()
                & 0o777;
            assert_eq!(mode, 0o755);
            let link = fs::read_link(target.path().join("build/current")).unwrap();
            assert_eq!(link, PathBuf::from("app"));
        }
    }

    #[test]
    fn pack_is_deterministic_across_mtime_changes() {
        let directory = tempfile::tempdir().unwrap();
        let workspace = directory.path();
        write_file(&workspace.join("a.txt"), b"a");
        write_file(&workspace.join("b.txt"), b"b");
        let inputs = vec!["a.txt".to_string(), "b.txt".to_string()];

        let mut first = Vec::new();
        pack_paths(workspace, &inputs, &mut first).unwrap();

        let later = SystemTime::now() + Duration::from_secs(3600);
        let file = fs::File::options()
            .write(true)
            .open(workspace.join("a.txt"))
            .unwrap();
        file.set_modified(later).unwrap();

        let mut second = Vec::new();
        pack_paths(workspace, &inputs, &mut second).unwrap();
        assert_eq!(first, second);
    }

    #[test]
    fn absolute_paths_round_trip_to_their_original_location() {
        let source = tempfile::tempdir().unwrap();
        let source_path = source.path().to_path_buf();
        write_file(&source_path.join("item"), b"absolute");
        let mut archive = Vec::new();
        pack_paths(
            Path::new("/"),
            &[source_path.to_string_lossy().into_owned()],
            &mut archive,
        )
        .unwrap();

        fs::remove_dir_all(&source_path).unwrap();
        let summary = unpack_paths(&mut archive.as_slice(), Path::new("/")).unwrap();
        assert_eq!(summary.files, 1);
        assert_eq!(fs::read(source_path.join("item")).unwrap(), b"absolute");
        let _ = tempfile::tempdir(); // keep tempfile in scope for cleanup semantics
        fs::remove_dir_all(&source_path).unwrap();
    }

    #[test]
    fn rejects_missing_inputs_and_parent_traversal() {
        let directory = tempfile::tempdir().unwrap();
        let mut archive = Vec::new();
        let error =
            pack_paths(directory.path(), &["missing".to_string()], &mut archive).unwrap_err();
        assert!(matches!(error, ArchiveError::Missing { .. }));

        let error =
            pack_paths(directory.path(), &["../escape".to_string()], &mut archive).unwrap_err();
        assert!(matches!(error, ArchiveError::UnsafePath(_)));
    }

    #[test]
    fn rejects_malformed_and_path_traversal_archives() {
        let directory = tempfile::tempdir().unwrap();
        let bad_magic = b"not an archive".to_vec();
        let error = unpack_paths(&mut bad_magic.as_slice(), directory.path()).unwrap_err();
        assert!(matches!(error, ArchiveError::Invalid(_)));

        let mut crafted = Vec::new();
        crafted.extend_from_slice(MAGIC);
        let path = b"../escape";
        write_header(&mut crafted, KIND_FILE, false, 0o644, path.len() as u32, 1).unwrap();
        crafted.extend_from_slice(path);
        crafted.push(b'x');
        write_header(&mut crafted, KIND_END, false, 0, 0, 0).unwrap();
        let error = unpack_paths(&mut crafted.as_slice(), directory.path()).unwrap_err();
        assert!(matches!(error, ArchiveError::UnsafePath(_)));
        assert!(!directory.path().join("../escape").exists());
    }

    #[test]
    fn truncated_file_payload_is_an_error_and_leaves_no_temp_file() {
        let directory = tempfile::tempdir().unwrap();
        let mut crafted = Vec::new();
        crafted.extend_from_slice(MAGIC);
        write_header(&mut crafted, KIND_FILE, false, 0o644, 4, 100).unwrap();
        crafted.extend_from_slice(b"a.txt");
        crafted.extend_from_slice(b"short");
        let error = unpack_paths(&mut crafted.as_slice(), directory.path()).unwrap_err();
        assert!(matches!(error, ArchiveError::Invalid(_)));
        let entries: Vec<_> = fs::read_dir(directory.path()).unwrap().collect();
        assert!(entries.is_empty(), "temp files leaked: {entries:?}");
    }
}
