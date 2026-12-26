use std::fs::{self, File, OpenOptions};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};

use crate::messages;

const TEMP_NAME_ATTEMPTS: usize = 8;

#[cfg(unix)]
fn private_file_options() -> OpenOptions {
    use std::os::unix::fs::OpenOptionsExt;
    let mut options = OpenOptions::new();
    options.write(true).create_new(true).mode(0o600);
    options
}

#[cfg(not(unix))]
fn private_file_options() -> OpenOptions {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    options
}

fn temp_path_for(target: &Path) -> PathBuf {
    let file_name = target
        .file_name()
        .map(|name| name.to_string_lossy().into_owned())
        .unwrap_or_default();
    let suffix = fastrand::u64(..);
    let temp_name = format!(".{file_name}.{suffix:016x}.tmp");
    target.with_file_name(temp_name)
}

fn create_temp_file_from(
    candidates: impl IntoIterator<Item = PathBuf>,
) -> io::Result<(File, PathBuf)> {
    let mut last_error = io::Error::new(io::ErrorKind::AlreadyExists, messages::IO_TEMP_COLLISION);
    for candidate in candidates {
        match private_file_options().open(&candidate) {
            Ok(file) => return Ok((file, candidate)),
            Err(error) if error.kind() == io::ErrorKind::AlreadyExists => last_error = error,
            Err(error) => return Err(error),
        }
    }
    Err(last_error)
}

fn create_temp_file(target: &Path) -> io::Result<(File, PathBuf)> {
    create_temp_file_from((0..TEMP_NAME_ATTEMPTS).map(|_| temp_path_for(target)))
}

pub fn create_private_new(path: &Path) -> io::Result<File> {
    let file = private_file_options().open(path)?;
    hand_back_file(&file, path);
    Ok(file)
}

pub fn write_atomic(target: &Path, data: &[u8]) -> io::Result<()> {
    let (mut file, temp_path) = create_temp_file(target)?;
    let written = file
        .write_all(data)
        .and_then(|()| file.sync_all())
        .map(|()| hand_back_file(&file, target))
        .and_then(|()| fs::rename(&temp_path, target));
    if written.is_err() {
        let _ = fs::remove_file(&temp_path);
    }
    written
}

pub fn check_writable(target: &Path) -> io::Result<()> {
    if fs::read_link(target).is_ok_and(|link| link.starts_with("/proc"))
        || fs::metadata(target).is_ok_and(|existing| !existing.is_file())
    {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            messages::IO_NOT_A_REGULAR_FILE,
        ));
    }
    let (file, temp_path) = create_temp_file(target)?;
    drop(file);
    fs::remove_file(&temp_path)
}

pub fn same_file_target(left: &Path, right: &Path) -> bool {
    resolved_target(left) == resolved_target(right)
}

fn resolved_target(path: &Path) -> PathBuf {
    let parent = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    };
    match (fs::canonicalize(parent), path.file_name()) {
        (Ok(parent), Some(name)) => parent.join(name),
        _ => path.to_path_buf(),
    }
}

pub fn ensure_private_dir(path: &Path) -> io::Result<()> {
    ensure_dir(path)?;
    restrict_existing_dir(path);
    Ok(())
}

pub fn ensure_dir(path: &Path) -> io::Result<()> {
    if let Ok(existing) = fs::symlink_metadata(path) {
        if existing.file_type().is_symlink() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                messages::IO_SYMLINK_DIRECTORY,
            ));
        }
        if existing.is_dir() {
            return Ok(());
        }
        return Err(io::Error::new(
            io::ErrorKind::AlreadyExists,
            messages::IO_NOT_A_DIRECTORY,
        ));
    }
    let missing = missing_ancestors(path);
    fs::create_dir_all(path)?;
    let leaf = open_verified_dir(path).ok_or_else(|| {
        io::Error::new(
            io::ErrorKind::PermissionDenied,
            messages::IO_NOT_A_DIRECTORY,
        )
    })?;
    restrict_dir(&leaf)?;
    for created in missing.iter().rev() {
        if let Some(directory) = open_verified_dir(created) {
            hand_back_file(&directory, created);
        }
    }
    Ok(())
}

fn missing_ancestors(path: &Path) -> Vec<PathBuf> {
    path.ancestors()
        .take_while(|ancestor| {
            !ancestor.as_os_str().is_empty() && fs::symlink_metadata(ancestor).is_err()
        })
        .map(Path::to_path_buf)
        .collect()
}

#[cfg(unix)]
fn same_directory(before: &fs::Metadata, after: &fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    before.is_dir() && after.is_dir() && before.dev() == after.dev() && before.ino() == after.ino()
}

#[cfg(unix)]
fn open_verified_dir(path: &Path) -> Option<File> {
    let before = fs::symlink_metadata(path).ok()?;
    if !before.is_dir() {
        return None;
    }
    let directory = File::open(path).ok()?;
    let after = directory.metadata().ok()?;
    same_directory(&before, &after).then_some(directory)
}

#[cfg(not(unix))]
fn open_verified_dir(path: &Path) -> Option<File> {
    path.is_dir().then(|| File::open(path).ok()).flatten()
}

#[cfg(unix)]
fn restrict_existing_dir(path: &Path) {
    use std::os::unix::fs::PermissionsExt;
    if let Some(directory) = open_verified_dir(path)
        && directory
            .metadata()
            .is_ok_and(|metadata| metadata.permissions().mode() & 0o077 != 0)
    {
        let _ = restrict_dir(&directory);
    }
}

#[cfg(not(unix))]
fn restrict_existing_dir(_path: &Path) {}

#[cfg(unix)]
pub fn is_sticky_dir(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).is_ok_and(|metadata| metadata.permissions().mode() & 0o1000 != 0)
}

#[cfg(not(unix))]
pub fn is_sticky_dir(_path: &Path) -> bool {
    false
}

#[cfg(unix)]
fn restrict_dir(directory: &File) -> io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    directory.set_permissions(fs::Permissions::from_mode(0o700))
}

#[cfg(not(unix))]
fn restrict_dir(_directory: &File) -> io::Result<()> {
    Ok(())
}

pub fn parse_invoking_user(uid: Option<&str>, gid: Option<&str>) -> Option<(u32, u32)> {
    let uid = uid?.trim().parse::<u32>().ok()?;
    let gid = gid?.trim().parse::<u32>().ok()?;
    (uid != 0).then_some((uid, gid))
}

pub fn hand_back_target(
    owner: u32,
    parent_owner: Option<u32>,
    invoking: Option<(u32, u32)>,
) -> Option<(u32, u32)> {
    let (uid, gid) = invoking?;
    (owner == 0 && parent_owner == Some(uid)).then_some((uid, gid))
}

fn parent_or_current(path: &Path) -> &Path {
    match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent,
        _ => Path::new("."),
    }
}

#[cfg(unix)]
fn hand_back_file(file: &File, path: &Path) {
    let invoking = parse_invoking_user(
        std::env::var("SUDO_UID").ok().as_deref(),
        std::env::var("SUDO_GID").ok().as_deref(),
    );
    hand_back_file_to(file, path, invoking);
}

#[cfg(unix)]
fn hand_back_file_to(file: &File, path: &Path, invoking: Option<(u32, u32)>) {
    use std::os::unix::fs::{MetadataExt, fchown};
    if invoking.is_none() {
        return;
    }
    let Ok(metadata) = file.metadata() else {
        return;
    };
    let parent_owner = fs::metadata(parent_or_current(path))
        .ok()
        .map(|parent| parent.uid());
    if let Some((uid, gid)) = hand_back_target(metadata.uid(), parent_owner, invoking) {
        let _ = fchown(file, Some(uid), Some(gid));
    }
}

#[cfg(not(unix))]
fn hand_back_file(_file: &File, _path: &Path) {}

#[cfg(unix)]
pub fn is_readable_by_others(path: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    fs::metadata(path).is_ok_and(|metadata| metadata.permissions().mode() & 0o077 != 0)
}

#[cfg(not(unix))]
pub fn is_readable_by_others(_path: &Path) -> bool {
    false
}

fn open_regular_file(path: &Path) -> io::Result<File> {
    let not_a_file = || io::Error::new(io::ErrorKind::InvalidInput, messages::IO_NOT_A_FILE);
    if !fs::metadata(path)?.is_file() {
        return Err(not_a_file());
    }
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(not_a_file());
    }
    Ok(file)
}

pub fn read_bounded(path: &Path, max_bytes: u64) -> io::Result<Vec<u8>> {
    let file = open_regular_file(path)?;
    let mut data = Vec::new();
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut data)?;
    if u64::try_from(data.len()).unwrap_or(u64::MAX) > max_bytes {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            messages::IO_FILE_TOO_LARGE,
        ));
    }
    Ok(data)
}

pub struct LineLimits {
    pub max_file_bytes: u64,
    pub max_line_bytes: usize,
    pub max_lines: usize,
}

pub struct BoundedLines {
    pub lines: Vec<String>,
    pub skipped_long_lines: usize,
    pub truncated: bool,
}

pub fn read_lines_bounded(path: &Path, limits: &LineLimits) -> io::Result<BoundedLines> {
    let file = open_regular_file(path)?;
    let oversized = file.metadata()?.len() > limits.max_file_bytes;
    let reader = BufReader::new(file.take(limits.max_file_bytes));
    let mut lines = collect_lines(reader, limits);
    lines.truncated |= oversized;
    Ok(lines)
}

pub fn collect_lines<R: BufRead>(mut reader: R, limits: &LineLimits) -> BoundedLines {
    let mut result = BoundedLines {
        lines: Vec::new(),
        skipped_long_lines: 0,
        truncated: false,
    };
    let line_cap = u64::try_from(limits.max_line_bytes)
        .unwrap_or(u64::MAX)
        .saturating_add(1);
    let mut buffer = Vec::new();
    loop {
        buffer.clear();
        let read = (&mut reader).take(line_cap).read_until(b'\n', &mut buffer);
        let Ok(read) = read else { break };
        if read == 0 {
            break;
        }
        let complete = buffer.last() == Some(&b'\n');
        if !complete && buffer.len() > limits.max_line_bytes {
            result.skipped_long_lines = result.skipped_long_lines.saturating_add(1);
            if skip_rest_of_line(&mut reader).is_err() {
                break;
            }
            continue;
        }
        let text = String::from_utf8_lossy(&buffer);
        let trimmed = text.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if result.lines.len() >= limits.max_lines {
            result.truncated = true;
            break;
        }
        result.lines.push(trimmed.to_owned());
    }
    result
}

fn skip_rest_of_line<R: BufRead>(reader: &mut R) -> io::Result<()> {
    loop {
        let available = reader.fill_buf()?;
        if available.is_empty() {
            return Ok(());
        }
        if let Some(position) = available.iter().position(|byte| *byte == b'\n') {
            reader.consume(position.saturating_add(1));
            return Ok(());
        }
        let length = available.len();
        reader.consume(length);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    fn temp_dir(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("findjector-fsio-{name}-{:x}", fastrand::u64(..)));
        fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn one_file_is_recognised_under_two_spellings() {
        let directory = std::env::temp_dir();
        assert!(same_file_target(
            Path::new("report.json"),
            Path::new("./report.json")
        ));
        assert!(!same_file_target(
            &directory.join("report.json"),
            Path::new("report.json")
        ));
        assert!(!same_file_target(
            Path::new("report.json"),
            Path::new("report.html")
        ));
    }

    #[test]
    fn atomic_write_replaces_content_without_leftovers() {
        let dir = temp_dir("atomic");
        let target = dir.join("data.json");
        write_atomic(&target, b"one").unwrap();
        write_atomic(&target, b"two").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"two");
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn atomic_write_uses_owner_only_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("mode");
        let target = dir.join("secret");
        write_atomic(&target, b"x").unwrap();
        let mode = fs::metadata(&target).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn bounded_read_rejects_oversized_files() {
        let dir = temp_dir("bounded");
        let target = dir.join("large");
        fs::write(&target, vec![0_u8; 100]).unwrap();
        assert!(read_bounded(&target, 99).is_err());
        assert_eq!(read_bounded(&target, 100).unwrap().len(), 100);
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_file_over_the_byte_limit_is_marked_as_truncated() {
        let dir = std::env::temp_dir().join(format!("findjector-lines-{}", fastrand::u64(..)));
        ensure_private_dir(&dir).unwrap();
        let path = dir.join("lines.txt");
        fs::write(&path, "one\ntwo\nthree\n").unwrap();
        let read = |max_file_bytes: u64, max_lines: usize| {
            let limits = LineLimits {
                max_file_bytes,
                max_line_bytes: 100,
                max_lines,
            };
            let result = read_lines_bounded(&path, &limits).unwrap();
            (result.lines.len(), result.truncated)
        };
        assert_eq!(read(14, 10), (3, false));
        assert_eq!(read(8, 10), (2, true));
        assert_eq!(read(14, 2), (2, true));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn line_reader_skips_long_lines_comments_and_blanks() {
        let limits = LineLimits {
            max_file_bytes: 1024,
            max_line_bytes: 8,
            max_lines: 10,
        };
        let input = "admin\n# c\n\n0123456789\nlogin\n";
        let result = collect_lines(Cursor::new(input), &limits);
        assert_eq!(result.lines, vec!["admin", "login"]);
        assert_eq!(result.skipped_long_lines, 1);
        assert!(!result.truncated);
    }

    #[test]
    fn line_reader_stops_at_line_limit() {
        let limits = LineLimits {
            max_file_bytes: 1024,
            max_line_bytes: 16,
            max_lines: 2,
        };
        let result = collect_lines(Cursor::new("a\nb\nc\n"), &limits);
        assert_eq!(result.lines, vec!["a", "b"]);
        assert!(result.truncated);
    }

    #[test]
    fn temp_files_skip_names_that_already_exist() {
        let dir = temp_dir("collide");
        let taken = dir.join("taken");
        let free = dir.join("free");
        fs::write(&taken, b"x").unwrap();
        let (_, chosen) = create_temp_file_from([taken.clone(), free.clone()]).unwrap();
        assert_eq!(chosen, free);
        let error = create_temp_file_from([taken.clone()]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::AlreadyExists);
        let missing = dir.join("no-such-dir").join("file");
        let error = create_temp_file_from([missing, dir.join("never")]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::NotFound);
        assert!(!dir.join("never").exists());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn invoking_user_is_parsed_strictly() {
        assert_eq!(
            parse_invoking_user(Some("501"), Some("20")),
            Some((501, 20))
        );
        assert_eq!(
            parse_invoking_user(Some(" 501 "), Some("20\n")),
            Some((501, 20))
        );
        assert_eq!(parse_invoking_user(Some("0"), Some("0")), None);
        assert_eq!(parse_invoking_user(Some("501"), None), None);
        assert_eq!(parse_invoking_user(None, Some("20")), None);
        assert_eq!(parse_invoking_user(Some("-1"), Some("20")), None);
        assert_eq!(parse_invoking_user(Some("501"), Some("x")), None);
    }

    #[test]
    fn ownership_is_handed_back_only_for_root_files_in_user_directories() {
        let user = Some((501, 20));
        assert_eq!(hand_back_target(0, Some(501), user), Some((501, 20)));
        assert_eq!(hand_back_target(0, Some(0), user), None);
        assert_eq!(hand_back_target(0, None, user), None);
        assert_eq!(hand_back_target(501, Some(501), user), None);
        assert_eq!(hand_back_target(0, Some(501), None), None);
    }

    #[cfg(unix)]
    #[test]
    fn private_directories_are_created_and_tightened() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("dirs");
        let nested = dir.join("a").join("b");
        ensure_private_dir(&nested).unwrap();
        let mode = |path: &Path| fs::metadata(path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode(&nested), 0o700);
        let loose = dir.join("loose");
        fs::create_dir(&loose).unwrap();
        fs::set_permissions(&loose, fs::Permissions::from_mode(0o755)).unwrap();
        ensure_dir(&loose).unwrap();
        assert_eq!(mode(&loose), 0o755);
        ensure_private_dir(&loose).unwrap();
        assert_eq!(mode(&loose), 0o700);
        let created = dir.join("created");
        ensure_dir(&created).unwrap();
        assert_eq!(mode(&created), 0o700);
        let shared = dir.join("shared");
        fs::create_dir(&shared).unwrap();
        fs::set_permissions(&shared, fs::Permissions::from_mode(0o755)).unwrap();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&shared, &link).unwrap();
        let refused = ensure_private_dir(&link).unwrap_err();
        assert_eq!(refused.to_string(), messages::IO_SYMLINK_DIRECTORY);
        assert_eq!(mode(&shared), 0o755);
        ensure_private_dir(&link.join("child")).unwrap();
        assert_eq!(mode(&shared.join("child")), 0o700);
        assert_eq!(mode(&shared), 0o755);
        let file = dir.join("file");
        fs::write(&file, b"x").unwrap();
        assert!(ensure_private_dir(&file).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn readable_by_others_checks_group_and_world_bits() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("others");
        let target = dir.join("config");
        fs::write(&target, b"x").unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(!is_readable_by_others(&target));
        fs::set_permissions(&target, fs::Permissions::from_mode(0o640)).unwrap();
        assert!(is_readable_by_others(&target));
        fs::set_permissions(&target, fs::Permissions::from_mode(0o604)).unwrap();
        assert!(is_readable_by_others(&target));
        assert!(!is_readable_by_others(&dir.join("missing")));
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn only_regular_files_are_read() {
        let dir = temp_dir("regular");
        let error = read_bounded(&dir, 10).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        let limits = LineLimits {
            max_file_bytes: 10,
            max_line_bytes: 10,
            max_lines: 10,
        };
        assert!(read_lines_bounded(&dir, &limits).is_err());
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn lines_at_the_length_limit_are_kept() {
        let limits = LineLimits {
            max_file_bytes: 1024,
            max_line_bytes: 8,
            max_lines: 10,
        };
        let result = collect_lines(Cursor::new("12345678\nabcdefgh"), &limits);
        assert_eq!(result.lines, vec!["12345678", "abcdefgh"]);
        assert_eq!(result.skipped_long_lines, 0);
        let result = collect_lines(Cursor::new("123456789"), &limits);
        assert!(result.lines.is_empty());
        assert_eq!(result.skipped_long_lines, 1);
    }

    #[test]
    fn only_missing_ancestors_are_collected() {
        let dir = temp_dir("ancestors");
        let nested = dir.join("x").join("y");
        assert_eq!(
            missing_ancestors(&nested),
            vec![nested.clone(), dir.join("x")]
        );
        assert!(missing_ancestors(&dir).is_empty());
        assert!(missing_ancestors(Path::new("")).is_empty());
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn directory_identity_requires_the_same_inode() {
        let dir = temp_dir("identity");
        let first = dir.join("first");
        let second = dir.join("second");
        fs::create_dir(&first).unwrap();
        fs::create_dir(&second).unwrap();
        let file = dir.join("file");
        fs::write(&file, b"x").unwrap();
        let meta = |path: &Path| fs::symlink_metadata(path).unwrap();
        assert!(same_directory(&meta(&first), &meta(&first)));
        assert!(!same_directory(&meta(&first), &meta(&second)));
        assert!(!same_directory(&meta(&file), &meta(&file)));
        assert!(!same_directory(&meta(&first), &meta(&file)));
        assert!(!same_directory(&meta(&file), &meta(&first)));
        assert!(open_verified_dir(&first).is_some());
        assert!(open_verified_dir(&file).is_none());
        fs::remove_dir_all(dir).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn private_directories_are_not_loosened() {
        use std::os::unix::fs::PermissionsExt;
        let dir = temp_dir("strict");
        let strict = dir.join("strict");
        fs::create_dir(&strict).unwrap();
        fs::set_permissions(&strict, fs::Permissions::from_mode(0o500)).unwrap();
        ensure_private_dir(&strict).unwrap();
        let mode = fs::metadata(&strict).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o500);
        fs::set_permissions(&strict, fs::Permissions::from_mode(0o700)).unwrap();
        fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn parent_of_a_bare_file_name_is_the_current_directory() {
        assert_eq!(parent_or_current(Path::new("report.json")), Path::new("."));
        assert_eq!(
            parent_or_current(Path::new("out/report.json")),
            Path::new("out")
        );
        assert_eq!(parent_or_current(Path::new("/report.json")), Path::new("/"));
    }

    #[cfg(unix)]
    #[test]
    fn files_are_handed_back_only_inside_the_users_directory() {
        use std::os::unix::fs::{MetadataExt, chown};
        let dir = temp_dir("handback");
        let own = fs::metadata(&dir).unwrap().uid();
        let user = (own.saturating_add(4242), 4242);
        let outside = dir.join("outside.json");
        fs::write(&outside, b"x").unwrap();
        let file = File::open(&outside).unwrap();
        hand_back_file_to(&file, &outside, Some(user));
        assert_eq!(fs::metadata(&outside).unwrap().uid(), own);
        hand_back_file_to(&file, &outside, None);
        assert_eq!(fs::metadata(&outside).unwrap().uid(), own);
        let home = dir.join("home");
        fs::create_dir(&home).unwrap();
        if own == 0 && chown(&home, Some(user.0), Some(user.1)).is_ok() {
            let inside = home.join("inside.json");
            fs::write(&inside, b"x").unwrap();
            let file = File::open(&inside).unwrap();
            hand_back_file_to(&file, &inside, Some(user));
            assert_eq!(fs::metadata(&inside).unwrap().uid(), user.0);
        }
        fs::remove_dir_all(dir).unwrap();
    }
}
