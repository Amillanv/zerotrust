//! The manifest: the hashes of all records of all protected files (SPEC.md, "Words").
//! In Stage 1 a record is a block of bytes of one fixed size.

use crate::seal::sha256;
use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::sync::{Mutex, mpsc};

/// The number of bytes in one block. The manifest states it. Thus a program with a different
/// block size cannot read an old manifest in a wrong way.
const BLOCK: u64 = 1 << 20;

/// Reads each protected file one time and gives the text of the manifest.
/// The same files always give the same text: the files are in byte order of the path, and the
/// text has no time and no absolute path.
/// `seal` needs each path of the policy on the disk. For `verify`, an absent path is not an
/// error: the comparison shows it as a difference.
pub fn build(paths: &[String], must_exist: bool) -> Result<String, String> {
    let mut files = Vec::new();
    for path in paths {
        list(path, must_exist, &mut files)
            .map_err(|e| format!("the policy names `{path}`: {e}"))?;
    }
    files.sort();
    // This thread reads each byte one time. The other threads make the hashes, on all
    // processors (SPEC.md, principle 7). A channel with a limit keeps the memory small.
    let workers = std::thread::available_parallelism().map_or(1, |count| count.get());
    let (blocks, work) = mpsc::sync_channel::<(u64, Vec<u8>)>(2 * workers);
    let (work, (done, hashes)) = (Mutex::new(work), mpsc::channel());
    let sizes = std::thread::scope(|scope| {
        for _ in 0..workers {
            let (work, done) = (&work, done.clone());
            // The lock is only for the time to take one block, not for the hash: it ends in `next`.
            let next = move || work.lock().ok().and_then(|work| work.recv().ok());
            scope.spawn(move || {
                while let Some((number, block)) = next() {
                    let _ = done.send((number, sha256(&block)));
                }
            });
        }
        drop(done);
        // The workers stop when `blocks` goes away at the end of `read`.
        read(&files, blocks)
    })?;
    // The hashes come in each order. The number of the block puts them in the order of the data.
    let mut hashes: Vec<(u64, String)> = hashes.iter().collect();
    hashes.sort_unstable();
    let mut hashes = hashes.into_iter().peekable();
    let mut text = format!("zerotrust manifest 1\nblock {BLOCK}\n");
    for (path, (size, end)) in files.iter().zip(sizes) {
        text.push_str(&format!("file {size} {path}\n"));
        // A file has the blocks with a number below `end`. The numbers have 64 bits on each
        // computer: a count of blocks cannot go back to zero.
        while let Some((_, hash)) = hashes.next_if(|(number, _)| *number < end) {
            text.push_str(&format!("{hash}\n"));
        }
    }
    Ok(text)
}

/// Gives one manifest for the files of two manifests. The files of `first` come first: the
/// caller gives the two in the byte order of their paths. The two lines at the start are the
/// same in each manifest, and the second manifest loses them.
pub fn join(first: &str, second: &str) -> String {
    let files = second.splitn(3, '\n').nth(2).unwrap_or_default();
    format!("{first}{files}")
}

/// Adds the files of one path of the policy. A path that ends with '/' is a folder.
fn list(path: &str, must_exist: bool, files: &mut Vec<String>) -> Result<(), String> {
    let name = path.trim_end_matches('/');
    // A link above the path can move the path out of the project. Thus examine each folder
    // above the path, and then the path.
    let mut kind = None;
    for (end, _) in name.match_indices('/').chain([(name.len(), "")]) {
        kind = is_folder(Path::new(&name[..end]))?;
        if kind.is_none() {
            break;
        }
    }
    let wrong =
        |is: &str, named: &str| Err(format!("`{name}` is {is}, but the policy names {named}."));
    match (kind, path.ends_with('/')) {
        (None, _) if must_exist => {
            return Err("it is not on the disk. A path starts at the project folder.".into());
        }
        (None, _) => {}
        (Some(true), true) => walk(name, must_exist, files)?,
        (Some(false), false) => files.push(name.to_string()),
        (Some(true), false) => return wrong("a folder", "a file"),
        (Some(false), true) => return wrong("not a folder", "a folder"),
    }
    Ok(())
}

/// Says if a path is a folder (`true`) or a file (`false`), or gives `None` if it is absent.
/// Each other thing is an error: zerotrust does not follow a symbolic link, and to open a pipe
/// can stop the program. The data, the policy, and the anchor use this one function.
pub fn is_folder(path: &Path) -> Result<Option<bool>, String> {
    let name = path.display();
    let kind = match fs::symlink_metadata(path) {
        Ok(data) => data.file_type(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("cannot read `{name}`: {e}.")),
    };
    if kind.is_symlink() {
        return Err(format!(
            "`{name}` is a symbolic link. zerotrust does not follow a link. Put the real file or folder there."
        ));
    }
    if !kind.is_dir() && !kind.is_file() {
        return Err(format!("`{name}` is not a file and not a folder."));
    }
    Ok(Some(kind.is_dir()))
}

/// Examines each folder above a path. A link there can move the path out of the project.
pub fn above(path: &str) -> Result<(), String> {
    for (end, _) in path.match_indices('/') {
        is_folder(Path::new(&path[..end]))?;
    }
    Ok(())
}

/// Adds the size of one file to a sum. The sum has 128 bits: a file with no data on the disk
/// can say that it has 2^54 bytes or more, and a sum with 64 bits can go back to zero.
fn add(sum: u128, size: u64) -> u128 {
    sum + u128::from(size)
}

/// Makes the new folder of the outputs. A folder that is there is an error: a file in it can
/// be from a different run. The folders above it must be real folders, on the file system
/// with this number: a link or a mount above the outputs can move them out of the project. A
/// new folder is on the file system of the folder above it. Thus zerotrust examines that
/// folder first, and it makes no folder on a different file system.
pub fn make(folder: &str, device: u64) -> Result<(), String> {
    above(folder)?;
    let parent = Path::new(folder).parent();
    let parent = parent
        .filter(|parent| *parent != Path::new(""))
        .unwrap_or(Path::new("."));
    let name = parent.display();
    let data = fs::metadata(parent).map_err(|e| format!("cannot read `{name}`: {e}"))?;
    if data.dev() != device {
        return Err(format!("`{name}` is on a different file system"));
    }
    fs::create_dir(folder).map_err(|e| {
        format!("cannot make the folder `{folder}/`: {e}. Only `validate` makes the outputs: move an old folder away.")
    })
}

/// Examines that each thing in a folder is plain (SPEC.md, "Submission"): a folder, or a file
/// with one name, on the file system with this number. A file with a second name can change
/// through that name, and a different file system can be a place that a box made. Gives the
/// number of the files and the number of their bytes, or says which thing is not plain.
/// `most` has the highest number of files and of bytes: the count stops at the first file
/// above one of them. Thus a submission cannot make the count long with very many files.
pub fn plain(folder: &str, device: u64, most: (u64, u64)) -> Result<(u64, u128), String> {
    above(folder)?;
    let read = |e: std::io::Error| format!("cannot read a thing in `{folder}`: {e}");
    // Gives the size of a file, or `None` for a folder. Each other thing is not plain.
    let examine = |path: &Path| -> Result<Option<u64>, String> {
        let (name, data) = (path.display(), fs::symlink_metadata(path).map_err(read)?);
        if data.dev() != device {
            return Err(format!("`{name}` is on a different file system"));
        }
        if !data.is_dir() && !data.is_file() {
            return Err(format!("`{name}` is not a file and not a folder"));
        }
        if data.is_file() && data.nlink() != 1 {
            return Err(format!("`{name}` has {} names", data.nlink()));
        }
        Ok(data.is_file().then_some(data.len()))
    };
    if examine(Path::new(folder))?.is_some() {
        return Err(format!("`{folder}` is not a folder"));
    }
    // One open folder for each level, and no list of the names in a folder. Thus a folder
    // with very many names does not fill the memory.
    let (mut files, mut bytes) = (0, 0);
    let mut open = vec![fs::read_dir(folder).map_err(read)?];
    while let Some(names) = open.last_mut() {
        let Some(entry) = names.next() else {
            open.pop();
            continue;
        };
        let path = entry.map_err(read)?.path();
        let Some(size) = examine(&path)? else {
            open.push(fs::read_dir(&path).map_err(read)?);
            continue;
        };
        (files, bytes) = (files + 1, add(bytes, size));
        if files > most.0 || bytes > u128::from(most.1) {
            break;
        }
    }
    Ok((files, bytes))
}

/// Adds each file below a folder. It examines the names in byte order. Thus two runs find the
/// same first error.
fn walk(folder: &str, sealing: bool, files: &mut Vec<String>) -> Result<(), String> {
    let read = |e: std::io::Error| format!("cannot read the folder `{folder}`: {e}.");
    let again = "Run the command again.";
    let gone = |path: &str| format!("`{path}` went away while zerotrust read `{folder}`. {again}");
    let mut names = Vec::new();
    for entry in fs::read_dir(folder).map_err(read)? {
        names.push(entry.map_err(read)?.file_name());
    }
    names.sort();
    for name in names {
        let Some(name) = name
            .to_str()
            .filter(|name| !name.contains(char::is_control))
        else {
            return Err(format!(
                "a name in `{folder}` is not UTF-8 text or has a control character: {name:?}. Rename it."
            ));
        };
        let path = format!("{folder}/{name}");
        // A system uses these names for its own files, and it changes such a file with no
        // change of the data: the owner must not sign one by accident. zerotrust does not
        // ignore such a name, because an agent can hide a file under it. Thus `seal` stops,
        // and for `verify` it is a file as each other file.
        let system =
            ["thumbs.db", "desktop.ini", ".ds_store"].contains(&name.to_lowercase().as_str());
        match is_folder(Path::new(&path))? {
            Some(true) => walk(&path, sealing, files)?,
            Some(false) if sealing && (system || name.starts_with("._")) => {
                let why = "has a name that the system uses for its own files";
                let fix = "Delete it or give it a different name, and run `seal` again.";
                return Err(format!("`{path}` {why}. zerotrust does not seal it. {fix}"));
            }
            Some(false) => files.push(path),
            // It was there when zerotrust read the folder. A file that zerotrust did not read
            // is not a pass (SPEC.md, principle 2).
            None => return Err(gone(&path)),
        }
    }
    Ok(())
}

/// Reads each file one time and gives each block to the workers, with a number in the order
/// of the data. Gives the size of each file, and the number that comes after its last block.
fn read(
    files: &[String],
    blocks: mpsc::SyncSender<(u64, Vec<u8>)>,
) -> Result<Vec<(u64, u64)>, String> {
    let (mut sizes, mut number) = (Vec::new(), 0);
    for path in files {
        let fail = |e: std::io::Error| format!("cannot read `{path}`: {e}.");
        let mut file = fs::File::open(path).map_err(fail)?;
        let mut size = 0;
        loop {
            let mut block = Vec::with_capacity(BLOCK as usize);
            let bytes = (&mut file)
                .take(BLOCK)
                .read_to_end(&mut block)
                .map_err(fail)? as u64;
            if bytes > 0 {
                let stopped = |_| "a thread that makes hashes stopped. Run the command again.";
                blocks.send((number, block)).map_err(stopped)?;
                (number, size) = (number + 1, size + bytes);
            }
            if bytes < BLOCK {
                break;
            }
        }
        sizes.push((size, number));
    }
    Ok(sizes)
}

/// One difference of a file: the path, a sign, and the detail. The sign is `+` for a new file,
/// `-` for an absent file, and `~` for a changed file. Only a changed file has a detail.
pub type Difference<'a> = (&'a str, char, String);

/// Compares a sealed manifest with the manifest of the project now. Gives each file that
/// differs, in byte order of the path.
pub fn differences<'a>(sealed: &'a str, now: &'a str) -> Result<Vec<Difference<'a>>, String> {
    // This program wrote `now`. Thus only the same bytes mean no difference, and a sealed
    // manifest in a different form can never be equal to the data. The data with no change
    // stops here: the work below is only for a difference.
    if sealed == now {
        return Ok(Vec::new());
    }
    let (sealed, now) = (files(sealed)?, files(now)?);
    let mut lines = Vec::new();
    for (path, record) in &sealed {
        match now.get(path) {
            Some(other) if other == record => {}
            Some(other) => lines.push((*path, '~', changed(*record, *other))),
            None => lines.push((*path, '-', String::new())),
        }
    }
    for path in now.keys().filter(|path| !sealed.contains_key(*path)) {
        lines.push((*path, '+', String::new()));
    }
    lines.sort_unstable();
    if lines.is_empty() {
        return Err(bad());
    }
    Ok(lines)
}

/// The maximum number of ranges in one line. Thus the text after the path has a limit.
const RANGES: usize = 8;

/// Gives the detail of a changed file: the two sizes and their difference if they differ, and
/// the blocks that differ, as ranges. Each record is the size and the hashes of the file. One hash line is one block, and
/// the first block is block 1. A block differs if its hash differs, or if only one of the two
/// files has it. This function does not find a byte that moved the blocks after it.
fn changed(sealed: (&str, &str), now: (&str, &str)) -> String {
    let mut parts = Vec::new();
    if sealed.0 != now.0 {
        let mut sizes = format!("size {} to {}", sealed.0, now.0);
        // The difference is only for two numbers. This program writes a number, but the owner
        // can sign a manifest that this program did not write.
        if let (Ok(old), Ok(new)) = (sealed.0.parse::<u64>(), now.0.parse::<u64>()) {
            let (sign, difference) = match new >= old {
                true => ('+', new - old),
                false => ('-', old - new),
            };
            sizes.push_str(&format!(" ({sign}{difference})"));
        }
        parts.push(sizes);
    }
    // `split` and not `lines`: two lists of hashes that differ always give a range.
    let (mut sealed, mut now) = (sealed.1.split('\n'), now.1.split('\n'));
    let mut ranges: Vec<(u64, u64)> = Vec::new();
    for number in 1.. {
        match (sealed.next(), now.next()) {
            (None, None) => break,
            (old, new) if old == new => {}
            _ => match ranges.last_mut() {
                Some((_, last)) if *last + 1 == number => *last = number,
                _ => ranges.push((number, number)),
            },
        }
    }
    let word = match ranges[..] {
        [(first, last)] if first == last => "block",
        _ => "blocks",
    };
    let show = |(first, last): &(u64, u64)| match first == last {
        true => first.to_string(),
        false => format!("{first}-{last}"),
    };
    let mut shown: Vec<String> = ranges.iter().take(RANGES).map(show).collect();
    if ranges.len() > RANGES {
        let more = ranges.len() - RANGES;
        let word = if more == 1 { "range" } else { "ranges" };
        shown.push(format!("and {more} more {word}"));
    }
    if !shown.is_empty() {
        parts.push(format!("{word} {}", shown.join(", ")));
    }
    parts.join(", ")
}

/// The error for a manifest that this program did not write.
fn bad() -> String {
    let what = "the manifest of the seal is not in the form that this program writes";
    format!("{what}. Get the anchor back from a copy, or make a new anchor.")
}

/// Says if a text is a manifest in the form that this program reads.
pub fn is_manifest(text: &str) -> bool {
    files(text).is_ok()
}

/// Divides the text of a manifest into its files. Gives the size and the hashes of each path.
fn files(text: &str) -> Result<BTreeMap<&str, (&str, &str)>, String> {
    let head = format!("zerotrust manifest 1\nblock {BLOCK}\n");
    let body = text.strip_prefix(head.as_str()).ok_or_else(bad)?;
    let mut files = BTreeMap::new();
    if body.is_empty() {
        return Ok(files);
    }
    // A path has no line end, and a hash line has no space. Thus only the line of a file can
    // start with "file ".
    for part in body.strip_prefix("file ").ok_or_else(bad)?.split("\nfile ") {
        let (first, hashes) = part.split_once('\n').unwrap_or((part, ""));
        let (size, path) = first.split_once(' ').ok_or_else(bad)?;
        // Two records for one path: the manifest does not have one meaning.
        if files.insert(path, (size, hashes.trim_end())).is_some() {
            return Err(bad());
        }
    }
    Ok(files)
}

#[cfg(test)]
mod tests {
    use super::{add, join, make, plain};
    use std::fs;
    use std::os::unix::fs::MetadataExt;

    /// `plain` refuses a thing on a file system with a different number. A test cannot make
    /// a second file system. Thus this test gives `plain` a number that is not the number of
    /// the folder.
    #[test]
    fn plain_refuses_a_thing_on_a_different_file_system() {
        // The real path: `plain` refuses a link above the folder.
        let root = fs::canonicalize(std::env::temp_dir()).unwrap();
        let folder = root.join(format!("zerotrust_plain_{}", std::process::id()));
        fs::create_dir(&folder).unwrap();
        fs::write(folder.join("file"), "data").unwrap();
        let (name, device) = (
            folder.to_str().unwrap(),
            fs::metadata(&folder).unwrap().dev(),
        );
        let all = (u64::MAX, u64::MAX);
        let (good, refused) = (plain(name, device, all), plain(name, device + 1, all));
        fs::remove_dir_all(&folder).unwrap();
        assert_eq!(good, Ok((1, 4)));
        let refused = refused.unwrap_err();
        assert!(
            refused.ends_with("is on a different file system"),
            "{refused}"
        );
    }

    /// `plain` stops its count at the first file that is above a limit of files or of bytes.
    /// Thus a folder with very many files does not take much time, and zerotrust knows that
    /// the folder is above the limit. With no file above a limit, the count is complete.
    #[test]
    fn plain_stops_its_count_at_the_first_file_above_a_limit() {
        let root = fs::canonicalize(std::env::temp_dir()).unwrap();
        let folder = root.join(format!("zerotrust_count_{}", std::process::id()));
        fs::create_dir_all(folder.join("more")).unwrap();
        for file in ["a", "b", "c", "more/d", "more/e"] {
            fs::write(folder.join(file), "data").unwrap();
        }
        let (name, device) = (
            folder.to_str().unwrap(),
            fs::metadata(&folder).unwrap().dev(),
        );
        let counts = [(u64::MAX, u64::MAX), (5, 20), (2, u64::MAX), (u64::MAX, 6)]
            .map(|most| plain(name, device, most));
        fs::remove_dir_all(&folder).unwrap();
        assert_eq!(counts, [Ok((5, 20)), Ok((5, 20)), Ok((3, 12)), Ok((2, 8))]);
    }

    /// `join` gives one manifest for the files of two manifests: the two lines at the start
    /// one time, the files of the first manifest, and then the files of the second one. A
    /// manifest with no file adds nothing.
    #[test]
    fn join_gives_one_manifest_for_the_files_of_two_manifests() {
        let start = "zerotrust manifest 1\nblock 1048576\n";
        let first = format!("{start}file 5 a-b/three\nhash of three\n");
        let second = format!("{start}file 3 a/one\nhash of one\nfile 0 a/two\n");
        let both = format!("{first}file 3 a/one\nhash of one\nfile 0 a/two\n");
        assert_eq!(join(&first, &second), both);
        assert_eq!(join(&first, start), first);
        assert_eq!(join(start, &second), second);
    }

    /// The sizes of files can have a sum above 2^64: a file with no data on the disk can say
    /// that it has 2^54 bytes or more. The sum does not go back to zero. The test gives `add`
    /// the sizes: not each file system takes such a file.
    #[test]
    fn the_sum_of_sizes_does_not_go_back_to_zero() {
        // 1024 files of 2^54 bytes have 2^64 bytes. With 64 bits, that sum is 0.
        let sum = (0..1024).fold(0, |sum, _| add(sum, 1 << 54));
        assert_eq!(sum, 1u128 << 64);
        let most = u128::from(u64::MAX);
        assert_eq!(add(most, u64::MAX), 2 * most);
    }

    /// `make` makes the new folder of the outputs. A folder that is there is an error. A
    /// place on a different file system is an error also, and `make` makes no folder there: a
    /// mount above the outputs can move them out of the project. A test cannot make a second
    /// file system. Thus this test gives a number that is not the number of the folder.
    #[test]
    fn make_refuses_a_folder_that_is_there_and_a_different_file_system() {
        let root = fs::canonicalize(std::env::temp_dir()).unwrap();
        let folder = root.join(format!("zerotrust_make_{}", std::process::id()));
        let (name, device) = (folder.to_str().unwrap(), fs::metadata(&root).unwrap().dev());
        let other = make(name, device + 1);
        let stays = folder.exists();
        let _ = fs::remove_dir(&folder);
        let (first, second) = (make(name, device), make(name, device));
        fs::remove_dir(&folder).unwrap();
        // zerotrust examines the folder above the new folder, before it makes a thing.
        let above = format!("`{}` is on a different file system", root.display());
        assert_eq!(other, Err(above));
        assert!(!stays);
        assert_eq!(first, Ok(()));
        let second = second.unwrap_err();
        assert!(second.starts_with("cannot make the folder `"), "{second}");
    }
}
