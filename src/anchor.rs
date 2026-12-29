//! The anchor: a folder outside the project that an agent cannot write (SPEC.md, decision 4).
//! It keeps each seal in a folder with a number: `seals/1`, `seals/2`, and so on.

use crate::manifest::is_folder;
use std::fs;
use std::io::{ErrorKind, Read, Write};
use std::path::{Component, Path, PathBuf};

/// The variable that gives the anchor when the flag `--anchor` is absent.
const VARIABLE: &str = "ZEROTRUST_ANCHOR";

/// The name of the file in the anchor that has the public key of the owner.
pub const KEY: &str = "key.pub";

/// Finds the anchor: the flag, or the variable. zerotrust has no default place, because an
/// agent can prepare a default place.
pub fn find(flag: Option<&str>) -> Result<PathBuf, String> {
    let given = match flag {
        Some(folder) => folder.to_string(),
        None => std::env::var(VARIABLE)
            .map_err(|_| format!("no anchor. Give `--anchor <folder>` or set {VARIABLE}."))?,
    };
    let project = fs::canonicalize(".").map_err(|e| format!("cannot read the project: {e}."))?;
    let absent = || format!("the anchor `{given}` is not a folder. Make it outside the project.");
    // A link in the path can go to a different anchor. An agent can change a link that is in
    // the project, and a link in a different place can go through the project. Thus no part
    // of the path is a link. With no link, `..` is the folder above.
    let mut anchor = project.clone();
    for part in Path::new(&given).components() {
        if part == Component::ParentDir {
            anchor.pop();
        } else if part != Component::CurDir {
            anchor.push(part);
        }
        if anchor.is_symlink() {
            return Err(format!(
                "the anchor `{given}` goes through the symbolic link `{}`. A link can go to a different anchor. Give the real path of the anchor.",
                anchor.display()
            ));
        }
    }
    // The name as the disk has it: a disk can ignore the case of letters.
    let anchor = fs::canonicalize(&anchor).map_err(|_| absent())?;
    // A path with no part is not the project folder: it is no path.
    if given.is_empty() || !anchor.is_dir() {
        return Err(absent());
    }
    if anchor.starts_with(&project) {
        return Err(format!(
            "the anchor `{given}` is inside the project. Use a folder that an agent cannot write."
        ));
    }
    // The other direction: an agent can write the project, and thus a part of that anchor.
    if project.starts_with(&anchor) {
        return Err(format!(
            "the project is inside the anchor `{given}`. Use a folder that does not have the project in it."
        ));
    }
    Ok(anchor)
}

/// Gives the number of the newest seal, or 0. The numbers are 1, 2, and so on, with no gap.
/// A clock does not decide which seal is the newest (SPEC.md, principle 1).
pub fn newest(anchor: &Path) -> Result<u64, String> {
    let seals = anchor.join("seals");
    // A link in the anchor can go into the project, and an agent can write the project.
    if is_folder(&seals)?.is_none() {
        return Ok(0);
    }
    let read = |e: std::io::Error| format!("cannot read `{}`: {e}.", seals.display());
    let mut numbers = Vec::new();
    for entry in fs::read_dir(&seals).map_err(read)? {
        let entry = entry.map_err(read)?;
        let name = entry.file_name();
        let number = name.to_str().and_then(|name| name.parse::<u64>().ok());
        // The name must be the number as zerotrust writes it: `1`, not `01` and not `+1`.
        match number.filter(|number| Some(number.to_string().as_str()) == name.to_str()) {
            Some(number) if entry.file_type().is_ok_and(|kind| kind.is_dir()) => {
                numbers.push(number);
            }
            _ => {
                let fix = "zerotrust did not make it. Move it out of the anchor.";
                return Err(format!("`{}` is not a seal. {fix}", entry.path().display()));
            }
        }
    }
    numbers.sort_unstable();
    for (index, number) in numbers.iter().enumerate() {
        let expected = index as u64 + 1;
        if *number != expected {
            return Err(format!(
                "number {expected} is absent from the anchor, but number {number} is there. A seal or a certificate was deleted. Get the anchor back from a copy."
            ));
        }
    }
    Ok(numbers.len() as u64)
}

/// Makes the work folder `new` for one `seal`, and gives its path.
pub fn begin(anchor: &Path) -> Result<PathBuf, String> {
    let new = anchor.join("new");
    // `create_dir` fails if the folder is there. Thus only one `seal` writes at a time. The
    // folder is not in `seals`. Thus a `seal` that did not end does not stop `verify`.
    let fix = "If no other `seal` or `validate` runs now, delete that folder.";
    fs::create_dir(&new).map_err(|e| format!("cannot make `{}`: {e}. {fix}", new.display()))?;
    Ok(new)
}

/// The error for a part of the work folder that is not what zerotrust wrote. It names the
/// path. It does not say that it knows the cause. `seal` and `validate` use the work folder:
/// thus the words are for the two commands.
fn changed(path: &Path) -> String {
    format!(
        "zerotrust added nothing to the anchor: `{}` is not what zerotrust wrote. If a different program writes into the anchor, stop it. Then run the command again.",
        path.display()
    )
}

/// The error for a read or a write of the work folder that failed.
fn failed(what: &str, path: &Path, e: &std::io::Error) -> String {
    match e.kind() {
        // An absent file, or a name that is there before the write, is a change of the folder.
        ErrorKind::NotFound | ErrorKind::AlreadyExists => changed(path),
        _ => format!(
            "zerotrust added nothing to the anchor: cannot {what} `{}`: {e}. Repair the cause, and then run the command again.",
            path.display()
        ),
    }
}

/// Gives the kind of a path of the work folder. It does not follow a link.
fn kind(path: &Path) -> Result<fs::FileType, String> {
    match fs::symlink_metadata(path) {
        Ok(data) => Ok(data.file_type()),
        Err(e) => Err(failed("read", path, &e)),
    }
}

/// Writes one file into the work folder. The folder must be a folder and not a link, and the
/// name must not be there. Thus zerotrust does not write through a link, and it does not
/// change a file that a different program put there.
pub fn write(new: &Path, name: &str, bytes: &[u8]) -> Result<(), String> {
    if !kind(new)?.is_dir() {
        return Err(changed(new));
    }
    let path = new.join(name);
    let fail = |e: std::io::Error| failed("write", &path, &e);
    // `create_new` gives an error if the name is there, also if the name is a link.
    let mut options = fs::File::options();
    let mut file = options
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(fail)?;
    file.write_all(bytes).map_err(fail)
}

/// Examines the work folder before it gets its number. `seal` waits for the passphrase after
/// it writes the first files, and a program that can write the anchor can change the folder
/// in that time. The folder must be a folder with these files and no other thing, and each
/// file must be a file with these bytes. A link is not one of them.
///
/// This reads one file after the other. It shows that each file was good when zerotrust read
/// it. It does not show more: a program that can write the anchor can change a file after
/// that read, or after the command ends. `verify` finds such a change.
pub fn examine(new: &Path, files: &[(&str, &[u8])]) -> Result<(), String> {
    if !kind(new)?.is_dir() {
        return Err(changed(new));
    }
    for &(name, bytes) in files {
        let path = new.join(name);
        if !kind(&path)?.is_file() {
            return Err(changed(&path));
        }
        let fail = |e: std::io::Error| failed("read", &path, &e);
        // The read stops one byte after the correct length. That byte shows a longer file,
        // and a file of each size uses only the memory of the correct file.
        let limit = bytes.len() as u64 + 1;
        let mut read = Vec::new();
        let file = fs::File::open(&path).map_err(fail)?;
        file.take(limit).read_to_end(&mut read).map_err(fail)?;
        if read != bytes {
            return Err(changed(&path));
        }
    }
    // Each thing in the folder must be one of these files: a thing that zerotrust did not
    // write gets no number. A thing that zerotrust cannot read is an error.
    let fail = |e: std::io::Error| failed("read", new, &e);
    for thing in fs::read_dir(new).map_err(fail)? {
        let name = thing.map_err(fail)?.file_name();
        if !files.iter().any(|(file, _)| name == **file) {
            return Err(changed(new));
        }
    }
    Ok(())
}

/// Gives the work folder its number in one step. Thus a folder with a number is always
/// complete. It never changes a seal that is there.
pub fn finish(anchor: &Path, new: &Path, number: u64) -> std::io::Result<()> {
    let seals = anchor.join("seals");
    fs::create_dir_all(&seals)?;
    fs::rename(new, seals.join(number.to_string()))
}

/// Reads the file with the public key of the owner as text.
pub fn key(anchor: &Path) -> Result<String, String> {
    let path = anchor.join(KEY);
    // No link in the anchor, as in `newest`.
    if is_folder(&path)?.is_none() {
        let fix = "Run `zerotrust init --anchor <folder> --key <public key file>`.";
        return Err(format!("the anchor has no key. {fix}"));
    }
    fs::read_to_string(&path).map_err(|e| format!("cannot read `{}`: {e}.", path.display()))
}

/// Reads the text of a certificate: the file `certificate` of the folder with this number. A
/// seal has no such file, and gives `None`.
pub fn certificate(anchor: &Path, number: u64) -> Result<Option<Vec<u8>>, String> {
    let file = anchor.join(format!("seals/{number}/certificate"));
    match is_folder(&file)? {
        Some(_) => read(anchor, number, "certificate").map(Some),
        None => Ok(None),
    }
}

/// Gives the number of the newest attempt, or 0. An attempt is a file `attempts/<number>`
/// (SPEC.md, "Attempt"). A different thing in that folder is an error.
pub fn attempts(anchor: &Path) -> Result<u64, String> {
    let folder = anchor.join("attempts");
    if is_folder(&folder)?.is_none() {
        return Ok(0);
    }
    let read = |e: std::io::Error| format!("cannot read `{}`: {e}.", folder.display());
    let mut newest = 0;
    for entry in fs::read_dir(&folder).map_err(read)? {
        let entry = entry.map_err(read)?;
        let name = entry.file_name();
        let number = name.to_str().and_then(|name| name.parse::<u64>().ok());
        let number = number.filter(|number| Some(number.to_string().as_str()) == name.to_str());
        match number.filter(|number| *number > 0) {
            Some(number) if entry.file_type().is_ok_and(|kind| kind.is_file()) => {
                newest = newest.max(number);
            }
            _ => {
                let fix = "zerotrust did not make it. Move it out of the anchor.";
                return Err(format!(
                    "`{}` is not an attempt. {fix}",
                    entry.path().display()
                ));
            }
        }
    }
    Ok(newest)
}

/// Reads the file of one attempt, or gives `None` if it is absent.
pub fn attempt(anchor: &Path, number: u64) -> Result<Option<Vec<u8>>, String> {
    let path = anchor.join(format!("attempts/{number}"));
    if is_folder(&path)?.is_none() {
        return Ok(None);
    }
    let fail = |e| format!("cannot read `{}`: {e}.", path.display());
    fs::read(&path).map(Some).map_err(fail)
}

/// Adds the file of one attempt to the anchor. It replaces no attempt: `write` makes a new
/// file only.
pub fn add_attempt(anchor: &Path, number: u64, text: &str) -> Result<(), String> {
    let folder = anchor.join("attempts");
    if is_folder(&folder)?.is_none() {
        let fail = |e| format!("cannot make `{}`: {e}.", folder.display());
        fs::create_dir(&folder).map_err(fail)?;
    }
    write(&folder, &number.to_string(), text.as_bytes())
}

/// Reads the bytes of one file of a seal or of a certificate. They are not text before the
/// signature is good.
pub fn read(anchor: &Path, number: u64, name: &str) -> Result<Vec<u8>, String> {
    let path = anchor.join("seals").join(number.to_string()).join(name);
    // No link in the anchor, as in `newest`. An absent file gives the error below.
    is_folder(&path)?;
    let end = format!("`seals/{number}` of the anchor is not complete.");
    fs::read(&path).map_err(|e| format!("cannot read `{}`: {e}. {end}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::{examine, write};
    use std::fs;
    use std::path::{Path, PathBuf};

    /// The start of the error for a part of the work folder that is not what zerotrust wrote.
    fn not_written(path: &Path) -> String {
        let end = "is not what zerotrust wrote.";
        format!(
            "zerotrust added nothing to the anchor: `{}` {end}",
            path.display()
        )
    }

    /// Makes a work folder for one test, with the three files as `seal` writes them.
    fn work_folder(name: &str) -> PathBuf {
        let name = format!("zerotrust-{}-{name}", std::process::id());
        let root = std::env::temp_dir().join(name);
        let _ = fs::remove_dir_all(&root);
        let new = root.join("new");
        fs::create_dir_all(&new).unwrap();
        write(&new, "policy", b"the policy").unwrap();
        write(&new, "manifest", b"the manifest").unwrap();
        write(&new, "seal", b"the seal").unwrap();
        new
    }

    /// Examines a folder for the bytes that `work_folder` writes.
    fn examined(new: &Path) -> Result<(), String> {
        let files: [(&str, &[u8]); 3] = [
            ("policy", b"the policy"),
            ("manifest", b"the manifest"),
            ("seal", b"the seal"),
        ];
        examine(new, &files)
    }

    /// `examine` reads each of the three files. These tests are here and not in `tests/`: no
    /// test with the real program can change the file `seal` at each run, because zerotrust
    /// writes that file and examines it with no stop between.
    #[test]
    fn examine_finds_each_file_that_is_not_what_seal_wrote() {
        let new = work_folder("each_file");
        assert_eq!(examined(&new), Ok(()));
        for name in ["policy", "manifest", "seal"] {
            let path = new.join(name);
            let bytes = fs::read(&path).unwrap();
            let start = not_written(&path);
            // One different byte, one byte more, one byte fewer, and no file.
            let different = [&[bytes[0] ^ 1][..], &bytes[1..]].concat();
            let longer = [&bytes[..], b"x"].concat();
            let shorter = bytes[..bytes.len() - 1].to_vec();
            for other in [Some(different), Some(longer), Some(shorter), None] {
                fs::remove_file(&path).unwrap();
                if let Some(other) = &other {
                    fs::write(&path, other).unwrap();
                }
                let error = examined(&new).unwrap_err();
                assert!(error.starts_with(&start), "{name}, {other:?}: {error}");
                fs::write(&path, &bytes).unwrap();
            }
            // The file is back, and the folder is good again. Thus only that file made the
            // difference above.
            assert_eq!(examined(&new), Ok(()));
        }
        // One more file, or one more folder, is not what zerotrust wrote: it gets no number.
        fs::write(new.join("more"), b"").unwrap();
        assert!(examined(&new).is_err_and(|error| error.starts_with(&not_written(&new))));
        fs::remove_file(new.join("more")).unwrap();
        fs::create_dir(new.join("more")).unwrap();
        assert!(examined(&new).is_err_and(|error| error.starts_with(&not_written(&new))));
        fs::remove_dir(new.join("more")).unwrap();
        assert_eq!(examined(&new), Ok(()));
        fs::remove_dir_all(new.parent().unwrap()).unwrap();
    }

    /// A link in the place of the work folder is not what `seal` wrote. A read that fails for
    /// a different cause says which read failed, and it does not name a different program.
    #[cfg(unix)]
    #[test]
    fn examine_refuses_a_link_and_says_which_read_failed() {
        let new = work_folder("link_and_read");
        let link = new.with_file_name("link");
        std::os::unix::fs::symlink(&new, &link).unwrap();
        let error = examined(&link).unwrap_err();
        assert!(error.starts_with(&not_written(&link)), "{error}");
        // A path below a file gives a read error that is not "absent".
        let below = new.join("policy").join("new");
        let start = format!(
            "zerotrust added nothing to the anchor: cannot read `{}`: ",
            below.display()
        );
        let error = examined(&below).unwrap_err();
        assert!(error.starts_with(&start), "{error}");
        assert!(
            error.ends_with("Repair the cause, and then run the command again."),
            "{error}"
        );
        assert!(!error.contains("different program"), "{error}");
        // `write` examines the folder first. It says the same for the same failed read.
        assert_eq!(write(&below, "seal", b"the seal"), Err(error));
        fs::remove_dir_all(new.parent().unwrap()).unwrap();
    }
}
