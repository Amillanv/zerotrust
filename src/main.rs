//! zerotrust: deterministic verification of protected data. SPEC.md is the law for this program.

mod anchor;
mod manifest;
mod policy;
mod seal;

use std::collections::HashSet;
use std::fs;
use std::io::{Read, Write};
use std::os::unix::fs::MetadataExt;
use std::path::Path;
use std::process::{Command, ExitCode, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// The exit status when zerotrust did not finish its work (SPEC.md, "Verdict": ERROR).
/// Status 0 is only for checks that ran and passed (SPEC.md, principle 2).
const ERROR: u8 = 2;
/// The exit status when zerotrust found a change that the rules do not permit: FAIL.
const FAIL: u8 = 1;

/// The first policy. It protects nothing: the owner must name the paths.
const FIRST_POLICY: &str = "\
# The policy of zerotrust for this project. SPEC.md gives the rules.
# Name each protected file or folder below `protected:`, with two spaces before it.
# A folder ends with `/`. The only rule is `immutable`: no change. Example:
#   data/train.csv: immutable
#   evaluation/: immutable
version: 1
protected:
";

fn main() -> ExitCode {
    let status = command().unwrap_or_else(|message| {
        line(&format!("ERROR {message}"));
        ExitCode::from(ERROR)
    });
    let Err(message) = seen() else { return status };
    // The verdict is in the lines. Thus the report is not complete, also for a check that
    // passed. This one line goes to the error output: the standard output has no reader.
    let _ = writeln!(std::io::stderr(), "ERROR {message}");
    ExitCode::from(ERROR)
}

/// Says if a line of the output did not go out: the output has no reader, as with `zerotrust
/// audit | head -3`, or the disk is full.
static UNSEEN: AtomicBool = AtomicBool::new(false);
const NO_OUTPUT: &str = "zerotrust could not write a line of its output: the result is not complete. Run it again with an output that stays open.";

/// The passphrase of the owner approves what zerotrust showed. Thus `seal` and `validate`
/// stop before `ssh-keygen` asks, if a line did not go out.
fn seen() -> Result<(), String> {
    let seen = !UNSEEN.load(Ordering::Relaxed);
    seen.then_some(()).ok_or(NO_OUTPUT.into())
}

/// The format characters of Unicode (the category Cf): the first and the last character of
/// each range. The list is from UnicodeData.txt of Unicode 18.0. Unicode 16.0 and 17.0 have
/// the same 170 characters. An example is U+202E: it turns the text that follows.
const FORMAT: [u32; 42] = [
    0xAD, 0xAD, 0x600, 0x605, 0x61C, 0x61C, 0x6DD, 0x6DD, 0x70F, 0x70F, 0x890, 0x891, 0x8E2, 0x8E2,
    0x180E, 0x180E, 0x200B, 0x200F, 0x202A, 0x202E, 0x2060, 0x2064, 0x2066, 0x206F, 0xFEFF, 0xFEFF,
    0xFFF9, 0xFFFB, 0x110BD, 0x110BD, 0x110CD, 0x110CD, 0x13430, 0x1343F, 0x1BCA0, 0x1BCA3,
    0x1D173, 0x1D17A, 0xE0001, 0xE0001, 0xE0020, 0xE007F,
];

/// Prints one line that can have text from a file or an argument: a FAIL line, an ERROR line,
/// or a line of the block of `seal`. It shows these characters as codes: a control character,
/// a format character, and the two separators U+2028 and U+2029 (SPEC.md, the row of
/// Stage 2). Thus a name or an argument cannot start a new line, and cannot change what a
/// terminal shows: a line that starts with the word of a verdict comes only from zerotrust.
fn line(text: &str) {
    let format = |c: char| {
        FORMAT
            .chunks(2)
            .any(|range| (range[0]..=range[1]).contains(&(c as u32)))
    };
    let hidden = |c: char| c.is_control() || format(c) || matches!(c, '\u{2028}' | '\u{2029}');
    let show = |c: char| match hidden(c) {
        true => c.escape_default().to_string(),
        false => c.to_string(),
    };
    let text: String = text.chars().map(show).collect();
    // No `println!`: it stops the program with a panic when the line does not go out, and a
    // panic goes around the lock and the cleanup of a command.
    if writeln!(std::io::stdout(), "{text}").is_err() {
        UNSEEN.store(true, Ordering::Relaxed);
    }
}

/// Runs the command that the arguments name.
fn command() -> Result<ExitCode, String> {
    // `std::env::args` stops the program when an argument is not UTF-8 text. That is not a
    // verdict. Thus zerotrust reads the arguments as they are, and it gives an ERROR line.
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|arg| arg.into_string())
        .collect::<Result<_, _>>()
        .map_err(|_| "an argument is not UTF-8 text. Give a path that is UTF-8 text.")?;
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let (name, rest) = args.split_first().unwrap_or((&"", &[]));
    match (*name, flags(rest)) {
        // As `--version`, the usage is not a check (SPEC.md, the row of Stage 3).
        ("--help" | "-h" | "help", _) if rest.is_empty() => {
            line(USAGE);
            Ok(ExitCode::SUCCESS)
        }
        ("--version", _) if rest.is_empty() => {
            line(&format!("zerotrust {}", env!("CARGO_PKG_VERSION")));
            Ok(ExitCode::SUCCESS)
        }
        ("init", Some((None, None, None, None, None))) => init(),
        ("init", Some((anchor, Some(key), None, None, None))) => init_key(anchor, key),
        ("seal", Some((anchor, Some(key), None, None, None))) => seal(anchor, key),
        ("seal", Some((_, None, None, None, None))) => {
            Err("`seal` needs `--key <key file>`: the owner signs each seal.".into())
        }
        ("verify", Some((anchor, key, fingerprint, lowest, certificate))) => {
            verify(anchor, key, fingerprint, lowest, certificate)
        }
        ("validate", Some((anchor, Some(key), None, None, None))) => validate(anchor, key),
        ("validate", Some((_, None, None, None, None))) => {
            Err("`validate` needs `--key <key file>`: the owner signs each certificate.".into())
        }
        ("audit", Some((anchor, None, None, None, None))) => audit(anchor),
        _ => Err(USAGE.into()),
    }
}

const USAGE: &str = "Use: zerotrust <init | seal | verify | validate | audit | --version> [--anchor <folder>] [--key <file>] [--fingerprint <fingerprint>] [--seal-at-least <number>] [--certificate <number>]. See SPEC.md.";

/// The values of the flags `--anchor`, `--key`, `--fingerprint`, `--seal-at-least`, and
/// `--certificate`.
type Flags<'a> = (Flag<'a>, Flag<'a>, Flag<'a>, Flag<'a>, Flag<'a>);
type Flag<'a> = Option<&'a str>;

/// Reads the flags after the command, each one time at the most, in each order. Gives `None`
/// for each other argument.
fn flags<'a>(args: &[&'a str]) -> Option<Flags<'a>> {
    let (mut anchor, mut key, mut fingerprint) = (None, None, None);
    let (mut lowest, mut certificate) = (None, None);
    for pair in args.chunks(2) {
        match pair {
            ["--anchor", value] if anchor.is_none() => anchor = Some(*value),
            ["--key", value] if key.is_none() => key = Some(*value),
            ["--fingerprint", value] if fingerprint.is_none() => fingerprint = Some(*value),
            ["--seal-at-least", value] if lowest.is_none() => lowest = Some(*value),
            ["--certificate", value] if certificate.is_none() => certificate = Some(*value),
            _ => return None,
        }
    }
    Some((anchor, key, fingerprint, lowest, certificate))
}

/// Writes a new file. It does not replace a file that is there. Then it does the check of
/// `init`: the file on the disk is the file that it wrote.
fn write_new(path: &Path, text: &str) -> Result<(), String> {
    let name = path.display();
    let mut file = fs::File::create_new(path)
        .map_err(|e| format!("cannot make `{name}`: {e}. `init` does not replace a file."))?;
    let written = file.write_all(text.as_bytes());
    drop(file);
    if written.is_err() || fs::read_to_string(path).ok().as_deref() != Some(text) {
        return Err(format!(
            "`{name}` is not what `init` wrote. Delete it and run `init` again."
        ));
    }
    Ok(())
}

/// Writes the first policy file. It does not replace a file: the owner wrote that one.
fn init() -> Result<ExitCode, String> {
    let name = policy::FILE;
    write_new(Path::new(name), FIRST_POLICY)?;
    let next = "zerotrust init --anchor <folder> --key <public key file>";
    let ready =
        format!("{name} is ready. Name the protected paths in it. The next step is `{next}`.");
    line(&ready);
    Ok(ExitCode::SUCCESS)
}

/// Puts the public key of the owner into the anchor. It does not replace a key: who can
/// replace the key of the anchor can make each seal.
fn init_key(flag: Option<&str>, file: &str) -> Result<ExitCode, String> {
    let anchor = anchor::find(flag)?;
    let text =
        fs::read_to_string(file).map_err(|e| format!("cannot read the key file `{file}`: {e}."))?;
    // The message shows nothing of the file: the owner can give a private key by accident.
    let blob = seal::key(&text).ok_or_else(|| {
        format!("`{file}` is not one Ed25519 public key. Give the file with `.pub` at the end: one line that starts with `ssh-ed25519`.")
    })?;
    write_new(&anchor.join(anchor::KEY), &seal::key_line(&blob))?;
    let fingerprint = seal::fingerprint(&blob);
    let next = "zerotrust seal --anchor <folder> --key <key file>";
    let ready =
        format!("key.pub is in the anchor. The next step is `{next}`. Fingerprint: {fingerprint}");
    line(&ready);
    Ok(ExitCode::SUCCESS)
}

/// Reads the bytes of the policy file of the project, or gives `None` if it is absent.
/// An agent can write this path. Thus zerotrust does not open a link or a pipe there.
fn policy_bytes() -> Result<Option<Vec<u8>>, String> {
    let name = policy::FILE;
    if manifest::is_folder(Path::new(name))?.is_none() {
        return Ok(None);
    }
    let bytes = fs::read(name).map_err(|e| format!("cannot read {name}: {e}."))?;
    Ok(Some(bytes))
}

/// Reads the policy of the project. Gives its text and what it says.
fn read_policy() -> Result<(String, policy::Rules), String> {
    let name = policy::FILE;
    let bytes = policy_bytes()?
        .ok_or_else(|| format!("{name} is absent. Run `zerotrust init` in the project."))?;
    let text = String::from_utf8(bytes)
        .map_err(|_| format!("{name} is not UTF-8 text. Write it again as plain text."))?;
    let rules = policy::parse(&text)?;
    Ok((text, rules))
}

/// Adds the next seal to the anchor: a copy of the policy, the manifest of the data, and the
/// signature of the owner.
fn seal(flag: Option<&str>, key_file: &str) -> Result<ExitCode, String> {
    let (policy, rules) = read_policy()?;
    let anchor = anchor::find(flag)?;
    let key = anchor_key(&anchor)?;
    with_passphrase(key_file, "seal", "seal")?;
    // The work folder comes first: it is the lock. Thus the number, the files, and the
    // signature are from one `seal`. An error deletes the folder, and the anchor has no change.
    let new = anchor::begin(&anchor)?;
    let result = sign(&anchor, &new, &policy, &rules, &key, key_file);
    if result.is_err() {
        let _ = fs::remove_dir_all(&new);
    }
    result
}

/// The passphrase is the approval of the owner (SPEC.md, decision 9). Thus zerotrust refuses
/// a key file that opens with no passphrase, before it does other work for a seal or for a
/// certificate.
fn with_passphrase(key_file: &str, what: &str, command: &str) -> Result<(), String> {
    match seal::has_no_passphrase(key_file)? {
        false => Ok(()),
        true => Err(format!(
            "zerotrust added no {what}: the key `{key_file}` has no passphrase. Your passphrase is your approval of a {what}. Give the key a passphrase with `ssh-keygen -p -f <key file>`, and then run `zerotrust {command}` again."
        )),
    }
}

/// Makes the three files of the next seal in the work folder. It gives the folder its number
/// only after two checks: the new seal is good for the key of the anchor, and the files on
/// the disk have the bytes of that seal.
fn sign(
    anchor: &Path,
    new: &Path,
    policy: &str,
    rules: &policy::Rules,
    key: &[u8],
    key_file: &str,
) -> Result<ExitCode, String> {
    let number = anchor::newest(anchor)? + 1;
    // The owner signs the hash of the seal file before the new seal. Thus the anchor must be
    // good now: if not, the new seal joins a seal that was changed. The newest seal is the
    // seal that a newest certificate names (SPEC.md, decision 10).
    let bad = |what: &str, number: u64| {
        format!(
            "zerotrust added no seal: {what} {number} of the anchor is not good for the key of the anchor. Get the anchor back from a copy, or make a new anchor."
        )
    };
    let newest = match number - 1 {
        0 => None,
        entry => {
            let seal =
                seal_of(anchor, entry, key)?.map_err(|not_good| bad("certificate", not_good))?;
            let sealed = read_seal(anchor, seal, key)?.ok_or_else(|| bad("seal", seal))?;
            Some((seal, sealed))
        }
    };
    let before = match number {
        1 => None,
        _ => Some(anchor::read(anchor, number - 1, "seal")?),
    };
    let manifest = manifest::build(&rules.paths, true)?;
    let count = manifest.matches("\nfile ").count();
    // The block comes from the bytes that the owner signs below, and it comes before
    // `ssh-keygen` runs: the passphrase is the approval. The first seal has no block.
    if let Some((seal, sealed)) = &newest {
        show_differences((*seal, number), sealed, policy, rules, &manifest)?;
    }
    let (policy, manifest) = (policy.as_bytes(), manifest.as_bytes());
    let text = seal::text(number, policy, manifest, before.as_deref());
    for (name, bytes) in [("policy", policy), ("manifest", manifest)] {
        anchor::write(new, name, bytes)?;
    }
    // The text is not a file. Thus `ssh-keygen` signs the bytes that this program made.
    seen()?;
    let signature = seal::sign(&text, key_file)?;
    let fingerprint = seal::fingerprint(key);
    if !seal::is_good(&signature, key, &text) {
        return Err(format!(
            "zerotrust added no seal: the signature from `{key_file}` is not from the key of the anchor. Give the key with the fingerprint {fingerprint}."
        ));
    }
    // The file `seal` gets the bytes that the check above examined.
    anchor::write(new, "seal", &signature)?;
    // The check above examined the bytes in memory. The owner gave the passphrase after the
    // first two files were on the disk. Thus the folder gets its number only if zerotrust
    // reads the bytes of the three files from the disk again, and they are the same.
    let files = [
        ("policy", policy),
        ("manifest", manifest),
        ("seal", &signature),
    ];
    anchor::examine(new, &files)?;
    let fail = |e: std::io::Error| format!("cannot write seal {number} into the anchor: {e}.");
    anchor::finish(anchor, new, number).map_err(fail)?;
    let added =
        format!("seal {number} is in the anchor. Protected files: {count}. Key: {fingerprint}");
    line(&added);
    Ok(ExitCode::SUCCESS)
}

/// Shows the block of `seal`: each difference between the newest seal and the new policy and
/// manifest. As in `verify`, the policy is a difference if its bytes differ. `rules` is what
/// the new policy says.
/// No line starts with a path. Thus a file name cannot make a line that looks like a verdict.
fn show_differences(
    numbers: (u64, u64),
    sealed: &(Vec<u8>, Vec<u8>),
    policy: &str,
    rules: &policy::Rules,
    manifest: &str,
) -> Result<(), String> {
    let (sealed_policy, sealed) = sealed;
    // The number of the newest seal, and the number of the new seal: certificates can be
    // between the two.
    let (before, number) = numbers;
    let fix = "Get the anchor back from a copy, or make a new anchor.";
    let cannot = |name: &str, what: &str| {
        format!(
            "zerotrust added no seal: the {name} of seal {before} is not {what}. zerotrust cannot show the differences. {fix}"
        )
    };
    let sealed = std::str::from_utf8(sealed).map_err(|_| cannot("manifest", "UTF-8 text"))?;
    let differences = manifest::differences(sealed, manifest)
        .map_err(|_| cannot("manifest", "in the form that this program writes"))?;
    // The rules of the sealed policy. If zerotrust cannot read them, it cannot show which
    // rules change, and the owner does not sign what zerotrust did not show.
    let text = std::str::from_utf8(sealed_policy).map_err(|_| cannot("policy", "UTF-8 text"))?;
    let sealed_rules =
        policy::parse(text).map_err(|_| cannot("policy", "in the form that this program reads"))?;
    let policy_changed = sealed_policy != policy.as_bytes();
    let count = differences.len() + usize::from(policy_changed);
    // With no difference, the owner can sign also. The line says what such a seal has.
    let what = match count {
        0 => format!(
            "no difference. Seal {number} has the same policy and the same files as seal {before}."
        ),
        1 => "1 difference".to_string(),
        _ => format!("{count} differences"),
    };
    line(&format!(
        "From seal {before} to the new seal {number}: {what}"
    ));
    if policy_changed {
        let name = policy::FILE;
        line(&format!("~ {name}: the policy changed"));
        // A line is a rule, or one thing that the section `validate` says. A set answers in
        // one step. Thus the time does not grow with the square of the number of lines.
        let was: HashSet<&String> = sealed_rules.lines.iter().collect();
        let is: HashSet<&String> = rules.lines.iter().collect();
        // A line that goes away is the most important change: it comes first.
        for (what, from, other) in [("removes", &sealed_rules, &is), ("adds", rules, &was)] {
            for item in from.lines.iter().filter(|item| !other.contains(item)) {
                line(&format!("~ {name}: the policy {what} {item}"));
            }
        }
    }
    for (path, sign, detail) in differences {
        // A file can go out of the manifest because its rule went away, and it can come into
        // the manifest because of a new rule. The line says that. It does not say if the
        // file is on the disk: zerotrust does not examine that here.
        match sign {
            '~' => line(&format!("~ {path}: {detail}")),
            '-' if !policy::protects(&rules.paths, path) => {
                line(&format!("- {path}: no rule protects it now"))
            }
            '+' if !policy::protects(&sealed_rules.paths, path) => {
                line(&format!("+ {path}: a new rule protects it"))
            }
            _ => line(&format!("{sign} {path}")),
        }
    }
    line(&format!(
        "To approve seal {number}, give your passphrase. To stop, press Enter with no passphrase."
    ));
    Ok(())
}

/// Reads the public key of the owner from the anchor. Gives the blob of the key.
fn anchor_key(anchor: &Path) -> Result<Vec<u8>, String> {
    let text = anchor::key(anchor)?;
    // The file must be the file that `init` wrote, byte for byte.
    let blob = seal::key(&text).filter(|blob| seal::key_line(blob) == text);
    blob.ok_or_else(|| {
        "the file `key.pub` of the anchor is not a key that `init` wrote. Get the anchor back from a copy.".into()
    })
}

/// Gives the number of the seal that the entry with this number names: its own number for a
/// seal. The newest entry of an anchor can be a certificate (SPEC.md, decision 10). Each
/// certificate from the seal that it names to that entry must be good, and must name the same
/// seal. Thus each seal file has the bytes that the certificate after it signed, back to the
/// seal: that seal is the newest seal, and it is the seal of each of these validations.
/// `Err` has the number of a certificate that is not good.
fn seal_of(anchor: &Path, number: u64, key: &[u8]) -> Result<Result<u64, u64>, String> {
    let Some(text) = anchor::certificate(anchor, number)? else {
        return Ok(Ok(number));
    };
    let Some((seal, ..)) = named(anchor, number, key, text)? else {
        return Ok(Err(number));
    };
    for between in seal + 1..number {
        // A seal between the two: this certificate does not name the newest seal.
        let Some(text) = anchor::certificate(anchor, between)? else {
            return Ok(Err(number));
        };
        if named(anchor, between, key, text)?.map(|certificate| certificate.0) != Some(seal) {
            return Ok(Err(between));
        }
    }
    Ok(Ok(seal))
}

/// What a good certificate says: the number of the seal that it names, its outcome, its file
/// `work` (the manifest of the submission and the outputs), and the number and the hash of
/// its attempt.
type Certificate = (u64, String, String, (u64, String));

/// Examines the certificate with this number as zerotrust examines a seal, and gives what it
/// says. `text` is its file `certificate`: the function that asks reads that file one time,
/// and it knows from that read that the number is a certificate. The signature must be good,
/// and zerotrust makes the text again from the files and from the place of the certificate.
/// Thus a file with a different byte, a different number, and a text in a different form are
/// not good. `None` is a certificate that is not good.
fn named(
    anchor: &Path,
    number: u64,
    key: &[u8],
    text: Vec<u8>,
) -> Result<Option<Certificate>, String> {
    let read = |entry: u64| anchor::read(anchor, entry, "seal");
    let (signature, before) = (read(number)?, read(number - 1)?);
    certified(anchor, number, key, text, (&signature, &before))
}

/// Does the work of `named`. `seals` has the file `seal` of this number, and of the number
/// before it: `audit` has the two from its own reads, and it reads each file one time.
fn certified(
    anchor: &Path,
    number: u64,
    key: &[u8],
    text: Vec<u8>,
    seals: (&[u8], &[u8]),
) -> Result<Option<Certificate>, String> {
    let (signature, before) = seals;
    let read = |name: &str| anchor::read(anchor, number, name);
    let (work, measurement) = (read("work")?, read("measurement")?);
    // zerotrust reads the text only if the signature is good for its bytes.
    let text = String::from_utf8(text).ok();
    let text = text.filter(|text| seal::is_good(signature, key, text));
    Ok(text.as_deref().and_then(|text| {
        // Only the number of the seal and the outcome come from the text. zerotrust makes the
        // text again from them, from the files, and from the place of the certificate: a text
        // in a different form is not that text.
        let mut lines = text.lines();
        let named: u64 = lines.nth(2)?.strip_prefix("seal ")?.parse().ok()?;
        let outcome = lines.nth(2)?.strip_prefix("outcome ")?;
        // The number and the hash of the attempt come from the text also: only `audit` reads
        // the attempts. The number is in the form that zerotrust writes.
        let attempt = lines.nth(1)?.strip_prefix("attempt ")?;
        let (tried, hash) = attempt.split_once(' ')?;
        let tried = tried
            .parse::<u64>()
            .ok()
            .filter(|n| *n > 0 && n.to_string() == tried)?;
        // A judgment has a measurement in its limit: `validate` writes no other one. A
        // validation that is not complete has a cause, and an empty measurement (SPEC.md,
        // "Certificate"). The file `work` is a manifest that this program reads.
        let judged = matches!(outcome, "ACCEPTED" | "REJECTED") && measurement.len() as u64 <= MOST;
        let cause = outcome.strip_prefix("INCOMPLETE: ");
        let known =
            judged || (cause.is_some_and(|cause| !cause.is_empty()) && measurement.is_empty());
        let manifest = std::str::from_utf8(&work).ok()?;
        let parts = (&work[..], &measurement[..]);
        let again = seal::certificate((number, named), parts.0, parts.1, outcome, before, attempt);
        let good = known && manifest::is_manifest(manifest) && named < number && again == text;
        let good = good && seal::is_hash(hash);
        let attempt = (tried, hash.to_string());
        good.then(|| (named, outcome.to_string(), manifest.to_string(), attempt))
    }))
}

/// The bytes of the policy and of the manifest of a seal, or `None` for a seal with a
/// signature that is not good.
type Sealed = Option<(Vec<u8>, Vec<u8>)>;

/// Reads one seal and examines its signature for the key, on the bytes as they are.
fn read_seal(anchor: &Path, number: u64, key: &[u8]) -> Result<Sealed, String> {
    let policy = anchor::read(anchor, number, "policy")?;
    let manifest = anchor::read(anchor, number, "manifest")?;
    let signature = anchor::read(anchor, number, "seal")?;
    let before = match number {
        1 => None,
        _ => Some(anchor::read(anchor, number - 1, "seal")?),
    };
    let text = seal::text(number, &policy, &manifest, before.as_deref());
    Ok(seal::is_good(&signature, key, &text).then_some((policy, manifest)))
}

/// Examines the newest seal of the anchor, and then compares the project with it. Prints one
/// line for each difference, or the one line of the good verdict. With an expected fingerprint,
/// it first examines that the key of the anchor is the key that the owner expects. The owner
/// gives the expected fingerprint as a value, or with the key file (SPEC.md, decision 8). With
/// the number of a certificate, the last line is the outcome of that certificate.
fn verify(
    flag: Option<&str>,
    key_file: Option<&str>,
    expected: Option<&str>,
    lowest: Option<&str>,
    certificate: Option<&str>,
) -> Result<ExitCode, String> {
    // A number of the anchor, as zerotrust writes it: 1 or higher, digits only, with no zero
    // at the start.
    let as_number = |text: Option<&str>, error: &str| match text {
        None => Ok(None),
        Some(text) => {
            let number = text.parse::<u64>().ok();
            let number = number.filter(|number| *number > 0 && number.to_string() == text);
            number.map(Some).ok_or(error.to_string())
        }
    };
    let lowest = as_number(
        lowest,
        "`--seal-at-least` needs a number of a seal, 1 or higher, for example `--seal-at-least 13`.",
    )?;
    let certificate = as_number(
        certificate,
        "`--certificate` needs the number of a certificate, for example `--certificate 3`. The last line of `validate` shows it.",
    )?;
    if key_file.is_some() && expected.is_some() {
        return Err("give `verify` the flag `--key` or the flag `--fingerprint`, not the two. Each one gives the expected fingerprint.".into());
    }
    // The form comes first. The message does not show the value: it is not a fingerprint.
    if expected.is_some_and(|value| !seal::is_fingerprint(value)) {
        return Err("`--fingerprint` needs a fingerprint: `SHA256:` and 43 characters. `ssh-keygen -l -f <public key>` shows the fingerprint of your key.".into());
    }
    let anchor = anchor::find(flag)?;
    let number = anchor::newest(&anchor)?;
    if number == 0 {
        return Err("the anchor has no seal. Run `zerotrust seal` first.".into());
    }
    let key = anchor_key(&anchor)?;
    // The expected fingerprint comes before the seal. If the key of the anchor is not the key
    // that the owner expects, no seal of this anchor is from the owner: zerotrust does not
    // compare the data with one.
    let found = seal::fingerprint(&key);
    // With the key file, the question for the passphrase comes here: after the anchor is
    // known to have a key and a seal, and before the seal and the data.
    let expected = match key_file {
        Some(file) => Some(seal::fingerprint(&seal::public_key(file)?)),
        None => expected.map(str::to_string),
    };
    if let Some(expected) = expected.filter(|expected| *expected != found) {
        line(&format!(
            "FAIL key of the anchor: expected the fingerprint {expected}, found {found}"
        ));
        return Ok(ExitCode::from(FAIL));
    }
    // The signature comes next. If it is not good, the policy and the manifest of the seal
    // are not from the owner: zerotrust does not read them as text, and it does not compare
    // the data with them.
    // The newest entry can be a certificate. `verify` examines it, and it uses the seal that
    // the certificate names (SPEC.md, decision 10).
    let number = match seal_of(&anchor, number, &key)? {
        Ok(number) => number,
        Err(not_good) => return bad_signature("certificate", not_good),
    };
    let Some(sealed) = read_seal(&anchor, number, &key)? else {
        return bad_signature("seal", number);
    };
    // The owner signed the number of this seal. A number below the lowest expected number
    // shows an old copy of the anchor, or a deleted seal: zerotrust does not compare the data.
    if let Some(lowest) = lowest.filter(|lowest| number < *lowest) {
        line(&format!(
            "FAIL number of the newest seal: expected {lowest} or higher, found {number}"
        ));
        return Ok(ExitCode::from(FAIL));
    }
    let Some(rules) = compare(number, &sealed, "FAIL")? else {
        return Ok(ExitCode::from(FAIL));
    };
    let Some(entry) = certificate else {
        line(&format!("PASS seal {number} {found}"));
        return Ok(ExitCode::SUCCESS);
    };
    outcome(&anchor, entry, number, &key, rules.validate)
}

/// Gives the outcome of one certificate, after `verify` did its work (SPEC.md, the row of
/// Stage 3). The certificate must be good, and it must name the newest seal: a new seal takes
/// back each judgment before it. The submission must have the bytes that the certificate
/// has, and the outputs of a judgment also. Each thing in these folders must be plain. Then
/// one line gives the outcome, as the last line of `validate` does. zerotrust runs no command
/// of the policy here.
fn outcome(
    anchor: &Path,
    entry: u64,
    seal: u64,
    key: &[u8],
    section: Option<policy::Validate>,
) -> Result<ExitCode, String> {
    let Some(text) = anchor::certificate(anchor, entry)? else {
        return Err(format!(
            "the anchor has no certificate {entry}: that number is a seal, or it is absent. The last line of `validate` shows the number of a certificate."
        ));
    };
    let Some((named, outcome, work, _)) = named(anchor, entry, key, text)? else {
        return bad_signature("certificate", entry);
    };
    if named != seal {
        line(&format!(
            "FAIL certificate {entry}: it names seal {named}, but the newest seal is seal {seal}"
        ));
        return Ok(ExitCode::from(FAIL));
    }
    // Only a certificate by hand can name a seal with no section: `validate` makes none.
    let Some(policy::Validate { folders, .. }) = section else {
        return Err(format!(
            "the policy of seal {seal} has no section `validate`, and certificate {entry} names that seal. zerotrust cannot know which folders the certificate has. Examine the anchor."
        ));
    };
    // A validation that is not complete has the submission only (SPEC.md, "Certificate").
    let (word, status) = word_of(&outcome);
    let folders = match word {
        "INCOMPLETE" => &folders[..1],
        _ => &folders[..],
    };
    if !files_agree(&work, folders, "FAIL")? {
        return Ok(ExitCode::from(FAIL));
    }
    // The bytes agree. Each folder must be there also, and each thing in it must be plain, as
    // at the validation (SPEC.md, "Submission"): a file with a second name can change through
    // that name. The comparison comes first: a file that differs gets its FAIL line.
    let project = fs::metadata(".").map_err(|e| format!("cannot read the project folder: {e}."))?;
    for folder in folders {
        let all = (u64::MAX, u64::MAX);
        manifest::plain(folder.trim_end_matches('/'), project.dev(), all).map_err(|what| {
            format!(
                "zerotrust gives no outcome for certificate {entry}: {what}. Each thing in the folders of the submission and of the outputs must be plain: a folder, or a file with one name, on the file system of the project. Repair the folder, or run `validate` again."
            )
        })?;
    }
    let fingerprint = seal::fingerprint(key);
    line(&format!(
        "{word} certificate {entry} seal {seal} {fingerprint}"
    ));
    Ok(ExitCode::from(status))
}

/// Examines each seal and each certificate of the anchor, from the number 1 to the newest
/// number, and shows one line for each (SPEC.md, the row of Stage 3). A good one shows the
/// fingerprint of the key of the anchor, and the line of a certificate shows its outcome. It
/// does not start with the word of an outcome: `audit` does not compare a file of the
/// project, and thus it gives no judgment. One that is not good gets a FAIL line, and one that
/// zerotrust cannot examine gets an ERROR line: `audit` goes on to the next number. It does
/// not find that the newest numbers are absent (SPEC.md, "Limits"): the last line shows the
/// newest number that it examined.
fn audit(flag: Option<&str>) -> Result<ExitCode, String> {
    let anchor = anchor::find(flag)?;
    let newest = anchor::newest(&anchor)?;
    if newest == 0 {
        return Err("the anchor has no seal. Run `zerotrust seal` first.".into());
    }
    let key = anchor_key(&anchor)?;
    let fingerprint = seal::fingerprint(&key);
    // Each attempt, from one read: a certificate signs the hash of its attempt.
    let mut attempts = Vec::new();
    for number in 1..=anchor::attempts(&anchor)? {
        attempts.push(anchor::attempt(&anchor, number)?);
    }
    let hash = |text: &Option<Vec<u8>>| (text.as_deref().map(seal::sha256), false);
    let hashes = attempts.iter().map(hash).collect();
    let mut state = Audit {
        seal: 0,
        certificates: 0,
        attempts: hashes,
    };
    // `before` is the file `seal` of the number before, if zerotrust read it: each number
    // signs its hash, and `audit` reads each file one time. `worst` is the status: an ERROR
    // line is worse than a FAIL line.
    let (mut before, mut worst) = (None, 0);
    for number in 1..=newest {
        let signature = anchor::read(&anchor, number, "seal");
        let seals = (signature.as_deref(), before.as_deref());
        match examine(&anchor, number, &key, seals, &mut state) {
            Ok(Ok(text)) => line(&format!("{text} {fingerprint}")),
            Ok(Err(text)) => {
                line(&format!("FAIL {text}"));
                worst = worst.max(FAIL);
            }
            Err(text) => {
                line(&format!("ERROR {text}"));
                worst = ERROR;
            }
        }
        before = signature.ok();
    }
    // Then the attempts: one that is absent or changed, and one that no good certificate has.
    for (index, (text, (hash, has))) in attempts.iter().zip(&state.attempts).enumerate() {
        let earlier = index
            .checked_sub(1)
            .and_then(|index| state.attempts[index].0.as_deref());
        let problem = match text {
            None => Some("absent".to_string()),
            Some(bytes) => attempt_problem(index as u64 + 1, bytes, earlier),
        };
        match (problem, hash.is_some() && *has) {
            (Some(problem), _) => {
                line(&format!("FAIL attempt {}: {problem}", index + 1));
                worst = worst.max(FAIL);
            }
            (None, false) => line(&format!("attempt {}: no certificate", index + 1)),
            (None, true) => {}
        }
    }
    let totals = format!(
        "Attempts: {}. Certificates: {}.",
        attempts.len(),
        state.certificates
    );
    if worst > 0 {
        line(&totals);
        return Ok(ExitCode::from(worst));
    }
    line(&format!(
        "PASS anchor: each number from 1 to {newest} is good. {totals}"
    ));
    Ok(ExitCode::SUCCESS)
}

/// What `audit` keeps while it goes through the numbers: the newest seal before a number, the
/// number of the certificates, and for each attempt its hash, if the file is there, and if a
/// good certificate has it.
struct Audit {
    seal: u64,
    certificates: u64,
    attempts: Vec<(Option<String>, bool)>,
}

/// Says what is not good in the file of one attempt, or gives `None`. zerotrust makes the
/// text again from its parts, as for a certificate. `earlier` is the hash of the attempt
/// before it, if that file is there: the attempt must have that hash.
fn attempt_problem(number: u64, bytes: &[u8], earlier: Option<&str>) -> Option<String> {
    let before = std::str::from_utf8(bytes).ok().and_then(|text| {
        let mut lines = text.lines().skip(2);
        let seal: u64 = lines.next()?.strip_prefix("seal ")?.parse().ok()?;
        let submission = lines.next()?.strip_prefix("submission ")?;
        let before = lines.next()?.strip_prefix("before ")?;
        // The first attempt has the word `none` in the place of that hash.
        let known = match number {
            1 => before == "none",
            _ => seal::is_hash(before),
        };
        let known = known && seal > 0 && seal::is_hash(submission);
        (known && seal::attempt((number, seal), submission, before) == text).then_some(before)
    });
    match (before, earlier) {
        (None, _) => Some("it is not in the form that zerotrust writes".into()),
        (Some(before), Some(earlier)) if before != earlier => Some(format!(
            "it does not have the hash of attempt {}",
            number - 1
        )),
        _ => None,
    }
}

/// Adds the attempt of one validation to the anchor (SPEC.md, "Attempt"). Gives its number
/// and its hash, as the last line of the certificate has them.
fn tried(anchor: &Path, seal: u64, submission: &str) -> Result<String, String> {
    let number = anchor::attempts(anchor)? + 1;
    let before = anchor::attempt(anchor, number - 1)?;
    let before = before.map_or("none".to_string(), |bytes| seal::sha256(&bytes));
    let text = seal::attempt(
        (number, seal),
        &seal::sha256(submission.as_bytes()),
        &before,
    );
    anchor::add_attempt(anchor, number, &text)?;
    Ok(format!("{number} {}", seal::sha256(text.as_bytes())))
}

/// Examines one number for `audit`. Gives the line of a good seal or certificate, or the text
/// of its FAIL line. An error is for a number that zerotrust cannot examine. The signature
/// must be good for the key of the anchor, with the number and the hash of the seal file
/// before it. A certificate must name the newest seal before it: `validate` gives a
/// certificate no other one. `seals` has the file `seal` of this number as zerotrust read it,
/// and of the number before it.
fn examine(
    anchor: &Path,
    number: u64,
    key: &[u8],
    seals: (Result<&[u8], &String>, Option<&[u8]>),
    state: &mut Audit,
) -> Result<Result<String, String>, String> {
    let text = anchor::certificate(anchor, number)?;
    // A number with no file `certificate` is a seal, also if zerotrust cannot read it.
    let what = match text {
        Some(_) => {
            state.certificates += 1;
            "certificate"
        }
        None => {
            state.seal = number;
            "seal"
        }
    };
    let seal = state.seal;
    let (signature, before) = (seals.0.map_err(String::clone)?, seals.1);
    if number > 1 && before.is_none() {
        return Err(format!(
            "zerotrust did not examine {what} {number}: it did not read `seals/{}/seal`, and {what} {number} signs the hash of that file. Get the anchor back from a copy.",
            number - 1
        ));
    }
    let fail = |why: &str| Ok(Err(format!("{what} {number}: {why}")));
    let Some(text) = text else {
        let policy = anchor::read(anchor, number, "policy")?;
        let manifest = anchor::read(anchor, number, "manifest")?;
        let signed = seal::text(number, &policy, &manifest, before);
        return match seal::is_good(signature, key, &signed) {
            true => Ok(Ok(format!("seal {number}"))),
            false => fail(NOT_GOOD),
        };
    };
    let (Some(before), true) = (before, seal > 0) else {
        return fail("the anchor has no seal before it");
    };
    match certified(anchor, number, key, text, (signature, before))? {
        None => fail(NOT_GOOD),
        Some((named, ..)) if named != seal => fail(&format!(
            "it names seal {named}, but the seal before it is seal {seal}"
        )),
        Some((_, outcome, _, (tried, hash))) => {
            // The certificate signed the hash of its attempt: that file must have these bytes.
            let index = usize::try_from(tried - 1).unwrap_or(usize::MAX);
            match state.attempts.get_mut(index) {
                Some((Some(found), has)) if *found == hash => *has = true,
                _ => return fail(&format!("its attempt {tried} is absent or changed")),
            }
            let word = word_of(&outcome).0;
            Ok(Ok(format!("certificate {number} seal {seal} {word}")))
        }
    }
}

/// The word and the exit status of an outcome (SPEC.md, "Outcome").
fn word_of(outcome: &str) -> (&'static str, u8) {
    match outcome {
        "ACCEPTED" => ("ACCEPTED", 0),
        "REJECTED" => ("REJECTED", 10),
        _ => ("INCOMPLETE", 11),
    }
}

/// The cause in the FAIL line for a seal or a certificate with a signature that is not good.
const NOT_GOOD: &str = "the signature is not good for the key of the anchor";

/// Prints the FAIL line for a seal or a certificate with a signature that is not good.
fn bad_signature(what: &str, number: u64) -> Result<ExitCode, String> {
    line(&format!("FAIL {what} {number}: {NOT_GOOD}"));
    Ok(ExitCode::from(FAIL))
}

/// Compares the project with a seal: the bytes of the policy file, and the protected files
/// that the sealed policy names. Prints one line for each difference, after `word`. Gives what
/// the sealed policy says if the project has no difference.
fn compare(
    number: u64,
    sealed: &(Vec<u8>, Vec<u8>),
    word: &str,
) -> Result<Option<policy::Rules>, String> {
    // `seal` must read the sealed policy and the sealed manifest to show the differences.
    // Thus a new seal is not possible after one that this program cannot read.
    let fix = "Get the anchor back from a copy, or make a new anchor.";
    let not_text = |name: &str| format!("the {name} of seal {number} is not UTF-8 text. {fix}");
    let policy = std::str::from_utf8(&sealed.0).map_err(|_| not_text("policy"))?;
    let manifest = std::str::from_utf8(&sealed.1).map_err(|_| not_text("manifest"))?;
    // This comes before the first line of output: the line is about the seal, not about
    // the policy file of the project.
    let rules = policy::parse(policy).map_err(|_| {
        format!("the policy of seal {number} is not in the form that this program reads. {fix}")
    })?;
    // An agent can write the policy of the project. Thus zerotrust only compares its bytes.
    // The sealed policy decides which files zerotrust examines.
    let name = policy::FILE;
    let difference = match policy_bytes()? {
        Some(bytes) if bytes == policy.as_bytes() => None,
        Some(_) => Some("the policy changed"),
        None => Some("absent"),
    };
    if let Some(what) = difference {
        line(&format!("{word} {name}: {what}"));
    }
    let same = files_agree(manifest, &rules.paths, word)? && difference.is_none();
    Ok(same.then_some(rules))
}

/// Compares the files of these paths with a manifest: of a seal, or of a certificate. Prints
/// one line for each difference, after `word`. Says if the files have no difference.
fn files_agree(manifest: &str, paths: &[String], word: &str) -> Result<bool, String> {
    let now = manifest::build(paths, false)?;
    let differences = manifest::differences(manifest, &now)?;
    for (path, sign, detail) in &differences {
        let what = match sign {
            '+' => "new file".to_string(),
            '-' => "absent".to_string(),
            _ => format!("changed, {detail}"),
        };
        line(&format!("{word} {path}: {what}"));
    }
    Ok(differences.is_empty())
}

/// Starts one command of the sealed policy as it is (SPEC.md, decision 10): no shell, no
/// change of an argument, an empty environment, no input, and the project folder as the
/// working folder. What the command prints goes to no place: a submission cannot write a
/// line of zerotrust. Only `evaluate` has `printed`: its output is a pipe, and a second
/// thread reads the pipe into the memory of zerotrust. Thus zerotrust gives a command no open
/// file of the anchor, and a command cannot change a byte that it printed. Such a command
/// ends when its program ended and its output ended: then no program can print more. Gives
/// how the command ended. If it did not end in `seconds`, zerotrust stops the program that
/// it started. That program can have a box that lives on: only `stop` can show that no box
/// is alive.
fn run(command: &[String], seconds: u64, printed: Option<&mut Vec<u8>>) -> Result<Ended, String> {
    let (program, arguments) = command.split_first().ok_or("a command has no program.")?;
    let keep = printed.is_some();
    // The time to start the program is a part of the limit.
    let start = Instant::now();
    let mut child = Command::new(program)
        .args(arguments)
        .env_clear()
        .stdin(Stdio::null())
        .stdout(if keep { Stdio::piped() } else { Stdio::null() })
        .stderr(Stdio::null())
        .spawn()
        .map_err(|e| format!("cannot start `{program}`: {e}."))?;
    // A second thread reads the pipe to its end. A command with no pipe printed no byte. If
    // zerotrust cannot start the thread, the command has no good end: `stop` runs after it.
    let (pipe, thread) = (child.stdout.take(), std::thread::Builder::new());
    let mut reader = pipe.and_then(|mut pipe| thread.spawn(move || capture(&mut pipe)).ok());
    let no_thread = if keep { Err(UNREAD) } else { Ok(Vec::new()) };
    let mut all = reader.is_none().then_some(no_thread);
    let ended = loop {
        if let Some(thread) = reader.take_if(|thread| thread.is_finished()) {
            all = Some(thread.join().unwrap_or(Err(UNREAD)));
        }
        // A state that zerotrust cannot read is not an end: the command has no good end.
        let Ok(ended) = child.try_wait() else {
            break Err("has a state that zerotrust cannot read");
        };
        if let Some(known) = look(ended, start.elapsed(), seconds, all.as_ref()) {
            break known;
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    // The program can run still, and zerotrust stops it. zerotrust does not wait for it: a
    // program that zerotrust cannot stop must not stop the validation. `stop` must stop its box.
    if ended.is_err() {
        let _ = child.kill();
    }
    if let (Some(printed), Some(Ok(all))) = (printed, all) {
        *printed = all;
    }
    Ok(ended)
}

/// Judges the submission of the project with the commands of the newest seal (SPEC.md, the
/// row of Stage 3). After `execute` started, the owner signs a certificate for each outcome.
fn validate(flag: Option<&str>, key_file: &str) -> Result<ExitCode, String> {
    let anchor = anchor::find(flag)?;
    with_passphrase(key_file, "certificate", "validate")?;
    // The work folder is the lock of `seal`, and it comes first. Thus the newest seal that
    // this validation reads stays the newest seal to its end.
    let new = anchor::begin(&anchor)?;
    // zerotrust has the lock while the folder at that path is the folder that it made. It
    // keeps that folder open: thus the disk gives its number to no other folder. A different
    // folder there is the lock of a different command, and zerotrust does not remove it. It
    // removes only an empty folder: it deletes no file that a different program wrote. A
    // program that can write the anchor can change the folder after zerotrust examined it.
    let fail = |e| format!("cannot open the lock `{}`: {e}. Delete it.", new.display());
    let lock = fs::File::open(&new).map_err(fail)?;
    let number = |data: Option<fs::Metadata>| data.map(|data| (data.dev(), data.ino()));
    let made = || number(lock.metadata().ok());
    let held = |path: &Path| made().is_some() && made() == number(fs::symlink_metadata(path).ok());
    let result = judge(&anchor, &new, &held, key_file);
    // A lock that stays stops each `seal` and each `validate`: the owner must know it.
    if let Some(Err(e)) = held(&new).then(|| fs::remove_dir(&new)) {
        line(&format!(
            "zerotrust cannot remove the lock `{}`: {e}. If that folder is there, delete it before the next `seal` or `validate`.",
            new.display()
        ));
    }
    result
}

/// What zerotrust saw in a folder: the number of its files and bytes, and its manifest.
type Seen = ((u64, u128), String);

/// Does the work of `validate` while the anchor has the lock. `new` is the work folder, and
/// `held` says if the folder at a path is the folder that zerotrust made for its lock.
fn judge(
    anchor: &Path,
    new: &Path,
    held: &dyn Fn(&Path) -> bool,
    key_file: &str,
) -> Result<ExitCode, String> {
    let newest = anchor::newest(anchor)?;
    if newest == 0 {
        return Err("the anchor has no seal. Run `zerotrust seal` first.".into());
    }
    let key = anchor_key(anchor)?;
    // The seal file of the newest number. The certificate signs its hash, and to the end
    // zerotrust examines that the file keeps these bytes: the newest entry stays the same.
    let before = anchor::read(anchor, newest, "seal")?;
    // The newest entry can be a certificate: the validation uses the seal that it names.
    let number = match seal_of(anchor, newest, &key)? {
        Ok(number) => number,
        Err(not_good) => return bad_signature("certificate", not_good),
    };
    let Some(sealed) = read_seal(anchor, number, &key)? else {
        return bad_signature("seal", number);
    };
    // A problem before `execute` starts gives FAIL or ERROR, and no command of the policy runs.
    let Some(rules) = compare(number, &sealed, "FAIL")? else {
        return Ok(ExitCode::from(FAIL));
    };
    let Some(policy::Validate {
        folders: [submission, outputs],
        limits: [seconds, files, bytes],
        commands: [execute, evaluate, stop],
    }) = rules.validate
    else {
        return Err(format!(
            "the policy of seal {number} has no section `validate`. Add the section to the policy, and run `zerotrust seal`."
        ));
    };
    let project = fs::metadata(".").map_err(|e| format!("cannot read the project folder: {e}."))?;
    let plain =
        |folder: &str, most| manifest::plain(folder.trim_end_matches('/'), project.dev(), most);
    // The submission has no limit of files and of bytes. The plain check comes before the
    // hashes: zerotrust reads no file that is not plain.
    let all = (u64::MAX, u64::MAX);
    let hashes = |folder: &String| manifest::build(std::slice::from_ref(folder), true);
    let counts = plain(&submission, all).map_err(|what| {
        format!(
            "the submission is not plain: {what}. Each thing in the folder of the submission must be a folder, or a file with one name."
        )
    })?;
    let work: Seen = (counts, hashes(&submission)?);
    // Says if a folder is as zerotrust saw it. The count comes first, and it stops at the
    // first file above the numbers that zerotrust saw: zerotrust makes no hash of a folder
    // that has more.
    let same = |folder: &String, seen: &Seen| -> Result<bool, String> {
        let most = (seen.0.0, u64::try_from(seen.0.1).unwrap_or(u64::MAX));
        Ok(plain(folder, most)? == seen.0 && hashes(folder)? == seen.1)
    };
    // zerotrust has its lock, and the anchor is as it was at the start. A program that can
    // write the anchor can go around a lock. Thus zerotrust reads the anchor again, as `verify`
    // reads it: the newest number, the key, a newest certificate, and the seal with its
    // signature.
    let anchored = || -> Result<bool, String> {
        let same = anchor::newest(anchor)? == newest && anchor_key(anchor)? == key;
        let same = same && anchor::read(anchor, newest, "seal")? == before;
        let same = same && seal_of(anchor, newest, &key)? == Ok(number);
        Ok(held(new) && same && read_seal(anchor, number, &key)?.as_ref() == Some(&sealed))
    };
    // Only the status 0 of `stop` shows that no box is alive (SPEC.md, decision 10).
    if run(&stop, seconds, None)? != Ok(0) {
        return Err("`stop` did not end with the status 0. No submission ran. Examine the command `stop` of the policy.".into());
    }
    // Now no box is alive. A box of an earlier run, or `stop`, can change a file before this
    // moment. Thus zerotrust examines here what `execute` gets, and makes the outputs here.
    if compare(number, &sealed, "FAIL")?.is_none() {
        return Ok(ExitCode::from(FAIL));
    }
    let unchanged = same(&submission, &work).map_err(|what| {
        format!("zerotrust cannot examine the submission after `stop`: {what}. No submission ran.")
    })?;
    if !unchanged {
        return Err(
            "the submission changed while `stop` ran. No submission ran. Run `validate` again."
                .into(),
        );
    }
    if !anchored()? {
        return Err("the anchor changed while `stop` ran. No submission ran. Run `verify`, and then run `validate` again.".into());
    }
    let made = outputs.trim_end_matches('/');
    manifest::make(made, project.dev())?;
    let none = |e: String| {
        let _ = fs::remove_dir(made);
        format!("{e} No submission ran.")
    };
    // `execute` can start after this line. Thus the attempt goes into the anchor here: the
    // anchor keeps this validation also if the owner does not sign it, and if it does not end
    // (SPEC.md, "Attempt"). An old folder of the outputs stopped `validate` before this line.
    let attempt = tried(anchor, number, &work.1).map_err(none)?;
    let executed = run(&execute, seconds, None).map_err(none)?;
    // After `execute` started, each problem is a cause of INCOMPLETE, and not an ERROR. A cause
    // has no text from a file: a submission can give a file its name.
    let judged: Result<(&str, Vec<u8>, String), String> = 'judged: {
        // Gives the cause if files are not as zerotrust saw them. A look that did not end is
        // not a difference: the cause says which of the two it is.
        let cause = |same: Result<bool, String>, files: &str, command: &str| match same {
            Ok(true) => None,
            Ok(false) => Some(format!("{files} changed during `{command}`")),
            Err(what) => {
                line(&format!("~ {what}"));
                Some(format!(
                    "zerotrust cannot examine {files} after `{command}`"
                ))
            }
        };
        // After each command: `stop`, then the project, the submission, and the anchor.
        // zerotrust does these for each status of the command.
        let after = |command: &str| {
            if run(&stop, seconds, None).unwrap_or(Err("")) != Ok(0) {
                return Some(format!(
                    "`stop` did not end with the status 0 after `{command}`"
                ));
            }
            let agrees = compare(number, &sealed, "~").map(|rules| rules.is_some());
            cause(agrees, "the policy or a protected file", command)
                .or_else(|| cause(same(&submission, &work), "the submission", command))
                .or_else(|| cause(anchored(), "the anchor", command))
        };
        if let Some(cause) = after("execute") {
            break 'judged Err(cause);
        }
        match executed {
            Ok(0) => {}
            Ok(status) => break 'judged Err(format!("`execute` had the status {status}")),
            Err(why) => break 'judged Err(format!("`execute` {why}")),
        }
        // The count of the outputs stops at the first file above a limit.
        let counts = match plain(&outputs, (files, bytes)) {
            Err(what) => {
                line(&format!("~ {what}"));
                break 'judged Err("a thing in the outputs is not plain".into());
            }
            Ok((n, b)) if n > files || b > u128::from(bytes) => {
                break 'judged Err(format!(
                    "the outputs are above a limit: `files: {files}`, `bytes: {bytes}`"
                ));
            }
            Ok(counts) => counts,
        };
        line(&format!(
            "Submission files: {}. Output files: {}, {} bytes.",
            work.0.0, counts.0, counts.1
        ));
        // The outputs that `evaluate` gets. After `evaluate`, they must be the same.
        let results = hashes(&outputs);
        let seen = results.as_ref().map(|_| true).map_err(String::clone);
        if let Some(cause) = cause(seen, "the outputs", "execute") {
            break 'judged Err(cause);
        }
        let seen: Seen = (counts, results.unwrap_or_default());
        // What `evaluate` printed is the measurement. zerotrust has all of it when `evaluate`
        // ended, before `stop`: no program can print more.
        let mut measurement = Vec::new();
        let evaluated = run(&evaluate, seconds, Some(&mut measurement));
        if let Some(cause) = after("evaluate") {
            break 'judged Err(cause);
        }
        // The anchor comes last again: no long examination is between it and the judgment.
        let last = || cause(anchored(), "the anchor", "evaluate");
        let unchanged = cause(same(&outputs, &seen), "the outputs", "evaluate");
        if let Some(cause) = unchanged.or_else(last) {
            break 'judged Err(cause);
        }
        // The evaluation of the owner is the judge: the status 0 and the status 10 are its
        // two judgments, and each other status is no judgment.
        match evaluated {
            Ok(Ok(0)) => Ok(("ACCEPTED", measurement, seen.1)),
            Ok(Ok(10)) => Ok(("REJECTED", measurement, seen.1)),
            Ok(Ok(status)) => Err(format!("`evaluate` had the status {status}")),
            Ok(Err(why)) => Err(format!("`evaluate` {why}")),
            Err(what) => {
                line(&format!("~ {what}"));
                Err("zerotrust cannot start `evaluate`".into())
            }
        }
    };
    // What the certificate has for the outcome. A judgment has the measurement, and one
    // manifest for the submission and the outputs: neither folder is in the other, and thus
    // the files of the one come before the files of the other. A validation that is not
    // complete has its cause, no measurement, and the manifest of the submission only.
    let (outcome, measurement, work) = match judged {
        Ok((outcome, measurement, results)) => {
            // The first 300 characters of the measurement, on one line and with no change:
            // `line` shows each control character as a code. Thus what `evaluate` printed
            // cannot start a line of zerotrust.
            let text = String::from_utf8_lossy(&measurement);
            let start: String = text.chars().take(300).collect();
            let more = text.chars().nth(300).map_or("", |_| " ...");
            match measurement.len() {
                0 => line("Measurement: 0 bytes."),
                bytes => line(&format!("Measurement: {bytes} bytes. {start}{more}")),
            }
            let work = match submission < outputs {
                true => manifest::join(&work.1, &results),
                false => manifest::join(&results, &work.1),
            };
            (outcome.to_string(), measurement, work)
        }
        Err(cause) => (format!("INCOMPLETE: {cause}"), Vec::new(), work.1),
    };
    line(
        "zerotrust did not examine the box. If the submission can read the labels, this outcome means nothing.",
    );
    line(&format!("Outcome: {outcome}"));
    // The certificate is complete here, before the passphrase: zerotrust reads no file of the
    // project after this line (SPEC.md, the row of Stage 3). The owner can wait a long time
    // at the question. Thus the anchor must be as it was at the start before the question,
    // and again directly before the folder gets its number: if not, zerotrust adds no
    // certificate.
    let changed = "zerotrust added no certificate: the anchor is not as it was at the start of the validation. Run `verify`, and then run `validate` again.";
    let still = || anchored()?.then_some(()).ok_or(changed.to_string());
    still()?;
    let (next, fingerprint) = (newest + 1, seal::fingerprint(&key));
    // The lines above are what the owner approves. This line says so, as `seal` does.
    line(&format!(
        "To approve certificate {next} of seal {number}, give your passphrase. To stop, press Enter with no passphrase."
    ));
    let numbers = (next, number);
    let parts = (work.as_bytes(), &measurement[..]);
    let text = seal::certificate(numbers, parts.0, parts.1, &outcome, &before, &attempt);
    seen()?;
    let signature = seal::sign(&text, key_file)?;
    if !seal::is_good(&signature, &key, &text) {
        return Err(format!(
            "zerotrust added no certificate: the signature from `{key_file}` is not from the key of the anchor. Give the key with the fingerprint {fingerprint}."
        ));
    }
    // The work folder gets the files only now, and it gets its number in one step: a number
    // that is in the anchor stops that step. zerotrust reads the files from the disk again
    // before it, as `seal` does.
    let files: [(&str, &[u8]); 4] = [
        ("certificate", text.as_bytes()),
        ("work", work.as_bytes()),
        ("measurement", &measurement),
        ("seal", &signature),
    ];
    let fail = |e: std::io::Error| format!("cannot write certificate {next} into the anchor: {e}.");
    let mut written = 0;
    let mut add = || {
        // The owner can wait a long time at the question. A different folder can be at the
        // place of the lock after it: zerotrust writes no signed file into such a folder.
        if !held(new) {
            return Err(changed.to_string());
        }
        for (name, bytes) in files {
            anchor::write(new, name, bytes)?;
            written += 1;
        }
        anchor::examine(new, &files)?;
        // The last examination of the lock and of the anchor is directly before that one step.
        still()?;
        anchor::finish(anchor, new, next).map_err(fail)
    };
    let added = add();
    // After an error, zerotrust removes the files that it wrote into its folder, and no other
    // file. Then the lock is empty again, and `validate` can remove it.
    if added.is_err() && held(new) {
        for (name, _) in &files[..written] {
            let _ = fs::remove_file(new.join(name));
        }
    }
    added?;
    // zerotrust keeps its folder open. Thus it knows if the folder that got the number is the
    // folder that it made and examined: Rust has no step that gives a number only to an open
    // folder. If not, the rename gave the number to a folder of a different program. zerotrust
    // gives no line of a certificate, and it does not move that folder again: the owner does.
    // No step of zerotrust can do more. A program that can write the anchor can put a copy of
    // the signed certificate there at each later moment also (SPEC.md, "Limits").
    let added = anchor.join(format!("seals/{next}"));
    if !held(&added) {
        return Err(format!(
            "zerotrust gives no judgment: a different program changed the anchor at the last step. zerotrust cannot see that `{}` is the folder that it made, and it did not examine that folder. A copy of the certificate that you signed can be there, and `verify` accepts such a copy. Move that folder out of the anchor, run `verify`, and then run `validate` again.",
            added.display()
        ));
    }
    // Only this line starts with the word of an outcome, and only a certificate gives it.
    let (word, status) = word_of(&outcome);
    line(&format!(
        "{word} certificate {next} seal {number} {fingerprint}"
    ));
    Ok(ExitCode::from(status))
}

/// How a command ended: its status, or why zerotrust has no status.
type Ended = Result<i32, &'static str>;
const LATE: &str = "did not end in the limit `seconds`";
const SIGNAL: &str = "ended with no status: a signal stopped it";
const LOUD: &str = "printed more than 1048576 bytes";
const UNREAD: &str = "has an output that zerotrust cannot read";
/// The most bytes that `evaluate` can print: a measurement has this limit.
const MOST: u64 = 1 << 20;

/// What a command printed to the end of its output, or why zerotrust does not have it.
type Printed = Result<Vec<u8>, &'static str>;

/// Reads what a command prints, to the end of its output. One byte above the limit shows a
/// measurement that is too long: zerotrust reads no more. It does not use a part of a
/// measurement: an output that is too long, or that zerotrust cannot read, gives no bytes.
fn capture(output: &mut dyn Read) -> Printed {
    let mut printed = Vec::new();
    match output.take(MOST + 1).read_to_end(&mut printed) {
        Ok(_) if printed.len() as u64 > MOST => Err(LOUD),
        Ok(_) => Ok(printed),
        Err(_) => Err(UNREAD),
    }
}

/// Says what zerotrust knows after one look at a command: how it ended, or `None` if
/// zerotrust must look again. The limit comes first: zerotrust counts only an end that it
/// saw in the limit. `printed` is what the command printed, if its output ended. A
/// command has no end before that, and an output that is not good comes before a status.
fn look(
    ended: Option<ExitStatus>,
    elapsed: Duration,
    seconds: u64,
    printed: Option<&Printed>,
) -> Option<Ended> {
    if elapsed >= Duration::from_secs(seconds) {
        return Some(Err(LATE));
    }
    match printed? {
        Err(why) => Some(Err(why)),
        Ok(_) => ended.map(|status| status.code().ok_or(SIGNAL)),
    }
}

#[cfg(test)]
mod tests {
    use super::{LATE, LOUD, MOST, Printed, SIGNAL, UNREAD, capture, look};
    use std::io::Read;
    use std::os::unix::process::ExitStatusExt;
    use std::process::ExitStatus;
    use std::time::Duration;

    /// The limit comes before the status: an end that zerotrust sees at the limit, or after
    /// it, does not count. A test cannot make a command end at an exact time. Thus this test
    /// gives `look` the times. A signal is not the time limit: the two have different causes.
    #[test]
    fn an_end_counts_only_if_zerotrust_sees_it_before_the_limit() {
        let none: Printed = Ok(Vec::new());
        let exited = Some(ExitStatus::from_raw(3 << 8));
        let before = Duration::from_millis(1999);
        let (at, after) = (Duration::from_secs(2), Duration::from_millis(2001));
        assert_eq!(look(exited, before, 2, Some(&none)), Some(Ok(3)));
        assert_eq!(look(exited, at, 2, Some(&none)), Some(Err(LATE)));
        assert_eq!(look(exited, after, 2, Some(&none)), Some(Err(LATE)));
        // The signal 9 stopped this command: it has no status.
        let stopped = Some(ExitStatus::from_raw(9));
        assert_eq!(look(stopped, before, 2, Some(&none)), Some(Err(SIGNAL)));
        assert_ne!(LATE, SIGNAL);
        // For a command that runs, zerotrust looks again before the limit, and not after it.
        assert_eq!(look(None, before, 2, Some(&none)), None);
        assert_eq!(look(None, at, 2, Some(&none)), Some(Err(LATE)));
    }

    /// A command ends when its program ended and its output ended. Before that end,
    /// zerotrust looks again, also after the program gave a status: a different program can
    /// print more. At the limit, the command is late. An output that is not good gives no
    /// good end: its cause comes before the status, and zerotrust does not look again.
    #[test]
    fn a_command_has_no_end_before_the_end_of_its_output() {
        let (exited, before) = (Some(ExitStatus::from_raw(0)), Duration::from_millis(1999));
        assert_eq!(look(exited, before, 2, None), None);
        assert_eq!(
            look(exited, Duration::from_secs(2), 2, None),
            Some(Err(LATE))
        );
        let printed: Printed = Ok(b"score 1\n".to_vec());
        assert_eq!(look(exited, before, 2, Some(&printed)), Some(Ok(0)));
        assert_eq!(look(None, before, 2, Some(&printed)), None);
        for why in [LOUD, UNREAD] {
            assert_eq!(look(exited, before, 2, Some(&Err(why))), Some(Err(why)));
            assert_eq!(look(None, before, 2, Some(&Err(why))), Some(Err(why)));
        }
    }

    /// An output that gives the byte `y` this number of times, and then an error. It counts
    /// the bytes that it gave.
    struct Broken(u64, u64);

    impl Read for Broken {
        fn read(&mut self, bytes: &mut [u8]) -> std::io::Result<usize> {
            if self.1 >= self.0 {
                return Err(std::io::Error::other("the output is broken"));
            }
            let count = (bytes.len() as u64).min(self.0 - self.1) as usize;
            bytes[..count].fill(b'y');
            self.1 += count as u64;
            Ok(count)
        }
    }

    /// `capture` gives all that a command printed, or no byte. The number of bytes at the
    /// limit is good. One byte more is too many, and `capture` reads no byte after it: an
    /// output with no end does not stop zerotrust. An output that gives an error after its
    /// first bytes gives the error, and not those bytes: zerotrust does not use a part of a
    /// measurement.
    #[test]
    fn capture_gives_all_that_a_command_printed_or_no_byte() {
        assert_eq!(capture(&mut &b"score 1\n"[..]), Ok(b"score 1\n".to_vec()));
        assert_eq!(capture(&mut std::io::empty()), Ok(Vec::new()));
        assert_eq!(MOST, 1048576);
        let at = vec![b'y'; 1048576];
        assert_eq!(capture(&mut &at[..]), Ok(at.clone()));
        let above = [&at[..], b"y"].concat();
        assert_eq!(capture(&mut &above[..]), Err(LOUD));
        // This output has 4 MiB before its error: `capture` stops at one byte above 1 MiB.
        let mut long = Broken(4 << 20, 0);
        assert_eq!(capture(&mut long), Err(LOUD));
        assert_eq!(long.1, 1048577);
        let mut broken = Broken(5, 0);
        assert_eq!(capture(&mut broken), Err(UNREAD));
        assert_eq!(broken.1, 5);
        assert_ne!(LOUD, UNREAD);
    }
}
