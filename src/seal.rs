//! The seal: the signature of the owner (SPEC.md, "Words" and decisions 3 and 4).
//! The key is an Ed25519 SSH key. `ssh-keygen` makes the signature. zerotrust reads the
//! public key and does the signature check in its own code.

use ed25519_compact::{PublicKey, Signature};
use sha2::{Digest, Sha256, Sha512};
use std::io::Write;
use std::process::{Command, Output, Stdio};

/// The namespace of the signature. A signature that the owner made for a different purpose
/// has a different namespace, and it is not a seal.
const NAMESPACE: &str = "zerotrust-seal";

/// The two marks of a seal file, as `ssh-keygen` writes them.
const BEGIN: &str = "-----BEGIN SSH SIGNATURE-----\n";
const END: &str = "-----END SSH SIGNATURE-----\n";

const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// The start of the blob of an Ed25519 public key: the length and the name of the type, and
/// the length of the key. The 32 bytes of the key come after it.
const KEY_START: &[u8] = b"\0\0\0\x0bssh-ed25519\0\0\0\x20";

/// Gives bytes as base64 with no padding.
pub fn encode(bytes: &[u8]) -> String {
    let mut text = String::new();
    for part in bytes.chunks(3) {
        let bits = part
            .iter()
            .fold(0, |bits, byte| (bits << 8) | u32::from(*byte));
        let bits = bits << (8 * (3 - part.len()));
        for index in 0..=part.len() {
            text.push(ALPHABET[(bits >> (18 - 6 * index)) as usize & 63] as char);
        }
    }
    text
}

/// Reads base64, with full padding or with none. Gives `None` for each other text.
pub fn decode(text: &str) -> Option<Vec<u8>> {
    let body = text.trim_end_matches('=');
    if text.len() != body.len() && text.len() != body.len().div_ceil(4) * 4 {
        return None;
    }
    let (mut bytes, mut bits, mut count) = (Vec::new(), 0u32, 0);
    for sign in body.bytes() {
        bits = (bits << 6) | ALPHABET.iter().position(|other| *other == sign)? as u32;
        count += 6;
        if count >= 8 {
            count -= 8;
            bytes.push((bits >> count) as u8);
        }
    }
    // Only the text that `encode` gives is accepted. Thus each text has one meaning.
    (encode(&bytes) == body).then_some(bytes)
}

/// Reads the text of a public key file: one line with `ssh-ed25519`, the key in base64, and
/// possibly a comment. Gives the blob of the key, or `None` for each other text.
pub fn key(text: &str) -> Option<Vec<u8>> {
    let line = text.strip_suffix('\n').unwrap_or(text);
    let mut fields = line.split(' ');
    let blob = match (fields.next(), fields.next()) {
        (Some("ssh-ed25519"), Some(base64)) if !line.contains('\n') => decode(base64)?,
        _ => return None,
    };
    (blob.len() == KEY_START.len() + 32 && blob.starts_with(KEY_START)).then_some(blob)
}

/// Gives the line of the file `key.pub`: the type and the key. It has no comment, because a
/// comment often names a person and a computer.
pub fn key_line(blob: &[u8]) -> String {
    format!("ssh-ed25519 {}\n", encode(blob))
}

/// Gives the fingerprint of a key in the form that `ssh-keygen -l` shows (SPEC.md, decision 4).
pub fn fingerprint(blob: &[u8]) -> String {
    format!("SHA256:{}", encode(&Sha256::digest(blob)))
}

/// Says if a text has the form of the fingerprint that `fingerprint` gives: `SHA256:`, and
/// then the 43 signs of base64 for 32 bytes, with no padding.
pub fn is_fingerprint(text: &str) -> bool {
    let body = text
        .strip_prefix("SHA256:")
        .filter(|body| !body.contains('='));
    body.and_then(decode).is_some_and(|bytes| bytes.len() == 32)
}

/// Says if a text has the form of a hash that `sha256` gives.
pub fn is_hash(text: &str) -> bool {
    let hex = |c: char| c.is_ascii_digit() || ('a'..='f').contains(&c);
    text.len() == 64 && text.chars().all(hex)
}

/// Gives the SHA-256 of bytes as 64 hex characters.
pub fn sha256(bytes: &[u8]) -> String {
    let mut hex = String::new();
    for byte in Sha256::digest(bytes) {
        hex.push_str(&format!("{byte:02x}"));
    }
    hex
}

/// Gives the text that the owner signs for one seal. The number is in the text. Thus an agent
/// cannot give an old seal a new number. The hash of the seal file before it is in the text:
/// it joins each seal to the one before it. `verify` examines the newest seal only, not the
/// seals before it. The text is not a file: `verify` makes it again.
pub fn text(number: u64, policy: &[u8], manifest: &[u8], before: Option<&[u8]>) -> String {
    let (policy, manifest) = (sha256(policy), sha256(manifest));
    let before = before.map_or("none".to_string(), sha256);
    format!(
        "zerotrust seal 1\nnumber {number}\npolicy {policy}\nmanifest {manifest}\nbefore {before}\n"
    )
}

/// Gives the text that the owner signs for one certificate (SPEC.md, "Certificate"): the type
/// and the format version, its number, the number of its seal, the hashes of the files `work`
/// and `measurement`, the outcome, and the hash of the seal file before it. This text is a
/// file of the certificate: no other file has the outcome. The last line is `attempt`: the
/// number and the hash of the attempt of that validation.
pub fn certificate(
    numbers: (u64, u64),
    work: &[u8],
    measurement: &[u8],
    outcome: &str,
    before: &[u8],
    attempt: &str,
) -> String {
    let (number, seal) = numbers;
    let (work, measurement, before) = (sha256(work), sha256(measurement), sha256(before));
    format!(
        "zerotrust certificate 1\nnumber {number}\nseal {seal}\nwork {work}\nmeasurement {measurement}\noutcome {outcome}\nbefore {before}\nattempt {attempt}\n"
    )
}

/// Gives the text of one attempt (SPEC.md, "Attempt"): the type and the format version, its
/// number, the number of the seal, the hash of the manifest of the submission, and the hash
/// of the attempt before it. The first attempt has the word `none` in that place. An attempt
/// has no signature: the certificate of its validation signs its hash.
pub fn attempt(numbers: (u64, u64), submission: &str, before: &str) -> String {
    let (number, seal) = numbers;
    format!(
        "zerotrust attempt 1\nnumber {number}\nseal {seal}\nsubmission {submission}\nbefore {before}\n"
    )
}

/// The only program that zerotrust runs (SPEC.md, decision 9). zerotrust does not use the
/// PATH, and it has no flag and no variable for a different program: an agent can write a
/// folder of the PATH, and that program would get the key file and the passphrase.
const SSH_KEYGEN: &str = "/usr/bin/ssh-keygen";

/// Makes the command for `ssh-keygen`, with an empty environment: no variable of the shell
/// goes to it. With `SSH_AUTH_SOCK`, an `ssh-agent` can sign with no passphrase. With
/// `SSH_ASKPASS`, a program gives the passphrase. Without them, `ssh-keygen` must open the key
/// file: the passphrase of the owner is the approval of the block that `seal` showed.
fn program(file: &str) -> Command {
    let mut command = Command::new(file);
    command.env_clear();
    command
}

/// The error for an `ssh-keygen` that did not start or did not end. The error of the system
/// gives the cause.
fn cannot_run(e: std::io::Error) -> String {
    format!("cannot run `{SSH_KEYGEN}` to its end: {e}. If it is absent, install OpenSSH.")
}

/// Says if a key file opens with no passphrase: `ssh-keygen` gets the empty passphrase and
/// asks nothing. With such a key, `ssh-keygen` signs with no question, and the owner has no
/// moment to approve the block (SPEC.md, decision 9).
pub fn has_no_passphrase(key_file: &str) -> Result<bool, String> {
    let mut command = program(SSH_KEYGEN);
    command.args(["-y", "-P", "", "-f", key_file]);
    // `output` gives `ssh-keygen` no input, and zerotrust shows none of its messages.
    answer(command.output().map_err(cannot_run)?.status.code())
}

/// Reads the status of that run. A run that a signal stopped has no status and gave no
/// answer. That is an error: it does not show a passphrase (SPEC.md, principle 2).
fn answer(code: Option<i32>) -> Result<bool, String> {
    let stopped = "zerotrust added nothing to the anchor: `ssh-keygen` did not end its check of the key. Run the command again.";
    Ok(code.ok_or(stopped)? == 0)
}

/// Makes the signature of a text with `ssh-keygen`, and gives the bytes of the signature.
/// `ssh-keygen` reads the key file and asks for the passphrase. zerotrust does not read it.
/// The text goes to the standard input of `ssh-keygen`, and the signature comes from its
/// standard output. Thus no file has the text, and the owner signs the bytes that zerotrust
/// made: a program that can write the anchor has no file to change before the signature.
pub fn sign(text: &str, key_file: &str) -> Result<Vec<u8>, String> {
    // No option for the hash: `sha512` is the default of each `ssh-keygen` that can sign, and
    // an old one does not know the option. The check of `seal` finds a different hash.
    let options = ["-q", "-Y", "sign", "-n", NAMESPACE];
    // The messages of `ssh-keygen` go to the standard error. Its standard output is the
    // signature: zerotrust reads it and does not show it.
    let mut command = program(SSH_KEYGEN);
    command.args(options).args(["-f", key_file]);
    command.stdin(Stdio::piped()).stdout(Stdio::piped());
    let mut child = command.spawn().map_err(cannot_run)?;
    // The input closes after the text. Thus `ssh-keygen` knows that the text is complete.
    let input = child.stdin.take();
    let given = input.map(|mut input| input.write_all(text.as_bytes()));
    let output = child.wait_with_output().map_err(cannot_run)?;
    signature(output.status.success(), given, output.stdout)
}

/// Says what one run of `ssh-keygen` gave: the output, or the cause of no signature. It gets
/// the status of `ssh-keygen`, the result of the write of the text, and the output.
fn signature(
    good_status: bool,
    given: Option<std::io::Result<()>>,
    output: Vec<u8>,
) -> Result<Vec<u8>, String> {
    if !good_status {
        let fix = "Read its message, and give the key of the owner with `--key`.";
        return Err(format!("`ssh-keygen` did not sign. {fix}"));
    }
    // A program that ends before it reads the text gives a write error. The real `ssh-keygen`
    // then ends with a bad status, and the lines above say so. A program with a good status
    // that did not read the text did not sign it. The status comes first: thus this result
    // and the check of the signature both say that zerotrust added nothing to the anchor.
    if !matches!(given, Some(Ok(()))) {
        return Err(format!(
            "zerotrust added nothing to the anchor: `ssh-keygen` ended with a good status, but it did not read the text. Examine `{SSH_KEYGEN}`."
        ));
    }
    Ok(output)
}

/// Gives the blob of the public key of a private key file. `ssh-keygen` reads the file and
/// asks for the passphrase. zerotrust does not read it. Thus the passphrase of the owner
/// shows which key is the key of the owner, and no file keeps an expected value.
pub fn public_key(key_file: &str) -> Result<Vec<u8>, String> {
    let mut command = program(SSH_KEYGEN);
    command.args(["-y", "-f", key_file]);
    // The messages of `ssh-keygen` go to the standard error. Its standard output is the
    // public key: zerotrust reads it and does not show it.
    command.stdin(Stdio::inherit()).stderr(Stdio::inherit());
    let output = command.output().map_err(cannot_run)?;
    public(&output).ok_or_else(|| {
        format!("`ssh-keygen` did not give the public key of `{key_file}`. Read its message, and give your private Ed25519 key file with `--key`.")
    })
}

/// Says what one run of `ssh-keygen -y` gave: the blob of the public key, or nothing. A run
/// with a bad status gives nothing, also with a key in its output.
fn public(output: &Output) -> Option<Vec<u8>> {
    // Only the type and the key are read. The comment after them can have each byte.
    let text = String::from_utf8_lossy(&output.stdout);
    key(&text).filter(|_| output.status.success())
}

/// Adds bytes as one string of SSH: the length in 4 bytes, and then the bytes.
fn put(to: &mut Vec<u8>, bytes: &[u8]) {
    to.extend((bytes.len() as u32).to_be_bytes());
    to.extend(bytes);
}

/// Says if a seal file is the signature of this key for this text. The key is the key of the
/// anchor. zerotrust does not use the key that is in the seal (SPEC.md, decision 4).
pub fn is_good(seal: &[u8], key: &[u8], text: &str) -> bool {
    // A seal has one form: these bytes, and then the 64 bytes of the signature. zerotrust
    // makes these bytes from the key of the anchor and compares. It reads no field of the seal.
    let mut start = b"SSHSIG\0\0\0\x01".to_vec();
    put(&mut start, key);
    put(&mut start, NAMESPACE.as_bytes());
    put(&mut start, b"");
    put(&mut start, b"sha512");
    start.extend(b"\0\0\0\x53\0\0\0\x0bssh-ed25519\0\0\0\x40");
    // `ssh-keygen` does not sign the text. It signs these bytes, with the hash of the text.
    let mut signed = b"SSHSIG".to_vec();
    put(&mut signed, NAMESPACE.as_bytes());
    put(&mut signed, b"");
    put(&mut signed, b"sha512");
    put(&mut signed, &Sha512::digest(text));
    let check = || {
        let bytes = bytes_of(seal)?;
        let signature = Signature::from_slice(bytes.strip_prefix(start.as_slice())?).ok()?;
        let key = PublicKey::from_slice(key.strip_prefix(KEY_START)?).ok()?;
        key.verify(&signed, &signature).ok()
    };
    check().is_some()
}

/// Gives the bytes of a seal file. Gives `None` if the file is not in the one form that
/// `ssh-keygen` writes: the two marks, and lines of 70 signs of base64 with padding.
fn bytes_of(seal: &[u8]) -> Option<Vec<u8>> {
    let seal = std::str::from_utf8(seal).ok()?;
    let body = seal.strip_prefix(BEGIN)?.strip_suffix(END)?;
    let bytes = decode(&body.replace('\n', ""))?;
    let mut base64 = encode(&bytes);
    base64.push_str(&"=".repeat((4 - base64.len() % 4) % 4));
    let lines = base64
        .as_bytes()
        .chunks(70)
        .flat_map(|line| [line, b"\n"].concat());
    (lines.map(char::from).collect::<String>() == body).then_some(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Error, ErrorKind};

    /// A check of the passphrase that did not start or did not end is an error. It does not
    /// show that the key has a passphrase. A key file name with a zero byte cannot start.
    #[test]
    fn a_check_of_the_passphrase_that_did_not_end_is_an_error() {
        assert_eq!((answer(Some(0)), answer(Some(255))), (Ok(true), Ok(false)));
        assert!(
            answer(None).is_err_and(|e| e.starts_with("zerotrust added nothing to the anchor: "))
        );
        assert!(has_no_passphrase("\0").is_err_and(|e| e.starts_with("cannot run ")));
    }

    /// `verify --key` needs a good status of `ssh-keygen`: a key from a run that failed is
    /// not the key of the owner. The `ssh-keygen` of the system does not fail with a key in
    /// its output. Thus this test is here, and it gives the complete result of a run.
    #[cfg(unix)]
    #[test]
    fn a_public_key_from_a_run_with_a_bad_status_is_not_a_key() {
        use std::os::unix::process::ExitStatusExt;
        let blob = [KEY_START, &[7u8; 32]].concat();
        let run = |code: i32, output: &str| Output {
            status: std::process::ExitStatus::from_raw(code << 8),
            stdout: output.as_bytes().to_vec(),
            stderr: Vec::new(),
        };
        assert_eq!(public(&run(1, &key_line(&blob))), None);
        // The same output with a good status gives the key. Thus only the status made the
        // difference above. A line that looks like a verdict is not a key.
        assert_eq!(public(&run(0, &key_line(&blob))), Some(blob));
        assert_eq!(public(&run(0, "PASS seal 1 SHA256:false\n")), None);
    }

    /// With no `ssh-keygen` of the system, zerotrust runs no program. The program that it runs
    /// gets an empty environment: here the program `env` shows what it gets. This test is
    /// here and not in `tests/`: a test does not delete a program of the system.
    #[cfg(unix)]
    #[test]
    fn the_command_is_only_the_named_file_with_an_empty_environment() {
        // An absent program gives the error of the system, with the cause.
        let error = program("/absent/ssh-keygen").output().unwrap_err();
        assert_eq!(error.kind(), ErrorKind::NotFound);
        assert!(cannot_run(error).starts_with("cannot run `/usr/bin/ssh-keygen` to its end: "));
        assert_eq!(SSH_KEYGEN, "/usr/bin/ssh-keygen");
        // This test has variables, for example the PATH. The program gets none of them.
        let shown = program("/usr/bin/env").output().unwrap();
        assert_eq!((shown.status.code(), shown.stdout), (Some(0), Vec::new()));
    }

    /// The text of a certificate has eight lines in one order: the type with the format
    /// version, the number, the number of the seal, the hash of the file `work`, the hash of
    /// the measurement, the outcome, the hash of the seal file before it, and the number and
    /// the hash of its attempt. The two hashes here are from `shasum -a 256`, for `abc` and
    /// for no bytes.
    #[test]
    fn the_text_of_a_certificate_has_eight_lines_in_one_order() {
        let abc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
        let none = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";
        let attempt = format!("4 {none}");
        let text = certificate((3, 2), b"abc", b"", "INCOMPLETE: a cause", b"abc", &attempt);
        let lines = format!(
            "zerotrust certificate 1\nnumber 3\nseal 2\nwork {abc}\nmeasurement {none}\noutcome INCOMPLETE: a cause\nbefore {abc}\nattempt 4 {none}\n"
        );
        assert_eq!(text, lines);
    }

    /// A failed write is never a signature, also when `ssh-keygen` ends with a good status.
    /// This test is here and not in `tests/`: no test with a real program can make the write
    /// fail at each run, because that depends on which program is faster.
    #[test]
    fn a_failed_write_with_a_good_status_is_not_a_signature() {
        let failed = || Some(Err(Error::from(ErrorKind::BrokenPipe)));
        let bytes = b"bytes".to_vec();
        let none = "zerotrust added nothing to the anchor: `ssh-keygen` ended";
        let error = signature(true, failed(), bytes.clone()).unwrap_err();
        assert!(error.starts_with(none), "{error}");
        // No input to write to is the same.
        let error = signature(true, None, bytes.clone()).unwrap_err();
        assert!(error.starts_with(none), "{error}");
        // A bad status comes first, with a failed write and with a good write.
        for given in [failed(), Some(Ok(()))] {
            let error = signature(false, given, bytes.clone()).unwrap_err();
            assert!(error.starts_with("`ssh-keygen` did not sign"), "{error}");
        }
        // Only a good status with a good write gives the output.
        assert_eq!(signature(true, Some(Ok(())), bytes.clone()), Ok(bytes));
    }
}
