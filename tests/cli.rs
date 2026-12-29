//! Tests of the command line. They run the real program.

use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Runs the real program in the folder of the tests, with no anchor. Gives the exit status.
fn status(args: &[&str]) -> i32 {
    let mut command = Command::new(env!("CARGO_BIN_EXE_zerotrust"));
    command.args(args).env_remove("ZEROTRUST_ANCHOR");
    finish(command).0
}

/// Runs a command to its end. Gives the exit status and the standard output. Each test runs
/// the program through this function.
/// A program that does not end fails the test. It does not stop the tests.
fn finish(mut command: Command) -> (i32, String) {
    command.stdin(Stdio::null()).stdout(Stdio::piped());
    let mut child = command.spawn().unwrap();
    // A thread reads the output while the program runs: a full pipe stops a program.
    let mut pipe = child.stdout.take().unwrap();
    let reader = std::thread::spawn(move || {
        let mut text = String::new();
        pipe.read_to_string(&mut text).unwrap();
        text
    });
    let start = Instant::now();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if start.elapsed() > Duration::from_secs(10) {
            child.kill().unwrap();
            panic!("the program did not end: {command:?}");
        }
        std::thread::sleep(Duration::from_millis(2));
    };
    (status.code().unwrap(), reader.join().unwrap())
}

/// Makes an empty folder for one test. Each test gives a different name.
fn folder(name: &str) -> PathBuf {
    let path = Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = fs::remove_dir_all(&path);
    fs::create_dir_all(&path).unwrap();
    // The real path: the path to an anchor must have no symbolic link.
    fs::canonicalize(path).unwrap()
}

/// Runs the real program in `dir`. Gives the exit status and the standard output.
fn run(dir: &Path, args: &[&str]) -> (i32, String) {
    run_with_variable(dir, args, None)
}

/// As `run`, and the variable ZEROTRUST_ANCHOR has this value, or is not set.
fn run_with_variable(dir: &Path, args: &[&str], anchor: Option<&Path>) -> (i32, String) {
    // `ssh-keygen` asks for the passphrase of a key file. Thus `seal`, `verify`, and `validate`
    // with a key file run at a false terminal, and the test types the passphrase of `make_key`
    // there.
    #[cfg(unix)]
    if matches!(args.first(), Some(&"seal" | &"verify" | &"validate")) && args.contains(&"--key") {
        let variable = anchor.map(|path| ("ZEROTRUST_ANCHOR", path));
        let variables: Vec<(&str, &Path)> = variable.into_iter().collect();
        return run_at_terminal_with(dir, args, passphrase(), &variables, &|| ());
    }
    let mut command = Command::new(env!("CARGO_BIN_EXE_zerotrust"));
    command.args(args).current_dir(dir);
    match anchor {
        Some(path) => command.env("ZEROTRUST_ANCHOR", path),
        None => command.env_remove("ZEROTRUST_ANCHOR"),
    };
    finish(command)
}

const IRIS_HASH: &str = "6f608b71a7317216319b4d27b4d9bc84e6abd734eda7872b71a458569e2656c0";
const IRIS_POLICY: &str = "version: 1\nprotected:\n  data/: immutable\n";

/// The namespace of a seal. The tests write it again here: they do not read it from the program.
const NAMESPACE: &str = "zerotrust-seal";

/// The `ssh-keygen` that the tests use for their own work: the one of the system, as zerotrust
/// does. Thus a program in the PATH cannot give a test a false result.
const SSH_KEYGEN: &str = "/usr/bin/ssh-keygen";

/// Makes a project that protects the folder `data/` with the Iris file, and an anchor next
/// to the project. The anchor has no seal. It has the public key of the owner, in the form
/// that `init` writes. Gives the project and the anchor.
fn iris_project(name: &str) -> (PathBuf, PathBuf) {
    let root = folder(name);
    let (project, anchor) = (root.join("project"), root.join("anchor"));
    fs::create_dir_all(project.join("data")).unwrap();
    fs::create_dir(&anchor).unwrap();
    fs::copy("tests/data/iris.data", project.join("data/iris.data")).unwrap();
    fs::write(project.join("zerotrust.yaml"), IRIS_POLICY).unwrap();
    let public = make_key(&root, "owner", "ed25519").with_extension("pub");
    let public = fs::read_to_string(public).unwrap();
    let fields: Vec<&str> = public.split(' ').collect();
    fs::write(
        anchor.join("key.pub"),
        format!("{} {}\n", fields[0], fields[1]),
    )
    .unwrap();
    (project, anchor)
}

/// Gives the private key of the owner for an anchor of `iris_project`.
fn owner_key(anchor: &Path) -> PathBuf {
    anchor.with_file_name("owner")
}

/// Gives the SHA-256 of a file from `shasum`, a different program.
fn sha256_of(file: &Path) -> String {
    let output = Command::new("shasum")
        .args(["-a", "256"])
        .arg(file)
        .output()
        .unwrap();
    assert!(output.status.success());
    String::from_utf8(output.stdout).unwrap()[..64].to_string()
}

/// Writes the text that the owner signs for one seal into a file next to the anchor, and
/// gives that file. The test makes the text again: it does not get it from the program.
fn text_by_hand(anchor: &Path, number: u64) -> PathBuf {
    let seals = anchor.join("seals");
    let folder = seals.join(number.to_string());
    let before = match number {
        1 => "none".to_string(),
        _ => sha256_of(&seals.join(format!("{}/seal", number - 1))),
    };
    let text = format!(
        "zerotrust seal 1\nnumber {number}\npolicy {}\nmanifest {}\nbefore {before}\n",
        sha256_of(&folder.join("policy")),
        sha256_of(&folder.join("manifest"))
    );
    let file = anchor.with_file_name("text");
    fs::write(&file, text).unwrap();
    file
}

/// Makes the file `seal` of one seal by hand, with the real `ssh-keygen`. Thus it is a second
/// opinion on the text and on the signature.
fn sign_by_hand(anchor: &Path, number: u64, key: &Path, namespace: &str) {
    let file = text_by_hand(anchor, number);
    sign_file_by_hand(anchor, number, &file, key, namespace);
}

/// Signs a file with a text by hand, with the real `ssh-keygen`, and puts the signature into
/// the file `seal` of the folder with this number.
fn sign_file_by_hand(anchor: &Path, number: u64, file: &Path, key: &Path, namespace: &str) {
    let folder = anchor.join(format!("seals/{number}"));
    let _ = fs::remove_file(file.with_extension("sig"));
    // This `ssh-keygen` is the work of the test, not of zerotrust. A small program gives it
    // the passphrase from a variable: no file has the passphrase.
    let ask = anchor.with_file_name("ask-by-hand");
    fs::write(&ask, "#!/bin/sh\nprintf '%s\\n' \"$ZT_PASSPHRASE\"\n").unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&ask, fs::Permissions::from_mode(0o700)).unwrap();
    }
    let signed = Command::new(SSH_KEYGEN)
        .args(["-Y", "sign", "-n", namespace, "-f"])
        .arg(key)
        .arg(file)
        .env("SSH_ASKPASS", &ask)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env("ZT_PASSPHRASE", passphrase())
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(signed.status.success(), "{signed:?}");
    fs::rename(file.with_extension("sig"), folder.join("seal")).unwrap();
}

/// Runs `seal` with the anchor as a flag, and with the key of the owner.
fn seal(project: &Path, anchor: &Path) -> (i32, String) {
    seal_with_key(project, anchor, &project.with_file_name("owner"))
}

/// Runs `seal` with the anchor and this key file as flags.
fn seal_with_key(project: &Path, anchor: &Path, key: &Path) -> (i32, String) {
    let (anchor, key) = (anchor.to_str().unwrap(), key.to_str().unwrap());
    run(project, &["seal", "--anchor", anchor, "--key", key])
}

/// Runs `verify` with the anchor as a flag.
fn verify(project: &Path, anchor: &Path) -> (i32, String) {
    run(project, &["verify", "--anchor", anchor.to_str().unwrap()])
}

/// Makes the Iris project and seals it one time.
fn sealed_iris_project(name: &str) -> (PathBuf, PathBuf) {
    let (project, anchor) = iris_project(name);
    seal(&project, &anchor);
    (project, anchor)
}

#[test]
fn verify_gives_fail_for_the_second_iris_copy_and_names_the_file() {
    let (project, anchor) = sealed_iris_project("verify_iris");
    // The second copy has the same size. It differs in lines 35 and 38.
    fs::copy("tests/data/bezdekIris.data", project.join("data/iris.data")).unwrap();
    let (status, output) = verify(&project, &anchor);
    assert_eq!(status, 1);
    assert_eq!(output, "FAIL data/iris.data: changed, block 1\n");
}

#[test]
fn one_changed_bit_gives_fail() {
    let (project, anchor) = sealed_iris_project("verify_one_bit");
    let file = project.join("data/iris.data");
    let mut bytes = fs::read(&file).unwrap();
    bytes[2000] ^= 1;
    fs::write(&file, bytes).unwrap();
    let (status, output) = verify(&project, &anchor);
    assert_eq!(status, 1);
    assert_eq!(output, "FAIL data/iris.data: changed, block 1\n");
}

#[test]
fn a_deleted_file_gives_fail() {
    let (project, anchor) = sealed_iris_project("verify_deleted");
    fs::remove_file(project.join("data/iris.data")).unwrap();
    let (status, output) = verify(&project, &anchor);
    assert_eq!(status, 1);
    assert_eq!(output, "FAIL data/iris.data: absent\n");
    // The protected folder is absent also.
    fs::remove_dir(project.join("data")).unwrap();
    let (status, output) = verify(&project, &anchor);
    assert_eq!(status, 1);
    assert_eq!(output, "FAIL data/iris.data: absent\n");
}

#[test]
fn a_new_file_in_a_protected_folder_gives_fail() {
    let (project, anchor) = sealed_iris_project("verify_new_file");
    fs::write(project.join("data/new.csv"), "").unwrap();
    let (status, output) = verify(&project, &anchor);
    assert_eq!(status, 1);
    assert_eq!(output, "FAIL data/new.csv: new file\n");
}

#[test]
fn verify_gives_each_difference_in_byte_order_of_the_path() {
    let (project, anchor) = iris_project("verify_order");
    fs::write(project.join("data/a.csv"), "a").unwrap();
    fs::write(project.join("data/z.csv"), "z").unwrap();
    seal(&project, &anchor);
    fs::write(project.join("data/z.csv"), "changed").unwrap();
    fs::remove_file(project.join("data/a.csv")).unwrap();
    fs::write(project.join("data/b.csv"), "new").unwrap();
    let (status, output) = verify(&project, &anchor);
    assert_eq!(status, 1);
    let expected = "FAIL data/a.csv: absent\nFAIL data/b.csv: new file\nFAIL data/z.csv: changed, size 1 to 7 (+6), block 1\n";
    assert_eq!(output, expected);
}

/// No seal, or a seal with no signature, is an ERROR and never a pass, also when the data has
/// no difference.
#[test]
fn a_seal_with_no_signature_is_an_error_and_never_a_pass() {
    let (project, anchor) = iris_project("verify_no_seal");
    let (status, output) = verify(&project, &anchor);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR ") && output.contains("no seal"),
        "{output}"
    );
    // `seal` with no key adds nothing.
    let (status, output) = run(&project, &["seal", "--anchor", anchor.to_str().unwrap()]);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR ") && output.contains("--key"),
        "{output}"
    );
    assert!(!anchor.join("seals").exists() && !anchor.join("new").exists());
    // A seal that lost its signature.
    seal(&project, &anchor);
    fs::remove_file(anchor.join("seals/1/seal")).unwrap();
    let (status, output) = verify(&project, &anchor);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR ") && output.contains("not complete"),
        "{output}"
    );
    assert!(!output.contains("PASS"), "{output}");
}

/// The first test of the good verdict: one line, with the number of the seal and the
/// fingerprint that the real `ssh-keygen -l` shows for the key of the owner.
#[test]
fn verify_gives_pass_for_a_seal_of_the_owner() {
    let (project, anchor) = sealed_iris_project("verify_pass");
    let fingerprint = real_fingerprint(&owner_key(&anchor).with_extension("pub"));
    let (status, output) = verify(&project, &anchor);
    assert_eq!(output, format!("PASS seal 1 {fingerprint}\n"));
    assert_eq!(status, 0);
}

#[test]
fn a_changed_policy_gives_fail_and_the_line_names_the_policy() {
    let (project, anchor) = sealed_iris_project("verify_policy");
    let policy = project.join("zerotrust.yaml");
    fs::write(&policy, format!("{IRIS_POLICY}# One more line.\n")).unwrap();
    let (status, output) = verify(&project, &anchor);
    assert_eq!(status, 1);
    assert_eq!(output, "FAIL zerotrust.yaml: the policy changed\n");
    // An agent takes the data out of the policy and changes the data. The sealed policy
    // decides which files `verify` examines. Thus the change of the data is found.
    fs::write(
        &policy,
        "version: 1\nprotected:\n  zerotrust.yaml: immutable\n",
    )
    .unwrap();
    fs::copy("tests/data/bezdekIris.data", project.join("data/iris.data")).unwrap();
    let (status, output) = verify(&project, &anchor);
    assert_eq!(status, 1);
    assert_eq!(
        output,
        "FAIL zerotrust.yaml: the policy changed\nFAIL data/iris.data: changed, block 1\n"
    );
    fs::remove_file(&policy).unwrap();
    let (status, output) = verify(&project, &anchor);
    assert_eq!(status, 1);
    assert_eq!(
        output,
        "FAIL zerotrust.yaml: absent\nFAIL data/iris.data: changed, block 1\n"
    );
}

#[test]
fn verify_uses_the_newest_seal() {
    let (project, anchor) = sealed_iris_project("verify_two_seals");
    fs::copy("tests/data/bezdekIris.data", project.join("data/iris.data")).unwrap();
    seal(&project, &anchor);
    assert!(anchor.join("seals/1").is_dir() && anchor.join("seals/2").is_dir());
    // The project is in the state of seal 2: no difference. The line names seal 2.
    let (status, output) = verify(&project, &anchor);
    assert!(output.starts_with("PASS seal 2 SHA256:"), "{output}");
    assert_eq!(status, 0);
    // The data of seal 1 comes back. It is not the newest seal: FAIL.
    fs::copy("tests/data/iris.data", project.join("data/iris.data")).unwrap();
    let (status, output) = verify(&project, &anchor);
    assert_eq!(status, 1);
    assert_eq!(output, "FAIL data/iris.data: changed, block 1\n");
}

/// A check that cannot finish is an ERROR, also when a difference was found before.
#[cfg(unix)]
#[test]
fn a_fail_and_an_error_together_give_error() {
    let (project, anchor) = sealed_iris_project("verify_fail_and_error");
    std::os::unix::fs::symlink("iris.data", project.join("data/link")).unwrap();
    let (status, output) = verify(&project, &anchor);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR ") && output.contains("symbolic link"),
        "{output}"
    );
    fs::write(project.join("zerotrust.yaml"), "a different policy").unwrap();
    let (status, output) = verify(&project, &anchor);
    assert_eq!(status, 2);
    let (first, second) = output.split_once('\n').unwrap();
    assert_eq!(first, "FAIL zerotrust.yaml: the policy changed");
    assert!(
        second.starts_with("ERROR ") && second.contains("symbolic link"),
        "{output}"
    );
}

/// Runs `seal` in a new project that has only a policy with this text.
fn seal_policy(name: &str, text: &str) -> (i32, String) {
    let project = folder(name);
    fs::write(project.join("zerotrust.yaml"), text).unwrap();
    // The key file is not there. `seal` reads the policy and finds the anchor before it signs.
    run(&project, &["seal", "--key", "absent"])
}

#[test]
fn version_passes() {
    assert_eq!(status(&["--version"]), 0);
}

/// A command that did not do a check must not give status 0 (SPEC.md, principle 2).
/// `init` is not in this list: it is built, and it has tests of its own below.
#[test]
fn no_check_is_never_a_pass() {
    let cases: [&[&str]; 4] = [&[], &["seal"], &["verify"], &["unknown"]];
    for args in cases {
        assert_eq!(status(args), 2, "arguments: {args:?}");
    }
}

#[test]
fn init_writes_a_policy_that_protects_nothing() {
    let project = folder("init_writes");
    let (status, output) = run(&project, &["init"]);
    assert_eq!(status, 0);
    // The line names the next step, with the flags that the step needs.
    assert!(output.contains("init --anchor <folder> --key"), "{output}");
    let text = fs::read_to_string(project.join("zerotrust.yaml")).unwrap();
    assert!(text.contains("\nversion: 1\nprotected:\n"), "{text}");
    // The new policy names no path. Thus `seal` must stop and must say why.
    let (status, output) = run(&project, &["seal", "--key", "absent"]);
    assert_eq!(status, 2);
    assert!(output.contains("protects nothing"), "{output}");
}

#[test]
fn init_does_not_replace_a_policy() {
    let project = folder("init_keeps");
    let policy = project.join("zerotrust.yaml");
    fs::write(&policy, "the policy of the owner").unwrap();
    let (status, output) = run(&project, &["init"]);
    assert_eq!(status, 2);
    assert!(output.starts_with("ERROR "), "{output}");
    assert_eq!(
        fs::read_to_string(&policy).unwrap(),
        "the policy of the owner"
    );
}

#[test]
fn seal_reads_a_good_policy_and_then_needs_an_anchor() {
    let text = "# A comment.\nversion: 1\nprotected:\n  data/iris.data: immutable\n\n  evaluation/: immutable\n";
    let (status, output) = seal_policy("policy_good", text);
    assert_eq!(status, 2);
    // The line is about the anchor. Thus the policy was good.
    assert!(output.starts_with("ERROR no anchor"), "{output}");
}

#[test]
fn seal_stops_when_the_anchor_is_not_a_folder_outside_the_project() {
    let (project, anchor) = iris_project("anchor_bad");
    let (status, output) = seal(&project, &anchor.join("absent"));
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR ") && output.contains("anchor"),
        "{output}"
    );
    // The folder above the project has the project in it. An agent can write a part of it.
    let (status, output) = seal(&project, &project.join(".."));
    assert_eq!(status, 2);
    assert!(
        output.contains("the project is inside the anchor"),
        "{output}"
    );
    assert!(!project.join("../seals").exists() && !project.join("../new").exists());
    // A variable with no value is not the project folder.
    let (status, output) = run(&project, &["seal", "--key", "absent", "--anchor", ""]);
    assert_eq!(status, 2);
    assert!(output.contains("is not a folder"), "{output}");
    let inside = project.join("anchor");
    fs::create_dir(&inside).unwrap();
    let (status, output) = seal(&project, &inside);
    assert_eq!(status, 2);
    assert!(output.contains("inside the project"), "{output}");
    assert!(!inside.join("seals").exists() && !anchor.join("seals").exists());
}

#[test]
fn seal_writes_the_policy_the_manifest_and_the_seal_into_the_anchor() {
    let (project, anchor) = iris_project("seal_writes");
    let fingerprint = real_fingerprint(&owner_key(&anchor).with_extension("pub"));
    let (status, output) = seal(&project, &anchor);
    let line = format!("seal 1 is in the anchor. Protected files: 1. Key: {fingerprint}\n");
    assert_eq!(output, line);
    assert_eq!(status, 0);
    // The anchor has the key and the seal, and no work folder. The seal has three files.
    let names = |folder: &Path| {
        let entries = fs::read_dir(folder).unwrap();
        let mut names: Vec<_> = entries.map(|entry| entry.unwrap().file_name()).collect();
        names.sort();
        names
    };
    assert_eq!(names(&anchor), ["key.pub", "seals"]);
    assert_eq!(names(&anchor.join("seals")), ["1"]);
    let sealed = anchor.join("seals/1");
    assert_eq!(names(&sealed), ["manifest", "policy", "seal"]);
    assert_eq!(
        fs::read_to_string(sealed.join("policy")).unwrap(),
        IRIS_POLICY
    );
    let expected =
        format!("zerotrust manifest 1\nblock 1048576\nfile 4551 data/iris.data\n{IRIS_HASH}\n");
    assert_eq!(
        fs::read_to_string(sealed.join("manifest")).unwrap(),
        expected
    );
    // The project keeps no manifest and no seal (SPEC.md, decision 4).
    let mut names: Vec<_> = fs::read_dir(&project)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    assert_eq!(names, ["data", "zerotrust.yaml"]);
}

#[test]
fn the_same_data_gives_the_same_manifest_and_each_seal_gets_the_next_number() {
    let (project, anchor) = iris_project("seal_two_times");
    seal(&project, &anchor);
    let (_, output) = seal(&project, &anchor);
    assert!(output.contains("seal 2"), "{output}");
    let first = fs::read(anchor.join("seals/1/manifest")).unwrap();
    assert_eq!(first, fs::read(anchor.join("seals/2/manifest")).unwrap());
    // A different folder on the disk gives the same bytes: the manifest has no absolute path.
    let (project, anchor) = iris_project("seal_in_a_different_place");
    seal(&project, &anchor);
    assert_eq!(first, fs::read(anchor.join("seals/1/manifest")).unwrap());
}

#[test]
fn the_variable_gives_the_anchor_and_the_flag_wins() {
    let (project, anchor) = iris_project("anchor_variable");
    let second = anchor.with_file_name("second_anchor");
    fs::create_dir(&second).unwrap();
    fs::copy(anchor.join("key.pub"), second.join("key.pub")).unwrap();
    let key = owner_key(&anchor);
    let key = key.to_str().unwrap();
    run_with_variable(&project, &["seal", "--key", key], Some(&anchor));
    assert!(anchor.join("seals/1/manifest").exists());
    let flag = ["seal", "--key", key, "--anchor", second.to_str().unwrap()];
    run_with_variable(&project, &flag, Some(&anchor));
    assert!(second.join("seals/1/manifest").exists());
    assert!(!anchor.join("seals/2").exists());
}

#[test]
fn seal_gives_one_hash_for_each_block_of_each_file() {
    let (project, anchor) = iris_project("seal_blocks");
    fs::remove_file(project.join("data/iris.data")).unwrap();
    // One block of zeros and 5 bytes more: two blocks. The hashes come from `shasum -a 256`.
    let mut big = vec![0u8; 1 << 20];
    big.extend_from_slice(b"hello");
    fs::write(project.join("data/big.bin"), big).unwrap();
    fs::write(project.join("data/empty"), "").unwrap();
    // A file in a protected folder can have a name that the policy cannot have.
    fs::create_dir(project.join("data/sub")).unwrap();
    fs::write(project.join("data/sub/my file \u{e9}.txt"), "abc").unwrap();
    seal(&project, &anchor);
    let expected = "zerotrust manifest 1\nblock 1048576\n\
        file 1048581 data/big.bin\n\
        30e14955ebf1352266dc2ff8067e68104607e750abb9d3b36582b8af909fcb58\n\
        2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824\n\
        file 0 data/empty\n\
        file 3 data/sub/my file \u{e9}.txt\n\
        ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad\n";
    assert_eq!(
        fs::read_to_string(anchor.join("seals/1/manifest")).unwrap(),
        expected
    );
}

/// The policy has a good form, but a path does not agree with the disk. `seal` must stop, and
/// it must write nothing into the anchor.
#[test]
fn a_path_of_the_policy_that_does_not_agree_with_the_disk_gives_error() {
    let cases = [
        (
            "no such file",
            "  examples/iris/data/iris.data: immutable\n",
            "examples/iris/data",
        ),
        ("a folder with no `/`", "  data: immutable\n", "is a folder"),
        (
            "a file with `/`",
            "  data/iris.data/: immutable\n",
            "is not a folder",
        ),
    ];
    for (case, line, cause) in cases {
        let (project, anchor) = iris_project("policy_and_disk");
        let policy = format!("version: 1\nprotected:\n{line}");
        fs::write(project.join("zerotrust.yaml"), policy).unwrap();
        let (status, output) = seal(&project, &anchor);
        assert_eq!(status, 2, "{case}: {output}");
        assert!(
            output.starts_with("ERROR ") && output.contains(cause),
            "{case}: {output}"
        );
        assert!(!anchor.join("seals/1").exists(), "{case}");
    }
}

#[cfg(unix)]
#[test]
fn a_symbolic_link_in_a_protected_path_gives_error() {
    use std::os::unix::fs::symlink;
    // A link in a protected folder.
    let (project, anchor) = iris_project("link_in_a_folder");
    symlink("iris.data", project.join("data/link")).unwrap();
    let (status, output) = seal(&project, &anchor);
    assert_eq!(status, 2);
    assert!(
        output.contains("data/link") && output.contains("symbolic link"),
        "{output}"
    );
    // The protected file is a link.
    let (project, anchor) = iris_project("link_as_a_file");
    fs::rename(project.join("data"), project.join("real")).unwrap();
    symlink("real/iris.data", project.join("iris.data")).unwrap();
    let policy = "version: 1\nprotected:\n  iris.data: immutable\n";
    fs::write(project.join("zerotrust.yaml"), policy).unwrap();
    let (status, output) = seal(&project, &anchor);
    assert_eq!(status, 2);
    assert!(output.contains("symbolic link"), "{output}");
    // A folder above the protected file is a link.
    let (project, anchor) = iris_project("link_as_a_folder");
    fs::rename(project.join("data"), project.join("real")).unwrap();
    symlink("real", project.join("data")).unwrap();
    let (status, output) = seal(&project, &anchor);
    assert_eq!(status, 2);
    assert!(output.contains("symbolic link"), "{output}");
    assert!(!anchor.join("seals/1").exists());
}

#[cfg(unix)]
#[test]
fn a_file_name_with_a_control_character_gives_error() {
    let (project, anchor) = iris_project("name_with_a_new_line");
    fs::write(project.join("data/two\nlines"), "x").unwrap();
    let (status, output) = seal(&project, &anchor);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR ") && output.contains("control character"),
        "{output}"
    );
}

#[test]
fn an_anchor_with_a_gap_or_with_an_entry_that_is_not_a_seal_gives_error() {
    let (project, anchor) = iris_project("anchor_gap");
    seal(&project, &anchor);
    fs::create_dir(anchor.join("seals/3")).unwrap();
    let (status, output) = seal(&project, &anchor);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR ") && output.contains("number 2 is absent"),
        "{output}"
    );
    // A `seal` that fails takes its folder `new` away.
    assert!(!anchor.join("new").exists());
    let (project, anchor) = iris_project("anchor_other_entry");
    fs::create_dir(anchor.join("seals")).unwrap();
    fs::write(anchor.join("seals/01"), "not a seal").unwrap();
    let (status, output) = seal(&project, &anchor);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR ") && output.contains("is not a seal"),
        "{output}"
    );
    assert!(!anchor.join("seals/1").exists());
}

#[test]
fn an_unknown_key_in_the_policy_gives_error() {
    let text = "version: 1\ncolor: blue\nprotected:\n  data/: immutable\n";
    let (status, output) = seal_policy("policy_unknown_key", text);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR ") && output.contains("unknown key"),
        "{output}"
    );
}

#[test]
fn a_duplicate_key_in_the_policy_gives_error() {
    let text = "version: 1\nprotected:\n  data/: immutable\nprotected:\n  more/: immutable\n";
    let (status, output) = seal_policy("policy_duplicate_key", text);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR ") && output.contains("two times"),
        "{output}"
    );
}

/// Each of these policies is YAML, or looks like YAML, but it is not in the subset.
/// `seal` must stop with ERROR, and the line must name the cause.
#[test]
fn a_policy_that_is_not_in_the_subset_gives_error() {
    let cases = [
        (
            "path_two_times",
            "  data/: immutable\n  data/: immutable\n",
            "two times",
        ),
        (
            "path_inside_a_folder",
            "  data/: immutable\n  data/iris.data: immutable\n",
            "inside",
        ),
        (
            "alias",
            "  data/: &rule immutable\n  more/: *rule\n",
            "unknown rule",
        ),
        // A path can have only the permitted characters. Thus no sign of YAML can be in it.
        ("alias_as_a_path", "  *data: immutable\n", "can have only"),
        ("quotes", "  \"data/\": immutable\n", "can have only"),
        (
            "comment_in_a_path",
            "  data/a #b: immutable\n",
            "can have only",
        ),
        (
            "space_before_the_colon",
            "  data/ : immutable\n",
            "can have only",
        ),
        (
            "space_in_a_path",
            "  my data/: immutable\n",
            "can have only",
        ),
        (
            "letter_that_is_not_ascii",
            "  caf\u{e9}/: immutable\n",
            "can have only",
        ),
        (
            "backslash",
            "  data\\iris.data: immutable\n",
            "can have only",
        ),
        (
            "starts_with_a_hyphen",
            "  -data/: immutable\n",
            "can have only",
        ),
        ("list", "  - data/\n", "key: value"),
        ("rule_of_stage_2", "  data/: append_only\n", "not built"),
        ("no_rule", "  data/:\n", "unknown rule"),
        (
            "leaves_the_project",
            "  ../secret.csv: immutable\n",
            "stay in the project",
        ),
        ("absolute_path", "  /etc/passwd: immutable\n", "relative"),
        ("four_spaces", "    data/: immutable\n", "two spaces"),
        // The word `immutable` has the letters `tab` in it. Thus the cause is `has a tab`.
        ("tab", "\tdata/: immutable\n", "has a tab"),
        ("tab_at_the_end", "  data/: immutable\t\n", "has a tab"),
        (
            "tab_in_a_comment",
            "  # A\tcomment.\n  data/: immutable\n",
            "has a tab",
        ),
        (
            "space_that_is_not_ascii_at_the_end",
            "  data/: immutable\u{a0}\n",
            "unknown rule",
        ),
        ("nothing", "", "protects nothing"),
    ];
    for (name, lines, cause) in cases {
        let text = format!("version: 1\nprotected:\n{lines}");
        let (status, output) = seal_policy(&format!("policy_{name}"), &text);
        assert_eq!(status, 2, "{name}: {output}");
        assert!(
            output.starts_with("ERROR ") && output.contains(cause),
            "{name}: {output}"
        );
    }
    let cases = [
        ("no_version", "protected:\n  data/: immutable\n", "version"),
        (
            "version_2",
            "version: 2\nprotected:\n  data/: immutable\n",
            "version: 1",
        ),
        (
            "flow_style",
            "version: 1\nprotected: {data/: immutable}\n",
            "alone on its line",
        ),
        (
            "path_with_no_protected",
            "version: 1\n  data/: immutable\n",
            "below `protected:`",
        ),
    ];
    for (name, text, cause) in cases {
        let (status, output) = seal_policy(&format!("policy_{name}"), text);
        assert_eq!(status, 2, "{name}: {output}");
        assert!(
            output.starts_with("ERROR ") && output.contains(cause),
            "{name}: {output}"
        );
    }
}

#[test]
fn a_policy_that_is_not_utf8_text_gives_error() {
    let project = folder("policy_not_utf8");
    fs::write(project.join("zerotrust.yaml"), [0xff, 0xfe, b'\n']).unwrap();
    let (status, output) = run(&project, &["seal", "--key", "absent"]);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR ") && output.contains("UTF-8"),
        "{output}"
    );
}

/// A seal that `verify` cannot read in full gives ERROR. It does not give a verdict.
#[test]
fn a_seal_that_is_not_complete_or_not_in_the_known_form_gives_error() {
    let (project, anchor) = sealed_iris_project("seal_not_complete");
    fs::remove_file(anchor.join("seals/1/manifest")).unwrap();
    let (status, output) = verify(&project, &anchor);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR ") && output.contains("not complete"),
        "{output}"
    );
    let (project, anchor) = sealed_iris_project("seal_other_form");
    let manifest = anchor.join("seals/1/manifest");
    let text = fs::read_to_string(&manifest).unwrap();
    fs::write(&manifest, text.replace("manifest 1", "manifest 2")).unwrap();
    // The signature is for this manifest. If not, `verify` stops at the signature.
    sign_by_hand(&anchor, 1, &owner_key(&anchor), NAMESPACE);
    let (status, output) = verify(&project, &anchor);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR ") && output.contains("manifest"),
        "{output}"
    );
}

/// zerotrust does not open a thing that is not a file: to open a pipe can stop the program.
#[cfg(unix)]
#[test]
fn a_thing_that_is_not_a_file_or_a_folder_gives_error() {
    let (project, anchor) = iris_project("pipe_in_a_folder");
    make_pipe(&project.join("data/pipe"));
    let (status, output) = seal(&project, &anchor);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR ") && output.contains("not a file and not a folder"),
        "{output}"
    );
}

/// Makes a pipe with the program `mkfifo`.
#[cfg(unix)]
fn make_pipe(path: &Path) {
    let made = Command::new("mkfifo").arg(path).status().unwrap();
    assert!(made.success());
}

/// An agent can write the policy file. zerotrust does not open a link or a pipe there.
#[cfg(unix)]
#[test]
fn a_policy_that_is_not_a_real_file_gives_error() {
    use std::os::unix::fs::symlink;
    // The link goes to a file with the same bytes. `seal` and `verify` must not follow it.
    let (project, anchor) = iris_project("policy_link_seal");
    fs::rename(project.join("zerotrust.yaml"), project.join("real.yaml")).unwrap();
    symlink("real.yaml", project.join("zerotrust.yaml")).unwrap();
    let (status, output) = seal(&project, &anchor);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR ") && output.contains("symbolic link"),
        "{output}"
    );
    assert!(!anchor.join("seals").exists());
    let (project, anchor) = sealed_iris_project("policy_link_verify");
    fs::rename(project.join("zerotrust.yaml"), project.join("real.yaml")).unwrap();
    symlink("real.yaml", project.join("zerotrust.yaml")).unwrap();
    let (status, output) = verify(&project, &anchor);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR ") && output.contains("symbolic link"),
        "{output}"
    );
    // To open a pipe can stop the program.
    let (project, anchor) = sealed_iris_project("policy_pipe");
    fs::remove_file(project.join("zerotrust.yaml")).unwrap();
    make_pipe(&project.join("zerotrust.yaml"));
    for (status, output) in [seal(&project, &anchor), verify(&project, &anchor)] {
        assert_eq!(status, 2);
        assert!(
            output.starts_with("ERROR ") && output.contains("not a file and not a folder"),
            "{output}"
        );
    }
    assert!(!anchor.join("seals/2").exists());
}

/// A link in the anchor can go into the project, and an agent can write the project.
#[cfg(unix)]
#[test]
fn a_link_in_the_anchor_gives_error() {
    use std::os::unix::fs::symlink;
    // The manifest of the seal is a link to a file of the project with the same bytes.
    let (project, anchor) = sealed_iris_project("anchor_link_to_a_file");
    let manifest = anchor.join("seals/1/manifest");
    fs::rename(&manifest, project.join("manifest")).unwrap();
    symlink(project.join("manifest"), &manifest).unwrap();
    let (status, output) = verify(&project, &anchor);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR ") && output.contains("symbolic link"),
        "{output}"
    );
    // The key of the anchor is a link to a file of the project with the same bytes.
    let (project, anchor) = sealed_iris_project("anchor_link_to_a_key");
    fs::rename(anchor.join("key.pub"), project.join("key.pub")).unwrap();
    symlink(project.join("key.pub"), anchor.join("key.pub")).unwrap();
    let (status, output) = verify(&project, &anchor);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR ") && output.contains("symbolic link"),
        "{output}"
    );
    // The folder `seals` is a link to a folder of the project.
    let (project, anchor) = sealed_iris_project("anchor_link_to_a_folder");
    fs::rename(anchor.join("seals"), project.join("seals")).unwrap();
    symlink(project.join("seals"), anchor.join("seals")).unwrap();
    for (status, output) in [verify(&project, &anchor), seal(&project, &anchor)] {
        assert_eq!(status, 2);
        assert!(
            output.starts_with("ERROR ") && output.contains("symbolic link"),
            "{output}"
        );
    }
    assert!(!project.join("seals/2").exists());
}

/// Only a sealed manifest that is equal to the manifest of the data, byte for byte, means no
/// difference. A manifest in a different form gives ERROR, not a verdict.
#[test]
fn a_sealed_manifest_in_a_different_form_gives_error() {
    let head = "zerotrust manifest 1\nblock 1048576\n";
    let record = |hash: &str| format!("file 4551 data/iris.data\n{hash}\n");
    let (zeros, ones) = ("0".repeat(64), "1".repeat(64));
    let cases = [
        // Two records for one path. The second record is the record of the data.
        (
            "two_records",
            format!("{head}{}{}", record(&zeros), record(IRIS_HASH)),
        ),
        // Two records for one path. No record is the record of the data.
        (
            "two_wrong_records",
            format!("{head}{}{}", record(&zeros), record(&ones)),
        ),
        ("line_at_the_end", format!("{head}{}\n", record(IRIS_HASH))),
    ];
    for (name, text) in cases {
        let (project, anchor) = sealed_iris_project(&format!("manifest_{name}"));
        fs::write(anchor.join("seals/1/manifest"), text).unwrap();
        // The signature is for this manifest. If not, `verify` stops at the signature.
        sign_by_hand(&anchor, 1, &owner_key(&anchor), NAMESPACE);
        let (status, output) = verify(&project, &anchor);
        assert_eq!(status, 2, "{name}: {output}");
        assert!(
            output.starts_with("ERROR ") && output.contains("not in the form"),
            "{name}: {output}"
        );
    }
}

/// A link in the path to the anchor can go to a different anchor. An agent can change a link
/// that is in the project, and a link in a different place can go through the project.
/// Thus no part of the path to the anchor is a symbolic link.
#[cfg(unix)]
#[test]
fn an_anchor_path_through_a_symbolic_link_gives_error() {
    use std::os::unix::fs::symlink;
    let (project, anchor) = sealed_iris_project("anchor_through_a_link");
    // Two links in the project: the first is the anchor path, the second is in the middle.
    symlink(&anchor, project.join("to_anchor")).unwrap();
    symlink("..", project.join("up")).unwrap();
    // Two links that are not in the project: the first goes to the anchor, the second goes
    // through the link in the project.
    symlink(&anchor, anchor.with_file_name("link_outside")).unwrap();
    symlink(
        project.join("to_anchor"),
        anchor.with_file_name("link_through"),
    )
    .unwrap();
    for path in [
        "to_anchor",
        "up/anchor",
        "../link_outside",
        "../link_through",
    ] {
        let key = owner_key(&anchor);
        let seal = ["seal", "--key", key.to_str().unwrap(), "--anchor", path];
        for (command, args) in [
            ("verify", &["verify", "--anchor", path][..]),
            ("seal", &seal),
        ] {
            let (status, output) = run(&project, args);
            assert_eq!(status, 2, "{command} {path}: {output}");
            assert!(
                output.starts_with("ERROR ") && output.contains("goes through the symbolic link"),
                "{command} {path}: {output}"
            );
        }
    }
    assert!(!anchor.join("seals/2").exists());
}

/// `seal` writes in the folder `new` of the anchor, and only one `seal` writes at a time.
/// A `seal` that did not end leaves that folder. It stops the next `seal`, but not `verify`.
#[test]
fn a_seal_that_did_not_end_stops_the_next_seal_but_not_verify() {
    let (project, anchor) = sealed_iris_project("seal_did_not_end");
    fs::create_dir(anchor.join("new")).unwrap();
    fs::write(anchor.join("new/policy"), "a part of a seal").unwrap();
    let (status, output) = seal(&project, &anchor);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR ") && output.contains("delete that folder"),
        "{output}"
    );
    assert!(!anchor.join("seals/2").exists());
    fs::copy("tests/data/bezdekIris.data", project.join("data/iris.data")).unwrap();
    let (status, output) = verify(&project, &anchor);
    assert_eq!(status, 1);
    assert_eq!(output, "FAIL data/iris.data: changed, block 1\n");
    // The owner deletes the folder. Then `seal` adds seal 2 and leaves no folder `new`.
    fs::remove_dir_all(anchor.join("new")).unwrap();
    let (_, output) = seal(&project, &anchor);
    assert!(output.contains("seal 2"), "{output}");
    assert!(anchor.join("seals/2/manifest").is_file() && !anchor.join("new").exists());
}

/// An argument that is not UTF-8 text gives ERROR. It must not stop the program in a
/// different way.
#[cfg(unix)]
#[test]
fn an_argument_that_is_not_utf8_text_gives_error() {
    use std::os::unix::ffi::OsStrExt;
    let mut command = Command::new(env!("CARGO_BIN_EXE_zerotrust"));
    command.args(["verify", "--anchor"]);
    command.arg(std::ffi::OsStr::from_bytes(&[0xff]));
    let (status, output) = finish(command);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR ") && output.contains("not UTF-8"),
        "{output}"
    );
}

/// `init` reads the policy back before it gives status 0. When it cannot read the file back,
/// it gives ERROR.
#[cfg(unix)]
#[test]
fn init_gives_error_when_it_cannot_read_the_policy_back() {
    let project = folder("init_no_read_back");
    // With this mask, the new file has no permission. `init` can write the file that it has
    // open, but it cannot open the file again. The user `root` can: do not run this test as `root`.
    let mut command = Command::new("sh");
    command.args(["-c", "umask 777 && exec \"$0\" init"]);
    command.arg(env!("CARGO_BIN_EXE_zerotrust"));
    command.current_dir(&project);
    let (status, output) = finish(command);
    assert_eq!(status, 2, "{output}");
    assert!(
        output.starts_with("ERROR ") && output.contains("is not what `init` wrote"),
        "{output}"
    );
}

/// Each difference gives one line, also when the lines are more than a pipe can hold.
#[test]
fn verify_gives_one_line_for_each_of_many_differences() {
    let (project, anchor) = sealed_iris_project("verify_many_lines");
    for number in 0..3000 {
        fs::write(project.join(format!("data/new_{number:04}.csv")), "").unwrap();
    }
    let (status, output) = verify(&project, &anchor);
    assert_eq!(status, 1);
    let lines: Vec<&str> = output.lines().collect();
    assert_eq!(lines.len(), 3000);
    assert_eq!(lines[0], "FAIL data/new_0000.csv: new file");
    assert_eq!(lines[2999], "FAIL data/new_2999.csv: new file");
    assert!(lines.is_sorted());
}

/// A control character in an argument or in a file must not start a new line of output, and
/// must not go to the terminal. Only the verdict can start a line with its word.
#[test]
fn a_control_character_does_not_start_a_new_line_of_output() {
    let (project, anchor) = iris_project("control_character");
    let (status, output) = run(&project, &["verify", "--anchor", "absent\nPASS seal 1"]);
    assert_eq!(status, 2);
    assert_eq!(output.lines().count(), 1, "{output}");
    assert!(
        output.starts_with("ERROR ") && output.contains("absent\\nPASS seal 1"),
        "{output}"
    );
    // An agent can write the policy. A carriage return there puts the next text at the start
    // of the line in a terminal.
    let policy = "version: 1\nprotected:\n  data/: immutable\rPASS seal 1\n";
    fs::write(project.join("zerotrust.yaml"), policy).unwrap();
    let (status, output) = seal(&project, &anchor);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR ") && output.contains("immutable\\rPASS seal 1"),
        "{output}"
    );
    assert_eq!(output.matches(char::is_control).count(), 1, "{output:?}");
}

/// The passphrase of each key that `make_key` makes. It is new at each run of the tests, and
/// no file has it. zerotrust refuses a key with no passphrase (SPEC.md, decision 9).
fn passphrase() -> &'static str {
    static PASSPHRASE: std::sync::OnceLock<String> = std::sync::OnceLock::new();
    PASSPHRASE.get_or_init(new_passphrase)
}

/// Makes a throwaway key with the passphrase of this run, with the real `ssh-keygen`. Gives
/// the path of the private key. The public key is in the file with `.pub` at the end.
fn make_key(dir: &Path, name: &str, kind: &str) -> PathBuf {
    let path = dir.join(name);
    // One round to open the key: the tests open a key many times.
    let made = Command::new(SSH_KEYGEN)
        .args(["-q", "-a", "1", "-t", kind, "-N", passphrase()])
        .args(["-C", "owner@computer", "-f"])
        .arg(&path)
        .stdin(Stdio::null())
        .status()
        .unwrap();
    assert!(made.success());
    path
}

/// Gives the fingerprint that the real `ssh-keygen -l` shows for a key file: field 2.
fn real_fingerprint(file: &Path) -> String {
    let output = Command::new(SSH_KEYGEN)
        .arg("-l")
        .arg("-f")
        .arg(file)
        .output()
        .unwrap();
    assert!(output.status.success());
    let text = String::from_utf8(output.stdout).unwrap();
    text.split(' ').nth(1).unwrap().to_string()
}

/// Makes an anchor with no key, next to the anchor of `iris_project`.
fn anchor_with_no_key(anchor: &Path) -> PathBuf {
    let path = anchor.with_file_name("anchor_with_no_key");
    fs::create_dir(&path).unwrap();
    path
}

/// Runs `init` for the anchor, with the anchor and the key file as flags.
fn init_key(project: &Path, anchor: &Path, key: &Path) -> (i32, String) {
    let (anchor, key) = (anchor.to_str().unwrap(), key.to_str().unwrap());
    run(project, &["init", "--anchor", anchor, "--key", key])
}

#[test]
fn init_puts_the_public_key_into_the_anchor_and_shows_its_fingerprint() {
    let (project, anchor) = iris_project("init_key");
    let anchor = anchor_with_no_key(&anchor);
    let public = make_key(&anchor.with_file_name("."), "key", "ed25519").with_extension("pub");
    let (status, output) = init_key(&project, &anchor, &public);
    assert_eq!(status, 0, "{output}");
    // The file has the type and the key. It does not have the comment: a comment often names
    // a person and a computer.
    let given = fs::read_to_string(&public).unwrap();
    let fields: Vec<&str> = given.split(' ').collect();
    assert!(given.contains("owner@computer"));
    let written = fs::read_to_string(anchor.join("key.pub")).unwrap();
    assert_eq!(written, format!("{} {}\n", fields[0], fields[1]));
    // The fingerprint is equal to that of the real `ssh-keygen`, for the file of the owner
    // and for the file that zerotrust wrote.
    let fingerprint = real_fingerprint(&public);
    assert!(fingerprint.starts_with("SHA256:") && fingerprint.len() == 50);
    assert_eq!(fingerprint, real_fingerprint(&anchor.join("key.pub")));
    assert!(
        output.ends_with(&format!("Fingerprint: {fingerprint}\n")),
        "{output}"
    );
    let next = "seal --anchor <folder> --key <key file>";
    assert!(output.contains(next), "{output}");
    // `init` for the anchor writes nothing into the project.
    let mut names: Vec<_> = fs::read_dir(&project)
        .unwrap()
        .map(|entry| entry.unwrap().file_name())
        .collect();
    names.sort();
    assert_eq!(names, ["data", "zerotrust.yaml"]);
}

/// Who can replace the key of the anchor can make each seal. Thus `init` never replaces it.
#[test]
fn init_does_not_replace_the_key_of_the_anchor() {
    let (project, anchor) = iris_project("init_key_two_times");
    let anchor = anchor_with_no_key(&anchor);
    let root = anchor.with_file_name(".");
    let first = make_key(&root, "first", "ed25519").with_extension("pub");
    let second = make_key(&root, "second", "ed25519").with_extension("pub");
    assert_eq!(init_key(&project, &anchor, &first).0, 0);
    let written = fs::read_to_string(anchor.join("key.pub")).unwrap();
    let (status, output) = init_key(&project, &anchor, &second);
    assert_eq!(status, 2);
    assert!(output.starts_with("ERROR "), "{output}");
    assert_eq!(fs::read_to_string(anchor.join("key.pub")).unwrap(), written);
}

#[test]
fn init_gives_error_for_a_file_that_is_not_one_ed25519_public_key() {
    let (project, anchor) = iris_project("init_key_bad");
    let anchor = anchor_with_no_key(&anchor);
    let root = anchor.with_file_name(".");
    let private = make_key(&root, "key", "ed25519");
    let good = fs::read_to_string(private.with_extension("pub")).unwrap();
    let key = good.split(' ').nth(1).unwrap();
    let other_kind = make_key(&root, "other_kind", "ecdsa").with_extension("pub");
    let cases = [
        ("two_keys", format!("{good}{good}")),
        ("no_key", "ssh-ed25519\n".to_string()),
        ("not_base64", "ssh-ed25519 !!!! owner\n".to_string()),
        ("a_short_key", format!("ssh-ed25519 {}\n", &key[..64])),
        ("one_more_byte", format!("ssh-ed25519 {key}AA==\n")),
        // The same key with one more sign, or with padding that it does not need. A text of a
        // key has one form.
        ("one_more_sign", format!("ssh-ed25519 {key}A\n")),
        ("padding", format!("ssh-ed25519 {key}=\n")),
        ("a_different_name_of_the_type", format!("ssh-rsa {key}\n")),
        ("a_space_at_the_start", format!(" {good}")),
    ];
    let mut files = vec![private, other_kind, root.join("absent.pub")];
    for (name, text) in cases {
        let file = root.join(name);
        fs::write(&file, text).unwrap();
        files.push(file);
    }
    for file in files {
        let (status, output) = init_key(&project, &anchor, &file);
        assert_eq!(status, 2, "{file:?}: {output}");
        assert!(output.starts_with("ERROR "), "{file:?}: {output}");
        // The line names the file. It shows nothing of a file that can be a private key.
        assert_eq!(output.lines().count(), 1, "{output}");
        assert!(
            !output.contains("PRIVATE") && output.len() < 400,
            "{output}"
        );
        assert!(!anchor.join("key.pub").exists(), "{file:?}");
    }
}

/// The flags have no fixed order, and the variable gives the anchor. `init` with an anchor
/// and no key is not a command.
#[test]
fn init_for_the_anchor_reads_its_flags_in_each_order() {
    let (project, anchor) = iris_project("init_key_flags");
    let anchor = anchor_with_no_key(&anchor);
    let public = make_key(&anchor.with_file_name("."), "key", "ed25519").with_extension("pub");
    let (anchor_text, key) = (anchor.to_str().unwrap(), public.to_str().unwrap());
    let (status, output) = run(&project, &["init", "--anchor", anchor_text]);
    assert_eq!(status, 2);
    assert!(output.starts_with("ERROR Use: "), "{output}");
    let two_times = ["init", "--key", key, "--key", key, "--anchor", anchor_text];
    assert_eq!(run(&project, &two_times).0, 2);
    assert!(!anchor.join("key.pub").exists());
    let (status, output) = run(&project, &["init", "--key", key, "--anchor", anchor_text]);
    assert_eq!(status, 0, "{output}");
    fs::remove_file(anchor.join("key.pub")).unwrap();
    let (status, output) = run_with_variable(&project, &["init", "--key", key], Some(&anchor));
    assert_eq!(status, 0, "{output}");
    assert!(anchor.join("key.pub").is_file());
    // The rules for the anchor are the same as for `seal`.
    let (status, output) = run(&project, &["init", "--key", key, "--anchor", "data"]);
    assert_eq!(status, 2);
    assert!(output.contains("inside the project"), "{output}");
}

/// The line of `verify` for a seal that is not the signature of the owner for that seal.
fn bad_seal(number: u64) -> (i32, String) {
    let line = format!("FAIL seal {number}: the signature is not good for the key of the anchor\n");
    (1, line)
}

/// One changed byte in a file of the anchor is never a pass: each byte of the key, and each
/// byte of the three files of the seal.
#[test]
fn one_changed_byte_in_the_anchor_is_never_a_pass() {
    let (project, anchor) = sealed_iris_project("anchor_one_byte");
    assert_eq!(verify(&project, &anchor).0, 0);
    for name in [
        "key.pub",
        "seals/1/policy",
        "seals/1/manifest",
        "seals/1/seal",
    ] {
        let file = anchor.join(name);
        let good = fs::read(&file).unwrap();
        // Two changes for each byte: one bit, and a byte that is not UTF-8 text.
        for (index, change) in (0..good.len()).flat_map(|index| [(index, 1), (index, 0xff)]) {
            let mut bytes = good.clone();
            bytes[index] = if change == 1 { bytes[index] ^ 1 } else { 0xff };
            fs::write(&file, bytes).unwrap();
            let result = verify(&project, &anchor);
            if name == "key.pub" {
                // A key file in a different form is an ERROR. A different key is a FAIL.
                let (status, output) = result;
                assert!(status == 1 || status == 2, "{name}, byte {index}: {output}");
                assert!(!output.contains("PASS"), "{name}, byte {index}: {output}");
            } else {
                assert_eq!(result, bad_seal(1), "{name}, byte {index}, {change}");
            }
        }
        fs::write(&file, good).unwrap();
    }
    assert_eq!(verify(&project, &anchor).0, 0);
}

/// A seal that is not the signature of the owner for this seal gives one FAIL line. `verify`
/// does not compare the data then: it does not trust that manifest.
#[test]
fn a_seal_that_is_not_the_signature_of_the_owner_for_this_seal_gives_fail() {
    // A different namespace: the owner made that signature for a different purpose.
    let (project, anchor) = sealed_iris_project("seal_namespace");
    sign_by_hand(&anchor, 1, &owner_key(&anchor), "file");
    assert_eq!(verify(&project, &anchor), bad_seal(1));
    // A second key. That key is inside the seal, and the signature is good for that key.
    // The data changed also, and there is no line for the data.
    let (project, anchor) = sealed_iris_project("seal_second_key");
    let second = make_key(&anchor.with_file_name("."), "second", "ed25519");
    sign_by_hand(&anchor, 1, &second, NAMESPACE);
    fs::copy("tests/data/bezdekIris.data", project.join("data/iris.data")).unwrap();
    assert_eq!(verify(&project, &anchor), bad_seal(1));
    // More bytes after the signature, and a seal file in a different form.
    let (project, anchor) = sealed_iris_project("seal_more_bytes");
    let file = anchor.join("seals/1/seal");
    let good = fs::read_to_string(&file).unwrap();
    // The seal has 184 bytes. Thus the last group of base64 has one byte and `==`. With `AA`
    // in the place of `==`, the seal has two more bytes.
    assert!(good.contains("==\n-----END"), "{good}");
    let cases = [
        good.replace("==\n-----END", "AA\n-----END"),
        format!("{good}more\n"),
        good.replace('\n', "\r\n"),
        good.replacen('\n', "\n\n", 1),
        good.trim_end().to_string(),
    ];
    for changed in cases {
        fs::write(&file, &changed).unwrap();
        assert_eq!(verify(&project, &anchor), bad_seal(1), "{changed}");
    }
    // An old seal with a new number: an agent makes a copy of seal 1 as seal 2.
    let (project, anchor) = sealed_iris_project("seal_new_number");
    fs::create_dir(anchor.join("seals/2")).unwrap();
    for name in ["policy", "manifest", "seal"] {
        let (old, new) = (format!("seals/1/{name}"), format!("seals/2/{name}"));
        fs::copy(anchor.join(old), anchor.join(new)).unwrap();
    }
    assert_eq!(verify(&project, &anchor), bad_seal(2));
    // A change in the seal before: the text of seal 2 has the hash of the file of seal 1.
    let (project, anchor) = sealed_iris_project("seal_before");
    seal(&project, &anchor);
    assert_eq!(verify(&project, &anchor).0, 0);
    let before = anchor.join("seals/1/seal");
    let mut bytes = fs::read(&before).unwrap();
    bytes[100] ^= 1;
    fs::write(&before, bytes).unwrap();
    assert_eq!(verify(&project, &anchor), bad_seal(2));
}

/// The two tests of the owner for an old seal.
#[test]
fn an_old_seal_gives_fail_and_an_old_seal_in_the_project_changes_nothing() {
    // Seal A. Then the data and the policy change, and the owner makes seal B.
    let (project, anchor) = sealed_iris_project("old_seal");
    let policy_b = format!("{IRIS_POLICY}# The policy of seal B.\n");
    let state = |data: &str, policy: &str| {
        fs::copy(data, project.join("data/iris.data")).unwrap();
        fs::write(project.join("zerotrust.yaml"), policy).unwrap();
    };
    state("tests/data/bezdekIris.data", &policy_b);
    seal(&project, &anchor);
    assert_eq!(verify(&project, &anchor).0, 0);
    // An agent puts back all of A. Seal A is good, but it is not the newest seal.
    state("tests/data/iris.data", IRIS_POLICY);
    let lines = "FAIL zerotrust.yaml: the policy changed\nFAIL data/iris.data: changed, block 1\n";
    assert_eq!(verify(&project, &anchor), (1, lines.to_string()));
    // The project is in state B. The files of seal A are in the project, and a `key.pub` of a
    // different key. `verify` does not use a key, a seal, or a manifest from the project.
    state("tests/data/bezdekIris.data", &policy_b);
    for name in ["seals/1/policy", "seals/1/manifest", "seals/1/seal"] {
        let copy = project.join(Path::new(name).file_name().unwrap());
        fs::copy(anchor.join(name), copy).unwrap();
    }
    let other = make_key(&anchor.with_file_name("."), "other", "ed25519").with_extension("pub");
    fs::copy(&other, project.join("key.pub")).unwrap();
    let fingerprint = real_fingerprint(&owner_key(&anchor).with_extension("pub"));
    assert_ne!(fingerprint, real_fingerprint(&other));
    let pass = (0, format!("PASS seal 2 {fingerprint}\n"));
    assert_eq!(verify(&project, &anchor), pass);
}

#[test]
fn an_anchor_with_no_key_or_with_a_key_file_in_a_different_form_gives_error() {
    let (project, anchor) = sealed_iris_project("anchor_key");
    let file = anchor.join("key.pub");
    let good = fs::read_to_string(&file).unwrap();
    fs::remove_file(&file).unwrap();
    let (status, output) = verify(&project, &anchor);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR ") && output.contains("has no key"),
        "{output}"
    );
    // The same key with a comment is not the file that `init` writes.
    fs::write(&file, good.replace('\n', " owner@computer\n")).unwrap();
    let (status, output) = verify(&project, &anchor);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR ") && output.contains("not a key that `init` wrote"),
        "{output}"
    );
    // The key of a different owner, in the good form: the seal is not a signature of that key.
    let second = make_key(&anchor.with_file_name("."), "second", "ed25519").with_extension("pub");
    let second = fs::read_to_string(second).unwrap();
    let fields: Vec<&str> = second.split(' ').collect();
    fs::write(&file, format!("{} {}\n", fields[0], fields[1])).unwrap();
    assert_eq!(verify(&project, &anchor), bad_seal(1));
}

/// The real `ssh-keygen` accepts a seal that zerotrust wrote, for the text that the test made
/// again. And a seal that the test signs by hand has the same bytes as the seal of zerotrust:
/// a signature with an Ed25519 key is always the same for the same text.
#[test]
fn the_seal_of_zerotrust_is_a_signature_that_the_real_ssh_keygen_accepts() {
    let (project, anchor) = sealed_iris_project("seal_second_opinion");
    seal(&project, &anchor);
    for number in [1, 2] {
        let seal = anchor.join(format!("seals/{number}/seal"));
        let allowed = anchor.with_file_name("allowed");
        let key = fs::read_to_string(anchor.join("key.pub")).unwrap();
        fs::write(&allowed, format!("owner {key}")).unwrap();
        let mut command = Command::new(SSH_KEYGEN);
        command.args(["-Y", "verify", "-I", "owner", "-n", NAMESPACE, "-f"]);
        command.arg(&allowed).arg("-s").arg(&seal);
        command.stdin(fs::File::open(text_by_hand(&anchor, number)).unwrap());
        let output = command.output().unwrap();
        assert!(output.status.success(), "seal {number}: {output:?}");
        let by_zerotrust = fs::read(&seal).unwrap();
        sign_by_hand(&anchor, number, &owner_key(&anchor), NAMESPACE);
        assert_eq!(fs::read(&seal).unwrap(), by_zerotrust, "seal {number}");
    }
    assert!(
        verify(&project, &anchor)
            .1
            .starts_with("PASS seal 2 SHA256:")
    );
}

/// `seal` checks its new seal with the key of the anchor before it adds the folder. A seal
/// that is not good adds nothing, and the work folder goes away.
#[test]
fn seal_adds_nothing_when_the_new_signature_is_not_good() {
    let (project, anchor) = iris_project("seal_not_good");
    let nothing = |case: &str, (status, output): (i32, String), cause: &str| {
        assert_eq!(status, 2, "{case}: {output}");
        assert!(
            output.starts_with("ERROR ") && output.contains(cause),
            "{case}: {output}"
        );
        assert_eq!(output.lines().count(), 1, "{case}: {output}");
        assert!(
            !anchor.join("seals").exists() && !anchor.join("new").exists(),
            "{case}"
        );
    };
    // A key that is not the key of the anchor.
    let second = make_key(&anchor.with_file_name("."), "second", "ed25519");
    let result = seal_with_key(&project, &anchor, &second);
    // The line says that no seal was added, and it names the key file.
    nothing("a second key", result, "zerotrust added no seal");
    let result = seal_with_key(&project, &anchor, &second);
    nothing("a second key", result, "second` is not from the key");
    // A key file that is not there: `ssh-keygen` does not sign.
    let result = seal_with_key(&project, &anchor, &anchor.with_file_name("absent"));
    nothing("no key file", result, "did not sign");
    // An anchor with no key.
    let key = fs::read(anchor.join("key.pub")).unwrap();
    fs::remove_file(anchor.join("key.pub")).unwrap();
    nothing("no key.pub", seal(&project, &anchor), "has no key");
    fs::write(anchor.join("key.pub"), key).unwrap();
    assert_eq!(seal(&project, &anchor).0, 0);
}

/// zerotrust runs only the `ssh-keygen` of the system (SPEC.md, decision 9). It does not run
/// one that the PATH gives. Thus a false `ssh-keygen` in the PATH cannot make a seal, and its
/// output is not the output of zerotrust. A PATH with no `ssh-keygen` has no effect also.
#[cfg(unix)]
#[test]
fn a_false_ssh_keygen_cannot_make_a_seal_or_a_verdict_line() {
    use std::os::unix::fs::PermissionsExt;
    let (project, anchor) = iris_project("seal_false_program");
    let tools = anchor.with_file_name("tools");
    fs::create_dir(&tools).unwrap();
    // If this program runs, it makes the file `ran` next to it, and it prints a line that
    // looks like a verdict.
    let script = "#!/bin/sh\n: > \"$(dirname \"$0\")/ran\"\necho 'PASS seal 1 SHA256:false'\n";
    fs::write(tools.join("ssh-keygen"), script).unwrap();
    fs::set_permissions(tools.join("ssh-keygen"), fs::Permissions::from_mode(0o755)).unwrap();
    let fingerprint = real_fingerprint(&owner_key(&anchor).with_extension("pub"));
    let key = owner_key(&anchor);
    let seal_with_path = |path: String| {
        let flags = ["seal", "--anchor", anchor.to_str().unwrap(), "--key"];
        let flags = [&flags[..], &[key.to_str().unwrap()]].concat();
        let variables = [("PATH", Path::new(&path))];
        run_at_terminal_with(&project, &flags, passphrase(), &variables, &|| ())
    };
    let line = |number: u64| {
        format!("seal {number} is in the anchor. Protected files: 1. Key: {fingerprint}\n")
    };
    // The false program is the first `ssh-keygen` of the PATH. zerotrust does not run it: the
    // seal is from the real program, and the only line is the line of zerotrust.
    let path = format!("{}:/usr/bin:/bin", tools.display());
    assert_eq!(seal_with_path(path), (0, line(1)));
    assert!(!tools.join("ran").exists());
    let pass = |number: u64| (0, format!("PASS seal {number} {fingerprint}\n"));
    assert_eq!(verify(&project, &anchor), pass(1));
    // The PATH is a folder with no program. `seal` works as before.
    let (status, output) = seal_with_path(anchor.to_str().unwrap().to_string());
    assert_eq!(status, 0, "{output}");
    assert!(output.ends_with(&line(2)), "{output}");
    assert_eq!(verify(&project, &anchor), pass(2));
}

/// The key of the owner has a passphrase (SPEC.md, decision 3). `ssh-keygen` asks for it, and
/// zerotrust does not get it. In this test the passphrase comes at a false terminal.
#[cfg(unix)]
#[test]
fn seal_signs_with_a_key_that_has_a_passphrase() {
    let (project, anchor) = iris_project("seal_passphrase");
    // The passphrase is new at each run.
    let passphrase = new_passphrase();
    let (key, _) = locked_key(&anchor.with_file_name("."), &passphrase);
    fs::remove_file(anchor.join("key.pub")).unwrap();
    assert_eq!(init_key(&project, &anchor, &key.with_extension("pub")).0, 0);
    let flags = ["seal", "--anchor", anchor.to_str().unwrap(), "--key"];
    let flags = [&flags[..], &[key.to_str().unwrap()]].concat();
    let (status, output) = run_with_passphrase(&project, &flags, "not the passphrase");
    assert_eq!(status, 2, "{output}");
    assert!(
        output.starts_with("ERROR ") && output.contains("did not sign"),
        "{output}"
    );
    assert!(!anchor.join("seals").exists() && !anchor.join("new").exists());
    let (status, output) = run_with_passphrase(&project, &flags, &passphrase);
    assert_eq!(status, 0, "{output}");
    assert!(
        verify(&project, &anchor)
            .1
            .starts_with("PASS seal 1 SHA256:")
    );
}

/// An agent can write the project. zerotrust runs only the `ssh-keygen` of the system: it does
/// not run an `ssh-keygen` that is in the project, also when the PATH names it first. That
/// program would get the key file and the passphrase of the owner.
#[cfg(unix)]
#[test]
fn seal_does_not_run_an_ssh_keygen_that_is_in_the_project() {
    use std::os::unix::fs::{PermissionsExt, symlink};
    let (project, anchor) = iris_project("seal_program_in_the_project");
    let tools = project.join("tools");
    fs::create_dir(&tools).unwrap();
    // If this program runs, it makes the file `ran` next to it.
    let script = "#!/bin/sh\ntouch \"$(dirname \"$0\")/ran\"\nexit 1\n";
    fs::write(tools.join("ssh-keygen"), script).unwrap();
    fs::set_permissions(tools.join("ssh-keygen"), fs::Permissions::from_mode(0o755)).unwrap();
    // A folder that is not in the project, with a link to the program in the project.
    let outside = anchor.with_file_name("outside");
    fs::create_dir(&outside).unwrap();
    symlink(tools.join("ssh-keygen"), outside.join("ssh-keygen")).unwrap();
    let paths = [
        tools.to_str().unwrap().to_string(),
        "tools".to_string(),
        outside.to_str().unwrap().to_string(),
    ];
    let fingerprint = real_fingerprint(&owner_key(&anchor).with_extension("pub"));
    for (number, first) in (1..).zip(paths) {
        let key = owner_key(&anchor);
        let flags = ["seal", "--anchor", anchor.to_str().unwrap(), "--key"];
        let flags = [&flags[..], &[key.to_str().unwrap()]].concat();
        let path = format!("{first}:/usr/bin:/bin");
        let variables = [("PATH", Path::new(&path))];
        let (status, output) =
            run_at_terminal_with(&project, &flags, passphrase(), &variables, &|| ());
        // The program in the project did not run. The real program made the seal.
        assert_eq!(status, 0, "{first}: {output}");
        assert!(!tools.join("ran").exists(), "{first}");
        let line =
            format!("seal {number} is in the anchor. Protected files: 1. Key: {fingerprint}\n");
        assert!(output.ends_with(&line), "{first}: {output}");
        let pass = (0, format!("PASS seal {number} {fingerprint}\n"));
        assert_eq!(verify(&project, &anchor), pass, "{first}");
    }
}

/// `seal` examines the newest seal of the anchor before it signs the hash of that seal. Thus
/// the owner does not sign a seal that was changed, and each seal is joined to a good seal.
#[test]
fn seal_adds_nothing_when_the_newest_seal_is_not_good() {
    for name in ["policy", "manifest", "seal"] {
        let (project, anchor) = sealed_iris_project(&format!("seal_on_a_changed_{name}"));
        let file = anchor.join(format!("seals/1/{name}"));
        let mut bytes = fs::read(&file).unwrap();
        bytes[10] ^= 1;
        fs::write(&file, bytes).unwrap();
        let (status, output) = seal(&project, &anchor);
        assert_eq!(status, 2, "{name}: {output}");
        assert!(
            output.starts_with("ERROR zerotrust added no seal: seal 1 of the anchor is not good"),
            "{name}: {output}"
        );
        assert!(
            !anchor.join("seals/2").exists() && !anchor.join("new").exists(),
            "{name}"
        );
    }
    // The seal before the newest seal: seal 2 is not good when the file of seal 1 changed.
    let (project, anchor) = sealed_iris_project("seal_on_a_changed_seal_before");
    assert_eq!(seal(&project, &anchor).0, 0);
    let file = anchor.join("seals/1/seal");
    let mut bytes = fs::read(&file).unwrap();
    bytes[100] ^= 1;
    fs::write(&file, bytes).unwrap();
    let (status, output) = seal(&project, &anchor);
    assert_eq!(status, 2, "{output}");
    assert!(
        output.starts_with("ERROR zerotrust added no seal: seal 2 of the anchor is not good"),
        "{output}"
    );
    assert!(!anchor.join("seals/3").exists() && !anchor.join("new").exists());
}

/// The hashes of a file with many blocks are in the order of the blocks, and each file has its
/// own hashes, also when many threads make them. Each hash is from `shasum`.
#[test]
fn seal_gives_the_hashes_of_many_blocks_in_the_order_of_the_blocks() {
    let (project, anchor) = iris_project("seal_many_blocks");
    fs::remove_file(project.join("data/iris.data")).unwrap();
    let blocks = anchor.with_file_name("blocks");
    fs::create_dir(&blocks).unwrap();
    // Each block has different bytes, from a fixed rule: the number of the block is in it.
    let block = |file: usize, number: usize, size: usize| {
        let mut bytes = vec![(7 * file + number) as u8; size];
        bytes[..8].copy_from_slice(&((1000 * file + number) as u64).to_be_bytes());
        bytes
    };
    // The sizes in blocks: 40 and a part, 3 with no part, one part only, and 17.
    let sizes: [(usize, usize); 4] = [(40, 16), (3, 0), (0, 9), (17, 1 << 19)];
    let mut expected = String::from("zerotrust manifest 1\nblock 1048576\n");
    for (file, (full, part)) in sizes.into_iter().enumerate() {
        let name = format!("data/file_{file}.bin");
        let mut content = Vec::new();
        let mut hashes = String::new();
        let parts = (0..full)
            .map(|number| (number, 1 << 20))
            .chain((part > 0).then_some((full, part)));
        for (number, size) in parts {
            let bytes = block(file, number, size);
            let one = blocks.join(format!("{file}_{number}"));
            fs::write(&one, &bytes).unwrap();
            hashes.push_str(&format!("{}\n", sha256_of(&one)));
            content.extend(bytes);
        }
        expected.push_str(&format!("file {} {name}\n{hashes}", content.len()));
        fs::write(project.join(&name), content).unwrap();
    }
    assert_eq!(seal(&project, &anchor).0, 0);
    let manifest = fs::read_to_string(anchor.join("seals/1/manifest")).unwrap();
    assert_eq!(manifest.lines().count(), 2 + 4 + 40 + 1 + 3 + 1 + 17 + 1);
    assert_eq!(manifest, expected);
    assert_eq!(verify(&project, &anchor).0, 0);
}

/// Some names are the names that a system uses for its own files, and such a file changes
/// with no change of the data. `seal` does not sign a file with such a name by accident: it
/// gives ERROR and names the file. zerotrust has no list of names that it ignores, because
/// such a name is a place where an agent can hide a file: after the seal, the file gives FAIL.
#[test]
fn seal_gives_error_for_a_file_that_the_system_makes() {
    let names = [
        ".DS_Store",
        "Thumbs.db",
        "thumbs.db",
        "desktop.ini",
        "._iris.data",
        "sub/.DS_Store",
    ];
    for (number, name) in names.into_iter().enumerate() {
        let (project, anchor) = iris_project(&format!("seal_system_file_{number}"));
        fs::create_dir(project.join("data/sub")).unwrap();
        let file = project.join("data").join(name);
        fs::write(&file, "x").unwrap();
        let (status, output) = seal(&project, &anchor);
        assert_eq!(status, 2, "{name}: {output}");
        // The line says what zerotrust knows: the name. It does not say who made the file.
        let cause = format!(
            "`data/{name}` has a name that the system uses for its own files. zerotrust does not seal it. Delete it or give it a different name, and run `seal` again."
        );
        assert!(
            output.starts_with("ERROR ") && output.contains(&cause),
            "{name}: {output}"
        );
        assert!(
            !anchor.join("seals").exists() && !anchor.join("new").exists(),
            "{name}"
        );
        // The owner deletes the file. Then `seal` adds the seal.
        fs::remove_file(&file).unwrap();
        assert_eq!(seal(&project, &anchor).0, 0, "{name}");
        // After the seal, the file is a new file in a protected folder, as each other file.
        fs::write(&file, "bytes that an agent wants to hide").unwrap();
        let fail = (1, format!("FAIL data/{name}: new file\n"));
        assert_eq!(verify(&project, &anchor), fail, "{name}");
    }
    // Names that only look like those names are data. A folder with such a name is a folder.
    let (project, anchor) = iris_project("seal_system_file_other_names");
    for name in ["DS_Store", "my.DS_Store", "Thumbs.db.csv", "x._y"] {
        fs::write(project.join("data").join(name), "data").unwrap();
    }
    fs::create_dir(project.join("data/.DS_Store")).unwrap();
    fs::write(project.join("data/.DS_Store/file"), "data").unwrap();
    let (status, output) = seal(&project, &anchor);
    assert_eq!(status, 0, "{output}");
    assert!(output.contains("Protected files: 6."), "{output}");
    // Each of them is in the seal: a change of one byte gives FAIL and names the file.
    for name in [
        "DS_Store",
        "my.DS_Store",
        "Thumbs.db.csv",
        "x._y",
        ".DS_Store/file",
    ] {
        let file = project.join("data").join(name);
        fs::write(&file, "Data").unwrap();
        let fail = (1, format!("FAIL data/{name}: changed, block 1\n"));
        assert_eq!(verify(&project, &anchor), fail, "{name}");
        fs::write(&file, "data").unwrap();
    }
    assert_eq!(verify(&project, &anchor).0, 0);
}

/// The size of one block. The tests write it again here: they do not read it from the program.
const BLOCK: usize = 1 << 20;

/// Makes the Iris project with one more file, `data/big.bin`, and seals it. The file has this
/// number of full blocks. Each byte of block 1 is 1, each byte of block 2 is 2, and so on.
/// Gives the project, the anchor, and the bytes of the file.
fn sealed_blocks_project(name: &str, blocks: u8) -> (PathBuf, PathBuf, Vec<u8>) {
    let (project, anchor) = iris_project(name);
    let bytes: Vec<u8> = (1..=blocks)
        .flat_map(|number| vec![number; BLOCK])
        .collect();
    fs::write(project.join("data/big.bin"), &bytes).unwrap();
    assert_eq!(seal(&project, &anchor).0, 0);
    (project, anchor, bytes)
}

/// Writes these bytes as `data/big.bin`, and gives the result of `verify`.
fn verify_big(project: &Path, anchor: &Path, bytes: &[u8]) -> (i32, String) {
    fs::write(project.join("data/big.bin"), bytes).unwrap();
    verify(project, anchor)
}

/// A `FAIL` line names the blocks that differ. A block is 1 MiB, and the first block is
/// block 1. The Iris file has no change, and it gets no line.
#[test]
fn one_changed_byte_in_block_3_of_5_names_only_block_3() {
    let (project, anchor, bytes) = sealed_blocks_project("blocks_one_byte", 5);
    // The first byte of block 3, and then its last byte: the two ends of the block.
    for index in [2 * BLOCK, 3 * BLOCK - 1] {
        let mut changed = bytes.clone();
        changed[index] ^= 1;
        let fail = (1, "FAIL data/big.bin: changed, block 3\n".to_string());
        assert_eq!(verify_big(&project, &anchor, &changed), fail, "{index}");
    }
    // The sealed bytes come back: no difference.
    assert_eq!(verify_big(&project, &anchor, &bytes).0, 0);
}

/// Blocks that are one after the other give one range.
#[test]
fn changed_blocks_2_3_and_5_give_two_ranges() {
    let (project, anchor, mut bytes) = sealed_blocks_project("blocks_two_ranges", 5);
    for block in [2, 3, 5] {
        bytes[(block - 1) * BLOCK + 7] ^= 1;
    }
    let fail = (1, "FAIL data/big.bin: changed, blocks 2-3, 5\n".to_string());
    assert_eq!(verify_big(&project, &anchor, &bytes), fail);
}

/// If the size changed, the line gives the old size, the new size, and the difference with
/// its sign, in bytes.
#[test]
fn a_file_that_is_one_block_longer_gives_the_two_sizes_and_the_new_block() {
    let (project, anchor, mut bytes) = sealed_blocks_project("blocks_longer", 5);
    bytes.extend(vec![6; BLOCK]);
    let line = "FAIL data/big.bin: changed, size 5242880 to 6291456 (+1048576), block 6\n";
    assert_eq!(verify_big(&project, &anchor, &bytes), (1, line.to_string()));
}

/// A block that only the sealed file has is a block that differs. Thus the line of a shorter
/// file names blocks after the end of the file, and the two sizes show the cause.
#[test]
fn a_shorter_file_gives_the_two_sizes_and_the_blocks_that_differ() {
    let (project, anchor, bytes) = sealed_blocks_project("blocks_shorter", 5);
    let cases = [
        // Block 5 is absent.
        (4 * BLOCK, "size 5242880 to 4194304 (-1048576), block 5"),
        // One half of block 4 is absent also.
        (
            7 * BLOCK / 2,
            "size 5242880 to 3670016 (-1572864), blocks 4-5",
        ),
        // One byte of block 5 is absent.
        (5 * BLOCK - 1, "size 5242880 to 5242879 (-1), block 5"),
        (0, "size 5242880 to 0 (-5242880), blocks 1-5"),
    ];
    for (size, what) in cases {
        let fail = (1, format!("FAIL data/big.bin: changed, {what}\n"));
        assert_eq!(verify_big(&project, &anchor, &bytes[..size]), fail);
    }
}

/// One new byte at the start moves each byte into the next place. Thus each block differs, and
/// one more block has the last byte. The line does not find the new byte.
#[test]
fn one_new_byte_at_the_start_names_each_block() {
    let (project, anchor, bytes) = sealed_blocks_project("blocks_new_byte", 5);
    let moved = [&[255u8][..], &bytes[..]].concat();
    let line = "FAIL data/big.bin: changed, size 5242880 to 5242881 (+1), blocks 1-6\n";
    assert_eq!(verify_big(&project, &anchor, &moved), (1, line.to_string()));
}

/// The owner signed a manifest that this program did not write: the size is different, and the
/// hash is the hash of the data. The line gives the two sizes, and it names no block.
#[test]
fn a_sealed_size_that_differs_with_the_same_hash_gives_the_two_sizes_and_no_block() {
    let (project, anchor) = sealed_iris_project("blocks_size_only");
    // A sealed size that is not a number gives no difference of the sizes.
    let cases = [
        ("4552", "size 4552 to 4551 (-1)"),
        ("4551.0", "size 4551.0 to 4551"),
    ];
    for (size, what) in cases {
        let manifest = format!(
            "zerotrust manifest 1\nblock 1048576\nfile {size} data/iris.data\n{IRIS_HASH}\n"
        );
        fs::write(anchor.join("seals/1/manifest"), manifest).unwrap();
        sign_by_hand(&anchor, 1, &owner_key(&anchor), NAMESPACE);
        let fail = (1, format!("FAIL data/iris.data: changed, {what}\n"));
        assert_eq!(verify(&project, &anchor), fail, "{size}");
    }
}

/// A line shows 8 ranges at the most. Thus the text after the path has a limit. For more
/// ranges, the line gives the number of the ranges that it does not show.
#[test]
fn more_ranges_than_the_maximum_gives_the_number_of_the_other_ranges() {
    let (project, anchor, bytes) = sealed_blocks_project("blocks_maximum", 24);
    let cases = [
        // Each second block changes: blocks 1, 3, and so on. 8 ranges is the maximum.
        (8, "blocks 1, 3, 5, 7, 9, 11, 13, 15"),
        (9, "blocks 1, 3, 5, 7, 9, 11, 13, 15, and 1 more range"),
        (12, "blocks 1, 3, 5, 7, 9, 11, 13, 15, and 4 more ranges"),
    ];
    for (ranges, what) in cases {
        let mut changed = bytes.clone();
        for range in 0..ranges {
            changed[2 * range * BLOCK] ^= 1;
        }
        let fail = (1, format!("FAIL data/big.bin: changed, {what}\n"));
        assert_eq!(verify_big(&project, &anchor, &changed), fail);
    }
}

/// The last line of the block of `seal`, for the seal with this number.
fn approve_line(number: u64) -> String {
    format!(
        "To approve seal {number}, give your passphrase. To stop, press Enter with no passphrase.\n"
    )
}

/// Makes the Iris project with one more file, seals it, and then makes three differences:
/// a changed file, a new file, and an absent file. Gives the block that `seal` must show.
fn project_with_three_differences(name: &str) -> (PathBuf, PathBuf, String) {
    let (project, anchor) = iris_project(name);
    fs::write(project.join("data/old.csv"), "old").unwrap();
    assert_eq!(seal(&project, &anchor).0, 0);
    fs::copy("tests/data/bezdekIris.data", project.join("data/iris.data")).unwrap();
    fs::write(project.join("data/new.csv"), "new").unwrap();
    fs::remove_file(project.join("data/old.csv")).unwrap();
    let block = format!(
        "From seal 1 to the new seal 2: 3 differences\n\
        ~ data/iris.data: block 1\n\
        + data/new.csv\n\
        - data/old.csv\n\
        {}",
        approve_line(2)
    );
    (project, anchor, block)
}

/// Before the owner signs, `seal` shows each difference from the newest seal: `~` for a
/// changed file, `+` for a new file, and `-` for an absent file. The order is the order of
/// `verify`. No line starts with a path or with the word of a verdict.
#[test]
fn seal_shows_each_difference_from_the_newest_seal_before_the_line_of_the_new_seal() {
    let (project, anchor, block) = project_with_three_differences("seal_block");
    let fingerprint = real_fingerprint(&owner_key(&anchor).with_extension("pub"));
    let last = format!("seal 2 is in the anchor. Protected files: 2. Key: {fingerprint}\n");
    assert_eq!(seal(&project, &anchor), (0, format!("{block}{last}")));
    // One difference: the word is `difference`. The detail is the detail of `verify`.
    let file = project.join("data/iris.data");
    let mut bytes = fs::read(&file).unwrap();
    bytes.push(b'\n');
    fs::write(&file, bytes).unwrap();
    let block = format!(
        "From seal 2 to the new seal 3: 1 difference\n\
        ~ data/iris.data: size 4551 to 4552 (+1), block 1\n\
        {}",
        approve_line(3)
    );
    let last = format!("seal 3 is in the anchor. Protected files: 2. Key: {fingerprint}\n");
    assert_eq!(seal(&project, &anchor), (0, format!("{block}{last}")));
}

/// The block comes before `ssh-keygen` asks. Here zerotrust and `ssh-keygen` write to the same
/// screen, and the complete block is on the screen before the question of `ssh-keygen`. A
/// block that comes after the question fails this test, also if it comes very soon. Then the
/// test presses Enter with no passphrase, as the last line of the block says. `ssh-keygen`
/// does not sign: the last line is the ERROR line, and the anchor has no new seal.
#[cfg(unix)]
#[test]
fn seal_shows_the_differences_before_ssh_keygen_runs() {
    let (project, anchor, block) = project_with_three_differences("seal_block_no_signature");
    let key = owner_key(&anchor);
    let flags = ["seal", "--anchor", anchor.to_str().unwrap(), "--key"];
    let flags = [&flags[..], &[key.to_str().unwrap()]].concat();
    let (status, screen) = screen_at_terminal(&project, &flags, "");
    assert_eq!(status, 2, "{screen}");
    let question = format!("{block}Enter passphrase");
    assert!(
        screen.starts_with(&question),
        "the block was not complete when `ssh-keygen` asked: {screen}"
    );
    // After the question come the message of `ssh-keygen` and one ERROR line of zerotrust.
    let error = screen.lines().last().unwrap_or_default();
    assert!(
        error.starts_with("ERROR ") && error.contains("did not sign"),
        "{screen}"
    );
    assert_eq!(screen.matches("ERROR ").count(), 1, "{screen}");
    assert!(!anchor.join("seals/2").exists() && !anchor.join("new").exists());
}

/// The owner signed a manifest that this program cannot read. `seal` cannot show the
/// differences from it. Thus it adds no seal: the owner does not sign what zerotrust did not show.
#[test]
fn seal_adds_nothing_when_it_cannot_show_the_differences() {
    let head = "zerotrust manifest 1\nblock 1048576\n";
    let record = format!("file 4551 data/iris.data\n{IRIS_HASH}\n");
    let cases = [
        // Two records for one path.
        (
            "form",
            format!("{head}{record}{record}").into_bytes(),
            "not in the form",
        ),
        ("utf8", vec![0xff, 0xfe], "not UTF-8 text"),
    ];
    for (name, manifest, cause) in cases {
        let (project, anchor) = sealed_iris_project(&format!("seal_cannot_show_{name}"));
        fs::write(anchor.join("seals/1/manifest"), manifest).unwrap();
        // The signature is for this manifest. If not, `seal` stops at the signature.
        sign_by_hand(&anchor, 1, &owner_key(&anchor), NAMESPACE);
        let (status, output) = seal(&project, &anchor);
        assert_eq!(status, 2, "{name}: {output}");
        let start = "ERROR zerotrust added no seal: the manifest of seal 1 is ";
        assert!(
            output.starts_with(start) && output.contains(cause),
            "{name}: {output}"
        );
        assert_eq!(output.lines().count(), 1, "{name}: {output}");
        assert!(
            !anchor.join("seals/2").exists() && !anchor.join("new").exists(),
            "{name}"
        );
        // `verify` gives ERROR also. Its line does not say to make a new seal: `seal` stops.
        let (status, output) = verify(&project, &anchor);
        assert_eq!(status, 2, "{name}: {output}");
        let fix = "Get the anchor back from a copy, or make a new anchor.\n";
        assert!(
            output.starts_with("ERROR ") && output.contains(cause) && output.ends_with(fix),
            "{name}: {output}"
        );
    }
}

/// A changed policy gives a line in the block of `seal`, as in `verify`. It is the first
/// line of the differences, and the count has it.
#[test]
fn seal_shows_a_line_for_a_changed_policy() {
    let (project, anchor) = sealed_iris_project("seal_block_policy");
    let fingerprint = real_fingerprint(&owner_key(&anchor).with_extension("pub"));
    let last = |number: u64| {
        format!("seal {number} is in the anchor. Protected files: 1. Key: {fingerprint}\n")
    };
    // Only the policy changes: one more line that protects nothing new.
    let policy = project.join("zerotrust.yaml");
    fs::write(&policy, format!("{IRIS_POLICY}# One more line.\n")).unwrap();
    let block = format!(
        "From seal 1 to the new seal 2: 1 difference\n\
        ~ zerotrust.yaml: the policy changed\n\
        {}",
        approve_line(2)
    );
    assert_eq!(seal(&project, &anchor), (0, format!("{block}{}", last(2))));
    // The policy and a file change.
    fs::write(&policy, IRIS_POLICY).unwrap();
    fs::copy("tests/data/bezdekIris.data", project.join("data/iris.data")).unwrap();
    let block = format!(
        "From seal 2 to the new seal 3: 2 differences\n\
        ~ zerotrust.yaml: the policy changed\n\
        ~ data/iris.data: block 1\n\
        {}",
        approve_line(3)
    );
    assert_eq!(seal(&project, &anchor), (0, format!("{block}{}", last(3))));
}

/// A `seal` with no difference shows a warning before the owner signs: the new seal has the
/// same policy and the same files. The owner decides. With the signature, `seal` adds the seal.
#[test]
fn seal_with_no_difference_shows_a_warning_and_adds_the_seal() {
    let (project, anchor) = sealed_iris_project("seal_block_no_difference");
    let fingerprint = real_fingerprint(&owner_key(&anchor).with_extension("pub"));
    let expected = format!(
        "From seal 1 to the new seal 2: no difference. \
        Seal 2 has the same policy and the same files as seal 1.\n\
        {}\
        seal 2 is in the anchor. Protected files: 1. Key: {fingerprint}\n",
        approve_line(2)
    );
    assert_eq!(seal(&project, &anchor), (0, expected));
    assert!(anchor.join("seals/2/seal").is_file());
    assert_eq!(
        fs::read(anchor.join("seals/1/manifest")).unwrap(),
        fs::read(anchor.join("seals/2/manifest")).unwrap()
    );
}

/// `seal` makes the manifest one time: it compares these bytes, shows the block from them,
/// and signs them. Here the data changes while `ssh-keygen` waits for the passphrase. The seal
/// has the hashes that the block showed, and not the later change. Thus `verify` finds the
/// later change.
#[cfg(unix)]
#[test]
fn seal_signs_the_manifest_that_it_compared_and_not_a_later_change() {
    use std::io::Write;
    let (project, anchor) = sealed_iris_project("seal_one_manifest");
    fs::copy("tests/data/bezdekIris.data", project.join("data/iris.data")).unwrap();
    let passphrase = passphrase();
    let key = owner_key(&anchor);
    // At the question, the test changes a file and adds a file.
    let at_question = || {
        let mut file = fs::File::options();
        let mut file = file
            .append(true)
            .open(project.join("data/iris.data"))
            .unwrap();
        file.write_all(b"late\n").unwrap();
        fs::write(project.join("data/late.csv"), "late\n").unwrap();
    };
    let flags = ["seal", "--anchor", anchor.to_str().unwrap(), "--key"];
    let flags = [&flags[..], &[key.to_str().unwrap()]].concat();
    let fingerprint = real_fingerprint(&key.with_extension("pub"));
    let expected = format!(
        "From seal 1 to the new seal 2: 1 difference\n\
        ~ data/iris.data: block 1\n\
        {}\
        seal 2 is in the anchor. Protected files: 1. Key: {fingerprint}\n",
        approve_line(2)
    );
    let result = run_at_terminal_with(&project, &flags, passphrase, &[], &at_question);
    assert_eq!(result, (0, expected));
    // The change was made: it is on the disk.
    assert!(project.join("data/late.csv").is_file());
    // The manifest of the seal is the manifest of the second Iris copy, with the hash from
    // `shasum`. It has no part of the later change.
    let manifest = format!(
        "zerotrust manifest 1\nblock 1048576\nfile 4551 data/iris.data\n{}\n",
        sha256_of(Path::new("tests/data/bezdekIris.data"))
    );
    assert_eq!(
        fs::read_to_string(anchor.join("seals/2/manifest")).unwrap(),
        manifest
    );
    let lines = "FAIL data/iris.data: changed, size 4551 to 4556 (+5), block 1\n\
        FAIL data/late.csv: new file\n";
    assert_eq!(verify(&project, &anchor), (1, lines.to_string()));
}

/// The text that the owner signs goes to the standard input of `ssh-keygen`, and the signature
/// comes from its standard output. While `ssh-keygen` runs, no file in the anchor has the text
/// or the signature. Thus the owner signs the bytes that zerotrust made, and not a file that
/// a different program can write. The test looks while `ssh-keygen` waits for the passphrase.
#[cfg(unix)]
#[test]
fn seal_gives_the_text_to_ssh_keygen_on_its_input_and_not_in_a_file() {
    let (project, anchor) = iris_project("seal_text_on_input");
    let passphrase = passphrase();
    let key = owner_key(&anchor);
    let seen = std::cell::RefCell::new((Vec::new(), Vec::new()));
    let at_question = || {
        let names = fs::read_dir(anchor.join("new")).unwrap();
        let mut names: Vec<String> = names
            .map(|entry| entry.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        *seen.borrow_mut() = (names, ssh_keygen_rows(&key));
    };
    let flags = ["seal", "--anchor", anchor.to_str().unwrap(), "--key"];
    let flags = [&flags[..], &[key.to_str().unwrap()]].concat();
    let fingerprint = real_fingerprint(&key.with_extension("pub"));
    let line = format!("seal 1 is in the anchor. Protected files: 1. Key: {fingerprint}\n");
    let result = run_at_terminal_with(&project, &flags, passphrase, &[], &at_question);
    assert_eq!(result, (0, line));
    let (names, rows) = seen.into_inner();
    // The work folder has no file with the text and no file with a signature.
    assert_eq!(names, ["manifest", "policy"]);
    // One `ssh-keygen` ran: the one of the system. No argument is a file to sign: the key
    // file is the last argument.
    let arguments = format!(
        "/usr/bin/ssh-keygen -q -Y sign -n {NAMESPACE} -f {}",
        key.display()
    );
    let rows: Vec<String> = rows.into_iter().map(|(_, arguments)| arguments).collect();
    assert_eq!(rows, [arguments]);
    // The test cannot read the input of the real `ssh-keygen`. But the real `ssh-keygen`
    // accepts the seal for the text that the test makes again by hand. Thus that text was
    // the input.
    let allowed = anchor.with_file_name("allowed");
    let public = fs::read_to_string(anchor.join("key.pub")).unwrap();
    fs::write(&allowed, format!("owner {public}")).unwrap();
    let mut command = Command::new(SSH_KEYGEN);
    command.env_clear();
    command.args(["-Y", "verify", "-I", "owner", "-n", NAMESPACE, "-f"]);
    command
        .arg(&allowed)
        .arg("-s")
        .arg(anchor.join("seals/1/seal"));
    command.stdin(fs::File::open(text_by_hand(&anchor, 1)).unwrap());
    let output = command.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        verify(&project, &anchor),
        (0, format!("PASS seal 1 {fingerprint}\n"))
    );
}

/// Stops the `ssh-agent` of a test when the test ends, also after an assertion that failed.
#[cfg(unix)]
struct Agent(std::process::Child);

#[cfg(unix)]
impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// `seal` does not let an `ssh-agent` sign. With the key in an `ssh-agent`, `ssh-keygen` signs
/// and asks for no passphrase: the owner gets no moment to approve the block. Thus `seal` runs
/// `ssh-keygen` with an empty environment, and `ssh-keygen` must open the key file.
#[cfg(unix)]
#[test]
fn seal_does_not_use_an_ssh_agent() {
    let (project, anchor) = iris_project("seal_agent");
    let root = anchor.with_file_name(".");
    // The key of the owner has a passphrase, and it is the key of the anchor. The passphrase
    // is new at each run. A program gives it to `ssh-add` from a variable.
    let passphrase = new_passphrase();
    let (key, ask) = locked_key(&root, &passphrase);
    fs::remove_file(anchor.join("key.pub")).unwrap();
    assert_eq!(init_key(&project, &anchor, &key.with_extension("pub")).0, 0);
    // An `ssh-agent` of the test gets the key.
    let socket = root.join("s");
    let mut agent = Command::new("ssh-agent");
    agent.arg("-D").arg("-a").arg(&socket);
    let _agent = Agent(agent.stdout(Stdio::null()).spawn().unwrap());
    let start = Instant::now();
    while !socket.exists() && start.elapsed() < Duration::from_secs(5) {
        std::thread::sleep(Duration::from_millis(10));
    }
    let added = Command::new("ssh-add")
        .arg(&key)
        .env("SSH_AUTH_SOCK", &socket)
        .env("SSH_ASKPASS", &ask)
        .env("SSH_ASKPASS_REQUIRE", "force")
        .env("ZT_PASSPHRASE", &passphrase)
        .stdin(Stdio::null())
        .output()
        .unwrap();
    assert!(added.status.success(), "{added:?}");
    // zerotrust gets the variable of the `ssh-agent`. The passphrase comes at the terminal.
    let seal_with = |given: &str| {
        let flags = ["seal", "--anchor", anchor.to_str().unwrap(), "--key"];
        let flags = [&flags[..], &[key.to_str().unwrap()]].concat();
        let variables = [("SSH_AUTH_SOCK", socket.as_path())];
        run_at_terminal_with(&project, &flags, given, &variables, &|| ())
    };
    // The `ssh-agent` has the key, but `seal` still needs the passphrase of the key file.
    let (status, output) = seal_with("not the passphrase");
    assert_eq!(status, 2, "{output}");
    assert!(
        output.starts_with("ERROR ") && output.contains("did not sign"),
        "{output}"
    );
    assert!(!anchor.join("seals").exists() && !anchor.join("new").exists());
    assert_eq!(seal_with(&passphrase).0, 0);
}

/// Runs `verify` with the anchor and the expected fingerprint as flags.
fn verify_with_fingerprint(project: &Path, anchor: &Path, fingerprint: &str) -> (i32, String) {
    let anchor = anchor.to_str().unwrap();
    let flags = ["verify", "--anchor", anchor, "--fingerprint", fingerprint];
    run(project, &flags)
}

/// The owner can give `verify` the expected fingerprint: the value of a `PASS` line. With the
/// fingerprint of the key of the anchor, `verify` works as with no flag.
#[test]
fn verify_with_the_expected_fingerprint_works_as_with_no_flag() {
    let (project, anchor) = sealed_iris_project("fingerprint_pass");
    let fingerprint = real_fingerprint(&owner_key(&anchor).with_extension("pub"));
    let pass = (0, format!("PASS seal 1 {fingerprint}\n"));
    assert_eq!(
        verify_with_fingerprint(&project, &anchor, &fingerprint),
        pass
    );
    // The flags in the other order.
    let anchor_text = anchor.to_str().unwrap();
    let flags = [
        "verify",
        "--fingerprint",
        &fingerprint,
        "--anchor",
        anchor_text,
    ];
    assert_eq!(run(&project, &flags), pass);
    // The variable gives the anchor, and the flag gives the fingerprint.
    let flags = ["verify", "--fingerprint", &fingerprint];
    assert_eq!(run_with_variable(&project, &flags, Some(&anchor)), pass);
    // A difference in the data gives the line of today.
    fs::copy("tests/data/bezdekIris.data", project.join("data/iris.data")).unwrap();
    let fail = (1, "FAIL data/iris.data: changed, block 1\n".to_string());
    assert_eq!(
        verify_with_fingerprint(&project, &anchor, &fingerprint),
        fail
    );
}

/// A different fingerprint gives one FAIL line with the expected value and the found value.
/// `verify` stops there: the seals of that anchor are not from the key that the owner expects,
/// and `verify` does not compare the data with them.
#[test]
fn a_different_expected_fingerprint_gives_fail_and_verify_stops() {
    let (project, anchor) = sealed_iris_project("fingerprint_fail");
    let owner = real_fingerprint(&owner_key(&anchor).with_extension("pub"));
    let second_key = make_key(&anchor.with_file_name("."), "second", "ed25519");
    let second = real_fingerprint(&second_key.with_extension("pub"));
    assert_ne!(owner, second);
    let fail = |expected: &str, found: &str| {
        let line =
            format!("FAIL key of the anchor: expected the fingerprint {expected}, found {found}\n");
        (1, line)
    };
    // The anchor of the owner, and the fingerprint of a different key.
    assert_eq!(
        verify_with_fingerprint(&project, &anchor, &second),
        fail(&second, &owner)
    );
    // The data changed also. There is no line for the data.
    fs::copy("tests/data/bezdekIris.data", project.join("data/iris.data")).unwrap();
    assert_eq!(
        verify_with_fingerprint(&project, &anchor, &second),
        fail(&second, &owner)
    );
    // A second anchor has the key and the seal of the second key, for the changed data. With
    // no flag, `verify` gives PASS with that fingerprint. With the fingerprint that the owner
    // expects, it gives FAIL.
    let other = anchor_with_no_key(&anchor);
    assert_eq!(
        init_key(&project, &other, &second_key.with_extension("pub")).0,
        0
    );
    assert_eq!(seal_with_key(&project, &other, &second_key).0, 0);
    assert_eq!(
        verify(&project, &other),
        (0, format!("PASS seal 1 {second}\n"))
    );
    assert_eq!(
        verify_with_fingerprint(&project, &other, &owner),
        fail(&owner, &second)
    );
}

/// A value that is not in the form of a fingerprint gives ERROR. The form is the form of the
/// `PASS` line: `SHA256:` and the 43 characters that `ssh-keygen` writes.
#[test]
fn an_expected_fingerprint_in_a_wrong_form_gives_error() {
    let (project, anchor) = sealed_iris_project("fingerprint_form");
    let good = real_fingerprint(&owner_key(&anchor).with_extension("pub"));
    let body = good.strip_prefix("SHA256:").unwrap();
    assert_eq!(body.len(), 43);
    let cases = [
        String::new(),
        "SHA256:".to_string(),
        body.to_string(),
        format!("sha256:{body}"),
        format!("MD5:{body}"),
        // One character fewer, one more, and padding.
        format!("SHA256:{}", &body[..42]),
        format!("SHA256:{body}A"),
        format!("SHA256:{body}="),
        // The last character has bits that a fingerprint does not use.
        format!("SHA256:{}B", &body[..42]),
        format!("SHA256: {body}"),
        format!("{good} "),
        // A line end must not start a second line that looks like a verdict.
        format!("{good}\nPASS seal 1 {good}"),
    ];
    for value in cases {
        let (status, output) = verify_with_fingerprint(&project, &anchor, &value);
        assert_eq!(status, 2, "{value:?}: {output}");
        assert!(
            output.starts_with("ERROR ") && output.contains("--fingerprint"),
            "{value:?}: {output}"
        );
        assert_eq!(output.lines().count(), 1, "{value:?}: {output}");
    }
    // The line does not show a value that is not a fingerprint.
    let value = "a-value-of-this-test-1234";
    let (status, output) = verify_with_fingerprint(&project, &anchor, value);
    assert_eq!(status, 2, "{output}");
    assert!(!output.contains(value), "{output}");
}

/// `init` and `seal` do not accept the expected fingerprint. `verify` accepts it one time.
#[test]
fn only_verify_accepts_the_expected_fingerprint_and_only_one_time() {
    let (project, anchor) = iris_project("fingerprint_other_commands");
    let fingerprint = real_fingerprint(&owner_key(&anchor).with_extension("pub"));
    let fingerprint = fingerprint.as_str();
    let (anchor_text, key) = (anchor.to_str().unwrap(), owner_key(&anchor));
    let (key, public) = (key.to_str().unwrap(), key.with_extension("pub"));
    let usage = |args: &[&str]| {
        let (status, output) = run(&project, args);
        assert_eq!(status, 2, "{args:?}: {output}");
        assert!(output.starts_with("ERROR Use: "), "{args:?}: {output}");
    };
    let flag = ["--fingerprint", fingerprint];
    usage(&[&["seal", "--anchor", anchor_text, "--key", key], &flag[..]].concat());
    assert!(!anchor.join("seals").exists() && !anchor.join("new").exists());
    fs::remove_file(project.join("zerotrust.yaml")).unwrap();
    usage(&[&["init"], &flag[..]].concat());
    assert!(!project.join("zerotrust.yaml").exists());
    let other = anchor_with_no_key(&anchor);
    let init = ["init", "--anchor", other.to_str().unwrap(), "--key"];
    usage(&[&init[..], &[public.to_str().unwrap()], &flag[..]].concat());
    assert!(!other.join("key.pub").exists());
    // `verify`: the flag two times, and the flag with no value.
    let verify = ["verify", "--anchor", anchor_text];
    usage(&[&verify[..], &flag[..], &flag[..]].concat());
    usage(&[&verify[..], &["--fingerprint"]].concat());
}

/// Makes a passphrase for one run of one test. No file of the repository has it, and no file
/// of the test has it.
fn new_passphrase() -> String {
    let mut bytes = [0u8; 16];
    let mut random = fs::File::open("/dev/urandom").unwrap();
    random.read_exact(&mut bytes).unwrap();
    let mut text = String::new();
    for byte in bytes {
        text.push_str(&format!("{byte:02x}"));
    }
    text
}

/// Makes an Ed25519 key with this passphrase in the folder, with the real `ssh-keygen`. It
/// also makes the program `ask`, which gives `ssh-keygen` a passphrase from the variable
/// ZT_PASSPHRASE. Gives the key file and that program.
#[cfg(unix)]
fn locked_key(folder: &Path, passphrase: &str) -> (PathBuf, PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let key = folder.join("locked");
    let made = Command::new(SSH_KEYGEN)
        .args(["-q", "-t", "ed25519", "-N", passphrase, "-f"])
        .arg(&key)
        .stdin(Stdio::null())
        .status()
        .unwrap();
    assert!(made.success());
    let ask = folder.join("ask");
    fs::write(&ask, "#!/bin/sh\nprintf '%s\\n' \"$ZT_PASSPHRASE\"\n").unwrap();
    fs::set_permissions(&ask, fs::Permissions::from_mode(0o700)).unwrap();
    (key, ask)
}

/// Runs zerotrust in the project of `locked_project`, and gives `ssh-keygen` the passphrase at
/// a false terminal. zerotrust gives `ssh-keygen` an empty environment: a program cannot give
/// the passphrase. No file has a passphrase.
#[cfg(unix)]
fn run_with_passphrase(project: &Path, args: &[&str], passphrase: &str) -> (i32, String) {
    run_at_terminal(project, args, passphrase)
}

/// Gives the process number and the command line of each `ssh-keygen` that runs with this key
/// file as its last argument, from the program `ps`. A test uses it while `ssh-keygen` waits
/// for the passphrase. The first word of the command line is the program that runs.
#[cfg(unix)]
fn ssh_keygen_rows(key: &Path) -> Vec<(String, String)> {
    let rows = Command::new("ps")
        .args(["-A", "-o", "pid=", "-o", "args="])
        .output()
        .unwrap();
    let rows = String::from_utf8_lossy(&rows.stdout).to_string();
    let end = format!(" {}", key.display());
    let is_ssh_keygen = |arguments: &str| {
        let program = arguments.split(' ').next().unwrap_or_default();
        program.ends_with("ssh-keygen") && arguments.ends_with(&end)
    };
    let rows = rows.lines().filter_map(|row| row.trim().split_once(' '));
    rows.map(|(number, arguments)| (number.to_string(), arguments.trim().to_string()))
        .filter(|(_, arguments)| is_ssh_keygen(arguments))
        .collect()
}

/// Makes the Iris project with a key of the owner that has a passphrase, and one seal. Gives
/// the project, the anchor, the key file, and the passphrase of this run.
#[cfg(unix)]
fn locked_project(name: &str) -> (PathBuf, PathBuf, PathBuf, String) {
    let (project, anchor) = iris_project(name);
    let passphrase = new_passphrase();
    let (key, _) = locked_key(&anchor.with_file_name("."), &passphrase);
    fs::remove_file(anchor.join("key.pub")).unwrap();
    assert_eq!(init_key(&project, &anchor, &key.with_extension("pub")).0, 0);
    let flags = ["seal", "--anchor", anchor.to_str().unwrap(), "--key"];
    let flags = [&flags[..], &[key.to_str().unwrap()]].concat();
    assert_eq!(run_with_passphrase(&project, &flags, &passphrase).0, 0);
    (project, anchor, key, passphrase)
}

/// On the computer of the owner, `verify --key <key file>` gets the expected fingerprint from
/// the key of the owner: `ssh-keygen` asks for the passphrase and gives the public key. The
/// owner keeps no value in a file. With the key of the anchor, `verify` works as with no flag.
#[cfg(unix)]
#[test]
fn verify_with_the_key_file_gets_the_expected_fingerprint_from_ssh_keygen() {
    let (project, anchor, key, passphrase) = locked_project("key_pass");
    let fingerprint = real_fingerprint(&key.with_extension("pub"));
    let (anchor, key) = (anchor.to_str().unwrap(), key.to_str().unwrap());
    let pass = (0, format!("PASS seal 1 {fingerprint}\n"));
    let flags = ["verify", "--anchor", anchor, "--key", key];
    assert_eq!(run_with_passphrase(&project, &flags, &passphrase), pass);
    // The flags in the other order.
    let other_order = ["verify", "--key", key, "--anchor", anchor];
    assert_eq!(
        run_with_passphrase(&project, &other_order, &passphrase),
        pass
    );
    // A difference in the data gives the line of today.
    fs::copy("tests/data/bezdekIris.data", project.join("data/iris.data")).unwrap();
    let fail = (1, "FAIL data/iris.data: changed, block 1\n".to_string());
    assert_eq!(run_with_passphrase(&project, &flags, &passphrase), fail);
    // With a wrong passphrase, `ssh-keygen` gives no public key. That is not a verdict.
    let (status, output) = run_with_passphrase(&project, &flags, "not the passphrase");
    assert_eq!(status, 2, "{output}");
    assert!(
        output.starts_with("ERROR ") && output.contains("did not give the public key"),
        "{output}"
    );
    assert_eq!(output.lines().count(), 1, "{output}");
}

/// A key file of a different key gives the FAIL line of `--fingerprint`, and `verify` stops.
#[test]
fn a_different_key_file_gives_fail_and_verify_stops() {
    let (project, anchor) = sealed_iris_project("key_fail");
    let owner_file = owner_key(&anchor);
    let owner = real_fingerprint(&owner_file.with_extension("pub"));
    let second_file = make_key(&anchor.with_file_name("."), "second", "ed25519");
    let second = real_fingerprint(&second_file.with_extension("pub"));
    let verify_with_key = |anchor: &Path, key: &Path| {
        let (anchor, key) = (anchor.to_str().unwrap(), key.to_str().unwrap());
        run(&project, &["verify", "--anchor", anchor, "--key", key])
    };
    let fail = |expected: &str, found: &str| {
        let line =
            format!("FAIL key of the anchor: expected the fingerprint {expected}, found {found}\n");
        (1, line)
    };
    // The key file of the owner gives PASS. The key file of a second key gives FAIL.
    let pass = (0, format!("PASS seal 1 {owner}\n"));
    assert_eq!(verify_with_key(&anchor, &owner_file), pass);
    assert_eq!(
        verify_with_key(&anchor, &second_file),
        fail(&second, &owner)
    );
    // The data changed also. There is no line for the data.
    fs::copy("tests/data/bezdekIris.data", project.join("data/iris.data")).unwrap();
    assert_eq!(
        verify_with_key(&anchor, &second_file),
        fail(&second, &owner)
    );
    // A second anchor has the key and the seal of the second key, for the changed data. The
    // key file of the owner gives FAIL there.
    let other = anchor_with_no_key(&anchor);
    assert_eq!(
        init_key(&project, &other, &second_file.with_extension("pub")).0,
        0
    );
    assert_eq!(seal_with_key(&project, &other, &second_file).0, 0);
    assert_eq!(verify_with_key(&other, &owner_file), fail(&owner, &second));
}

/// `--key` needs a private Ed25519 key file. Each other file gives ERROR, and so do the two
/// flags together: the owner gives the expected fingerprint in one way.
#[test]
fn verify_with_a_key_file_that_gives_no_public_key_gives_error() {
    let (project, anchor) = sealed_iris_project("key_error");
    let root = anchor.with_file_name(".");
    let owner_file = owner_key(&anchor);
    let rsa = make_key(&root, "rsa", "rsa");
    let anchor_text = anchor.to_str().unwrap();
    let files = [
        // The public key file: no passphrase protects it.
        owner_file.with_extension("pub"),
        root.join("absent"),
        rsa,
    ];
    for file in files {
        let flags = ["verify", "--anchor", anchor_text, "--key"];
        let (status, output) = run(&project, &[&flags[..], &[file.to_str().unwrap()]].concat());
        assert_eq!(status, 2, "{file:?}: {output}");
        assert!(
            output.starts_with("ERROR ") && output.contains("did not give the public key"),
            "{file:?}: {output}"
        );
        assert_eq!(output.lines().count(), 1, "{file:?}: {output}");
    }
    let fingerprint = real_fingerprint(&owner_file.with_extension("pub"));
    let key = owner_file.to_str().unwrap();
    let two = [
        "verify",
        "--anchor",
        anchor_text,
        "--key",
        key,
        "--fingerprint",
        &fingerprint,
    ];
    let (status, output) = run(&project, &two);
    assert_eq!(status, 2, "{output}");
    assert!(
        output.starts_with("ERROR ") && output.contains("not the two"),
        "{output}"
    );
}

/// `verify --key` runs `ssh-keygen` as `seal` does: only the one of the system. A false
/// `ssh-keygen` in the PATH is not run, and its output is not the output of zerotrust.
#[cfg(unix)]
#[test]
fn verify_with_the_key_file_does_not_trust_the_output_of_ssh_keygen() {
    use std::os::unix::fs::PermissionsExt;
    let (project, anchor) = sealed_iris_project("key_false_program");
    let key = owner_key(&anchor);
    let fingerprint = real_fingerprint(&key.with_extension("pub"));
    let flags = ["verify", "--anchor", anchor.to_str().unwrap(), "--key"];
    let flags = [&flags[..], &[key.to_str().unwrap()]].concat();
    let verify_with = |tools: &Path| {
        fs::create_dir(tools).unwrap();
        // If this program runs, it makes the file `ran` next to it, and it prints a line that
        // looks like a verdict.
        let script = "#!/bin/sh\n: > \"$(dirname \"$0\")/ran\"\necho 'PASS seal 1 SHA256:false'\n";
        fs::write(tools.join("ssh-keygen"), script).unwrap();
        fs::set_permissions(tools.join("ssh-keygen"), fs::Permissions::from_mode(0o755)).unwrap();
        let path = format!("{}:/usr/bin:/bin", tools.display());
        let variables = [("PATH", Path::new(&path))];
        let result = run_at_terminal_with(&project, &flags, passphrase(), &variables, &|| ());
        assert!(!tools.join("ran").exists(), "{tools:?}");
        result
    };
    // The only line is the verdict of zerotrust, with the fingerprint of the real key.
    let pass = (0, format!("PASS seal 1 {fingerprint}\n"));
    // A program outside the project, and a program in the project.
    assert_eq!(verify_with(&anchor.with_file_name("tools")), pass);
    assert_eq!(verify_with(&project.join("bin")), pass);
}

/// zerotrust runs `ssh-keygen` with an empty environment, for `seal` and for `verify --key`
/// (SPEC.md, decision 9). Here zerotrust gets the variable of an `ssh-agent` and the variables
/// of a program that gives the passphrase. `ssh-keygen` does not run that program: it asks at
/// the terminal. On Linux, the test also reads the environment of `ssh-keygen` while it
/// waits, and that environment is empty. macOS does not show the environment of that program.
#[cfg(unix)]
#[test]
fn zerotrust_runs_ssh_keygen_with_no_ssh_agent_variable() {
    use std::os::unix::fs::PermissionsExt;
    let (project, anchor, key, passphrase) = locked_project("ssh_agent_variable");
    let root = anchor.with_file_name(".");
    // If this program runs, it makes the file `asked` next to it.
    let ask = root.join("false-ask");
    fs::write(&ask, "#!/bin/sh\n: > \"$(dirname \"$0\")/asked\"\n").unwrap();
    fs::set_permissions(&ask, fs::Permissions::from_mode(0o700)).unwrap();
    let no_agent = root.join("no-agent");
    let variables = [
        ("SSH_AUTH_SOCK", no_agent.as_path()),
        ("SSH_ASKPASS", ask.as_path()),
        ("SSH_ASKPASS_REQUIRE", Path::new("force")),
    ];
    let (anchor_text, key_text) = (anchor.to_str().unwrap(), key.to_str().unwrap());
    for name in ["seal", "verify"] {
        let environment = std::cell::RefCell::new(None);
        let at_question = || {
            if cfg!(target_os = "linux") {
                let rows = ssh_keygen_rows(&key);
                let file = format!("/proc/{}/environ", rows[0].0);
                *environment.borrow_mut() = Some(fs::read(file).unwrap());
            }
        };
        let flags = [name, "--anchor", anchor_text, "--key", key_text];
        let (status, output) =
            run_at_terminal_with(&project, &flags, &passphrase, &variables, &at_question);
        // The question came at the terminal, and the answer of the test was the passphrase.
        assert_eq!(status, 0, "{name}: {output}");
        assert!(!root.join("asked").exists(), "{name}");
        if cfg!(target_os = "linux") {
            assert_eq!(environment.into_inner(), Some(Vec::new()), "{name}");
        }
    }
}

/// `ssh-keygen -y` gives the comment of the key after the key. A comment can have bytes that
/// are not UTF-8 text. `verify --key` reads only the type and the key: the fingerprint of
/// such a key is good, and `verify` gives the verdict.
#[cfg(unix)]
#[test]
fn verify_with_the_key_file_reads_a_key_that_has_a_comment_that_is_not_utf8_text() {
    use std::os::unix::ffi::OsStrExt;
    let (project, anchor) = iris_project("key_comment");
    let key = anchor.with_file_name("comment");
    let made = Command::new(SSH_KEYGEN)
        .args(["-q", "-a", "1", "-t", "ed25519", "-N", passphrase(), "-C"])
        .arg(std::ffi::OsStr::from_bytes(b"caf\xe9 \xff"))
        .arg("-f")
        .arg(&key)
        .stdin(Stdio::null())
        .status()
        .unwrap();
    assert!(made.success());
    // The key of the anchor is this key, in the form that `init` writes: the type and the key.
    let public = fs::read(key.with_extension("pub")).unwrap();
    assert!(std::str::from_utf8(&public).is_err());
    let fields: Vec<&[u8]> = public.split(|byte| *byte == b' ').collect();
    let line = [fields[0], b" ", fields[1], b"\n"].concat();
    fs::write(anchor.join("key.pub"), &line).unwrap();
    assert_eq!(seal_with_key(&project, &anchor, &key).0, 0);
    let (anchor_text, key) = (anchor.to_str().unwrap(), key.to_str().unwrap());
    let fingerprint = real_fingerprint(&anchor.join("key.pub"));
    let pass = (0, format!("PASS seal 1 {fingerprint}\n"));
    let flags = ["verify", "--anchor", anchor_text, "--key", key];
    assert_eq!(run(&project, &flags), pass);
}

/// `seal` examines the work folder on the disk before the new seal gets its number. Here the
/// test changes that folder while `ssh-keygen` waits for the passphrase. `seal` adds no seal,
/// and the anchor is as before. `seal` also writes through no link, and it changes no file
/// that a different program put there.
#[cfg(unix)]
#[test]
fn seal_adds_no_seal_if_the_work_folder_changed_while_ssh_keygen_ran() {
    use std::io::Write;
    use std::os::unix::fs::symlink;
    fn more(file: &Path) {
        let mut options = fs::File::options();
        let mut file = options.append(true).open(file).unwrap();
        file.write_all(b"late\n").unwrap();
    }
    /// One case: a name, the change of the work folder, and the path that the ERROR line
    /// must name.
    type Case = (&'static str, fn(&Path), &'static str);
    let cases: [Case; 6] = [
        (
            "manifest",
            |new| more(&new.join("manifest")),
            "new/manifest",
        ),
        ("policy", |new| more(&new.join("policy")), "new/policy"),
        (
            "absent",
            |new| fs::remove_file(new.join("policy")).unwrap(),
            "new/policy",
        ),
        // The work folder becomes a link to a folder that has the same files.
        (
            "link",
            |new| {
                fs::rename(new, new.with_extension("real")).unwrap();
                symlink(new.with_extension("real"), new).unwrap();
            },
            "new",
        ),
        // One file becomes a link to a file that has the same bytes.
        (
            "file_link",
            |new| {
                fs::rename(new.join("manifest"), new.with_extension("copy")).unwrap();
                symlink(new.with_extension("copy"), new.join("manifest")).unwrap();
            },
            "new/manifest",
        ),
        // The name `seal` is a link to a different file, before zerotrust writes that name.
        (
            "seal_link",
            |new| {
                fs::write(new.with_extension("victim"), "victim\n").unwrap();
                symlink(new.with_extension("victim"), new.join("seal")).unwrap();
            },
            "new/seal",
        ),
    ];
    for (case, change, named) in cases {
        let (project, anchor) = sealed_iris_project(&format!("seal_work_folder_{case}"));
        let passphrase = passphrase();
        let key = owner_key(&anchor);
        let flags = ["seal", "--anchor", anchor.to_str().unwrap(), "--key"];
        let flags = [&flags[..], &[key.to_str().unwrap()]].concat();
        let at_question = || change(&anchor.join("new"));
        let (status, output) =
            run_at_terminal_with(&project, &flags, passphrase, &[], &at_question);
        assert_eq!(status, 2, "{case}: {output}");
        // The block comes first, and then one ERROR line. The line names the path, and it
        // does not say that it knows the cause.
        let block = format!(
            "From seal 1 to the new seal 2: no difference. Seal 2 has the same policy and the same files as seal 1.\n{}",
            approve_line(2)
        );
        let error = format!(
            "ERROR zerotrust added nothing to the anchor: `{}` is not what zerotrust wrote. If a different program writes into the anchor, stop it. Then run the command again.\n",
            anchor.join(named).display()
        );
        assert_eq!(output, format!("{block}{error}"), "{case}");
        // The anchor has seal 1 only, and no work folder.
        assert!(
            fs::symlink_metadata(anchor.join("seals/2")).is_err(),
            "{case}"
        );
        assert!(fs::symlink_metadata(anchor.join("new")).is_err(), "{case}");
        // zerotrust wrote no file through the link of the folder, and it did not change the
        // file behind the link `seal`.
        assert!(!anchor.join("new.real/seal").exists(), "{case}");
        // `seal` deleted only the link. The folder behind it keeps its two files, with the
        // bytes of seal 1: the new seal had no difference.
        for name in ["policy", "manifest"].iter().filter(|_| case == "link") {
            let behind = fs::read(anchor.join("new.real").join(name)).unwrap();
            assert_eq!(behind, fs::read(anchor.join("seals/1").join(name)).unwrap());
        }
        if case == "seal_link" {
            let victim = fs::read_to_string(anchor.join("new.victim")).unwrap();
            assert_eq!(victim, "victim\n");
        }
        // The verdict is the verdict of seal 1. The next `seal` adds seal 2.
        let fingerprint = real_fingerprint(&key.with_extension("pub"));
        let pass = |number: u64| (0, format!("PASS seal {number} {fingerprint}\n"));
        assert_eq!(verify(&project, &anchor), pass(1), "{case}");
        assert_eq!(run_at_terminal(&project, &flags, passphrase).0, 0, "{case}");
        assert_eq!(verify(&project, &anchor), pass(2), "{case}");
    }
}

/// A changed policy shows each rule that it removes and each rule that it adds, after the
/// line of the policy. The rules that go away come first. The policy stays one difference.
/// The line of a file says if the file lost its rule, or if a new rule protects it. A file of
/// a rule that stays has the line of today.
#[test]
fn seal_shows_each_rule_that_a_changed_policy_removes_or_adds() {
    let (project, anchor) = iris_project("seal_block_rules");
    let write = |name: &str, text: &str| fs::write(project.join(name), text).unwrap();
    for folder in ["eval", "old"] {
        fs::create_dir(project.join(folder)).unwrap();
    }
    for file in [
        "data/gone.csv",
        "eval/run.py",
        "old/a.csv",
        "notes.txt",
        "new.txt",
    ] {
        write(file, file);
    }
    let rules = |names: &[&str]| -> String {
        let rule = |name: &&str| format!("  {name}: immutable\n");
        format!(
            "{IRIS_POLICY}{}",
            names.iter().map(rule).collect::<String>()
        )
    };
    write("zerotrust.yaml", &rules(&["notes.txt", "old/"]));
    assert_eq!(seal(&project, &anchor).0, 0);
    // The rule for `data/` stays. Two rules go away, and two rules are new. Below the rule
    // that stays, one file goes away and one file is new.
    write("zerotrust.yaml", &rules(&["eval/", "new.txt"]));
    fs::remove_file(project.join("data/gone.csv")).unwrap();
    write("data/more.csv", "more");
    let fingerprint = real_fingerprint(&owner_key(&anchor).with_extension("pub"));
    let expected = format!(
        "From seal 1 to the new seal 2: 7 differences\n\
        ~ zerotrust.yaml: the policy changed\n\
        ~ zerotrust.yaml: the policy removes the rule notes.txt: immutable\n\
        ~ zerotrust.yaml: the policy removes the rule old/: immutable\n\
        ~ zerotrust.yaml: the policy adds the rule eval/: immutable\n\
        ~ zerotrust.yaml: the policy adds the rule new.txt: immutable\n\
        - data/gone.csv\n\
        + data/more.csv\n\
        + eval/run.py: a new rule protects it\n\
        + new.txt: a new rule protects it\n\
        - notes.txt: no rule protects it now\n\
        - old/a.csv: no rule protects it now\n\
        {}\
        seal 2 is in the anchor. Protected files: 4. Key: {fingerprint}\n",
        approve_line(2)
    );
    assert_eq!(seal(&project, &anchor), (0, expected));
    // `verify` does not change: one line for the policy, and the files agree with seal 2.
    write("zerotrust.yaml", &rules(&["eval/"]));
    let lines = "FAIL zerotrust.yaml: the policy changed\n".to_string();
    assert_eq!(verify(&project, &anchor), (1, lines));
}

/// The owner signed a policy that this program cannot read. `seal` cannot show which rules
/// change. Thus it adds no seal: the owner does not sign what zerotrust did not show.
#[test]
fn seal_adds_nothing_when_it_cannot_read_the_rules_of_the_sealed_policy() {
    let cases = [
        // An unknown key: UTF-8 text that is not a policy of this program.
        (
            "form",
            format!("{IRIS_POLICY}more: 1\n").into_bytes(),
            "not in the form",
        ),
        ("utf8", vec![0xff, 0xfe], "not UTF-8 text"),
    ];
    for (name, policy, cause) in cases {
        let (project, anchor) = sealed_iris_project(&format!("seal_cannot_read_rules_{name}"));
        fs::write(anchor.join("seals/1/policy"), policy).unwrap();
        // The signature is for this policy. If not, `seal` stops at the signature.
        sign_by_hand(&anchor, 1, &owner_key(&anchor), NAMESPACE);
        let (status, output) = seal(&project, &anchor);
        assert_eq!(status, 2, "{name}: {output}");
        let start = "ERROR zerotrust added no seal: the policy of seal 1 is ";
        assert!(
            output.starts_with(start) && output.contains(cause),
            "{name}: {output}"
        );
        assert_eq!(output.lines().count(), 1, "{name}: {output}");
        assert!(
            !anchor.join("seals/2").exists() && !anchor.join("new").exists(),
            "{name}"
        );
        // `verify` gives ERROR also, for the same cause. Its line does not say to make a new
        // seal: `seal` stops.
        let (status, output) = verify(&project, &anchor);
        assert_eq!(status, 2, "{name}: {output}");
        let start = "ERROR the policy of seal 1 is ";
        let fix = "Get the anchor back from a copy, or make a new anchor.\n";
        assert!(
            output.starts_with(start) && output.contains(cause) && output.ends_with(fix),
            "{name}: {output}"
        );
    }
}

/// The format characters of Unicode (the category Cf), as ranges from the first to the last.
/// The test has its own list, from the file UnicodeData.txt of Unicode 18.0. Unicode 16.0 and
/// 17.0 have the same 170 characters.
const FORMAT_RANGES: [(u32, u32); 21] = [
    (0xAD, 0xAD),
    (0x600, 0x605),
    (0x61C, 0x61C),
    (0x6DD, 0x6DD),
    (0x70F, 0x70F),
    (0x890, 0x891),
    (0x8E2, 0x8E2),
    (0x180E, 0x180E),
    (0x200B, 0x200F),
    (0x202A, 0x202E),
    (0x2060, 0x2064),
    (0x2066, 0x206F),
    (0xFEFF, 0xFEFF),
    (0xFFF9, 0xFFFB),
    (0x110BD, 0x110BD),
    (0x110CD, 0x110CD),
    (0x13430, 0x1343F),
    (0x1BCA0, 0x1BCA3),
    (0x1D173, 0x1D17A),
    (0xE0001, 0xE0001),
    (0xE0020, 0xE007F),
];

/// A format character or a line separator in a name can change what a terminal shows: U+202E
/// turns the text that follows, and U+2028 starts a line. Each output line shows each format
/// character, U+2028, and U+2029 as its code, as for a control character (SPEC.md, the row
/// of Stage 2). Each other character goes out with no change.
#[test]
fn an_output_line_shows_each_format_character_and_line_separator_as_its_code() {
    let (project, anchor) = sealed_iris_project("format_characters");
    let ranges = FORMAT_RANGES.iter();
    let hidden: Vec<char> = ranges
        .clone()
        .flat_map(|(first, last)| *first..=*last)
        .chain([0x2028, 0x2029])
        .map(|code| char::from_u32(code).unwrap())
        .collect();
    assert_eq!(hidden.len(), 172);
    let not_a_folder = |name: &str| {
        let line =
            format!("ERROR the anchor `{name}` is not a folder. Make it outside the project.\n");
        (2, line)
    };
    // The anchor in the argument is not there, and the line shows the argument.
    let name = hidden.iter().map(|c| format!("a{c}"));
    let name = name.collect::<Vec<String>>().concat();
    let codes = hidden.iter().map(|c| format!("a\\u{{{:x}}}", *c as u32));
    let codes = codes.collect::<Vec<String>>().concat();
    assert_eq!(
        run(&project, &["verify", "--anchor", &name]),
        not_a_folder(&codes)
    );
    // The character before each range and the character after it, and letters of other
    // languages, go out with no change.
    let near: String = ranges
        .flat_map(|(first, last)| [first - 1, last + 1])
        .chain([0x2027, 0xE9, 0xF1, 0x65E5])
        .filter_map(char::from_u32)
        .filter(|c| !hidden.contains(c))
        .collect();
    assert_eq!(near.chars().count(), 45);
    assert_eq!(
        run(&project, &["verify", "--anchor", &near]),
        not_a_folder(&near)
    );
    // The case of SPEC.md: such a character in the name of a file.
    fs::write(project.join("data/a\u{202e}b.csv"), "new").unwrap();
    fs::write(project.join("data/c\u{2028}PASS seal 1"), "new").unwrap();
    let lines = "FAIL data/a\\u{202e}b.csv: new file\n\
        FAIL data/c\\u{2028}PASS seal 1: new file\n";
    assert_eq!(verify(&project, &anchor), (1, lines.to_string()));
}

/// Runs zerotrust at a false terminal, as the owner does at a keyboard. The program `script`
/// gives the terminal. The test waits for the question of `ssh-keygen` and then types the
/// answer: `ssh-keygen` discards each character that comes before its question. zerotrust
/// gives `ssh-keygen` an empty environment. Thus the terminal is the only way to give the
/// passphrase.
/// Gives the exit status and the standard output of zerotrust.
#[cfg(unix)]
fn run_at_terminal(project: &Path, args: &[&str], answer: &str) -> (i32, String) {
    run_at_terminal_with(project, args, answer, &[], &|| ())
}

/// Runs zerotrust at a false terminal, as `run_at_terminal` does. zerotrust also gets these
/// variables. When the question of `ssh-keygen` comes, the test does `at_question` and then
/// types the answer: in that time `ssh-keygen` runs and waits. Thus a test needs no false
/// `ssh-keygen` to do work while the real one runs.
#[cfg(unix)]
fn run_at_terminal_with(
    project: &Path,
    args: &[&str],
    answer: &str,
    variables: &[(&str, &Path)],
    at_question: &dyn Fn(),
) -> (i32, String) {
    terminal(
        project,
        args,
        answer,
        variables,
        at_question,
        To::File,
        None,
    )
}

/// The line that zerotrust gets on its input in `streams_at_terminal`.
const INPUT_LINE: &str = "a line of the owner";

/// Runs zerotrust at a false terminal, and gives the exit status, the standard output, and
/// the error output of zerotrust. Each of the two outputs goes into a file of its own, and
/// the input of zerotrust is a file with the line `INPUT_LINE`. `ssh-keygen` asks for the
/// passphrase at the terminal, and not through these three.
#[cfg(unix)]
fn streams_at_terminal(
    project: &Path,
    args: &[&str],
    answer: &str,
    variables: &[(&str, &Path)],
) -> (i32, String, String) {
    let (input, errors) = (
        project.with_file_name("input"),
        project.with_file_name("errors"),
    );
    fs::write(&input, format!("{INPUT_LINE}\n")).unwrap();
    let streams = Some((input.as_path(), errors.as_path()));
    let (status, output) = terminal(project, args, answer, variables, &|| (), To::File, streams);
    (status, output, fs::read_to_string(errors).unwrap())
}

/// Runs zerotrust at a false terminal with its standard output on the screen, and gives the
/// exit status and the text of the screen. zerotrust and `ssh-keygen` write to the same
/// screen. Thus the text shows which of them wrote first.
#[cfg(unix)]
fn screen_at_terminal(project: &Path, args: &[&str], answer: &str) -> (i32, String) {
    terminal(project, args, answer, &[], &|| (), To::Screen, None)
}

/// Where the standard output of zerotrust goes in `terminal`: into a file, to the screen of
/// the false terminal, or into a pipe that has no reader.
#[cfg(unix)]
#[derive(Clone, Copy)]
enum To {
    File,
    Screen,
    NoReader,
}

/// The line that zerotrust writes to its error output after a line of its standard output
/// did not go out.
#[cfg(unix)]
const NO_OUTPUT: &str = "ERROR zerotrust could not write a line of its output: the result is not complete. Run it again with an output that stays open.\n";

/// Runs zerotrust at the false terminal with a standard output that has no reader, as with
/// `zerotrust verify | head -0`. The test types the passphrase if `ssh-keygen` asks for it.
/// Gives the exit status and the error output of zerotrust.
#[cfg(unix)]
fn with_no_reader(project: &Path, args: &[&str]) -> (i32, String) {
    let (input, errors) = (
        project.with_file_name("input"),
        project.with_file_name("errors"),
    );
    fs::write(&input, "").unwrap();
    let streams = Some((input.as_path(), errors.as_path()));
    let none = &|| ();
    let (status, _) = terminal(
        project,
        args,
        passphrase(),
        &[],
        none,
        To::NoReader,
        streams,
    );
    (status, fs::read_to_string(errors).unwrap())
}

/// Does the work of `run_at_terminal_with` and of `screen_at_terminal`.
#[cfg(unix)]
fn terminal(
    project: &Path,
    args: &[&str],
    answer: &str,
    variables: &[(&str, &Path)],
    at_question: &dyn Fn(),
    output: To,
    streams: Option<(&Path, &Path)>,
) -> (i32, String) {
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    // Two files for this run only: tests run at the same time, and some share a folder.
    static RUNS: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let run = RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let files = Path::new(env!("CARGO_TARGET_TMPDIR"));
    let name = format!("terminal-{}-{run}", std::process::id());
    let out = files.join(format!("{name}-out"));
    let status = files.join(format!("{name}-status"));
    let _ = (fs::remove_file(&out), fs::remove_file(&status));
    // One line for the shell. zerotrust writes its standard output into a file, and the shell
    // writes the status into a file. Thus the two have no text of the terminal in them.
    let quote = |text: &str| format!("'{}'", text.replace('\'', "'\\''"));
    let program = [env!("CARGO_BIN_EXE_zerotrust")];
    let words: Vec<String> = program.iter().chain(args).map(|word| quote(word)).collect();
    let (out_text, status_text) = (out.to_str().unwrap(), status.to_str().unwrap());
    // For `NoReader`, the shell opens a pipe with a name for the two directions, opens it
    // again to write, and closes the first one. Thus the pipe has no reader when zerotrust
    // starts, and each write to it fails.
    let pipe = files.join(format!("{name}-pipe"));
    let (first, to) = match output {
        To::Screen => (String::new(), String::new()),
        To::File => (String::new(), format!(" > {}", quote(out_text))),
        To::NoReader => {
            let _ = fs::remove_file(&pipe);
            make_pipe(&pipe);
            let pipe = quote(pipe.to_str().unwrap());
            (
                format!("exec 3<>{pipe} 4>{pipe} 3>&-; "),
                " >&4".to_string(),
            )
        }
    };
    // With `streams`, the input of zerotrust is the first file, and its error output goes
    // into the second file.
    let to = match streams {
        Some((input, errors)) => {
            let (input, errors) = (input.to_str().unwrap(), errors.to_str().unwrap());
            format!("{to} < {} 2> {}", quote(input), quote(errors))
        }
        None => to,
    };
    let line = format!(
        "{first}{}{to}; echo $? > {}",
        words.join(" "),
        quote(status_text)
    );
    // The `script` of Linux and the `script` of macOS take their arguments in a different order.
    let mut command = Command::new("/usr/bin/script");
    match cfg!(target_os = "linux") {
        true => command.args(["-q", "-e", "-c", &line, "/dev/null"]),
        false => command.args(["-q", "/dev/null", "/bin/sh", "-c", &line]),
    };
    command.current_dir(project).env_remove("ZEROTRUST_ANCHOR");
    command.envs(variables.iter().copied());
    command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let mut child = command.spawn().unwrap();
    // The keyboard of the false terminal. It stays open until the program ends.
    let mut keyboard = child.stdin.take().unwrap();
    // A thread reads the text of the terminal while the program runs.
    let mut screen = child.stdout.take().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let copy = Arc::clone(&seen);
    let reader = std::thread::spawn(move || {
        let mut part = [0u8; 1024];
        while let Ok(count) = screen.read(&mut part) {
            if count == 0 {
                break;
            }
            copy.lock().unwrap().extend_from_slice(&part[..count]);
        }
    });
    let question = b"Enter passphrase";
    let asked = || {
        seen.lock()
            .unwrap()
            .windows(question.len())
            .any(|part| part == question)
    };
    let (start, mut typed) = (Instant::now(), false);
    // A program that does not end fails the test. It does not stop the tests.
    while child.try_wait().unwrap().is_none() {
        if start.elapsed() > Duration::from_secs(10) {
            child.kill().unwrap();
            child.wait().unwrap();
            panic!("zerotrust did not end at the false terminal");
        }
        if !typed && asked() {
            at_question();
            keyboard
                .write_all(format!("{answer}\n").as_bytes())
                .unwrap();
            keyboard.flush().unwrap();
            typed = true;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(keyboard);
    reader.join().unwrap();
    // The text of the screen has no answer: `ssh-keygen` shows no character of an answer that
    // comes after its question. A terminal ends each line with two characters.
    let screen = String::from_utf8_lossy(&seen.lock().unwrap()).replace("\r\n", "\n");
    let screen = match answer.is_empty() {
        true => screen,
        false => screen.replace(answer, "<the answer>"),
    };
    let read = |file: &Path| {
        fs::read_to_string(file)
            .unwrap_or_else(|e| panic!("no {}: {e}. Terminal: {screen}", file.display()))
    };
    let status: i32 = read(&status).trim().parse().unwrap();
    match output {
        To::Screen => (status, screen.clone()),
        To::File => (status, read(&out)),
        To::NoReader => (status, String::new()),
    }
}

/// The owner gives the passphrase at a terminal. Here zerotrust runs at a false terminal with
/// the real `ssh-keygen`, and the test types the passphrase after the question. No program
/// gives the passphrase.
#[cfg(unix)]
#[test]
fn seal_and_verify_with_the_key_file_take_the_passphrase_at_a_terminal() {
    let (project, anchor) = iris_project("terminal_passphrase");
    let passphrase = new_passphrase();
    let (key, _) = locked_key(&anchor.with_file_name("."), &passphrase);
    fs::remove_file(anchor.join("key.pub")).unwrap();
    assert_eq!(init_key(&project, &anchor, &key.with_extension("pub")).0, 0);
    let fingerprint = real_fingerprint(&key.with_extension("pub"));
    let (anchor_text, key_text) = (anchor.to_str().unwrap(), key.to_str().unwrap());
    let seal = ["seal", "--anchor", anchor_text, "--key", key_text];
    // A wrong passphrase: `ssh-keygen` does not sign, and the anchor gets no seal.
    let (status, output) = run_at_terminal(&project, &seal, "not the passphrase");
    assert_eq!(status, 2, "{output}");
    assert!(
        output.starts_with("ERROR ") && output.contains("did not sign"),
        "{output}"
    );
    assert!(!anchor.join("seals").exists() && !anchor.join("new").exists());
    // The passphrase of the key.
    let line = format!("seal 1 is in the anchor. Protected files: 1. Key: {fingerprint}\n");
    assert_eq!(run_at_terminal(&project, &seal, &passphrase), (0, line));
    let verify = ["verify", "--anchor", anchor_text, "--key", key_text];
    let pass = (0, format!("PASS seal 1 {fingerprint}\n"));
    assert_eq!(run_at_terminal(&project, &verify, &passphrase), pass);
    // `verify --key` with a wrong passphrase gets no public key. That is not a verdict.
    let (status, output) = run_at_terminal(&project, &verify, "not the passphrase");
    assert_eq!(status, 2, "{output}");
    assert!(
        output.starts_with("ERROR ") && output.contains("did not give the public key"),
        "{output}"
    );
}

/// `seal` refuses a key that has no passphrase (SPEC.md, decision 9). With such a key,
/// `ssh-keygen` asks nothing, and the owner gets no moment to approve the block. Here a copy
/// of the key file of the owner has no passphrase: it is the same key. `seal` adds no seal
/// with it. Thus a change of the data cannot become the new seal with no approval.
#[cfg(unix)]
#[test]
fn seal_refuses_a_key_that_has_no_passphrase() {
    let (project, anchor) = iris_project("seal_no_passphrase");
    let open = anchor.with_file_name("open");
    fs::copy(owner_key(&anchor), &open).unwrap();
    let changed = Command::new(SSH_KEYGEN)
        .args(["-q", "-p", "-P", passphrase(), "-N", "", "-f"])
        .arg(&open)
        .stdin(Stdio::null())
        .status()
        .unwrap();
    assert!(changed.success());
    let refused = |number: u64| {
        // The ERROR line is the only line: `seal` shows no block for a key that it refuses.
        let line = format!(
            "ERROR zerotrust added no seal: the key `{}` has no passphrase. Your passphrase is your approval of a seal. Give the key a passphrase with `ssh-keygen -p -f <key file>`, and then run `zerotrust seal` again.\n",
            open.display()
        );
        assert_eq!(seal_with_key(&project, &anchor, &open), (2, line));
        let seal = anchor.join(format!("seals/{number}"));
        assert!(!seal.exists() && !anchor.join("new").exists());
    };
    // The first seal.
    refused(1);
    // The key file with the passphrase makes seal 1.
    assert_eq!(seal(&project, &anchor).0, 0);
    // `verify --key` does not refuse the key file with no passphrase: decision 9 names only
    // `seal`. `ssh-keygen` asks nothing, and the verdict is the verdict of the key of the owner.
    let fingerprint = real_fingerprint(&owner_key(&anchor).with_extension("pub"));
    let (anchor_text, open_text) = (anchor.to_str().unwrap(), open.to_str().unwrap());
    let flags = ["verify", "--anchor", anchor_text, "--key", open_text];
    let pass = (0, format!("PASS seal 1 {fingerprint}\n"));
    assert_eq!(run(&project, &flags), pass);
    // Then a protected byte changes.
    fs::copy("tests/data/bezdekIris.data", project.join("data/iris.data")).unwrap();
    refused(2);
    let fail = "FAIL data/iris.data: changed, block 1\n".to_string();
    assert_eq!(verify(&project, &anchor), (1, fail));
}

/// The owner can give `verify` the lowest number that the newest seal can have (SPEC.md,
/// decision 8). A lower number gives FAIL, and `verify` stops: the anchor is an old copy, or a
/// seal was deleted. Here an old copy of the anchor comes back with the old data. With no
/// flag, that gives PASS with a lower number.
#[test]
fn verify_with_the_lowest_expected_number_finds_an_old_copy_of_the_anchor() {
    let (project, anchor) = sealed_iris_project("seal_at_least");
    let fingerprint = real_fingerprint(&owner_key(&anchor).with_extension("pub"));
    // A copy of the anchor with seal 1 only, as an agent can keep it.
    let old = anchor.with_file_name("old-anchor");
    fs::create_dir_all(old.join("seals/1")).unwrap();
    for name in [
        "key.pub",
        "seals/1/policy",
        "seals/1/manifest",
        "seals/1/seal",
    ] {
        fs::copy(anchor.join(name), old.join(name)).unwrap();
    }
    // The owner approves a change: seal 2.
    fs::copy("tests/data/bezdekIris.data", project.join("data/iris.data")).unwrap();
    assert_eq!(seal(&project, &anchor).0, 0);
    let verify_with = |anchor: &Path, lowest: &str| {
        let anchor = anchor.to_str().unwrap();
        let flags = ["verify", "--anchor", anchor, "--seal-at-least", lowest];
        run(&project, &flags)
    };
    let pass = |number: u64| (0, format!("PASS seal {number} {fingerprint}\n"));
    let fail = |lowest: u64, found: u64| {
        let line =
            format!("FAIL number of the newest seal: expected {lowest} or higher, found {found}\n");
        (1, line)
    };
    // The newest seal has the number 2. That is 1 or higher, and 2 or higher, and not 3.
    assert_eq!(verify_with(&anchor, "1"), pass(2));
    assert_eq!(verify_with(&anchor, "2"), pass(2));
    assert_eq!(verify_with(&anchor, "3"), fail(3, 2));
    // The old data comes back, with the old copy of the anchor. With no flag, that is PASS.
    fs::copy("tests/data/iris.data", project.join("data/iris.data")).unwrap();
    assert_eq!(verify(&project, &old), pass(1));
    assert_eq!(verify_with(&old, "2"), fail(2, 1));
    // `verify` stops at that line. Here the data differ from seal 2 also: no line says so.
    assert_eq!(verify_with(&anchor, "3"), fail(3, 2));
    // With a number that is not too low, `verify` compares the data as before.
    let changed = (1, "FAIL data/iris.data: changed, block 1\n".to_string());
    assert_eq!(verify_with(&anchor, "2"), changed);
    // The flag works together with the expected fingerprint.
    let old_text = old.to_str().unwrap();
    let both = |lowest: &'static str| {
        let flags = [
            "verify",
            "--anchor",
            old_text,
            "--fingerprint",
            &fingerprint,
        ];
        run(
            &project,
            &[&flags[..], &["--seal-at-least", lowest]].concat(),
        )
    };
    assert_eq!(both("1"), pass(1));
    assert_eq!(both("2"), fail(2, 1));
    // A different fingerprint gives its FAIL line, also with a number that is not too low.
    let second = make_key(&anchor.with_file_name("."), "second", "ed25519");
    let second = real_fingerprint(&second.with_extension("pub"));
    let flags = ["verify", "--anchor", old_text, "--fingerprint", &second];
    let line =
        format!("FAIL key of the anchor: expected the fingerprint {second}, found {fingerprint}\n");
    let result = run(&project, &[&flags[..], &["--seal-at-least", "1"]].concat());
    assert_eq!(result, (1, line));
    // The flag works together with the key file.
    let owner = owner_key(&anchor);
    let with_key = |lowest: &'static str| {
        let flags = ["verify", "--anchor", old_text, "--key"];
        let flags = [&flags[..], &[owner.to_str().unwrap()]].concat();
        run(
            &project,
            &[&flags[..], &["--seal-at-least", lowest]].concat(),
        )
    };
    assert_eq!(with_key("1"), pass(1));
    assert_eq!(with_key("2"), fail(2, 1));
    // The value is the number of a seal as zerotrust writes it: digits only, and no zero at
    // the start. The first seal has the number 1: zero is not the number of a seal.
    for value in [
        "",
        "x",
        "0",
        "+2",
        "02",
        "-1",
        " 2",
        "2 ",
        "18446744073709551616",
    ] {
        let (status, output) = verify_with(&anchor, value);
        assert_eq!(status, 2, "{value:?}: {output}");
        let start = "ERROR `--seal-at-least` needs a number";
        assert!(output.starts_with(start), "{value:?}: {output}");
        assert_eq!(output.lines().count(), 1, "{value:?}: {output}");
    }
    // Only `verify` accepts the flag, and only one time.
    let anchor_text = anchor.to_str().unwrap();
    let key = owner_key(&anchor);
    let cases = [
        vec![
            "verify",
            "--anchor",
            anchor_text,
            "--seal-at-least",
            "1",
            "--seal-at-least",
            "1",
        ],
        vec![
            "seal",
            "--anchor",
            anchor_text,
            "--key",
            key.to_str().unwrap(),
            "--seal-at-least",
            "1",
        ],
        vec!["init", "--seal-at-least", "1"],
    ];
    for flags in cases {
        let (status, output) = run(&project, &flags);
        assert_eq!(status, 2, "{flags:?}: {output}");
        assert!(
            output.starts_with("ERROR Use: zerotrust"),
            "{flags:?}: {output}"
        );
    }
    assert!(!anchor.join("seals/3").exists() && !anchor.join("new").exists());
}

/// A section `validate` in a good form (SPEC.md, the row of Stage 3 and decision 10). It has
/// a comment and an empty line between two arguments, the argument `--`, and each sign that
/// an argument can have. It has two arguments that are not text for a YAML reader: zerotrust
/// starts each argument as the text that the owner wrote.
const VALIDATE: &str = "\
validate:
  submission: candidate/
  outputs: outputs/
  seconds: 20
  files: 4
  bytes: 1000000
  execute:
    - /bin/sh
    - run.sh
    # The submission gets the data as read-only.
    - --volume=./data:/work/data:ro

    - image@sha256:5b07
  evaluate:
    - /bin/sh
    - judge.sh
    - --strict
    - --seed=7,8
  stop:
    - /usr/bin/true
    - --
    # zerotrust reads each argument as text. For a YAML reader, these two are 7 and true.
    - 007
    - yes
";

/// The section `validate` is a part of the policy that the owner seals. `seal` reads it, and
/// `verify` gives PASS. An agent that changes one argument in the policy of the project gets
/// FAIL. Here the data loses `:ro`: the sign that makes it read-only in a box.
#[test]
fn the_section_validate_is_in_the_seal_and_a_changed_argument_gives_fail() {
    let (project, anchor) = iris_project("validate_sealed");
    let policy = format!("{IRIS_POLICY}{VALIDATE}");
    fs::write(project.join("zerotrust.yaml"), &policy).unwrap();
    let fingerprint = real_fingerprint(&owner_key(&anchor).with_extension("pub"));
    let added = format!("seal 1 is in the anchor. Protected files: 1. Key: {fingerprint}\n");
    assert_eq!(seal(&project, &anchor), (0, added));
    let sealed = fs::read_to_string(anchor.join("seals/1/policy")).unwrap();
    assert_eq!(sealed, policy);
    let pass = format!("PASS seal 1 {fingerprint}\n");
    assert_eq!(verify(&project, &anchor), (0, pass));
    let changed = policy.replace("/work/data:ro", "/work/data");
    assert_ne!(changed, policy);
    fs::write(project.join("zerotrust.yaml"), changed).unwrap();
    let fail = "FAIL zerotrust.yaml: the policy changed\n".to_string();
    assert_eq!(verify(&project, &anchor), (1, fail));
}

/// Before the owner signs, `seal` shows each change of the section `validate` (SPEC.md, the
/// row of Stage 3): a folder, a limit, and an argument with its number. The number shows a
/// changed order: here two arguments of `evaluate` change places. As for a rule, each line
/// that goes away comes first. A policy that loses the section shows each line of it, and so
/// does a policy that gets one.
#[test]
fn seal_shows_each_change_of_the_section_validate() {
    let (project, anchor) = iris_project("seal_block_validate");
    let write = |section: &str| {
        let text = format!("{IRIS_POLICY}{section}");
        fs::write(project.join("zerotrust.yaml"), text).unwrap()
    };
    let fingerprint = real_fingerprint(&owner_key(&anchor).with_extension("pub"));
    let lines = |what: &str, items: &[&str]| -> String {
        let line = |item: &&str| format!("~ zerotrust.yaml: the policy {what} {item}\n");
        items.iter().map(line).collect()
    };
    // The output of `seal` when the policy is the only difference.
    let block = |number: u64, lines: String| {
        format!(
            "From seal {} to the new seal {number}: 1 difference\n\
            ~ zerotrust.yaml: the policy changed\n\
            {lines}{}\
            seal {number} is in the anchor. Protected files: 1. Key: {fingerprint}\n",
            number - 1,
            approve_line(number)
        )
    };
    write(VALIDATE);
    assert_eq!(seal(&project, &anchor).0, 0);
    let changed = VALIDATE
        .replace("outputs: outputs/", "outputs: results/")
        .replace("seconds: 20", "seconds: 30")
        .replace("/work/data:ro", "/work/data")
        .replace(
            "--strict\n    - --seed=7,8\n",
            "--seed=7,8\n    - --strict\n",
        )
        .replace("    - yes\n", "    - yes\n    - box\n");
    write(&changed);
    let removed = [
        "the line `outputs: outputs/` of `validate`",
        "the line `seconds: 20` of `validate`",
        "the argument 3 of `execute`: --volume=./data:/work/data:ro",
        "the argument 3 of `evaluate`: --strict",
        "the argument 4 of `evaluate`: --seed=7,8",
    ];
    let added = [
        "the line `outputs: results/` of `validate`",
        "the line `seconds: 30` of `validate`",
        "the argument 3 of `execute`: --volume=./data:/work/data",
        "the argument 3 of `evaluate`: --seed=7,8",
        "the argument 4 of `evaluate`: --strict",
        "the argument 5 of `stop`: box",
    ];
    let expected = block(2, lines("removes", &removed) + &lines("adds", &added));
    assert_eq!(seal(&project, &anchor), (0, expected));
    // The policy loses the section, and then it gets the section again.
    let all = [
        "the line `submission: candidate/` of `validate`",
        "the line `outputs: results/` of `validate`",
        "the line `seconds: 30` of `validate`",
        "the line `files: 4` of `validate`",
        "the line `bytes: 1000000` of `validate`",
        "the argument 1 of `execute`: /bin/sh",
        "the argument 2 of `execute`: run.sh",
        "the argument 3 of `execute`: --volume=./data:/work/data",
        "the argument 4 of `execute`: image@sha256:5b07",
        "the argument 1 of `evaluate`: /bin/sh",
        "the argument 2 of `evaluate`: judge.sh",
        "the argument 3 of `evaluate`: --seed=7,8",
        "the argument 4 of `evaluate`: --strict",
        "the argument 1 of `stop`: /usr/bin/true",
        "the argument 2 of `stop`: --",
        "the argument 3 of `stop`: 007",
        "the argument 4 of `stop`: yes",
        "the argument 5 of `stop`: box",
    ];
    write("");
    let expected = block(3, lines("removes", &all));
    assert_eq!(seal(&project, &anchor), (0, expected));
    write(&changed);
    let expected = block(4, lines("adds", &all));
    assert_eq!(seal(&project, &anchor), (0, expected));
}

/// The lines of each key of a section `validate` in a good form. A test changes the lines of
/// one key.
const VALIDATE_KEYS: [(&str, &str); 8] = [
    ("submission", "  submission: candidate/\n"),
    ("outputs", "  outputs: outputs/\n"),
    ("seconds", "  seconds: 20\n"),
    ("files", "  files: 4\n"),
    ("bytes", "  bytes: 1000000\n"),
    ("execute", "  execute:\n    - /bin/sh\n    - run.sh\n"),
    ("evaluate", "  evaluate:\n    - /bin/sh\n    - judge.sh\n"),
    ("stop", "  stop:\n    - /usr/bin/true\n"),
];

/// Runs `seal` for a policy that protects `data/` and has the section of `VALIDATE_KEYS`. The
/// lines of one key are these lines. Gives what `seal_policy` gives.
fn seal_section_with(name: &str, key: &str, lines: &str) -> (i32, String) {
    let mut section = String::new();
    for (other, good) in VALIDATE_KEYS {
        section += if other == key { lines } else { good };
    }
    seal_policy(name, &format!("{IRIS_POLICY}validate:\n{section}"))
}

/// The owner can protect a file in the folder of the submission, for example the script that
/// starts the work of the agent. `seal` reads that policy, and one changed byte of the file
/// gives FAIL. The folder of the outputs is different: a box writes it, and it has no
/// protected file.
#[test]
fn a_protected_file_can_be_in_the_submission() {
    let (project, anchor) = iris_project("validate_protected_submission");
    fs::create_dir(project.join("candidate")).unwrap();
    fs::write(project.join("candidate/run.sh"), "python3 solve.py\n").unwrap();
    let policy = format!("{IRIS_POLICY}  candidate/run.sh: immutable\n{VALIDATE}");
    fs::write(project.join("zerotrust.yaml"), policy).unwrap();
    assert_eq!(seal(&project, &anchor).0, 0);
    assert_eq!(verify(&project, &anchor).0, 0);
    fs::write(project.join("candidate/run.sh"), "python3 solve.pz\n").unwrap();
    let fail = "FAIL candidate/run.sh: changed, block 1\n".to_string();
    assert_eq!(verify(&project, &anchor), (1, fail));
}

/// A section `validate` must have each of its eight keys (SPEC.md, the row of Stage 3). A
/// limit that is absent must not mean "no limit", and a command that is absent must not mean
/// "no command". `seal` stops with ERROR, and the line names the key.
#[test]
fn each_key_of_the_section_validate_must_be_there() {
    // With each key, the policy is good: the line is about the anchor.
    let (status, output) = seal_section_with("validate_each_key", "", "");
    assert_eq!(status, 2);
    assert!(output.starts_with("ERROR no anchor"), "{output}");
    for (key, _) in VALIDATE_KEYS {
        let (status, output) = seal_section_with(&format!("validate_no_{key}"), key, "");
        let cause = format!("the section `validate`: the key `{key}` is absent");
        assert_eq!(status, 2, "{key}: {output}");
        assert!(
            output.starts_with("ERROR ") && output.contains(&cause),
            "{key}: {output}"
        );
    }
    // A section with no key is not a section with no rule.
    let text = format!("{IRIS_POLICY}validate:\n");
    let (status, output) = seal_policy("validate_no_key", &text);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR ") && output.contains("is absent"),
        "{output}"
    );
}

/// Each value of the section `validate` must be in the subset. A folder is a path in the
/// project that ends with `/`. It has no file of a protected path or of the other folder. A
/// limit is a number from 1 in one form. A command is a list, and its first argument is the
/// absolute path of a program. An argument has only the permitted characters: zerotrust
/// starts it as it is, and the file needs no rule for quotes, for a space, or for a shell
/// (SPEC.md, decision 10). `seal` must stop with ERROR, and the line must name the cause.
#[test]
fn a_section_validate_that_is_not_in_the_subset_gives_error() {
    let unknown = "  seconds: 20\n  network: none\n";
    let two_commands = "  stop:\n    - /usr/bin/true\n  stop:\n    - /usr/bin/false\n";
    let cases = [
        (
            "unknown_key",
            "seconds",
            unknown,
            "`network: none` is not a line of `validate`",
        ),
        (
            "key_two_times",
            "files",
            "  files: 4\n  files: 5\n",
            "two times",
        ),
        ("command_two_times", "stop", two_commands, "two times"),
        (
            "limit_0",
            "seconds",
            "  seconds: 0\n",
            "`seconds: 0` is not a line of `validate`",
        ),
        (
            "limit_with_a_0_first",
            "files",
            "  files: 007\n",
            "`files: 007` is not a line of `validate`",
        ),
        (
            "limit_with_a_sign",
            "files",
            "  files: +4\n",
            "`files: +4` is not a line of `validate`",
        ),
        (
            "limit_below_0",
            "files",
            "  files: -4\n",
            "`files: -4` is not a line of `validate`",
        ),
        (
            "limit_with_a_point",
            "seconds",
            "  seconds: 1.5\n",
            "`seconds: 1.5` is not a line of `validate`",
        ),
        (
            "limit_as_a_word",
            "seconds",
            "  seconds: ten\n",
            "`seconds: ten` is not a line of `validate`",
        ),
        (
            "limit_too_large",
            "bytes",
            "  bytes: 18446744073709551616\n",
            "`bytes: 18446744073709551616` is not a line of `validate`",
        ),
        (
            "limit_with_no_value",
            "bytes",
            "  bytes:\n",
            "`bytes:` is not a line of `validate`",
        ),
        (
            "argument_below_a_limit",
            "bytes",
            "  bytes: 5\n    - 5\n",
            "key: value",
        ),
        (
            "folder_with_no_slash",
            "submission",
            "  submission: candidate\n",
            "`submission: candidate` is not a line of `validate`",
        ),
        (
            "folder_with_no_value",
            "outputs",
            "  outputs:\n",
            "`outputs:` is not a line of `validate`",
        ),
        (
            "folder_outside",
            "submission",
            "  submission: ../candidate/\n",
            "stay in the project",
        ),
        (
            "folder_absolute",
            "outputs",
            "  outputs: /tmp/outputs/\n",
            "relative",
        ),
        (
            "folder_with_a_space",
            "submission",
            "  submission: my work/\n",
            "can have only",
        ),
        (
            "outputs_in_a_protected_folder",
            "outputs",
            "  outputs: data/outputs/\n",
            "inside",
        ),
        (
            "outputs_is_a_protected_folder",
            "outputs",
            "  outputs: data/\n",
            "two times",
        ),
        (
            "outputs_in_the_submission",
            "outputs",
            "  outputs: candidate/outputs/\n",
            "inside",
        ),
        (
            "one_folder_for_the_two",
            "outputs",
            "  outputs: candidate/\n",
            "two times",
        ),
        (
            "command_on_one_line",
            "stop",
            "  stop: /usr/bin/true\n",
            "`stop: /usr/bin/true` is not a line of `validate`",
        ),
        (
            "command_with_no_argument",
            "stop",
            "  stop:\n",
            "the command `stop` has no argument",
        ),
        (
            "program_with_no_path",
            "execute",
            "  execute:\n    - sh\n    - run.sh\n",
            "absolute path",
        ),
        (
            "program_with_a_relative_path",
            "execute",
            "  execute:\n    - ./run.sh\n",
            "absolute path",
        ),
        // A path that ends with `/` names a folder. A path with `.`, `..`, or `//` is a second
        // form of a path: the owner signs one form.
        (
            "program_is_the_root",
            "stop",
            "  stop:\n    - /\n",
            "absolute path",
        ),
        (
            "program_is_a_folder",
            "stop",
            "  stop:\n    - /usr/bin/\n",
            "absolute path",
        ),
        (
            "program_with_two_dots",
            "stop",
            "  stop:\n    - /usr/../bin/true\n",
            "absolute path",
        ),
        (
            "program_with_one_dot",
            "stop",
            "  stop:\n    - /usr/./bin/true\n",
            "absolute path",
        ),
        (
            "program_with_two_slashes",
            "stop",
            "  stop:\n    - /usr//bin/true\n",
            "absolute path",
        ),
    ];
    for (name, key, lines, cause) in cases {
        let (status, output) = seal_section_with(&format!("validate_{name}"), key, lines);
        assert_eq!(status, 2, "{name}: {output}");
        assert!(
            output.starts_with("ERROR ") && output.contains(cause),
            "{name}: {output}"
        );
    }
    // Each of these lines comes after the program of `execute`.
    let permitted = "An argument can have only ASCII letters, digits, and the signs";
    let arguments = [
        ("a_space", "    - a b\n", permitted),
        ("quotes", "    - \"a\"\n", permitted),
        ("a_variable", "    - $HOME\n", permitted),
        ("a_semicolon", "    - a;b\n", permitted),
        ("a_star", "    - *\n", permitted),
        ("a_comment_sign", "    - a#b\n", permitted),
        ("brackets", "    - [a]\n", permitted),
        ("a_backslash", "    - a\\b\n", permitted),
        ("a_letter_that_is_not_ascii", "    - caf\u{e9}\n", permitted),
        ("two_spaces_after_the_hyphen", "    -  a\n", permitted),
        // In YAML, each of these is not a text, or it is more than one text.
        ("only_a_hyphen", "    - -\n", permitted),
        ("an_at_sign_first", "    - @a\n", permitted),
        ("a_colon_first", "    - :a\n", permitted),
        ("a_comma_first", "    - ,a\n", permitted),
        ("an_equals_sign_first", "    - =a\n", permitted),
        ("a_colon_last", "    - a:\n", permitted),
        ("a_colon_and_a_space", "    - a: b\n", permitted),
        ("two_spaces_before_it", "  - a\n", "four spaces"),
        ("six_spaces_before_it", "      - a\n", "four spaces"),
        ("a_tab", "    - a\tb\n", "has a tab"),
    ];
    for (name, line, cause) in arguments {
        let lines = format!("  execute:\n    - /bin/sh\n{line}");
        let name = format!("validate_argument_{name}");
        let (status, output) = seal_section_with(&name, "execute", &lines);
        assert_eq!(status, 2, "{name}: {output}");
        assert!(
            output.starts_with("ERROR ") && output.contains(cause),
            "{name}: {output}"
        );
    }
    // An argument comes only directly below its command. Here a limit is between the program
    // of `execute` and the next argument: that argument must not go to `execute`.
    let moved = VALIDATE
        .replace("  seconds: 20\n", "")
        .replace("    - run.sh\n", "  seconds: 20\n    - run.sh\n");
    assert!(moved.contains("    - /bin/sh\n  seconds: 20\n    - run.sh\n"));
    let cases = [
        (
            "protected_file_in_the_outputs",
            format!("{IRIS_POLICY}  outputs/keep.csv: immutable\n{VALIDATE}"),
            "inside",
        ),
        (
            "argument_after_the_next_key",
            format!("{IRIS_POLICY}{moved}"),
            "key: value",
        ),
        (
            "section_two_times",
            format!("{IRIS_POLICY}{VALIDATE}{VALIDATE}"),
            "two times",
        ),
        (
            "section_with_a_value",
            format!("{IRIS_POLICY}validate: yes\n"),
            "alone on its line",
        ),
        (
            "key_with_no_section",
            format!("{IRIS_POLICY}seconds: 20\n"),
            "unknown key",
        ),
    ];
    for (name, text, cause) in cases {
        let (status, output) = seal_policy(&format!("validate_{name}"), &text);
        assert_eq!(status, 2, "{name}: {output}");
        assert!(
            output.starts_with("ERROR ") && output.contains(cause),
            "{name}: {output}"
        );
    }
    // The section can come before `protected:`. The line is about the anchor.
    let text = format!("version: 1\n{VALIDATE}protected:\n  data/: immutable\n");
    let (status, output) = seal_policy("validate_before_protected", &text);
    assert_eq!(status, 2);
    assert!(output.starts_with("ERROR no anchor"), "{output}");
}

/// The line of `validate` before the question of `ssh-keygen`, for the first certificate of
/// an anchor with one seal: it says what the passphrase approves.
const BOX: &str = "zerotrust did not examine the box. If the submission can read the labels, this outcome means nothing.\n";

/// The line of `validate` before the question for the passphrase.
const APPROVE: &str = "To approve certificate 2 of seal 1, give your passphrase. To stop, press Enter with no passphrase.\n";

/// The last two lines of `validate` for the first certificate of an anchor with one seal:
/// the line `APPROVE`, and the line of the certificate. That line has the outcome, the number
/// of the certificate, the number of its seal, and the fingerprint of the key. `validate` of
/// the tests puts the word `KEY` in the place of the fingerprint.
fn certificate(outcome: &str) -> String {
    format!("{APPROVE}{outcome} certificate 2 seal 1 KEY\n")
}

/// The output of `validate` for a validation that is not complete, with this cause. The owner
/// signs a certificate for it (SPEC.md, the row of Stage 3), and the status is 11.
fn incomplete(cause: &str) -> String {
    format!(
        "{BOX}Outcome: INCOMPLETE: {cause}\n{}",
        certificate("INCOMPLETE")
    )
}

/// The output of `validate` for a validation with a judgment: the line of the files, the
/// line of the measurement, the outcome, and the line of the certificate. Only that last
/// line starts with the word of an outcome.
fn judged(files: &str, measurement: &str, outcome: &str) -> String {
    let last = certificate(outcome);
    format!("{files}Measurement: {measurement}\n{BOX}Outcome: {outcome}\n{last}")
}

/// The output of `validate` when the anchor is not as it was at the start: zerotrust gives
/// the cause, it asks for no passphrase, and it adds no certificate. The status is 2.
fn no_certificate(command: &str) -> String {
    format!(
        "{BOX}Outcome: INCOMPLETE: the anchor changed during `{command}`\nERROR zerotrust added no certificate: the anchor is not as it was at the start of the validation. Run `verify`, and then run `validate` again.\n"
    )
}

/// The line of the files for a project of `judge_project`: one file of the submission, and
/// the one file that `execute` writes.
const ONE_ANSWER: &str = "Submission files: 1. Output files: 1, 7 bytes.\n";

/// Gives a policy that protects `data/` and `box/`, with a section `validate`. The limits are
/// `seconds`, `files`, and `bytes`. The lines of `execute` are the arguments of that command.
/// `evaluate` and `stop` are scripts in `box/`.
fn box_policy(limits: [u64; 3], execute: &str) -> String {
    let [seconds, files, bytes] = limits;
    format!(
        "{IRIS_POLICY}  box/: immutable\nvalidate:\n  submission: candidate/\n  outputs: outputs/\n  \
        seconds: {seconds}\n  files: {files}\n  bytes: {bytes}\n  execute:\n{execute}  evaluate:\n    \
        - /bin/sh\n    - box/evaluate.sh\n    - --strict\n  stop:\n    - /bin/sh\n    - box/stop.sh\n"
    )
}

/// Makes the Iris project with a submission in `candidate/`, and seals it with the policy of
/// `box_policy`. `execute` and `stop` are scripts with these lines, in the protected folder
/// `box/`. zerotrust starts a command with an empty environment: thus a script names each
/// program by its absolute path. At each run, `stop` first adds one line to `stop.log`.
/// `evaluate` prints `score 1` and gives the status 0. Gives the project and the anchor.
fn box_project(name: &str, limits: [u64; 3], execute: &str, stop: &str) -> (PathBuf, PathBuf) {
    scripts_project(name, limits, [execute, "echo \"score 1\"", stop])
}

/// As `box_project`, with these lines for `evaluate`. `execute` writes one file, `answer.txt`.
fn judge_project(name: &str, evaluate: &str, stop: &str) -> (PathBuf, PathBuf) {
    let execute = "echo answer > outputs/answer.txt";
    scripts_project(name, [5, 3, 100], [execute, evaluate, stop])
}

/// Does the work of `box_project` and of `judge_project`. The scripts are `execute`,
/// `evaluate`, and `stop`.
fn scripts_project(name: &str, limits: [u64; 3], scripts: [&str; 3]) -> (PathBuf, PathBuf) {
    let [execute, evaluate, stop] = scripts;
    let (project, anchor) = iris_project(name);
    for folder in ["box", "candidate"] {
        fs::create_dir(project.join(folder)).unwrap();
    }
    let write = |file: &str, text: String| fs::write(project.join(file), text).unwrap();
    write("candidate/solve.txt", "the work of an agent\n".into());
    write("box/execute.sh", format!("{execute}\n"));
    write("box/evaluate.sh", format!("{evaluate}\n"));
    write("box/stop.sh", format!("echo stop >> stop.log\n{stop}\n"));
    let arguments = "    - /bin/sh\n    - box/execute.sh\n    - --volume=./data:/work/data:ro\n";
    write("zerotrust.yaml", box_policy(limits, arguments));
    assert_eq!(seal(&project, &anchor).0, 0);
    (project, anchor)
}

/// Runs `validate` with the anchor and the key of the owner as flags, at the false terminal.
/// Each test has a different key. Thus the fingerprint of the key of the owner becomes the
/// word `KEY` in the output: a different fingerprint stays, and the test finds it.
fn validate(project: &Path, anchor: &Path) -> (i32, String) {
    let key = owner_key(anchor);
    let (anchor, file) = (anchor.to_str().unwrap(), key.to_str().unwrap());
    let (status, output) = run(project, &["validate", "--anchor", anchor, "--key", file]);
    (status, key_word(&key, &output))
}

/// Puts the word `KEY` in the place of the fingerprint of a key in an output. The word must
/// come only from the fingerprint: an output of zerotrust that has the word stops the test.
fn key_word(key: &Path, output: &str) -> String {
    let fingerprint = real_fingerprint(&key.with_extension("pub"));
    assert!(
        !output.replace(&fingerprint, "").contains("KEY"),
        "{output}"
    );
    output.replace(&fingerprint, "KEY")
}

/// Gives the number of times that `stop` ran in a project of `box_project`.
fn stops(project: &Path) -> usize {
    let log = fs::read_to_string(project.join("stop.log")).unwrap_or_default();
    log.lines().count()
}

/// `validate` starts `execute` as the sealed policy gives it (SPEC.md, decision 10): each
/// argument with no change, an empty environment, no input, and the project folder as the
/// working folder. It runs `stop` before `execute` and after each command. It makes the folder of the
/// outputs, and it counts the files and the bytes there: here the two numbers are at the
/// limits. What the submission prints is not in the output of zerotrust, and not in its error
/// output: zerotrust runs at the false terminal here, and each of its two outputs goes into
/// a file. zerotrust gets one line on its input, and `execute` does not get that line. The
/// anchor has no lock after the validation.
#[cfg(unix)]
#[test]
fn validate_starts_execute_as_the_policy_gives_it_and_counts_the_outputs() {
    let execute = "for argument in \"$@\"; do echo \"$argument\"; done > outputs/arguments.txt\n\
        echo \"mark=$ZT_MARK\" > outputs/environment.txt\n\
        read input\n\
        echo \"input=$input\" > outputs/input.txt\n\
        echo \"PASS seal 9 SHA256:false\"\n\
        echo \"ACCEPTED certificate 9 seal 9\" >&2";
    let (project, anchor) = box_project("validate_execute", [5, 3, 43], execute, "");
    let key = owner_key(&anchor);
    let (anchor_text, key_text) = (anchor.to_str().unwrap(), key.to_str().unwrap());
    let args = ["validate", "--anchor", anchor_text, "--key", key_text];
    let mark = [("ZT_MARK", Path::new("a value of the owner"))];
    let (status, output, errors) = streams_at_terminal(&project, &args, passphrase(), &mark);
    let files = "Submission files: 1. Output files: 3, 43 bytes.\n";
    let expected = judged(files, "8 bytes. score 1\\n", "ACCEPTED");
    assert_eq!(key_word(&key, &output), expected);
    assert_eq!(errors, "");
    assert_eq!(status, 0);
    let read = |file: &str| fs::read_to_string(project.join("outputs").join(file)).unwrap();
    assert_eq!(read("arguments.txt"), "--volume=./data:/work/data:ro\n");
    assert_eq!(read("environment.txt"), "mark=\n");
    assert_eq!(read("input.txt"), "input=\n");
    assert_eq!(stops(&project), 3);
    assert!(!anchor.join("new").exists());
}

/// For `execute`, each status that is not 0 gives INCOMPLETE (SPEC.md, the row of Stage 3).
/// `stop` runs after `execute` also then.
#[test]
fn a_status_of_execute_that_is_not_0_gives_incomplete() {
    let execute = "echo answer > outputs/answer.txt\nexit 3";
    let (project, anchor) = box_project("validate_status", [5, 3, 100], execute, "");
    let cause = "`execute` had the status 3";
    assert_eq!(validate(&project, &anchor), (11, incomplete(cause)));
    assert_eq!(stops(&project), 2);
}

/// A command that does not end in `seconds` gives INCOMPLETE. zerotrust stops the program
/// that it started, and then it runs `stop`: only `stop` can show that no box is alive.
/// zerotrust does not wait for the program that it stopped: a program that it cannot stop must
/// not stop the validation.
#[test]
fn an_execute_that_does_not_end_in_the_time_limit_gives_incomplete() {
    // The program writes its process number, and then it is `sleep` with the same number.
    let execute = "echo $$ > program.txt\nexec /bin/sleep 30";
    let (project, anchor) = box_project("validate_time", [1, 3, 100], execute, "");
    let start = Instant::now();
    let cause = "`execute` did not end in the limit `seconds`";
    assert_eq!(validate(&project, &anchor), (11, incomplete(cause)));
    assert!(start.elapsed() < Duration::from_secs(8));
    assert_eq!(stops(&project), 2);
    // zerotrust stopped the program that it started: soon no process has that number.
    let program = fs::read_to_string(project.join("program.txt")).unwrap();
    let runs = || {
        let mut look = Command::new("/bin/kill");
        look.args(["-0", program.trim()]).stderr(Stdio::null());
        look.status().unwrap().success()
    };
    let start = Instant::now();
    while runs() {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "the program runs after the limit"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// A command that a signal stops has no status. That gives INCOMPLETE, and the cause is not
/// the time limit: here `execute` stops itself with a signal at once.
#[test]
fn an_execute_that_a_signal_stops_gives_incomplete() {
    let (project, anchor) = box_project("validate_signal", [5, 3, 100], "kill -9 $$", "");
    let start = Instant::now();
    let cause = "`execute` ended with no status: a signal stopped it";
    assert_eq!(validate(&project, &anchor), (11, incomplete(cause)));
    assert!(start.elapsed() < Duration::from_secs(4));
}

/// Only the status 0 of `stop` shows that no box is alive (SPEC.md, decision 10). Before
/// `execute`, a different status gives ERROR, and `execute` does not run. After `execute`, it
/// gives INCOMPLETE.
#[test]
fn a_status_of_stop_that_is_not_0_stops_the_validation() {
    let execute = "echo answer > outputs/answer.txt";
    let (project, anchor) = box_project("validate_stop_first", [5, 3, 100], execute, "exit 1");
    let (status, output) = validate(&project, &anchor);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR `stop` did not end with the status 0. No submission ran."),
        "{output}"
    );
    assert!(!project.join("outputs").exists());
    // This `stop` gives the status 0 only while the folder of the outputs is not there.
    let stop = "[ ! -e outputs ]";
    let (project, anchor) = box_project("validate_stop_later", [5, 3, 100], execute, stop);
    let cause = "`stop` did not end with the status 0 after `execute`";
    assert_eq!(validate(&project, &anchor), (11, incomplete(cause)));
}

/// `validate` makes the folder of the outputs. A folder that is there stops it: a file in it
/// can be from a different run. `execute` does not run.
#[test]
fn outputs_that_are_there_stop_validate_before_execute() {
    let execute = "echo answer > outputs/answer.txt";
    let (project, anchor) = box_project("validate_old_outputs", [5, 3, 100], execute, "");
    fs::create_dir(project.join("outputs")).unwrap();
    let (status, output) = validate(&project, &anchor);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR cannot make the folder `outputs/`")
            && output.contains("Only `validate` makes the outputs"),
        "{output}"
    );
    assert!(!project.join("outputs/answer.txt").exists());
}

/// Before `execute`, `validate` examines the project as `verify` does, and it uses the policy
/// of the newest seal. A changed protected file gives FAIL. An agent that changes `execute`
/// in the policy of the project gets FAIL also, and its command does not run. A policy with
/// no section, and an anchor with no seal, give ERROR. In each case no command runs.
#[test]
fn validate_runs_no_command_when_the_project_does_not_agree_with_the_seal() {
    let execute = "echo answer > outputs/answer.txt";
    let (project, anchor) = box_project("validate_first_check", [5, 3, 100], execute, "");
    let nothing_ran = |project: &Path| stops(project) == 0 && !project.join("outputs").exists();
    fs::copy("tests/data/bezdekIris.data", project.join("data/iris.data")).unwrap();
    let fail = "FAIL data/iris.data: changed, block 1\n".to_string();
    assert_eq!(validate(&project, &anchor), (1, fail));
    assert!(nothing_ran(&project));
    fs::copy("tests/data/iris.data", project.join("data/iris.data")).unwrap();
    let arguments = "    - /bin/sh\n    - candidate/solve.txt\n";
    fs::write(
        project.join("zerotrust.yaml"),
        box_policy([5, 3, 100], arguments),
    )
    .unwrap();
    let fail = "FAIL zerotrust.yaml: the policy changed\n".to_string();
    assert_eq!(validate(&project, &anchor), (1, fail));
    assert!(nothing_ran(&project));
    // The sealed policy has no section `validate`.
    let (project, anchor) = sealed_iris_project("validate_no_section");
    let (status, output) = validate(&project, &anchor);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR the policy of seal 1 has no section `validate`"),
        "{output}"
    );
    let (project, anchor) = iris_project("validate_no_seal");
    let (status, output) = validate(&project, &anchor);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR the anchor has no seal"),
        "{output}"
    );
}

/// Each thing in the folder of the submission must be plain: a folder, or a file with one
/// name (SPEC.md, "Submission"). A link can show a file that is not in the submission, and a
/// file with a second name can change through that name. Before `execute`, a thing that is
/// not plain gives ERROR, and no command runs.
#[cfg(unix)]
#[test]
fn a_submission_that_is_not_plain_gives_error_and_no_command_runs() {
    type Change<'a> = &'a dyn Fn(&Path);
    let cases: [(&str, Change); 3] = [
        ("link", &|folder| {
            std::os::unix::fs::symlink("solve.txt", folder.join("link")).unwrap()
        }),
        ("second_name", &|folder| {
            fs::hard_link(folder.join("solve.txt"), folder.join("../second")).unwrap()
        }),
        ("pipe", &|folder| make_pipe(&folder.join("pipe"))),
    ];
    for (name, change) in cases {
        let name = format!("validate_submission_{name}");
        let (project, anchor) = box_project(&name, [5, 3, 100], "exit 0", "");
        change(&project.join("candidate"));
        let (status, output) = validate(&project, &anchor);
        assert_eq!(status, 2, "{name}: {output}");
        assert!(
            output.starts_with("ERROR the submission is not plain: "),
            "{name}: {output}"
        );
        assert!(stops(&project) == 0 && !project.join("outputs").exists());
    }
}

/// A file of the submission with a name that a manifest cannot have is plain: it is a file
/// with one name. The ERROR line is the line of the manifest, and it does not say "not plain".
/// No command runs.
#[test]
fn a_submission_that_zerotrust_cannot_hash_gives_the_error_of_the_manifest() {
    let (project, anchor) = box_project("validate_submission_name", [5, 3, 100], "exit 0", "");
    fs::write(project.join("candidate/a\tb"), "more").unwrap();
    let (status, output) = validate(&project, &anchor);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR the policy names `candidate/`: a name in `candidate` "),
        "{output}"
    );
    assert!(stops(&project) == 0 && !project.join("outputs").exists());
}

/// The first `stop` shows that no box is alive. A box of an earlier run, or `stop`, can change
/// a file before that moment. Thus zerotrust examines the project and the submission again
/// after `stop`, and `execute` gets only what zerotrust examined then. Here `stop` changes a
/// protected file at its first run: `validate` gives FAIL, and `execute` does not run. A
/// second `stop` puts a link in the place of a file of the submission, and a third one
/// changes bytes of that file and keeps its size: `validate` gives ERROR.
#[test]
fn a_change_while_stop_runs_is_found_before_execute() {
    let execute = "echo ran > ran.txt\necho answer > outputs/answer.txt";
    let stop = "[ -e changed ] || echo more >> data/iris.data\necho yes > changed";
    let (project, anchor) = box_project("validate_stop_changes_data", [5, 3, 100], execute, stop);
    let (status, output) = validate(&project, &anchor);
    assert_eq!(status, 1, "{output}");
    assert!(
        output.starts_with("FAIL data/iris.data: changed, "),
        "{output}"
    );
    assert_eq!(output.lines().count(), 1, "{output}");
    let execute_did_not_run = |project: &Path| {
        stops(project) == 1
            && !project.join("ran.txt").exists()
            && !project.join("outputs").exists()
    };
    assert!(execute_did_not_run(&project));
    let stop = "[ -e changed ] || /bin/ln -f -s ../data/iris.data candidate/solve.txt\n\
        echo yes > changed";
    let (project, anchor) = box_project("validate_stop_changes_work", [5, 3, 100], execute, stop);
    let (status, output) = validate(&project, &anchor);
    assert_eq!(status, 2, "{output}");
    assert!(
        output.starts_with("ERROR zerotrust cannot examine the submission after `stop`: "),
        "{output}"
    );
    assert!(execute_did_not_run(&project));
    let stop = "[ -e changed ] || echo \"the work of an AGENT\" > candidate/solve.txt\n\
        echo yes > changed";
    let (project, anchor) = box_project("validate_stop_changes_bytes", [5, 3, 100], execute, stop);
    let (status, output) = validate(&project, &anchor);
    assert_eq!(status, 2, "{output}");
    assert!(
        output.starts_with("ERROR the submission changed while `stop` ran."),
        "{output}"
    );
    assert!(execute_did_not_run(&project));
    // The first `stop` changes the anchor: it moves the lock of zerotrust away, it puts a
    // seal 2 into the anchor, or it changes the manifest of the seal of this validation.
    let cases = [
        ("lock", "/bin/mv ../anchor/new ../anchor/moved"),
        ("seal", "/bin/cp -R ../anchor/seals/1 ../anchor/seals/2"),
        ("manifest", "echo more >> ../anchor/seals/1/manifest"),
    ];
    for (name, change) in cases {
        let stop = format!("[ -e changed ] || {change}\necho yes > changed");
        let name = format!("validate_stop_changes_{name}");
        let (project, anchor) = box_project(&name, [5, 3, 100], execute, &stop);
        let error = "ERROR the anchor changed while `stop` ran. No submission ran. Run `verify`, and then run `validate` again.\n";
        assert_eq!(validate(&project, &anchor), (2, error.into()), "{name}");
        assert!(execute_did_not_run(&project), "{name}");
        assert!(!anchor.join("new").exists(), "{name}");
    }
}

/// If zerotrust cannot remove its lock, one line says that, with the path and with what to
/// do: a lock that stays stops each `seal` and each `validate`. zerotrust removes only an
/// empty folder, and before that only the files that it wrote there: it deletes no file that
/// a different program wrote. Here the last `stop` puts a file into the lock. Thus the
/// removal fails on each computer, also for a user who can write each file. A work folder
/// with a file that zerotrust did not write gets no number: zerotrust adds no certificate.
/// In the second case, the file has the name of a file of a certificate: zerotrust does not
/// write over it, and it does not remove it.
#[test]
fn a_lock_that_zerotrust_cannot_remove_gets_a_line() {
    for file in ["more", "seal"] {
        // `stop` changes the lock only after `evaluate` wrote its file.
        let evaluate = "echo \"score 1\"\necho judged > judged.txt";
        let stop = format!("[ ! -e judged.txt ] || echo more > ../anchor/new/{file}");
        let name = format!("validate_lock_stays_{file}");
        let (project, anchor) = judge_project(&name, evaluate, &stop);
        let (status, output) = validate(&project, &anchor);
        let new = anchor.join("new");
        // The number of the error is 66 on macOS, and 39 on Linux.
        let start = format!(
            "{ONE_ANSWER}Measurement: 8 bytes. score 1\\n\n{BOX}Outcome: ACCEPTED\n{APPROVE}zerotrust cannot remove the lock `{}`: Directory not empty (os error ",
            new.display()
        );
        // zerotrust finds the file `more` when it examines the folder, and the file `seal`
        // when it writes its own file with that name.
        let not_written = match file {
            "more" => new.clone(),
            _ => new.join("seal"),
        };
        let end = format!(
            "). If that folder is there, delete it before the next `seal` or `validate`.\nERROR zerotrust added nothing to the anchor: `{}` is not what zerotrust wrote. If a different program writes into the anchor, stop it. Then run the command again.\n",
            not_written.display()
        );
        assert!(
            output.starts_with(&start) && output.ends_with(&end),
            "{file}: {output}"
        );
        assert_eq!(output.lines().count(), 7, "{file}: {output}");
        assert_eq!(status, 2, "{file}");
        // Only the file of `stop` is in the lock: the files of zerotrust are not there.
        let things = fs::read_dir(&new).unwrap();
        let names: Vec<_> = things.map(|thing| thing.unwrap().file_name()).collect();
        assert_eq!(names, [file], "{file}");
        assert_eq!(fs::read_to_string(new.join(file)).unwrap(), "more\n");
        assert!(!anchor.join("seals/2").exists(), "{file}");
    }
}

/// zerotrust gives a judgment only while it has the lock that it made: with no lock, a
/// different command can add a seal. Here the last `stop` takes the lock away. The outcome is
/// INCOMPLETE, also when `evaluate` gave the status 0. A different folder at the path of the
/// lock is the lock of a different command, and zerotrust does not remove it: in two cases,
/// `stop` makes a folder with one file there, and they stay. A new folder can get the number
/// that a removed folder had on the disk: zerotrust must find that difference also. A lock
/// that `execute` moves away stops the validation before `evaluate`.
#[test]
fn zerotrust_gives_no_judgment_and_removes_no_folder_when_it_has_no_lock() {
    let moved = "/bin/mv ../anchor/new ../anchor/moved";
    let made = "/bin/mkdir ../anchor/new\necho \"a different command\" > ../anchor/new/policy";
    let cases = [
        ("moved", moved.to_string(), false),
        ("moved_and_made", format!("{moved}\n{made}"), true),
        (
            "removed_and_made",
            format!("/bin/rmdir ../anchor/new\n{made}"),
            true,
        ),
    ];
    for (name, away, other) in cases {
        let evaluate = "echo \"score 1\"\necho judged > judged.txt";
        let stop = format!("[ ! -e judged.txt ] || {{\n{away}\n}}");
        let name = format!("validate_lock_{name}");
        let (project, anchor) = judge_project(&name, evaluate, &stop);
        let expected = format!("{ONE_ANSWER}{}", no_certificate("evaluate"));
        assert_eq!(validate(&project, &anchor), (2, expected), "{name}");
        let policy = fs::read_to_string(anchor.join("new/policy")).ok();
        let stays = other.then_some("a different command\n");
        assert_eq!(policy.as_deref(), stays, "{name}");
    }
    let scripts = [
        &format!("echo answer > outputs/answer.txt\n{moved}"),
        "echo judged > judged.txt",
        "",
    ];
    let (project, anchor) = scripts_project("validate_lock_moved_early", [5, 3, 100], scripts);
    assert_eq!(validate(&project, &anchor), (2, no_certificate("execute")));
    assert!(!project.join("judged.txt").exists());
    assert_eq!(stops(&project), 2);
}

/// The lock is for one thing: the seal of the validation stays the newest seal to the end. A
/// program that can write the anchor can go around each lock. Thus zerotrust reads the anchor
/// again after each command, as `verify` reads it: the number of the newest seal, the key,
/// and the seal with its signature. Here `evaluate` moves the lock away, puts a seal 2 into
/// the anchor, and moves the lock back: zerotrust has its lock at the end, and the outcome is
/// INCOMPLETE. A changed manifest of the seal gives INCOMPLETE also: its signature is not
/// good. An anchor that zerotrust cannot examine gives INCOMPLETE also.
#[test]
fn an_anchor_that_changes_during_the_validation_gives_no_judgment() {
    let cases = [
        (
            "seal",
            "/bin/mv ../anchor/new ../anchor/aside\n\
            /bin/cp -R ../anchor/seals/1 ../anchor/seals/2\n\
            /bin/mv ../anchor/aside ../anchor/new",
        ),
        ("manifest", "echo more >> ../anchor/seals/1/manifest"),
    ];
    for (name, change) in cases {
        let evaluate = format!("{change}\necho \"score 1\"");
        let name = format!("validate_anchor_{name}");
        let (project, anchor) = judge_project(&name, &evaluate, "");
        let expected = format!("{ONE_ANSWER}{}", no_certificate("evaluate"));
        assert_eq!(validate(&project, &anchor), (2, expected), "{name}");
        assert!(!anchor.join("new").exists(), "{name}");
    }
    // The newest number of this anchor is a certificate: the second validation uses the seal
    // that the certificate names. Its `evaluate` adds a line to the text of that certificate.
    // Then the certificate is not good, and the anchor is not as it was at the start.
    let evaluate = "[ ! -e ../anchor/seals/2 ] || echo more >> ../anchor/seals/2/certificate\n\
        echo \"score 1\"";
    let (project, anchor) = judge_project("validate_anchor_certificate", evaluate, "");
    assert_eq!(validate(&project, &anchor).0, 0);
    fs::remove_dir_all(project.join("outputs")).unwrap();
    let expected = format!("{ONE_ANSWER}{}", no_certificate("evaluate"));
    assert_eq!(validate(&project, &anchor), (2, expected));
    assert!(!anchor.join("new").exists() && !anchor.join("seals/3").exists());
    // A file in `seals` is not a seal, and a file `key.pub` with one more line is not the key
    // that `init` wrote: zerotrust cannot examine the anchor.
    let cases = [
        (
            "not_a_seal",
            "seals/more",
            "`ANCHOR/seals/more` is not a seal. zerotrust did not make it. Move it out of the anchor.",
        ),
        (
            "key",
            "key.pub",
            "the file `key.pub` of the anchor is not a key that `init` wrote. Get the anchor back from a copy.",
        ),
    ];
    for (name, file, error) in cases {
        let evaluate = format!("echo more >> ../anchor/{file}\necho \"score 1\"");
        let name = format!("validate_anchor_{name}");
        let (project, anchor) = judge_project(&name, &evaluate, "");
        // The detail and the cause come first. Then zerotrust reads the anchor again before a
        // signature, and the error of that read is the last line: no certificate.
        let error = error.replace("ANCHOR", anchor.to_str().unwrap());
        let cause = "zerotrust cannot examine the anchor after `evaluate`";
        let expected =
            format!("{ONE_ANSWER}~ {error}\n{BOX}Outcome: INCOMPLETE: {cause}\nERROR {error}\n");
        assert_eq!(validate(&project, &anchor), (2, expected), "{name}");
    }
}

/// After `execute`, a thing in the outputs that is not plain gives INCOMPLETE: a link, a file
/// with two names, a pipe, and a file in the place of the folder. One line before the outcome names the thing. That line is not
/// a part of the outcome: a submission gives the name.
#[test]
fn outputs_that_are_not_plain_give_incomplete() {
    let cases = [
        (
            "link",
            "/bin/ln -s ../data/iris.data outputs/link",
            "is not a file and not a folder",
        ),
        (
            "second_name",
            "echo a > outputs/a\n/bin/ln outputs/a outputs/b",
            "has 2 names",
        ),
        (
            "pipe",
            "/usr/bin/mkfifo outputs/pipe",
            "is not a file and not a folder",
        ),
        // `execute` puts a file in the place of the folder of the outputs.
        (
            "no_folder",
            "/bin/rmdir outputs\necho answer > outputs",
            "`outputs` is not a folder",
        ),
    ];
    for (name, execute, detail) in cases {
        let name = format!("validate_outputs_{name}");
        let (project, anchor) = box_project(&name, [5, 3, 100], execute, "");
        let (status, output) = validate(&project, &anchor);
        assert_eq!(status, 11, "{name}: {output}");
        let cause = incomplete("a thing in the outputs is not plain");
        assert!(
            output.starts_with("~ `outputs") && output.contains(detail) && output.ends_with(&cause),
            "{name}: {output}"
        );
        // The detail, the line about the box, the outcome, the line of the approval, and the
        // line of the certificate.
        assert_eq!(output.lines().count(), 5, "{name}: {output}");
    }
}

/// Outputs above a limit give INCOMPLETE: more files than `files`, or more bytes than `bytes`.
/// The numbers at the limits are good: a different test has them. The cause has the limits and
/// no count: zerotrust stops its count at the first file above a limit.
#[test]
fn outputs_above_a_limit_give_incomplete() {
    let execute = "for name in a b c d; do echo $name > outputs/$name; done";
    let (project, anchor) = box_project("validate_files", [5, 3, 100], execute, "");
    let cause = "the outputs are above a limit: `files: 3`, `bytes: 100`";
    assert_eq!(validate(&project, &anchor), (11, incomplete(cause)));
    let execute = "echo 0123456789 > outputs/a";
    let (project, anchor) = box_project("validate_bytes", [5, 3, 10], execute, "");
    let cause = "the outputs are above a limit: `files: 3`, `bytes: 10`";
    assert_eq!(validate(&project, &anchor), (11, incomplete(cause)));
}

/// After `execute`, `validate` examines the project as `verify` does, and it examines the
/// submission. A protected file, the policy, or a file of the submission that changed during
/// `execute` gives INCOMPLETE, and so does a file of the submission that got a second name.
/// For a protected file, one line before the outcome says what `verify` says. If zerotrust
/// cannot read a protected file, the cause says that, and not that a byte changed.
#[test]
fn a_file_that_changed_during_execute_gives_incomplete() {
    // The status of `execute` is not 0 here: zerotrust examines the project for each status.
    let execute = "echo more >> data/iris.data\nexit 3";
    let (project, anchor) = box_project("validate_changed_data", [5, 3, 100], execute, "");
    let (status, output) = validate(&project, &anchor);
    let cause = incomplete("the policy or a protected file changed during `execute`");
    assert_eq!(status, 11);
    assert!(
        output.starts_with("~ data/iris.data: changed, ") && output.ends_with(&cause),
        "{output}"
    );
    // A link in the place of a protected file: zerotrust cannot read the protected files. That
    // is not a change of a byte, and the cause says so.
    let execute = "/bin/rm data/iris.data\n/bin/ln -s ../candidate/solve.txt data/iris.data";
    let (project, anchor) = box_project("validate_no_comparison", [5, 3, 100], execute, "");
    let (status, output) = validate(&project, &anchor);
    let cause =
        incomplete("zerotrust cannot examine the policy or a protected file after `execute`");
    assert_eq!(status, 11);
    assert!(
        output.starts_with("~ the policy names `data/`: ") && output.ends_with(&cause),
        "{output}"
    );
    // The second command changes bytes and keeps the size of the file: only the hashes show
    // it.
    let cases = [
        ("bytes", "echo more >> candidate/solve.txt"),
        (
            "same_size",
            "echo \"the work of an AGENT\" > candidate/solve.txt",
        ),
    ];
    for (name, execute) in cases {
        let name = format!("validate_changed_submission_{name}");
        let (project, anchor) = box_project(&name, [5, 3, 100], execute, "");
        let cause = "the submission changed during `execute`";
        assert_eq!(
            validate(&project, &anchor),
            (11, incomplete(cause)),
            "{name}"
        );
    }
    // This command changes no byte of the submission: it gives a file a second name. Then
    // zerotrust does not read the submission, and the cause says that.
    let execute = "/bin/ln candidate/solve.txt second";
    let (project, anchor) = box_project("validate_named_submission", [5, 3, 100], execute, "");
    let cause = incomplete("zerotrust cannot examine the submission after `execute`");
    let detail = "~ `candidate/solve.txt` has 2 names\n";
    assert_eq!(
        validate(&project, &anchor),
        (11, format!("{detail}{cause}"))
    );
}

/// The anchor has the lock of `seal` during the validation (SPEC.md, the row of Stage 3).
/// Here `seal` runs while `execute` runs: it adds no seal. After the validation, the lock is
/// not there.
#[test]
fn the_anchor_has_the_lock_of_seal_during_the_validation() {
    let execute = "echo answer > outputs/answer.txt\nexec /bin/sleep 3";
    let (project, anchor) = box_project("validate_lock", [8, 3, 100], execute, "");
    let (status, output) = std::thread::scope(|scope| {
        let validation = scope.spawn(|| validate(&project, &anchor));
        let start = Instant::now();
        while !project.join("outputs/answer.txt").exists() {
            assert!(
                start.elapsed() < Duration::from_secs(8),
                "`execute` did not start"
            );
            std::thread::sleep(Duration::from_millis(5));
        }
        let (status, output) = seal(&project, &anchor);
        assert_eq!(status, 2, "{output}");
        assert!(output.starts_with("ERROR cannot make `"), "{output}");
        assert!(!anchor.join("seals/2").exists());
        validation.join().unwrap()
    });
    let output_of_validate = judged(ONE_ANSWER, "8 bytes. score 1\\n", "ACCEPTED");
    assert_eq!((status, output), (0, output_of_validate));
    assert!(!anchor.join("new").exists());
}

/// `validate` takes the lock before it reads the number of the newest seal. Thus a seal that
/// comes before the lock is the seal of the validation. Here the anchor has a lock and no seal:
/// the line is about the lock, not about the seal.
#[test]
fn validate_takes_the_lock_before_it_reads_the_newest_seal() {
    let (project, anchor) = iris_project("validate_lock_first");
    fs::create_dir(anchor.join("new")).unwrap();
    let (status, output) = validate(&project, &anchor);
    assert_eq!(status, 2);
    assert!(output.starts_with("ERROR cannot make `"), "{output}");
    assert!(anchor.join("new").exists());
}

/// A program of `execute` that zerotrust cannot start gives ERROR: no submission ran. The
/// folder of the outputs is not there after it. Thus the next `validate` can run.
#[test]
fn an_execute_that_cannot_start_gives_error_and_leaves_no_outputs() {
    let (project, anchor) = iris_project("validate_no_program");
    for folder in ["box", "candidate"] {
        fs::create_dir(project.join(folder)).unwrap();
    }
    fs::write(project.join("candidate/solve.txt"), "work\n").unwrap();
    for script in ["evaluate.sh", "stop.sh"] {
        fs::write(project.join("box").join(script), "exit 0\n").unwrap();
    }
    let policy = box_policy([5, 3, 100], "    - /absent/program\n");
    fs::write(project.join("zerotrust.yaml"), policy).unwrap();
    assert_eq!(seal(&project, &anchor).0, 0);
    let (status, output) = validate(&project, &anchor);
    assert_eq!(status, 2);
    assert!(
        output.starts_with("ERROR cannot start `/absent/program`")
            && output.contains("No submission ran"),
        "{output}"
    );
    assert!(!project.join("outputs").exists());
}

/// A link above the folder of the outputs can move the outputs out of the project. Here the
/// policy names `results/run/`. A link `results` before `execute` gives ERROR: `validate`
/// makes no folder through the link, and `execute` does not run. zerotrust examines the
/// folders above the outputs after `stop`: only then no box is alive. Thus a link that comes
/// while `stop` runs gives ERROR also. A link that comes during `execute` gives INCOMPLETE:
/// zerotrust does not count files through the link.
#[cfg(unix)]
#[test]
fn a_link_above_the_outputs_gives_error_or_incomplete() {
    let project_with = |name: &str, execute: &str, stop: &str| {
        let (project, anchor) = iris_project(name);
        for folder in ["box", "candidate", "../outside"] {
            fs::create_dir(project.join(folder)).unwrap();
        }
        fs::write(project.join("candidate/solve.txt"), "work\n").unwrap();
        fs::write(project.join("box/execute.sh"), format!("{execute}\n")).unwrap();
        fs::write(project.join("box/evaluate.sh"), "exit 0\n").unwrap();
        let stop = format!("echo stop >> stop.log\n{stop}\n");
        fs::write(project.join("box/stop.sh"), stop).unwrap();
        let arguments = "    - /bin/sh\n    - box/execute.sh\n";
        let policy = box_policy([5, 3, 100], arguments).replace("outputs/", "results/run/");
        fs::write(project.join("zerotrust.yaml"), policy).unwrap();
        assert_eq!(seal(&project, &anchor).0, 0);
        (project, anchor)
    };
    let link = |project: &Path| {
        let (status, output) = validate(project, &project.with_file_name("anchor"));
        assert_eq!(status, 2);
        assert!(
            output.starts_with("ERROR `results` is a symbolic link"),
            "{output}"
        );
        // `stop` ran one time, `execute` did not run, and no folder came through the link.
        assert_eq!(stops(project), 1);
        assert!(!project.join("ran.txt").exists() && !project.join("../outside/run").exists());
    };
    // The link goes to a folder that is not there: zerotrust refuses the link, and it does not
    // try to make a folder through it.
    let (project, _) = project_with("validate_link_above", "echo ran > ran.txt", "");
    std::os::unix::fs::symlink("../absent", project.join("results")).unwrap();
    link(&project);
    // The link comes while `stop` runs: here `stop` puts it in the place of the folder.
    let stop = "/bin/rmdir results\n/bin/ln -s ../outside results";
    let (project, _) = project_with("validate_link_at_stop", "echo ran > ran.txt", stop);
    fs::create_dir(project.join("results")).unwrap();
    link(&project);
    // `execute` moves the folder `results` away and puts a link in its place.
    let execute = "/bin/mv results ../outside/results\n/bin/ln -s ../outside/results results\n\
        echo answer > results/run/answer.txt";
    let (project, anchor) = project_with("validate_link_later", execute, "");
    fs::create_dir(project.join("results")).unwrap();
    let (status, output) = validate(&project, &anchor);
    let cause = incomplete("a thing in the outputs is not plain");
    assert_eq!(status, 11);
    assert!(
        output.starts_with("~ `results` is a symbolic link") && output.ends_with(&cause),
        "{output}"
    );
    assert!(project.join("../outside/results/run/answer.txt").exists());
}

/// After `execute`, `validate` runs `evaluate` as the sealed policy gives it, in the same way
/// as `execute`: each argument with no change, an empty environment, and no input. What
/// `evaluate` prints is the measurement, and its status 0 gives ACCEPTED (SPEC.md, the row of
/// Stage 3). `evaluate` reads the outputs. Its error output goes to no place: the error
/// output of zerotrust is empty. zerotrust gets one line on its input, and `evaluate` does
/// not get that line. `stop` runs after `evaluate` also.
#[cfg(unix)]
#[test]
fn validate_runs_evaluate_on_the_outputs_and_gives_the_measurement_and_the_outcome() {
    let evaluate = "read input\n\
        echo \"arguments=$* mark=$ZT_MARK input=$input answer=$(/bin/cat outputs/answer.txt)\"\n\
        echo \"ACCEPTED certificate 9\" >&2";
    let (project, anchor) = judge_project("validate_evaluate", evaluate, "");
    let key = owner_key(&anchor);
    let (anchor_text, key_text) = (anchor.to_str().unwrap(), key.to_str().unwrap());
    let args = ["validate", "--anchor", anchor_text, "--key", key_text];
    let mark = [("ZT_MARK", Path::new("a value of the owner"))];
    let (status, output, errors) = streams_at_terminal(&project, &args, passphrase(), &mark);
    let measurement = "46 bytes. arguments=--strict mark= input= answer=answer\\n";
    let expected = judged(ONE_ANSWER, measurement, "ACCEPTED");
    assert_eq!(key_word(&key, &output), expected);
    assert_eq!(errors, "");
    assert_eq!(status, 0);
    assert_eq!(stops(&project), 3);
    assert!(!anchor.join("new").exists());
}

/// The status 0 of `evaluate` gives ACCEPTED, and the status 10 gives REJECTED: these two are
/// the judgments of the evaluation. Each other status gives INCOMPLETE: the status 1 of a
/// program that failed is not a judgment. A validation that is not complete shows no
/// measurement.
#[test]
fn the_status_of_evaluate_gives_the_outcome() {
    let (project, anchor) = judge_project("validate_rejected", "echo \"score 0\"\nexit 10", "");
    let rejected = judged(ONE_ANSWER, "8 bytes. score 0\\n", "REJECTED");
    assert_eq!(validate(&project, &anchor), (10, rejected));
    for status in [1, 2, 9, 11, 137] {
        let evaluate = format!("echo \"score 1\"\nexit {status}");
        let name = format!("validate_evaluate_status_{status}");
        let (project, anchor) = judge_project(&name, &evaluate, "");
        let cause = incomplete(&format!("`evaluate` had the status {status}"));
        let expected = format!("{ONE_ANSWER}{cause}");
        assert_eq!(validate(&project, &anchor), (11, expected), "{status}");
    }
}

/// An `evaluate` that does not end in `seconds`, and one that a signal stops, give INCOMPLETE,
/// as for `execute`. An `evaluate` that zerotrust cannot start gives INCOMPLETE also:
/// `execute` ran, and each outcome after that gets a certificate.
#[test]
fn an_evaluate_with_no_status_gives_incomplete() {
    let cases = [
        (
            "late",
            "exec /bin/sleep 30",
            "`evaluate` did not end in the limit `seconds`",
        ),
        (
            "signal",
            "kill -9 $$",
            "`evaluate` ended with no status: a signal stopped it",
        ),
    ];
    for (name, evaluate, cause) in cases {
        let name = format!("validate_evaluate_{name}");
        let execute = "echo answer > outputs/answer.txt";
        let (project, anchor) = scripts_project(&name, [1, 3, 100], [execute, evaluate, ""]);
        let expected = format!("{ONE_ANSWER}{}", incomplete(cause));
        assert_eq!(validate(&project, &anchor), (11, expected), "{name}");
        assert_eq!(stops(&project), 3);
    }
    // The policy names a program for `evaluate` that is not there.
    let (project, anchor) = judge_project("validate_evaluate_absent", "exit 0", "");
    let policy = fs::read_to_string(project.join("zerotrust.yaml")).unwrap();
    let absent = policy.replace(
        "    - /bin/sh\n    - box/evaluate.sh\n",
        "    - /absent/program\n",
    );
    assert_ne!(absent, policy);
    fs::write(project.join("zerotrust.yaml"), absent).unwrap();
    assert_eq!(seal(&project, &anchor).0, 0);
    let (status, output) = validate(&project, &anchor);
    // The anchor has two seals here: the certificate has the number 3, and it names seal 2.
    let cause = "Outcome: INCOMPLETE: zerotrust cannot start `evaluate`\nTo approve certificate 3 of seal 2, give your passphrase. To stop, press Enter with no passphrase.\nINCOMPLETE certificate 3 seal 2 KEY\n";
    assert_eq!(status, 11);
    assert!(
        output.starts_with(&format!("{ONE_ANSWER}~ cannot start `/absent/program`: "))
            && output.ends_with(cause),
        "{output}"
    );
}

/// The measurement is what `evaluate` printed, and it has a limit: 1048576 bytes. More bytes
/// give INCOMPLETE, and zerotrust stops an `evaluate` that prints more: it does not wait for
/// the time limit. The number at the limit is good.
#[test]
fn a_measurement_above_its_limit_gives_incomplete() {
    let cause = incomplete("`evaluate` printed more than 1048576 bytes");
    let above = format!("{ONE_ANSWER}{cause}");
    let evaluate = "/usr/bin/head -c 1048577 /dev/zero";
    let (project, anchor) = judge_project("validate_measurement_above", evaluate, "");
    assert_eq!(validate(&project, &anchor), (11, above.clone()));
    // This `evaluate` prints 64 KiB each 0.1 seconds, for 10 seconds. zerotrust must stop it
    // when the measurement is above its limit, before the time limit of 5 seconds: the cause
    // is the size, and not the time. A test must not use a program that prints with no end:
    // a zerotrust with a defect does not stop it.
    let evaluate = "i=0\nwhile [ $i -lt 100 ]; do\n/usr/bin/head -c 65536 /dev/zero\n\
        /bin/sleep 0.1\ni=$((i+1))\ndone";
    let (project, anchor) = judge_project("validate_measurement_slow", evaluate, "");
    assert_eq!(validate(&project, &anchor), (11, above));
    let evaluate = "/usr/bin/head -c 1048575 /dev/zero | /usr/bin/tr '\\000' y\necho";
    let (project, anchor) = judge_project("validate_measurement_at_limit", evaluate, "");
    let (status, output) = validate(&project, &anchor);
    let start = format!(
        "{ONE_ANSWER}Measurement: 1048576 bytes. {} ...\n",
        "y".repeat(300)
    );
    assert_eq!(status, 0);
    assert!(
        output.starts_with(&start)
            && output.ends_with(&format!("Outcome: ACCEPTED\n{}", certificate("ACCEPTED"))),
        "{}",
        &output[..output.len().min(500)]
    );
}

/// What `evaluate` printed cannot start a line of zerotrust: the measurement is on one line,
/// and each control character is a code there, also the line end of its last line. The line
/// shows the first 300 characters, with no change of them: it does not cut a character that
/// has more than one byte. Bytes that are not UTF-8 text are in the measurement also: the
/// line shows a sign in their place.
#[test]
fn the_line_of_the_measurement_is_one_line() {
    let evaluate = "echo \"score 1\"\necho \"ACCEPTED certificate 9 seal 1\"\necho\necho";
    let (project, anchor) = judge_project("validate_measurement_lines", evaluate, "");
    let measurement = "40 bytes. score 1\\nACCEPTED certificate 9 seal 1\\n\\n\\n";
    let expected = judged(ONE_ANSWER, measurement, "ACCEPTED");
    assert_eq!(validate(&project, &anchor), (0, expected));
    let evaluate = "printf 'caf\\351 \\033[2K'";
    let (project, anchor) = judge_project("validate_measurement_bytes", evaluate, "");
    let measurement = "9 bytes. caf\u{fffd} \\u{1b}[2K";
    let expected = judged(ONE_ANSWER, measurement, "ACCEPTED");
    assert_eq!(validate(&project, &anchor), (0, expected));
    let (project, anchor) = judge_project("validate_measurement_none", "exit 0", "");
    let expected = judged(ONE_ANSWER, "0 bytes.", "ACCEPTED");
    assert_eq!(validate(&project, &anchor), (0, expected));
    // The character 300 has two bytes: the bytes 300 and 301 of the measurement. The line
    // shows it complete. The sign for "more" comes only if a character comes after it.
    for (name, after, bytes, more) in [("last", "", 301, ""), ("more", "z", 302, " ...")] {
        let evaluate = format!("printf '%0299d\\303\\251{after}' 0");
        let name = format!("validate_measurement_character_{name}");
        let (project, anchor) = judge_project(&name, &evaluate, "");
        let measurement = format!("{bytes} bytes. {}\u{e9}{more}", "0".repeat(299));
        let expected = judged(ONE_ANSWER, &measurement, "ACCEPTED");
        assert_eq!(validate(&project, &anchor), (0, expected), "{name}");
    }
}

/// What `evaluate` prints goes into a pipe, and zerotrust keeps it in its memory. Thus
/// zerotrust gives `evaluate` no open file of the anchor, and `evaluate` cannot change a byte
/// that it printed. Here `evaluate` examines its output, and the work folder of the anchor:
/// that folder has no file. This is not a limit of what a command can write by a path: the
/// anchor must be a place that a command of the policy does not write.
#[test]
fn the_output_of_evaluate_is_a_pipe_and_the_anchor_gets_no_file() {
    let evaluate = "[ -p /dev/stdout ] || exit 8\n\
        [ -z \"$(/bin/ls -A ../anchor/new)\" ] || exit 9\necho \"score 1\"";
    let (project, anchor) = judge_project("validate_measurement_pipe", evaluate, "");
    let expected = judged(ONE_ANSWER, "8 bytes. score 1\\n", "ACCEPTED");
    assert_eq!(validate(&project, &anchor), (0, expected));
}

/// `evaluate` ends when its program ended and its output ended: then no program can
/// print more, and the measurement is complete. Here a program that `evaluate` left prints one
/// more line after the program of `evaluate` ended, and that line is in the measurement. If
/// such a program prints more than the limit, the validation is not complete. A program that
/// keeps the output open to the time limit gives INCOMPLETE also: the measurement has no end.
#[test]
fn the_measurement_is_complete_and_is_what_evaluate_printed() {
    let left = |print: &str| format!("echo \"score 1\"\n(/bin/sleep 0.3; {print}) &");
    let (project, anchor) = judge_project("validate_measurement_late", &left("echo late"), "");
    let expected = judged(ONE_ANSWER, "13 bytes. score 1\\nlate\\n", "ACCEPTED");
    assert_eq!(validate(&project, &anchor), (0, expected));
    let print = "/usr/bin/head -c 1048576 /dev/zero";
    let (project, anchor) = judge_project("validate_measurement_late_above", &left(print), "");
    let cause = incomplete("`evaluate` printed more than 1048576 bytes");
    assert_eq!(
        validate(&project, &anchor),
        (11, format!("{ONE_ANSWER}{cause}"))
    );
    // This program prints no byte, and it has the output of `evaluate` for 3 seconds. The
    // limit is 1 second.
    let execute = "echo answer > outputs/answer.txt";
    let scripts = [execute, "echo \"score 1\"\n/bin/sleep 3 &", ""];
    let (project, anchor) = scripts_project("validate_measurement_open", [1, 3, 100], scripts);
    let cause = incomplete("`evaluate` did not end in the limit `seconds`");
    assert_eq!(
        validate(&project, &anchor),
        (11, format!("{ONE_ANSWER}{cause}"))
    );
    assert_eq!(stops(&project), 3);
}

/// Only the status 0 of `stop` shows that no box is alive. After `evaluate`, a different
/// status gives INCOMPLETE, also when `evaluate` gave the status 0.
#[test]
fn a_status_of_stop_that_is_not_0_after_evaluate_gives_incomplete() {
    // This `stop` gives the status 0 only while the file that `evaluate` writes is not there.
    let evaluate = "echo \"score 1\"\necho judged > judged.txt";
    let (project, anchor) = judge_project("validate_stop_last", evaluate, "[ ! -e judged.txt ]");
    let cause = incomplete("`stop` did not end with the status 0 after `evaluate`");
    let expected = format!("{ONE_ANSWER}{cause}");
    assert_eq!(validate(&project, &anchor), (11, expected));
    assert_eq!(stops(&project), 3);
}

/// After `evaluate`, `validate` examines the project as `verify` does, the submission, and
/// the outputs. A file that changed during `evaluate` gives INCOMPLETE, also when `evaluate`
/// gave the status 0: an evaluation must read the outputs, and must not write them.
#[test]
fn a_file_that_changed_during_evaluate_gives_incomplete() {
    let evaluate = "echo \"score 1\"\necho more >> data/iris.data";
    let (project, anchor) = judge_project("validate_evaluate_changes_data", evaluate, "");
    let (status, output) = validate(&project, &anchor);
    let cause = incomplete("the policy or a protected file changed during `evaluate`");
    assert_eq!(status, 11);
    assert!(
        output.starts_with(&format!("{ONE_ANSWER}~ data/iris.data: changed, "))
            && output.ends_with(&cause),
        "{output}"
    );
    let cases = [
        (
            "submission",
            "echo more >> candidate/solve.txt",
            "the submission changed during `evaluate`",
        ),
        (
            "outputs_same_size",
            "echo ANSWER > outputs/answer.txt",
            "the outputs changed during `evaluate`",
        ),
        (
            "outputs_new_file",
            "echo more > outputs/more.txt",
            "the outputs changed during `evaluate`",
        ),
    ];
    for (name, change, cause) in cases {
        let name = format!("validate_evaluate_changes_{name}");
        let evaluate = format!("echo \"score 1\"\n{change}");
        let (project, anchor) = judge_project(&name, &evaluate, "");
        let expected = format!("{ONE_ANSWER}{}", incomplete(cause));
        assert_eq!(validate(&project, &anchor), (11, expected), "{name}");
    }
    // `evaluate` adds a file with a name that a manifest cannot have. zerotrust counts the
    // files before it makes a hash: the cause is the change, and no hash is necessary.
    let evaluate = "echo \"score 1\"\necho more > \"outputs/$(printf 'a\\tb')\"";
    let (project, anchor) = judge_project("validate_evaluate_adds_a_name", evaluate, "");
    let cause = incomplete("the outputs changed during `evaluate`");
    let expected = format!("{ONE_ANSWER}{cause}");
    assert_eq!(validate(&project, &anchor), (11, expected));
    // `evaluate` gives a file of the outputs a second name: zerotrust does not read the outputs.
    let evaluate = "echo \"score 1\"\n/bin/ln outputs/answer.txt second";
    let (project, anchor) = judge_project("validate_evaluate_names_outputs", evaluate, "");
    let cause = incomplete("zerotrust cannot examine the outputs after `evaluate`");
    let detail = "~ `outputs/answer.txt` has 2 names\n";
    let expected = format!("{ONE_ANSWER}{detail}{cause}");
    assert_eq!(validate(&project, &anchor), (11, expected));
}

/// Before `evaluate` runs, zerotrust makes the hashes of the outputs. A file that it cannot
/// put into a manifest gives INCOMPLETE: here the name of an output file has a tab. `evaluate`
/// does not run. The cause is not "not plain": the file is a file with one name.
#[test]
fn outputs_that_zerotrust_cannot_hash_give_incomplete() {
    let execute = "echo answer > \"outputs/$(printf 'a\\tb')\"";
    let scripts = [execute, "echo judged > judged.txt", ""];
    let (project, anchor) = scripts_project("validate_outputs_name", [5, 3, 100], scripts);
    let (status, output) = validate(&project, &anchor);
    let cause = incomplete("zerotrust cannot examine the outputs after `execute`");
    assert_eq!(status, 11);
    assert!(
        output.starts_with(&format!(
            "{ONE_ANSWER}~ the policy names `outputs/`: a name in `outputs` "
        )) && output.ends_with(&cause),
        "{output}"
    );
    assert!(!project.join("judged.txt").exists());
}

/// `evaluate` runs only after an `execute` that is complete. Here `execute` has the status 3:
/// `evaluate` does not run, and `stop` does not run a third time.
#[test]
fn evaluate_does_not_run_after_an_execute_that_is_not_complete() {
    let scripts = ["exit 3", "echo judged > judged.txt", ""];
    let (project, anchor) = scripts_project("validate_evaluate_not_run", [5, 3, 100], scripts);
    let cause = "`execute` had the status 3";
    assert_eq!(validate(&project, &anchor), (11, incomplete(cause)));
    assert!(!project.join("judged.txt").exists());
    assert_eq!(stops(&project), 2);
}

/// The SHA-256 of the file `candidate/solve.txt` of `scripts_project`, and of the file
/// `answer.txt` that `execute` of `judge_project` writes. They are from `shasum -a 256`.
const SOLVE_HASH: &str = "65538f3b5dffc974e45c485363efec5199b0bb6a44f8548d676be6063e205f2d";
const ANSWER_HASH: &str = "6959b4fff6c9960b2ebbc289573e00e9c7097597e84b3c45759f36fef9778736";

/// The file `work` of a certificate for a project of `judge_project`: the manifest of the
/// submission, and of the outputs if `outputs` is true. It is one manifest, with the files in
/// byte order of the path.
fn work_manifest(outputs: bool) -> String {
    let answer = match outputs {
        true => format!("file 7 outputs/answer.txt\n{ANSWER_HASH}\n"),
        false => String::new(),
    };
    format!(
        "zerotrust manifest 1\nblock 1048576\nfile 21 candidate/solve.txt\n{SOLVE_HASH}\n{answer}"
    )
}

/// Gives the text that the owner signs for one certificate. The test makes the text again
/// from the files of the certificate, with `shasum`: it does not get it from the program.
fn certificate_text(anchor: &Path, number: u64, seal: u64, attempt: u64, outcome: &str) -> String {
    let folder = anchor.join(format!("seals/{number}"));
    let before = anchor.join(format!("seals/{}/seal", number - 1));
    format!(
        "zerotrust certificate 1\nnumber {number}\nseal {seal}\nwork {}\nmeasurement {}\noutcome {outcome}\nbefore {}\nattempt {attempt} {}\n",
        sha256_of(&folder.join("work")),
        sha256_of(&folder.join("measurement")),
        sha256_of(&before),
        sha256_of(&anchor.join(format!("attempts/{attempt}")))
    )
}

/// Says if the real `ssh-keygen` accepts a file as the signature of the owner for a text.
fn real_ssh_keygen_accepts(anchor: &Path, signature: &Path, text: &Path) -> bool {
    let allowed = anchor.with_file_name("allowed");
    let key = fs::read_to_string(anchor.join("key.pub")).unwrap();
    fs::write(&allowed, format!("owner {key}")).unwrap();
    let mut command = Command::new(SSH_KEYGEN);
    command.args(["-Y", "verify", "-I", "owner", "-n", NAMESPACE, "-f"]);
    command.arg(&allowed).arg("-s").arg(signature);
    command.stdin(fs::File::open(text).unwrap());
    command.output().unwrap().status.success()
}

/// Reads one file of the entry of an anchor with this number.
fn entry(anchor: &Path, number: u64, name: &str) -> String {
    fs::read_to_string(anchor.join(format!("seals/{number}/{name}"))).unwrap()
}

/// After `execute` starts, the owner gets a certificate to sign for each outcome (SPEC.md,
/// the row of Stage 3). The certificate gets the next number of the anchor. It has four
/// files: the text that the owner signs, the signature, the manifest of the submission and
/// the outputs, and the measurement. The text has the type and the format version, the
/// number, the number of its seal, the hashes of the two other files, the outcome, and the
/// hash of the seal before it. The real `ssh-keygen` accepts the signature. The last line of
/// `validate` starts with the outcome, and the status of `ACCEPTED` is 0.
#[test]
fn validate_adds_a_certificate_that_the_owner_signed() {
    let (project, anchor) = judge_project("certificate_accepted", "echo \"score 1\"", "");
    let expected = judged(ONE_ANSWER, "8 bytes. score 1\\n", "ACCEPTED");
    assert_eq!(validate(&project, &anchor), (0, expected));
    let folder = anchor.join("seals/2");
    let files = fs::read_dir(&folder).unwrap();
    let mut names: Vec<_> = files.map(|file| file.unwrap().file_name()).collect();
    names.sort();
    assert_eq!(names, ["certificate", "measurement", "seal", "work"]);
    assert!(!anchor.join("new").exists());
    assert_eq!(entry(&anchor, 2, "measurement"), "score 1\n");
    assert_eq!(entry(&anchor, 2, "work"), work_manifest(true));
    let text = certificate_text(&anchor, 2, 1, 1, "ACCEPTED");
    assert_eq!(entry(&anchor, 2, "certificate"), text);
    let (signature, text) = (folder.join("seal"), folder.join("certificate"));
    assert!(real_ssh_keygen_accepts(&anchor, &signature, &text));
}

/// The outcome is in the certificate, and `validate` gives its status: 10 for `REJECTED`, and
/// 11 for `INCOMPLETE` (SPEC.md, "Outcome"). The certificate of a validation that is not
/// complete has the cause. It has the manifest of the submission only, and an empty
/// measurement: the evaluation gave no judgment about the outputs.
#[test]
fn the_certificate_has_the_outcome_and_validate_gives_its_status() {
    let evaluate = "echo \"score 0\"\nexit 10";
    let (project, anchor) = judge_project("certificate_rejected", evaluate, "");
    let expected = judged(ONE_ANSWER, "8 bytes. score 0\\n", "REJECTED");
    assert_eq!(validate(&project, &anchor), (10, expected));
    let text = certificate_text(&anchor, 2, 1, 1, "REJECTED");
    assert_eq!(entry(&anchor, 2, "certificate"), text);
    assert_eq!(entry(&anchor, 2, "work"), work_manifest(true));
    assert_eq!(entry(&anchor, 2, "measurement"), "score 0\n");
    let evaluate = "echo \"score 1\"\nexit 3";
    let (project, anchor) = judge_project("certificate_incomplete", evaluate, "");
    let cause = "`evaluate` had the status 3";
    let expected = format!("{ONE_ANSWER}{}", incomplete(cause));
    assert_eq!(validate(&project, &anchor), (11, expected));
    let text = certificate_text(&anchor, 2, 1, 1, &format!("INCOMPLETE: {cause}"));
    assert_eq!(entry(&anchor, 2, "certificate"), text);
    assert_eq!(entry(&anchor, 2, "work"), work_manifest(false));
    assert_eq!(entry(&anchor, 2, "measurement"), "");
    let (signature, text) = ("seals/2/seal", "seals/2/certificate");
    assert!(real_ssh_keygen_accepts(
        &anchor,
        &anchor.join(signature),
        &anchor.join(text)
    ));
}

/// For the next seal and the next certificate, a certificate is "the seal before it", and it
/// is not "the newest seal" (SPEC.md, decision 10). After a certificate, `verify` uses the
/// seal that the certificate names. A second `validate` names that seal also, and it signs
/// the hash of the certificate before it. `seal` adds the next number, and it signs the hash
/// of the certificate before it also. A validation after the new seal names the new seal.
#[test]
fn verify_seal_and_validate_use_the_seal_that_a_newest_certificate_names() {
    let (project, anchor) = judge_project("certificate_then", "echo \"score 1\"", "");
    assert_eq!(validate(&project, &anchor).0, 0);
    let fingerprint = real_fingerprint(&anchor.join("key.pub"));
    let pass = |number: u64| (0, format!("PASS seal {number} {fingerprint}\n"));
    assert_eq!(verify(&project, &anchor), pass(1));
    // `validate` makes the folder of the outputs: the folder of the first validation goes away.
    fs::remove_dir_all(project.join("outputs")).unwrap();
    let (status, output) = validate(&project, &anchor);
    assert_eq!(status, 0, "{output}");
    assert!(
        output.ends_with("ACCEPTED certificate 3 seal 1 KEY\n"),
        "{output}"
    );
    let text = certificate_text(&anchor, 3, 1, 2, "ACCEPTED");
    assert_eq!(entry(&anchor, 3, "certificate"), text);
    assert_eq!(verify(&project, &anchor), pass(1));
    // The protected files have no change: `seal` adds seal 4 after the two certificates.
    let (status, output) = seal(&project, &anchor);
    assert_eq!(status, 0, "{output}");
    let last = format!("seal 4 is in the anchor. Protected files: 4. Key: {fingerprint}\n");
    assert!(output.ends_with(&last), "{output}");
    let signature = anchor.join("seals/4/seal");
    assert!(real_ssh_keygen_accepts(
        &anchor,
        &signature,
        &text_by_hand(&anchor, 4)
    ));
    assert_eq!(verify(&project, &anchor), pass(4));
    fs::remove_dir_all(project.join("outputs")).unwrap();
    let (status, output) = validate(&project, &anchor);
    assert_eq!(status, 0, "{output}");
    assert!(
        output.ends_with("ACCEPTED certificate 5 seal 4 KEY\n"),
        "{output}"
    );
    let text = certificate_text(&anchor, 5, 4, 3, "ACCEPTED");
    assert_eq!(entry(&anchor, 5, "certificate"), text);
}

/// `verify`, `seal`, and `validate` examine a newest certificate (SPEC.md, decision 10). Its
/// signature must be good for the key of the anchor, for the text with its number and with
/// the hash of the seal before it. Here the anchor has one or two certificates, and then one
/// thing changes: the text of the newest certificate, its signature, its file `work`, its
/// file `measurement`, its number (a copy of certificate 2 at the number 3), or the file
/// `seal` of the certificate before it. `verify` and `validate` give FAIL, `seal` gives ERROR,
/// and no command of the policy runs.
#[test]
fn a_newest_certificate_that_is_not_good_gives_fail() {
    let copy = |anchor: &Path, from: &str, to: &str| {
        fs::copy(anchor.join(from), anchor.join(to)).unwrap();
    };
    for (name, validations, newest) in [
        ("text", 1, 2),
        ("signature", 1, 2),
        ("work", 1, 2),
        ("measurement", 1, 2),
        ("number", 1, 3),
        ("before", 2, 3),
    ] {
        // In the case `number`, the copy at the number 3 has the hash of the file `seal` of
        // seal 1. The test puts that file at the number 2 also: thus only the number of the
        // copy is not good.
        let (project, anchor) =
            judge_project(&format!("certificate_bad_{name}"), "echo \"score 1\"", "");
        for _ in 0..validations {
            let _ = fs::remove_dir_all(project.join("outputs"));
            assert_eq!(validate(&project, &anchor).0, 0, "{name}");
        }
        match name {
            "text" => {
                let text = entry(&anchor, 2, "certificate").replace("ACCEPTED", "REJECTED");
                fs::write(anchor.join("seals/2/certificate"), text).unwrap();
            }
            "signature" => copy(&anchor, "seals/1/seal", "seals/2/seal"),
            // One more byte in a file that the text of the certificate names by its hash.
            "work" | "measurement" => {
                let bytes = [entry(&anchor, 2, name).as_bytes(), b"x"].concat();
                fs::write(anchor.join("seals/2").join(name), bytes).unwrap();
            }
            "number" => {
                fs::create_dir(anchor.join("seals/3")).unwrap();
                for file in ["certificate", "measurement", "seal", "work"] {
                    copy(
                        &anchor,
                        &format!("seals/2/{file}"),
                        &format!("seals/3/{file}"),
                    );
                }
                copy(&anchor, "seals/1/seal", "seals/2/seal");
            }
            _ => copy(&anchor, "seals/1/seal", "seals/2/seal"),
        }
        let stops_before = stops(&project);
        let fail = format!(
            "FAIL certificate {newest}: the signature is not good for the key of the anchor\n"
        );
        assert_eq!(verify(&project, &anchor), (1, fail.clone()), "{name}");
        assert_eq!(validate(&project, &anchor), (1, fail), "{name}");
        let (status, output) = seal(&project, &anchor);
        let error = format!(
            "ERROR zerotrust added no seal: certificate {newest} of the anchor is not good for the key of the anchor. Get the anchor back from a copy, or make a new anchor.\n"
        );
        assert_eq!((status, output), (2, error), "{name}");
        assert_eq!(stops(&project), stops_before, "{name}");
        let next = anchor.join(format!("seals/{}", newest + 1));
        assert!(!next.exists() && !anchor.join("new").exists(), "{name}");
    }
}

/// `validate` needs the key file of the owner, as `seal` does: the passphrase is the approval
/// of the owner (SPEC.md, decision 9). With no flag `--key`, and with a key that has no
/// passphrase, no command of the policy runs. With a wrong passphrase, and with the key of a
/// different person, the anchor gets no certificate, and the lock does not stay.
#[cfg(unix)]
#[test]
fn validate_adds_no_certificate_without_the_key_and_the_passphrase_of_the_owner() {
    let (project, anchor) = judge_project("certificate_key", "echo \"score 1\"", "");
    let anchor_text = anchor.to_str().unwrap();
    let nothing = || !anchor.join("seals/2").exists() && !anchor.join("new").exists();
    let error = "ERROR `validate` needs `--key <key file>`: the owner signs each certificate.\n";
    let result = run(&project, &["validate", "--anchor", anchor_text]);
    assert_eq!(result, (2, error.to_string()));
    // A copy of the key file of the owner with no passphrase: it is the same key.
    let open = anchor.with_file_name("open");
    fs::copy(owner_key(&anchor), &open).unwrap();
    let changed = Command::new(SSH_KEYGEN)
        .args(["-q", "-p", "-P", passphrase(), "-N", "", "-f"])
        .arg(&open)
        .stdin(Stdio::null())
        .status()
        .unwrap();
    assert!(changed.success());
    let error = format!(
        "ERROR zerotrust added no certificate: the key `{}` has no passphrase. Your passphrase is your approval of a certificate. Give the key a passphrase with `ssh-keygen -p -f <key file>`, and then run `zerotrust validate` again.\n",
        open.display()
    );
    let args = ["validate", "--anchor", anchor_text, "--key"];
    let result = run(&project, &[&args[..], &[open.to_str().unwrap()]].concat());
    assert_eq!(result, (2, error));
    assert!(stops(&project) == 0 && !project.join("outputs").exists() && nothing());
    // A wrong passphrase: the commands ran, and `ssh-keygen` does not sign.
    let key = owner_key(&anchor);
    let with_key = [&args[..], &[key.to_str().unwrap()]].concat();
    let (status, output) = run_at_terminal(&project, &with_key, "not the passphrase");
    let lines = format!(
        "{ONE_ANSWER}Measurement: 8 bytes. score 1\\n\n{BOX}Outcome: ACCEPTED\n{APPROVE}ERROR "
    );
    assert_eq!(status, 2, "{output}");
    assert!(
        output.starts_with(&lines) && output.contains("did not sign"),
        "{output}"
    );
    assert!(stops(&project) == 3 && nothing());
    // The key of a different person, with a passphrase: the signature is not from the key of
    // the anchor.
    fs::remove_dir_all(project.join("outputs")).unwrap();
    let other = make_key(&anchor.with_file_name("."), "other", "ed25519");
    let (status, output) = run(&project, &[&args[..], &[other.to_str().unwrap()]].concat());
    let error = format!(
        "{lines}zerotrust added no certificate: the signature from `{}` is not from the key of the anchor. Give the key with the fingerprint {}.\n",
        other.display(),
        real_fingerprint(&anchor.join("key.pub"))
    );
    assert_eq!((status, output), (2, error));
    assert!(nothing());
}

/// The certificate is complete before the passphrase, and zerotrust reads no file of the
/// project after it (SPEC.md, the row of Stage 3). Here the outputs and the submission change
/// while `ssh-keygen` waits for the passphrase: the certificate has the bytes from before. A
/// change of the anchor in that time gives no certificate: here a seal 2 comes into the anchor.
#[cfg(unix)]
#[test]
fn a_change_at_the_passphrase_question_does_not_change_the_certificate() {
    let (project, anchor) = judge_project("certificate_question", "echo \"score 1\"", "");
    let key = owner_key(&anchor);
    let (anchor_text, key_text) = (anchor.to_str().unwrap(), key.to_str().unwrap());
    let args = ["validate", "--anchor", anchor_text, "--key", key_text];
    let change = || {
        fs::write(project.join("outputs/answer.txt"), "a different answer\n").unwrap();
        fs::write(project.join("candidate/solve.txt"), "different work\n").unwrap();
    };
    let (status, output) = run_at_terminal_with(&project, &args, passphrase(), &[], &change);
    let expected = judged(ONE_ANSWER, "8 bytes. score 1\\n", "ACCEPTED");
    assert_eq!((status, key_word(&key, &output)), (0, expected));
    assert_eq!(entry(&anchor, 2, "work"), work_manifest(true));
    let text = fs::read_to_string(project.join("outputs/answer.txt")).unwrap();
    assert_eq!(text, "a different answer\n");
    let (project, anchor) = judge_project("certificate_question_anchor", "echo \"score 1\"", "");
    let key = owner_key(&anchor);
    let (anchor_text, key_text) = (anchor.to_str().unwrap(), key.to_str().unwrap());
    let args = ["validate", "--anchor", anchor_text, "--key", key_text];
    let seal = || {
        fs::create_dir(anchor.join("seals/2")).unwrap();
        for file in ["policy", "manifest", "seal"] {
            let from = anchor.join(format!("seals/1/{file}"));
            fs::copy(from, anchor.join(format!("seals/2/{file}"))).unwrap();
        }
    };
    let (status, output) = run_at_terminal_with(&project, &args, passphrase(), &[], &seal);
    let expected = format!(
        "{ONE_ANSWER}Measurement: 8 bytes. score 1\\n\n{BOX}Outcome: ACCEPTED\n{APPROVE}ERROR zerotrust added no certificate: the anchor is not as it was at the start of the validation. Run `verify`, and then run `validate` again.\n"
    );
    assert_eq!((status, output), (2, expected));
    assert!(!anchor.join("new").exists() && !anchor.join("seals/2/certificate").exists());
}

/// The file `work` of a certificate is one manifest, with the files in byte order of the
/// path, as each manifest of zerotrust. Here the folder of the outputs comes before the
/// folder of the submission: `out/` is before `work/`. The policy changes, and thus the
/// certificate names the second seal.
#[test]
fn the_manifest_of_a_certificate_has_its_files_in_byte_order_of_the_path() {
    let (project, anchor) = judge_project("certificate_order", "echo \"score 1\"", "");
    fs::rename(project.join("candidate"), project.join("work")).unwrap();
    fs::write(
        project.join("box/execute.sh"),
        "echo answer > out/answer.txt\n",
    )
    .unwrap();
    let policy = fs::read_to_string(project.join("zerotrust.yaml")).unwrap();
    let other = policy
        .replace("candidate/", "work/")
        .replace("outputs/", "out/");
    assert_ne!(other, policy);
    fs::write(project.join("zerotrust.yaml"), other).unwrap();
    assert_eq!(seal(&project, &anchor).0, 0);
    let (status, output) = validate(&project, &anchor);
    assert_eq!(status, 0, "{output}");
    assert!(
        output.ends_with("ACCEPTED certificate 3 seal 2 KEY\n"),
        "{output}"
    );
    let work = format!(
        "zerotrust manifest 1\nblock 1048576\nfile 7 out/answer.txt\n{ANSWER_HASH}\nfile 21 work/solve.txt\n{SOLVE_HASH}\n"
    );
    assert_eq!(entry(&anchor, 3, "work"), work);
}

/// The SHA-256 of a file with no bytes, from `shasum -a 256`.
const NONE_HASH: &str = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855";

/// A manifest with no file, and its SHA-256 from `shasum -a 256`.
const NO_FILES: &str = "zerotrust manifest 1\nblock 1048576\n";
const NO_FILES_HASH: &str = "f5a54557936c1f71f1a4f7d466ee06e9425ecbf78f9a67234f307a0b5c1c1958";

/// Puts a certificate at a number of the anchor by hand: the files `work` and `measurement`
/// with these bytes, this text, and the signature of the owner for the text. The signature
/// is from the real `ssh-keygen`, and the real `ssh-keygen` accepts it.
fn certificate_by_hand(anchor: &Path, number: u64, text: &str, files: [&str; 2]) {
    let folder = anchor.join(format!("seals/{number}"));
    fs::create_dir(&folder).unwrap();
    fs::write(folder.join("work"), files[0]).unwrap();
    fs::write(folder.join("measurement"), files[1]).unwrap();
    let file = folder.join("certificate");
    fs::write(&file, text).unwrap();
    sign_file_by_hand(anchor, number, &file, &owner_key(anchor), NAMESPACE);
    assert!(real_ssh_keygen_accepts(anchor, &folder.join("seal"), &file));
}

/// The eight lines of the text of a good certificate, for a manifest with no file and a
/// measurement with no bytes. The last line names an attempt 1 with the hash of a file with
/// no bytes: `verify` does not read an attempt, and `audit` does.
fn lines_by_hand(anchor: &Path, number: u64, seal: u64, outcome: &str) -> Vec<String> {
    let before = sha256_of(&anchor.join(format!("seals/{}/seal", number - 1)));
    vec![
        "zerotrust certificate 1".to_string(),
        format!("number {number}"),
        format!("seal {seal}"),
        format!("work {NO_FILES_HASH}"),
        format!("measurement {NONE_HASH}"),
        format!("outcome {outcome}"),
        format!("before {before}"),
        format!("attempt 1 {NONE_HASH}"),
    ]
}

/// Puts an attempt into the anchor by hand, in the form that zerotrust writes. Gives the
/// last line of a certificate for it: its number, and its hash from `shasum`.
fn attempt_by_hand(anchor: &Path, number: u64, seal: u64) -> String {
    let file = anchor.join(format!("attempts/{number}"));
    fs::create_dir_all(anchor.join("attempts")).unwrap();
    let text = format!(
        "zerotrust attempt 1\nnumber {number}\nseal {seal}\nsubmission {NO_FILES_HASH}\nbefore none\n"
    );
    fs::write(&file, text).unwrap();
    format!("attempt {number} {}", sha256_of(&file))
}

/// The line of `verify` for a certificate that is not good.
fn bad_certificate(number: u64) -> (i32, String) {
    let end = "the signature is not good for the key of the anchor";
    (1, format!("FAIL certificate {number}: {end}\n"))
}

/// A certificate has one form: seven lines in one order, with a type and a format version,
/// numbers as zerotrust writes them, the hashes of its two files, and one of the three
/// outcomes. A different form is not good, also with the signature of the owner: this version
/// does not use a certificate that it cannot read. Here the test makes each certificate by
/// hand, with the key of the owner and the real `ssh-keygen`. The certificate in the form of
/// zerotrust is good, and `verify` uses the seal that it names. Each other certificate has
/// one change of its text.
#[test]
fn a_certificate_in_a_different_form_gives_fail_also_with_the_signature_of_the_owner() {
    type Change = fn(&mut Vec<String>);
    let cases: [(&str, Change); 20] = [
        ("good", |_| ()),
        ("version", |lines| {
            lines[0] = "zerotrust certificate 2".into()
        }),
        ("itself", |lines| lines[2] = "seal 2".into()),
        ("above", |lines| lines[2] = "seal 3".into()),
        ("zero", |lines| lines[2] = "seal 0".into()),
        ("form", |lines| lines[2] = "seal 01".into()),
        ("outcome", |lines| lines[5] = "outcome PASSED".into()),
        ("cause", |lines| lines[5] = "outcome INCOMPLETE".into()),
        ("no_outcome", |lines| drop(lines.remove(5))),
        ("more", |lines| lines.insert(6, "more text".into())),
        ("two_times", |lines| lines.insert(3, "seal 1".into())),
        ("order", |lines| lines.swap(3, 4)),
        ("work", |lines| {
            lines[3] = format!("work {}", "0".repeat(64))
        }),
        ("measurement", |lines| {
            lines[4] = format!("measurement {}", "0".repeat(64))
        }),
        ("end", |lines| lines.push("more text".into())),
        ("no_attempt", |lines| drop(lines.remove(7))),
        ("attempt_zero", |lines| {
            lines[7] = format!("attempt 0 {NONE_HASH}")
        }),
        ("attempt_form", |lines| {
            lines[7] = format!("attempt 01 {NONE_HASH}")
        }),
        ("attempt_hash", |lines| {
            lines[7] = format!("attempt 1 {}", "E".repeat(64))
        }),
        ("attempt_short", |lines| lines[7] = "attempt 1 e3b0".into()),
    ];
    for (name, change) in cases {
        let (project, anchor) = sealed_iris_project(&format!("certificate_form_{name}"));
        let mut lines = lines_by_hand(&anchor, 2, 1, "ACCEPTED");
        change(&mut lines);
        let text = format!("{}\n", lines.join("\n"));
        certificate_by_hand(&anchor, 2, &text, [NO_FILES, ""]);
        let fingerprint = real_fingerprint(&anchor.join("key.pub"));
        let expected = match name {
            "good" => (0, format!("PASS seal 1 {fingerprint}\n")),
            _ => bad_certificate(2),
        };
        assert_eq!(verify(&project, &anchor), expected, "{name}");
    }
    // The outcome of a validation that is not complete has a cause: that form is good also.
    // Its measurement must be empty (SPEC.md, "Certificate"): with a measurement, the
    // certificate is not good, also when its text has the hash of that measurement.
    let score = "755a933294401c63f11c8c530dccc29cc505c0535ef1cbe4d3e64ed8920e325b";
    for (name, measurement, hash, status) in [
        ("incomplete", "", NONE_HASH, 0),
        ("incomplete_measurement", "score 1\n", score, 1),
    ] {
        let (project, anchor) = sealed_iris_project(&format!("certificate_form_{name}"));
        let mut lines = lines_by_hand(&anchor, 2, 1, "INCOMPLETE: `evaluate` had the status 3");
        lines[4] = format!("measurement {hash}");
        let text = format!("{}\n", lines.join("\n"));
        certificate_by_hand(&anchor, 2, &text, [NO_FILES, measurement]);
        assert_eq!(verify(&project, &anchor).0, status, "{name}");
    }
    // The file `work` must be a manifest: here it has no bytes, and the text has its hash.
    let (project, anchor) = sealed_iris_project("certificate_form_not_a_manifest");
    let mut lines = lines_by_hand(&anchor, 2, 1, "ACCEPTED");
    lines[3] = format!("work {NONE_HASH}");
    certificate_by_hand(&anchor, 2, &format!("{}\n", lines.join("\n")), ["", ""]);
    assert_eq!(verify(&project, &anchor), bad_certificate(2));
    // A text with no line end after its last line is not the text that zerotrust writes.
    let (project, anchor) = sealed_iris_project("certificate_form_no_end");
    let lines = lines_by_hand(&anchor, 2, 1, "ACCEPTED");
    certificate_by_hand(&anchor, 2, &lines.join("\n"), [NO_FILES, ""]);
    assert_eq!(verify(&project, &anchor), bad_certificate(2));
}

/// The seal that a certificate names must be the newest seal before it. Here the anchor has
/// the seals 1 and 2, and the data agrees with seal 1 only. A certificate 3 with the
/// signature of the owner names seal 1: it is not good, and `verify` does not go back to
/// seal 1. A certificate 3 that names seal 2 is good, and `verify` compares the data with
/// seal 2.
#[test]
fn a_certificate_that_names_a_seal_that_is_not_the_newest_seal_gives_fail() {
    for (name, named) in [("old", 1), ("newest", 2)] {
        let (project, anchor) = sealed_iris_project(&format!("certificate_names_{name}"));
        let data = project.join("data/iris.data");
        fs::copy("tests/data/bezdekIris.data", &data).unwrap();
        assert_eq!(seal(&project, &anchor).0, 0);
        fs::copy("tests/data/iris.data", &data).unwrap();
        let lines = lines_by_hand(&anchor, 3, named, "ACCEPTED");
        let text = format!("{}\n", lines.join("\n"));
        certificate_by_hand(&anchor, 3, &text, [NO_FILES, ""]);
        let expected = match named {
            1 => bad_certificate(3),
            _ => (1, "FAIL data/iris.data: changed, block 1\n".to_string()),
        };
        assert_eq!(verify(&project, &anchor), expected, "{name}");
    }
}

/// The newest number of the anchor must stay the same thing to the end of a validation: its
/// file `seal` keeps its bytes. Here the anchor has a certificate 2 with the outcome
/// `REJECTED`, which the test made by hand. During `evaluate`, a different certificate 2
/// comes into its place: it has the outcome `ACCEPTED`, and the owner signed it also. Each
/// of the two is good for `verify`. zerotrust finds the change, and it adds no certificate.
#[test]
fn a_different_newest_certificate_during_the_validation_gives_no_judgment() {
    let evaluate = "/bin/cp ../other/certificate ../other/seal ../anchor/seals/2/\n\
        echo \"score 1\"";
    let (project, anchor) = judge_project("validate_anchor_other", evaluate, "");
    let text = |outcome: &str| format!("{}\n", lines_by_hand(&anchor, 2, 1, outcome).join("\n"));
    // The second certificate comes first: its files go into the folder `other`.
    certificate_by_hand(&anchor, 2, &text("ACCEPTED"), [NO_FILES, ""]);
    fs::rename(anchor.join("seals/2"), anchor.with_file_name("other")).unwrap();
    certificate_by_hand(&anchor, 2, &text("REJECTED"), [NO_FILES, ""]);
    assert_eq!(verify(&project, &anchor).0, 0);
    let expected = format!("{ONE_ANSWER}{}", no_certificate("evaluate"));
    assert_eq!(validate(&project, &anchor), (2, expected));
    assert_eq!(entry(&anchor, 2, "certificate"), text("ACCEPTED"));
    assert_eq!(verify(&project, &anchor).0, 0);
    assert!(!anchor.join("seals/3").exists() && !anchor.join("new").exists());
}

/// Each certificate between the newest seal and the newest certificate must be good. Thus
/// the seal that `verify` uses is the seal whose file the first certificate after it signed.
/// Here the anchor has seal 1 and two certificates. Then a different seal 1 of the owner
/// comes into the place of seal 1, with the data that it has: it is the seal 1 of a second
/// anchor with the same key, and that anchor gives `PASS`. The two certificates have no
/// change, and the newest one is good for the one before it. The first one is not good for
/// the new seal file: `verify` gives FAIL for it.
#[test]
fn a_different_seal_below_two_certificates_gives_fail() {
    let (project, anchor) = judge_project("certificate_chain", "echo \"score 1\"", "");
    for _ in 0..2 {
        let _ = fs::remove_dir_all(project.join("outputs"));
        assert_eq!(validate(&project, &anchor).0, 0);
    }
    let other = anchor.with_file_name("other-anchor");
    fs::create_dir(&other).unwrap();
    fs::copy(anchor.join("key.pub"), other.join("key.pub")).unwrap();
    fs::copy("tests/data/bezdekIris.data", project.join("data/iris.data")).unwrap();
    assert_eq!(seal(&project, &other).0, 0);
    let fingerprint = real_fingerprint(&anchor.join("key.pub"));
    let pass = (0, format!("PASS seal 1 {fingerprint}\n"));
    assert_eq!(verify(&project, &other), pass);
    for file in ["policy", "manifest", "seal"] {
        let from = other.join("seals/1").join(file);
        fs::copy(from, anchor.join("seals/1").join(file)).unwrap();
    }
    assert_eq!(verify(&project, &anchor), bad_certificate(2));
}

/// A measurement has a limit of 1048576 bytes: above it, `validate` gives `INCOMPLETE`, and
/// the certificate of that outcome has an empty measurement (SPEC.md, the row of Stage 3).
/// Thus zerotrust writes no judgment with a longer measurement, and it does not use one: such
/// a certificate is not good, also with the signature of the owner. Here the test makes each
/// certificate by hand. A measurement at the limit is good, and one byte more is not.
#[test]
fn a_certificate_with_a_measurement_above_its_limit_gives_fail() {
    for outcome in ["ACCEPTED", "REJECTED"] {
        for (name, bytes, good) in [("at", 1048576, true), ("above", 1048577, false)] {
            let folder = format!("certificate_limit_{}_{name}", outcome.to_lowercase());
            let (project, anchor) = sealed_iris_project(&folder);
            let measurement = "y".repeat(bytes);
            // The text has the hash of the measurement: `shasum` makes it from a file.
            let file = anchor.with_file_name("measurement");
            fs::write(&file, &measurement).unwrap();
            let mut lines = lines_by_hand(&anchor, 2, 1, outcome);
            lines[4] = format!("measurement {}", sha256_of(&file));
            let text = format!("{}\n", lines.join("\n"));
            certificate_by_hand(&anchor, 2, &text, [NO_FILES, &measurement]);
            let fingerprint = real_fingerprint(&anchor.join("key.pub"));
            let expected = match good {
                true => (0, format!("PASS seal 1 {fingerprint}\n")),
                false => bad_certificate(2),
            };
            assert_eq!(verify(&project, &anchor), expected, "{outcome}, {name}");
        }
    }
}

/// `validate` writes a cause after the words `INCOMPLETE: ` each time. A certificate with
/// those words and no cause is not in the form of zerotrust: it is not good, also with the
/// signature of the owner. A cause of one character is good.
#[test]
fn a_certificate_that_is_not_complete_and_has_no_cause_gives_fail() {
    for (name, outcome, good) in [
        ("one", "INCOMPLETE: a", true),
        ("none", "INCOMPLETE: ", false),
    ] {
        let (project, anchor) = sealed_iris_project(&format!("certificate_cause_{name}"));
        let lines = lines_by_hand(&anchor, 2, 1, outcome);
        let text = format!("{}\n", lines.join("\n"));
        assert!(text.contains(&format!("\noutcome {outcome}\nbefore ")));
        certificate_by_hand(&anchor, 2, &text, [NO_FILES, ""]);
        let fingerprint = real_fingerprint(&anchor.join("key.pub"));
        let expected = match good {
            true => (0, format!("PASS seal 1 {fingerprint}\n")),
            false => bad_certificate(2),
        };
        assert_eq!(verify(&project, &anchor), expected, "{name}");
    }
}

/// zerotrust writes the files of a certificate only into the lock folder that it made. The
/// owner can wait a long time at the question for the passphrase. Here a different folder
/// comes into the place of the lock in that time, as the lock of a different command does.
/// zerotrust gives no judgment, the anchor gets no certificate, and that folder gets no file:
/// a signed certificate must not be in a folder that zerotrust does not have. zerotrust does
/// not remove that folder: it did not make it.
#[cfg(unix)]
#[test]
fn a_different_folder_at_the_place_of_the_lock_gets_no_file_of_the_certificate() {
    let (project, anchor) = judge_project("certificate_question_lock", "echo \"score 1\"", "");
    let key = owner_key(&anchor);
    let (anchor_text, key_text) = (anchor.to_str().unwrap(), key.to_str().unwrap());
    let args = ["validate", "--anchor", anchor_text, "--key", key_text];
    let (new, aside) = (anchor.join("new"), anchor.join("aside"));
    let other = || {
        fs::rename(&new, &aside).unwrap();
        fs::create_dir(&new).unwrap();
    };
    let (status, output) = run_at_terminal_with(&project, &args, passphrase(), &[], &other);
    let expected = format!(
        "{ONE_ANSWER}Measurement: 8 bytes. score 1\\n\n{BOX}Outcome: ACCEPTED\n{APPROVE}ERROR zerotrust added no certificate: the anchor is not as it was at the start of the validation. Run `verify`, and then run `validate` again.\n"
    );
    assert_eq!((status, output), (2, expected));
    let names = |folder: &Path| {
        let things = fs::read_dir(folder).unwrap();
        let mut names: Vec<_> = things.map(|thing| thing.unwrap().file_name()).collect();
        names.sort();
        names
    };
    assert_eq!(names(&new), [""; 0]);
    assert_eq!(names(&aside), [""; 0]);
    assert!(!anchor.join("seals/2").exists());
}

/// Runs `verify` with the anchor and the number of a certificate as flags.
fn verify_certificate(project: &Path, anchor: &Path, number: &str) -> (i32, String) {
    let anchor = anchor.to_str().unwrap();
    let flags = ["verify", "--anchor", anchor, "--certificate", number];
    run(project, &flags)
}

/// The line of `verify --certificate` for a certificate that agrees with the project: the
/// outcome, the number of the certificate, the number of its seal, and the fingerprint of
/// the key of the anchor. It is the last line of `validate` for that certificate.
fn outcome_line(anchor: &Path, outcome: &str, number: u64, seal: u64) -> String {
    let fingerprint = real_fingerprint(&anchor.join("key.pub"));
    format!("{outcome} certificate {number} seal {seal} {fingerprint}\n")
}

/// `verify --certificate <number>` first does what `verify` does. Then it gives the outcome
/// of that certificate (SPEC.md, the row of Stage 3): one line that starts with the outcome,
/// and the status of that outcome. It runs no command of the policy, and it adds nothing to
/// the anchor. A certificate that is not the newest number of the anchor gives its outcome
/// also: it names the newest seal.
#[test]
fn verify_with_a_certificate_gives_the_outcome_of_that_certificate() {
    for (name, evaluate, outcome, status) in [
        ("accepted", "echo \"score 1\"", "ACCEPTED", 0),
        ("rejected", "echo \"score 0\"\nexit 10", "REJECTED", 10),
        ("incomplete", "echo \"score 1\"\nexit 3", "INCOMPLETE", 11),
    ] {
        let name = format!("verify_certificate_{name}");
        let (project, anchor) = judge_project(&name, evaluate, "");
        assert_eq!(validate(&project, &anchor).0, status, "{name}");
        let stops_before = stops(&project);
        let expected = (status, outcome_line(&anchor, outcome, 2, 1));
        assert_eq!(
            verify_certificate(&project, &anchor, "2"),
            expected,
            "{name}"
        );
        // A second validation: the anchor has the certificates 2 and 3 of seal 1.
        fs::remove_dir_all(project.join("outputs")).unwrap();
        assert_eq!(validate(&project, &anchor).0, status, "{name}");
        let stops_before = stops_before + 3;
        for number in [2, 3] {
            let expected = (status, outcome_line(&anchor, outcome, number, 1));
            let result = verify_certificate(&project, &anchor, &number.to_string());
            assert_eq!(result, expected, "{name}, {number}");
        }
        assert_eq!(stops(&project), stops_before, "{name}");
        assert!(
            !anchor.join("new").exists() && !anchor.join("seals/4").exists(),
            "{name}"
        );
    }
}

/// The certificate, the submission, and the outputs must agree (SPEC.md, the row of Stage
/// 3). A changed byte in the submission or in the outputs gives FAIL, with one line for each
/// difference, as `verify` gives it for a protected file. A new file and an absent file are
/// differences also. `verify` with no certificate does not examine these folders: the seal
/// does not protect them. The certificate of a validation that is not complete has the
/// submission only: a change of the outputs is no difference for it.
#[test]
fn a_changed_byte_in_the_submission_or_the_outputs_gives_fail() {
    let (project, anchor) = judge_project("verify_certificate_bytes", "echo \"score 1\"", "");
    assert_eq!(validate(&project, &anchor).0, 0);
    let good = (0, outcome_line(&anchor, "ACCEPTED", 2, 1));
    let pass = verify(&project, &anchor);
    assert_eq!(pass.0, 0);
    // A changed file keeps its size here: thus its line names the block only.
    let cases = [
        ("outputs/answer.txt", Some("ANSWER\n"), "changed, block 1"),
        (
            "candidate/solve.txt",
            Some("the work of an AGENT\n"),
            "changed, block 1",
        ),
        ("outputs/answer.txt", None, "absent"),
        ("candidate/solve.txt", None, "absent"),
        ("outputs/more.txt", Some("more\n"), "new file"),
        ("candidate/more.txt", Some("more\n"), "new file"),
    ];
    for (file, bytes, what) in cases {
        let path = project.join(file);
        let before = fs::read(&path).ok();
        match bytes {
            Some(bytes) => fs::write(&path, bytes).unwrap(),
            None => fs::remove_file(&path).unwrap(),
        }
        let fail = (1, format!("FAIL {file}: {what}\n"));
        assert_eq!(verify_certificate(&project, &anchor, "2"), fail, "{file}");
        assert_eq!(verify(&project, &anchor), pass, "{file}");
        match before {
            Some(before) => fs::write(&path, before).unwrap(),
            None => fs::remove_file(&path).unwrap(),
        }
        assert_eq!(verify_certificate(&project, &anchor, "2"), good, "{file}");
    }
    // Two differences give two lines, in byte order of the path. No folder of the outputs
    // gives the line of its file.
    fs::remove_dir_all(project.join("outputs")).unwrap();
    fs::write(project.join("candidate/more.txt"), "more\n").unwrap();
    let fail = "FAIL candidate/more.txt: new file\nFAIL outputs/answer.txt: absent\n";
    let result = verify_certificate(&project, &anchor, "2");
    assert_eq!(result, (1, fail.to_string()));
    let evaluate = "echo \"score 1\"\nexit 3";
    let (project, anchor) = judge_project("verify_certificate_bytes_incomplete", evaluate, "");
    assert_eq!(validate(&project, &anchor).0, 11);
    let good = (11, outcome_line(&anchor, "INCOMPLETE", 2, 1));
    assert_eq!(verify_certificate(&project, &anchor, "2"), good);
    fs::write(project.join("outputs/answer.txt"), "ANSWER\n").unwrap();
    assert_eq!(verify_certificate(&project, &anchor, "2"), good);
    fs::remove_dir_all(project.join("outputs")).unwrap();
    assert_eq!(verify_certificate(&project, &anchor, "2"), good);
    fs::write(
        project.join("candidate/solve.txt"),
        "the work of an AGENT\n",
    )
    .unwrap();
    let fail = "FAIL candidate/solve.txt: changed, block 1\n";
    let result = verify_certificate(&project, &anchor, "2");
    assert_eq!(result, (1, fail.to_string()));
}

/// A changed byte in a file of the certificate gives FAIL (SPEC.md, the row of Stage 3). A
/// certificate has four files. Here it is the newest number of the anchor, or the number
/// before a newest certificate. The text of certificate 3 has the hash of the file `seal` of
/// certificate 2: with a change of that file, certificate 3 is not good.
#[test]
fn a_changed_byte_in_a_file_of_the_certificate_gives_fail() {
    for newest in [2, 3] {
        for file in ["certificate", "work", "measurement", "seal"] {
            let name = format!("verify_certificate_file_{file}_{newest}");
            let (project, anchor) = judge_project(&name, "echo \"score 1\"", "");
            for _ in 2..=newest {
                let _ = fs::remove_dir_all(project.join("outputs"));
                assert_eq!(validate(&project, &anchor).0, 0, "{name}");
            }
            let good = (0, outcome_line(&anchor, "ACCEPTED", 2, 1));
            assert_eq!(verify_certificate(&project, &anchor, "2"), good, "{name}");
            // One bit of the first byte changes: the file keeps its size.
            let path = anchor.join("seals/2").join(file);
            let mut bytes = fs::read(&path).unwrap();
            bytes[0] ^= 1;
            fs::write(&path, bytes).unwrap();
            let bad = if file == "seal" { newest } else { 2 };
            let result = verify_certificate(&project, &anchor, "2");
            assert_eq!(result, bad_certificate(bad), "{name}");
        }
    }
}

/// A certificate of an older seal gives FAIL (SPEC.md, the row of Stage 3): a new seal takes
/// back each judgment before it. Here the owner makes seal 3 after certificate 2 of seal 1.
/// No file of the project changed. A validation after seal 3 gives certificate 4, and that
/// certificate gives its outcome. An older certificate that is not good gives FAIL also.
#[test]
fn a_certificate_of_a_seal_that_is_not_the_newest_seal_gives_fail() {
    let (project, anchor) = judge_project("verify_certificate_older", "echo \"score 1\"", "");
    assert_eq!(validate(&project, &anchor).0, 0);
    let good = (0, outcome_line(&anchor, "ACCEPTED", 2, 1));
    assert_eq!(verify_certificate(&project, &anchor, "2"), good);
    assert_eq!(seal(&project, &anchor).0, 0);
    let fingerprint = real_fingerprint(&anchor.join("key.pub"));
    let pass = (0, format!("PASS seal 3 {fingerprint}\n"));
    assert_eq!(verify(&project, &anchor), pass);
    let older = "FAIL certificate 2: it names seal 1, but the newest seal is seal 3\n";
    let older = (1, older.to_string());
    assert_eq!(verify_certificate(&project, &anchor, "2"), older);
    fs::remove_dir_all(project.join("outputs")).unwrap();
    assert_eq!(validate(&project, &anchor).0, 0);
    let good = (0, outcome_line(&anchor, "ACCEPTED", 4, 3));
    assert_eq!(verify_certificate(&project, &anchor, "4"), good);
    assert_eq!(verify_certificate(&project, &anchor, "2"), older);
    let path = anchor.join("seals/2/measurement");
    let mut bytes = fs::read(&path).unwrap();
    bytes[0] ^= 1;
    fs::write(&path, bytes).unwrap();
    assert_eq!(
        verify_certificate(&project, &anchor, "2"),
        bad_certificate(2)
    );
    assert_eq!(verify_certificate(&project, &anchor, "4"), good);
}

/// `verify --certificate` first does what `verify` does: a difference of a protected file,
/// a different expected fingerprint, and a number of the newest seal that is too low give
/// the lines of `verify`, and no line of an outcome. Here the submission changed also: no
/// line says so, because `verify` stops before the certificate.
#[test]
fn verify_with_a_certificate_first_does_what_verify_does() {
    let (project, anchor) = judge_project("verify_certificate_first", "echo \"score 1\"", "");
    assert_eq!(validate(&project, &anchor).0, 0);
    let anchor_text = anchor.to_str().unwrap();
    let fingerprint = real_fingerprint(&anchor.join("key.pub"));
    let flags = ["verify", "--anchor", anchor_text, "--certificate", "2"];
    let with = |more: &[&str]| run(&project, &[&flags[..], more].concat());
    let good = (0, outcome_line(&anchor, "ACCEPTED", 2, 1));
    assert_eq!(with(&[]), good);
    assert_eq!(with(&["--seal-at-least", "1"]), good);
    assert_eq!(with(&["--fingerprint", &fingerprint]), good);
    fs::write(
        project.join("candidate/solve.txt"),
        "the work of an AGENT\n",
    )
    .unwrap();
    let low = "FAIL number of the newest seal: expected 2 or higher, found 1\n";
    assert_eq!(with(&["--seal-at-least", "2"]), (1, low.to_string()));
    let second = make_key(&anchor.with_file_name("."), "second", "ed25519");
    let second = real_fingerprint(&second.with_extension("pub"));
    let key =
        format!("FAIL key of the anchor: expected the fingerprint {second}, found {fingerprint}\n");
    assert_eq!(with(&["--fingerprint", &second]), (1, key));
    fs::copy("tests/data/bezdekIris.data", project.join("data/iris.data")).unwrap();
    let data = (1, "FAIL data/iris.data: changed, block 1\n".to_string());
    assert_eq!(with(&[]), data);
    assert_eq!(verify(&project, &anchor), data);
}

/// The number must be a certificate of the anchor. A seal, and a number that the anchor
/// does not have, give ERROR: zerotrust has no outcome to give, and that is not a pass. The
/// value is a number as zerotrust writes it. Only `verify` accepts the flag, and only one
/// time. A certificate by hand that names a seal with no section `validate` gives ERROR
/// also: zerotrust cannot know which folders that certificate has.
#[test]
fn a_number_that_is_not_a_certificate_of_the_anchor_gives_error() {
    let (project, anchor) = judge_project("verify_certificate_number", "echo \"score 1\"", "");
    assert_eq!(validate(&project, &anchor).0, 0);
    for number in ["1", "3", "18446744073709551615"] {
        let error = format!(
            "ERROR the anchor has no certificate {number}: that number is a seal, or it is absent. The last line of `validate` shows the number of a certificate.\n"
        );
        let result = verify_certificate(&project, &anchor, number);
        assert_eq!(result, (2, error), "{number}");
    }
    for value in [
        "",
        "x",
        "0",
        "+2",
        "02",
        "-1",
        " 2",
        "2 ",
        "18446744073709551616",
    ] {
        let (status, output) = verify_certificate(&project, &anchor, value);
        assert_eq!(status, 2, "{value:?}: {output}");
        let start = "ERROR `--certificate` needs the number of a certificate";
        assert!(output.starts_with(start), "{value:?}: {output}");
        assert_eq!(output.lines().count(), 1, "{value:?}: {output}");
    }
    let anchor_text = anchor.to_str().unwrap();
    let key = owner_key(&anchor);
    let key_text = key.to_str().unwrap();
    let certificate = ["--certificate", "2"];
    let cases = [
        [
            &["verify", "--anchor", anchor_text][..],
            &certificate,
            &certificate,
        ]
        .concat(),
        [
            &["validate", "--anchor", anchor_text, "--key", key_text][..],
            &certificate,
        ]
        .concat(),
        [
            &["seal", "--anchor", anchor_text, "--key", key_text][..],
            &certificate,
        ]
        .concat(),
        [&["init"][..], &certificate].concat(),
    ];
    for flags in cases {
        let (status, output) = run(&project, &flags);
        assert_eq!(status, 2, "{flags:?}: {output}");
        assert!(
            output.starts_with("ERROR Use: zerotrust"),
            "{flags:?}: {output}"
        );
    }
    assert!(!anchor.join("seals/3").exists() && !anchor.join("new").exists());
    let (project, anchor) = sealed_iris_project("verify_certificate_no_section");
    let lines = lines_by_hand(&anchor, 2, 1, "ACCEPTED");
    certificate_by_hand(
        &anchor,
        2,
        &format!("{}\n", lines.join("\n")),
        [NO_FILES, ""],
    );
    assert_eq!(verify(&project, &anchor).0, 0);
    let error = "ERROR the policy of seal 1 has no section `validate`, and certificate 2 names that seal. zerotrust cannot know which folders the certificate has. Examine the anchor.\n";
    let result = verify_certificate(&project, &anchor, "2");
    assert_eq!(result, (2, error.to_string()));
}

/// Each certificate gives its own outcome, for its own files. Here the anchor has two
/// certificates of seal 1, with a different submission, different outputs, and a different
/// outcome: certificate 2 with `ACCEPTED`, and certificate 3 with `REJECTED`. The project has
/// the files of one of them: that one gives its outcome, and the other one gives FAIL.
/// `evaluate` reads the outputs only, and not the submission (SPEC.md, "Limits").
/// `verify --certificate` runs no command of the policy: here each of the three commands adds
/// one line to a file at each run, and that file gets no line.
#[test]
fn each_certificate_gives_its_own_outcome_for_its_own_files() {
    let execute = "echo execute >> runs.log\n/bin/cp candidate/status.txt outputs/status.txt";
    let evaluate = "echo evaluate >> runs.log\nread status < outputs/status.txt\n\
        echo \"score 1\"\nexit $status";
    let scripts = [execute, evaluate, "echo stop >> runs.log"];
    let (project, anchor) = scripts_project("verify_certificate_own", [5, 3, 100], scripts);
    let submit = |status: &str| {
        fs::write(project.join("candidate/status.txt"), status).unwrap();
    };
    for (status, expected) in [("00\n", 0), ("10\n", 10)] {
        let _ = fs::remove_dir_all(project.join("outputs"));
        submit(status);
        let (status, output) = validate(&project, &anchor);
        assert_eq!(status, expected, "{output}");
    }
    let runs = fs::read_to_string(project.join("runs.log")).unwrap();
    assert_eq!(runs.lines().count(), 10, "{runs}");
    let accepted = (0, outcome_line(&anchor, "ACCEPTED", 2, 1));
    let rejected = (10, outcome_line(&anchor, "REJECTED", 3, 1));
    let other =
        "FAIL candidate/status.txt: changed, block 1\nFAIL outputs/status.txt: changed, block 1\n";
    let other = (1, other.to_string());
    // The project has the files of certificate 3.
    assert_eq!(verify_certificate(&project, &anchor, "3"), rejected);
    assert_eq!(verify_certificate(&project, &anchor, "2"), other);
    // The files of certificate 2 come back.
    submit("00\n");
    fs::write(project.join("outputs/status.txt"), "00\n").unwrap();
    assert_eq!(verify_certificate(&project, &anchor, "2"), accepted);
    assert_eq!(verify_certificate(&project, &anchor, "3"), other);
    assert_eq!(fs::read_to_string(project.join("runs.log")).unwrap(), runs);
    assert!(!anchor.join("new").exists() && !anchor.join("seals/4").exists());
}

/// `verify --certificate` with the flag `--key` (SPEC.md, decision 8): `ssh-keygen` asks for
/// the passphrase, and the key file gives the expected fingerprint. With the key file of the
/// owner, the outcome line comes as with no key file. The key file of a different key gives
/// the FAIL line of the key, and no line of an outcome.
#[test]
fn verify_with_a_certificate_and_a_key_file_examines_the_key_first() {
    let (project, anchor) = judge_project("verify_certificate_key", "echo \"score 1\"", "");
    assert_eq!(validate(&project, &anchor).0, 0);
    let owner_file = owner_key(&anchor);
    let owner = real_fingerprint(&owner_file.with_extension("pub"));
    let second_file = make_key(&anchor.with_file_name("."), "second", "ed25519");
    let second = real_fingerprint(&second_file.with_extension("pub"));
    let with_key = |key: &Path| {
        let (anchor, key) = (anchor.to_str().unwrap(), key.to_str().unwrap());
        let flags = ["--anchor", anchor, "--key", key, "--certificate", "2"];
        run(&project, &[&["verify"][..], &flags].concat())
    };
    let good = (0, outcome_line(&anchor, "ACCEPTED", 2, 1));
    assert_eq!(with_key(&owner_file), good);
    let fail =
        format!("FAIL key of the anchor: expected the fingerprint {second}, found {owner}\n");
    assert_eq!(with_key(&second_file), (1, fail));
}

/// The line of `verify --certificate` when a folder of the certificate is not there, or a
/// thing in it is not plain. `what` is the cause.
fn not_plain(number: u64, what: &str) -> (i32, String) {
    let line = format!(
        "ERROR zerotrust gives no outcome for certificate {number}: {what}. Each thing in the folders of the submission and of the outputs must be plain: a folder, or a file with one name, on the file system of the project. Repair the folder, or run `validate` again.\n"
    );
    (2, line)
}

/// In the folders of the submission and of the outputs, each thing must be plain (SPEC.md,
/// "Submission"). `verify --certificate` examines that after the bytes agree, as `validate`
/// does. Here a file of the outputs or of the submission gets a second name, in a folder that
/// the certificate does not have: the bytes are the same, and zerotrust gives ERROR and no
/// outcome. With the second name away, the outcome comes back. The certificate of a
/// validation that is not complete has the submission only: a second name for a file of the
/// outputs changes nothing for it.
#[cfg(unix)]
#[test]
fn a_second_name_for_a_file_of_a_certificate_gives_error() {
    for (name, evaluate, outcome, status) in [
        ("accepted", "echo \"score 1\"", "ACCEPTED", 0),
        ("incomplete", "echo \"score 1\"\nexit 3", "INCOMPLETE", 11),
    ] {
        let name = format!("verify_certificate_names_{name}");
        let (project, anchor) = judge_project(&name, evaluate, "");
        assert_eq!(validate(&project, &anchor).0, status, "{name}");
        let good = (status, outcome_line(&anchor, outcome, 2, 1));
        assert_eq!(verify_certificate(&project, &anchor, "2"), good, "{name}");
        let second = project.join("second");
        for file in ["outputs/answer.txt", "candidate/solve.txt"] {
            fs::hard_link(project.join(file), &second).unwrap();
            let expected = match (outcome, file) {
                ("INCOMPLETE", "outputs/answer.txt") => good.clone(),
                _ => not_plain(2, &format!("`{file}` has 2 names")),
            };
            let result = verify_certificate(&project, &anchor, "2");
            assert_eq!(result, expected, "{name}, {file}");
            fs::remove_file(&second).unwrap();
            assert_eq!(verify_certificate(&project, &anchor, "2"), good, "{name}");
        }
    }
}

/// Each folder of a certificate must be there. A manifest has files only: thus a deleted
/// folder that had no file is no difference of the bytes. Here `execute` writes no file, and
/// the evaluation accepts that. Then the folder of the outputs goes away: zerotrust gives
/// ERROR and no outcome. With the folder back, the outcome comes back.
#[test]
fn an_absent_folder_of_a_certificate_gives_error() {
    let scripts = ["", "echo \"score 1\"", ""];
    let (project, anchor) = scripts_project("verify_certificate_no_folder", [5, 3, 100], scripts);
    let (status, output) = validate(&project, &anchor);
    assert_eq!(status, 0, "{output}");
    assert_eq!(entry(&anchor, 2, "work"), work_manifest(false));
    let good = (0, outcome_line(&anchor, "ACCEPTED", 2, 1));
    assert_eq!(verify_certificate(&project, &anchor, "2"), good);
    fs::remove_dir(project.join("outputs")).unwrap();
    let (status, output) = verify_certificate(&project, &anchor, "2");
    assert_eq!(status, 2, "{output}");
    let start =
        "ERROR zerotrust gives no outcome for certificate 2: cannot read a thing in `outputs`: ";
    assert!(output.starts_with(start), "{output}");
    assert!(
        output.ends_with("Repair the folder, or run `validate` again.\n"),
        "{output}"
    );
    assert_eq!(output.lines().count(), 1, "{output}");
    fs::create_dir(project.join("outputs")).unwrap();
    assert_eq!(verify_certificate(&project, &anchor, "2"), good);
}

/// Runs `audit` with the anchor as a flag.
fn audit(project: &Path, anchor: &Path) -> (i32, String) {
    run(project, &["audit", "--anchor", anchor.to_str().unwrap()])
}

/// The line of `audit` for a seal or a certificate that is not good.
fn bad_entry(what: &str, number: usize) -> String {
    format!("FAIL {what} {number}: the signature is not good for the key of the anchor")
}

/// The last line of `audit` for an anchor in which each number is good, with the number of
/// the attempts and the number of the certificates.
fn audit_pass(newest: u64, attempts: u64, certificates: u64) -> String {
    format!(
        "PASS anchor: each number from 1 to {newest} is good. {}",
        totals(attempts, certificates)
    )
}

/// The last line of `audit` for an anchor with a line that is not good.
fn totals(attempts: u64, certificates: u64) -> String {
    format!("Attempts: {attempts}. Certificates: {certificates}.\n")
}

/// `audit` examines each seal and each certificate of the anchor, and shows one line for
/// each (SPEC.md, the row of Stage 3): the number, the fingerprint of the key that made it,
/// and for a certificate the number of its seal and its outcome. No such line starts with
/// the word of an outcome: only `validate` and `verify --certificate` give a judgment. A
/// last line with `PASS` says that each number is good. `audit` runs no command of the
/// policy: here each of the three commands adds one line to a file at each run, and that
/// file gets no line. `audit` takes no lock, and adds nothing to the anchor. It reads no file
/// of the project: here it gives the same lines in an empty folder.
#[test]
fn audit_shows_one_line_for_each_seal_and_each_certificate() {
    let execute = "echo execute >> runs.log\n/bin/cp candidate/status.txt outputs/status.txt";
    let evaluate = "echo evaluate >> runs.log\nread status < outputs/status.txt\n\
        echo \"score 1\"\nexit $status";
    let scripts = [execute, evaluate, "echo stop >> runs.log"];
    let (project, anchor) = scripts_project("audit_lines", [5, 3, 100], scripts);
    let judge = |status: i32, expected: i32| {
        let _ = fs::remove_dir_all(project.join("outputs"));
        fs::write(project.join("candidate/status.txt"), format!("{status}\n")).unwrap();
        let (status, output) = validate(&project, &anchor);
        assert_eq!(status, expected, "{output}");
    };
    let key = real_fingerprint(&anchor.join("key.pub"));
    assert_eq!(
        audit(&project, &anchor),
        (0, format!("seal 1 {key}\n{}", audit_pass(1, 0, 0)))
    );
    judge(0, 0);
    judge(10, 10);
    judge(3, 11);
    assert_eq!(seal(&project, &anchor).0, 0);
    judge(0, 0);
    let runs = fs::read_to_string(project.join("runs.log")).unwrap();
    assert_eq!(runs.lines().count(), 20, "{runs}");
    let expected = format!(
        "seal 1 {key}\ncertificate 2 seal 1 ACCEPTED {key}\ncertificate 3 seal 1 REJECTED {key}\n\
        certificate 4 seal 1 INCOMPLETE {key}\nseal 5 {key}\ncertificate 6 seal 5 ACCEPTED {key}\n{}",
        audit_pass(6, 4, 4)
    );
    assert_eq!(audit(&project, &anchor), (0, expected.clone()));
    assert_eq!(fs::read_to_string(project.join("runs.log")).unwrap(), runs);
    assert!(!anchor.join("new").exists() && !anchor.join("seals/7").exists());
    let empty = anchor.with_file_name("empty");
    fs::create_dir(&empty).unwrap();
    assert_eq!(audit(&empty, &anchor), (0, expected));
}

/// `audit` finds a seal or a certificate that changed (SPEC.md, the row of Stage 3). Here the
/// anchor has seal 1, the certificates 2 and 3, seal 4, and certificate 5. One bit changes in
/// one file: each file of each number, one at a time. The line of that number is a FAIL line,
/// and the status is 1. Each number signs the hash of the file `seal` before it: with a
/// change of that file, the number after it is not good also. Each other line stays, and no
/// line says `PASS`.
#[test]
fn audit_finds_a_changed_byte_in_each_file_of_a_seal_or_a_certificate() {
    let (project, anchor) = judge_project("audit_changed", "echo \"score 1\"", "");
    for number in 2..=5 {
        let _ = fs::remove_dir_all(project.join("outputs"));
        let result = match number {
            4 => seal(&project, &anchor),
            _ => validate(&project, &anchor),
        };
        assert_eq!(result.0, 0, "{number}: {}", result.1);
    }
    let good = audit(&project, &anchor);
    assert_eq!(good.0, 0, "{}", good.1);
    let lines: Vec<&str> = good.1.lines().collect();
    assert_eq!(lines.len(), 6, "{}", good.1);
    let kinds = ["seal", "certificate", "certificate", "seal", "certificate"];
    for (index, kind) in kinds.iter().enumerate() {
        let number = index + 1;
        let files: &[&str] = match *kind {
            "seal" => &["policy", "manifest", "seal"],
            _ => &["certificate", "work", "measurement", "seal"],
        };
        for file in files {
            let path = anchor.join(format!("seals/{number}/{file}"));
            let bytes = fs::read(&path).unwrap();
            let mut changed = bytes.clone();
            changed[0] ^= 1;
            fs::write(&path, changed).unwrap();
            let mut expected: Vec<String> =
                lines[..5].iter().map(|line| line.to_string()).collect();
            let mut bad = vec![number];
            if *file == "seal" && number < 5 {
                bad.push(number + 1);
            }
            for number in &bad {
                expected[number - 1] = bad_entry(kinds[number - 1], *number);
            }
            // The attempt of a certificate that is not good has no certificate for `audit`.
            for (attempt, certificate) in [(1, 2), (2, 3), (3, 5)] {
                if bad.contains(&certificate) {
                    expected.push(format!("attempt {attempt}: no certificate"));
                }
            }
            let expected = (1, format!("{}\n{}", expected.join("\n"), totals(3, 3)));
            assert_eq!(audit(&project, &anchor), expected, "{number}, {file}");
            fs::write(&path, bytes).unwrap();
        }
    }
    assert_eq!(audit(&project, &anchor), good);
}

/// `audit` finds a seal or a certificate that is absent (SPEC.md, the row of Stage 3). An
/// absent file of a number gives an ERROR line in the place of the line of that number, and
/// `audit` goes on: each other number gets its line. The status is 2, and no line says
/// `PASS`: the check is not complete. `audit` reads each file one time. Thus, with no file
/// `seal` of a number, it cannot examine the number after it, and a second ERROR line says
/// so. A number with no file `certificate` is a seal for zerotrust: a certificate after it
/// that names an older seal gives FAIL. A FAIL line and an ERROR line together give the
/// status 2. An absent number below the newest number gives one ERROR line, which names the
/// number and not its kind. An anchor with no seal gives ERROR also. `audit` does not find
/// that the newest numbers are absent (SPEC.md, "Limits"): the `PASS` line shows the newest
/// number that it examined, and the owner must know the correct number.
#[test]
fn audit_gives_error_for_an_absent_number_or_file_but_not_for_an_absent_newest_number() {
    let (project, anchor) = judge_project("audit_absent", "echo \"score 1\"", "");
    for _ in 2..=3 {
        let _ = fs::remove_dir_all(project.join("outputs"));
        assert_eq!(validate(&project, &anchor).0, 0);
    }
    let good = audit(&project, &anchor);
    assert_eq!(good.0, 0, "{}", good.1);
    let lines: Vec<&str> = good.1.lines().collect();
    let not_examined = |number: usize| {
        format!(
            "ERROR zerotrust did not examine certificate {number}: it did not read `seals/{}/seal`, and certificate {number} signs the hash of that file. Get the anchor back from a copy.",
            number - 1
        )
    };
    let older_seal = "FAIL certificate 3: it names seal 1, but the seal before it is seal 2";
    for (number, file) in [
        (1, "policy"),
        (1, "manifest"),
        (1, "seal"),
        (2, "certificate"),
        (2, "work"),
        (2, "measurement"),
        (2, "seal"),
        (3, "work"),
        (3, "seal"),
    ] {
        let path = anchor.join(format!("seals/{number}/{file}"));
        let bytes = fs::read(&path).unwrap();
        fs::remove_file(&path).unwrap();
        let (status, output) = audit(&project, &anchor);
        assert_eq!(status, 2, "{number}, {file}: {output}");
        let found: Vec<&str> = output.lines().collect();
        // One line for each number. Then one line for each attempt whose certificate is not
        // good, and the last line with the two numbers.
        assert!(found.len() >= 4, "{number}, {file}: {output}");
        let (last, attempts) = found[3..].split_last().unwrap();
        assert!(last.starts_with("Attempts: 2. Certificates: "), "{output}");
        let none = |line: &&str| line.starts_with("attempt ") && line.ends_with(": no certificate");
        assert!(attempts.iter().all(none), "{number}, {file}: {output}");
        let end = format!("`seals/{number}` of the anchor is not complete.");
        for (index, line) in found[..3].iter().enumerate() {
            let after = index == number;
            if index + 1 == number {
                assert!(
                    line.starts_with("ERROR cannot read `") && line.ends_with(&end),
                    "{number}, {file}: {output}"
                );
            } else if after && file == "seal" {
                assert_eq!(*line, not_examined(index + 1), "{number}, {file}");
            } else if after && file == "certificate" {
                assert_eq!(*line, older_seal, "{number}, {file}");
            } else {
                assert_eq!(*line, lines[index], "{number}, {file}");
            }
        }
        fs::write(&path, bytes).unwrap();
    }
    assert_eq!(audit(&project, &anchor), good);
    // An ERROR line for seal 1, and a FAIL line for certificate 3.
    let (policy, work) = (anchor.join("seals/1/policy"), anchor.join("seals/3/work"));
    let (policy_bytes, work_bytes) = (fs::read(&policy).unwrap(), fs::read(&work).unwrap());
    fs::remove_file(&policy).unwrap();
    fs::write(&work, [&work_bytes[..], b"x"].concat()).unwrap();
    let (status, output) = audit(&project, &anchor);
    assert_eq!(status, 2, "{output}");
    let found: Vec<&str> = output.lines().collect();
    assert_eq!(found.len(), 5, "{output}");
    assert!(found[0].starts_with("ERROR cannot read `"), "{output}");
    let (bad, last) = (bad_entry("certificate", 3), totals(2, 2));
    let rest = [lines[1], &bad, "attempt 2: no certificate", last.trim_end()];
    assert_eq!(found[1..], rest);
    fs::write(&policy, policy_bytes).unwrap();
    fs::write(&work, work_bytes).unwrap();
    assert_eq!(audit(&project, &anchor), good);
    let aside = anchor.with_file_name("aside");
    fs::rename(anchor.join("seals/2"), &aside).unwrap();
    let error = "ERROR number 2 is absent from the anchor, but number 3 is there. A seal or a certificate was deleted. Get the anchor back from a copy.\n";
    assert_eq!(audit(&project, &anchor), (2, error.to_string()));
    fs::rename(&aside, anchor.join("seals/2")).unwrap();
    assert_eq!(audit(&project, &anchor), good);
    fs::rename(anchor.join("seals/3"), &aside).unwrap();
    // The certificate 3 is away, and its attempt is there: `audit` shows it.
    let older = format!(
        "{}\n{}\nattempt 2: no certificate\n{}",
        lines[0],
        lines[1],
        audit_pass(2, 2, 1)
    );
    assert_eq!(audit(&project, &anchor), (0, older));
    let (project, anchor) = iris_project("audit_no_seal");
    let error = "ERROR the anchor has no seal. Run `zerotrust seal` first.\n";
    assert_eq!(audit(&project, &anchor), (2, error.to_string()));
}

/// A certificate must name the newest seal before it: `validate` makes no other one. Here
/// the anchor has the seals 1 and 2, and a certificate 3 that the test made by hand, with the
/// signature of the owner. A certificate 3 that names seal 1 gives FAIL, and the line names
/// the two seals: the signature is good, and the line does not say that it is not. A
/// certificate 3 that names seal 2 is good. The policy of these seals has no section
/// `validate`: `audit` reads no policy as text.
#[test]
fn audit_gives_fail_for_a_certificate_that_does_not_name_the_seal_before_it() {
    for (name, named) in [("old", 1), ("newest", 2)] {
        let (project, anchor) = sealed_iris_project(&format!("audit_names_{name}"));
        assert_eq!(seal(&project, &anchor).0, 0);
        let mut lines = lines_by_hand(&anchor, 3, named, "ACCEPTED");
        lines[7] = attempt_by_hand(&anchor, 1, named);
        let text = format!("{}\n", lines.join("\n"));
        certificate_by_hand(&anchor, 3, &text, [NO_FILES, ""]);
        let key = real_fingerprint(&anchor.join("key.pub"));
        let seals = format!("seal 1 {key}\nseal 2 {key}\n");
        let expected = match named {
            1 => (
                1,
                format!(
                    "{seals}FAIL certificate 3: it names seal 1, but the seal before it is seal 2\nattempt 1: no certificate\n{}",
                    totals(1, 1)
                ),
            ),
            _ => (
                0,
                format!(
                    "{seals}certificate 3 seal 2 ACCEPTED {key}\n{}",
                    audit_pass(3, 1, 1)
                ),
            ),
        };
        assert_eq!(audit(&project, &anchor), expected, "{name}");
    }
}

/// A certificate needs a seal before it. Here the test made the anchor by hand: number 1 is
/// a certificate with the signature of the owner, and number 2 is such a certificate also.
/// `audit` gives a FAIL line for each one, and the line names the cause. No line says `PASS`.
#[test]
fn audit_gives_fail_for_a_certificate_with_no_seal_before_it() {
    let (project, anchor) = iris_project("audit_first_certificate");
    fs::create_dir(anchor.join("seals")).unwrap();
    let text = |number: u64, before: &str| {
        format!(
            "zerotrust certificate 1\nnumber {number}\nseal 1\nwork {NO_FILES_HASH}\nmeasurement {NONE_HASH}\noutcome ACCEPTED\nbefore {before}\nattempt 1 {NONE_HASH}\n"
        )
    };
    let fail =
        |number: u64| format!("FAIL certificate {number}: the anchor has no seal before it\n");
    certificate_by_hand(&anchor, 1, &text(1, NONE_HASH), [NO_FILES, ""]);
    let one = format!("{}{}", fail(1), totals(0, 1));
    assert_eq!(audit(&project, &anchor), (1, one));
    let before = sha256_of(&anchor.join("seals/1/seal"));
    certificate_by_hand(&anchor, 2, &text(2, &before), [NO_FILES, ""]);
    let two = format!("{}{}{}", fail(1), fail(2), totals(0, 2));
    assert_eq!(audit(&project, &anchor), (1, two));
}

/// `audit` has one flag, `--anchor`, one time at the most. With no flag, the variable gives
/// the anchor. Each other flag gives the line of the usage, and that line names `audit`.
#[test]
fn audit_accepts_only_the_anchor() {
    let (project, anchor) = sealed_iris_project("audit_flags");
    let key = real_fingerprint(&anchor.join("key.pub"));
    let good = (0, format!("seal 1 {key}\n{}", audit_pass(1, 0, 0)));
    assert_eq!(audit(&project, &anchor), good);
    assert_eq!(run_with_variable(&project, &["audit"], Some(&anchor)), good);
    let no_anchor = "ERROR no anchor. Give `--anchor <folder>` or set ZEROTRUST_ANCHOR.\n";
    assert_eq!(run(&project, &["audit"]), (2, no_anchor.to_string()));
    let anchor_text = anchor.to_str().unwrap();
    for more in [
        &["--anchor", anchor_text][..],
        &["--key", "owner"],
        &["--fingerprint", &key],
        &["--seal-at-least", "1"],
        &["--certificate", "1"],
        &["more"],
    ] {
        let flags = [&["audit", "--anchor", anchor_text][..], more].concat();
        let (status, output) = run(&project, &flags);
        assert_eq!(status, 2, "{flags:?}: {output}");
        assert!(
            output.starts_with(
                "ERROR Use: zerotrust <init | seal | verify | validate | audit | --version>"
            ),
            "{flags:?}: {output}"
        );
        assert_eq!(output.lines().count(), 1, "{flags:?}: {output}");
    }
}

/// zerotrust does not stop with a panic when its output has no reader, as with `zerotrust
/// audit | head -3`. A panic is no verdict, and it goes around the cleanup of a command. A
/// line that did not go out gives the status 2, also for a check that passed: the report is
/// not complete. One line on the error output says so. Here each place of the program that
/// writes a line has such an output: a verdict line, the line of the version, the two lines
/// of `init`, and the last line of `seal`. `init` and the first `seal` did their work before
/// that line: the policy, the key, and the seal are there.
#[cfg(unix)]
#[test]
fn an_output_with_no_reader_gives_the_status_2_and_no_panic() {
    let (project, anchor) = sealed_iris_project("no_reader");
    let anchor_text = anchor.to_str().unwrap();
    let fail = (2, NO_OUTPUT.to_string());
    assert_eq!(verify(&project, &anchor).0, 0);
    for command in ["verify", "audit"] {
        let result = with_no_reader(&project, &[command, "--anchor", anchor_text]);
        assert_eq!(result, fail, "{command}");
    }
    fs::copy("tests/data/bezdekIris.data", project.join("data/iris.data")).unwrap();
    assert_eq!(verify(&project, &anchor).0, 1);
    let result = with_no_reader(&project, &["verify", "--anchor", anchor_text]);
    assert_eq!(result, fail);
    assert_eq!(with_no_reader(&project, &["--version"]), fail);
    let (project, anchor) = iris_project("no_reader_first");
    let anchor_text = anchor.to_str().unwrap();
    fs::remove_file(project.join("zerotrust.yaml")).unwrap();
    assert_eq!(with_no_reader(&project, &["init"]), fail);
    let text = fs::read_to_string(project.join("zerotrust.yaml")).unwrap();
    assert!(text.contains("\nversion: 1\nprotected:\n"), "{text}");
    fs::write(project.join("zerotrust.yaml"), IRIS_POLICY).unwrap();
    let key = owner_key(&anchor);
    let (public, key) = (key.with_extension("pub"), key.to_str().unwrap());
    fs::remove_file(anchor.join("key.pub")).unwrap();
    let flags = ["init", "--anchor", anchor_text, "--key"];
    let flags = [&flags[..], &[public.to_str().unwrap()]].concat();
    assert_eq!(with_no_reader(&project, &flags), fail);
    assert!(anchor.join("key.pub").exists());
    let flags = ["seal", "--anchor", anchor_text, "--key", key];
    assert_eq!(with_no_reader(&project, &flags), fail);
    assert_eq!(verify(&project, &anchor).0, 0);
}

/// The passphrase of the owner approves what zerotrust showed. `seal` shows each difference
/// from the newest seal before `ssh-keygen` asks. Here the lines of that block have no
/// reader: `seal` asks for no passphrase, adds no seal, and removes its work folder. The test
/// types the passphrase if a question comes: a seal 2 in the anchor shows that one came.
#[cfg(unix)]
#[test]
fn seal_asks_for_no_passphrase_after_a_line_with_no_reader() {
    let (project, anchor) = sealed_iris_project("no_reader_seal");
    fs::copy("tests/data/bezdekIris.data", project.join("data/iris.data")).unwrap();
    let key = owner_key(&anchor);
    let flags = ["seal", "--anchor", anchor.to_str().unwrap(), "--key"];
    let flags = [&flags[..], &[key.to_str().unwrap()]].concat();
    assert_eq!(with_no_reader(&project, &flags), (2, NO_OUTPUT.to_string()));
    assert!(!anchor.join("seals/2").exists() && !anchor.join("new").exists());
    // With a reader, the same command adds seal 2.
    assert_eq!(seal(&project, &anchor).0, 0);
    assert!(anchor.join("seals/2").exists());
}

/// `validate` shows the outcome before `ssh-keygen` asks. Here its lines have no reader.
/// Each command of the policy runs to its end, and `stop` runs after each one: a line that
/// did not go out does not go around `stop`. Then `validate` asks for no passphrase, adds
/// no certificate, and removes its lock: the next `validate` can run.
#[cfg(unix)]
#[test]
fn validate_asks_for_no_passphrase_after_a_line_with_no_reader() {
    let (project, anchor) = judge_project("no_reader_validate", "echo \"score 1\"", "");
    let key = owner_key(&anchor);
    let flags = ["validate", "--anchor", anchor.to_str().unwrap(), "--key"];
    let flags = [&flags[..], &[key.to_str().unwrap()]].concat();
    assert_eq!(with_no_reader(&project, &flags), (2, NO_OUTPUT.to_string()));
    assert_eq!(stops(&project), 3);
    assert!(!anchor.join("seals/2").exists() && !anchor.join("new").exists());
    fs::remove_dir_all(project.join("outputs")).unwrap();
    let expected = judged(ONE_ANSWER, "8 bytes. score 1\\n", "ACCEPTED");
    assert_eq!(validate(&project, &anchor), (0, expected));
}

/// After `validate` makes the folder of the outputs, and before `execute` starts, it adds an
/// attempt to the anchor (SPEC.md, "Attempt"): a file with its number, the number of the
/// seal, the hash of the manifest of the submission, and the hash of the attempt before it.
/// Here `execute` stops if that file is not there when it starts. The certificate has the
/// number and the hash of its attempt. An old folder of the outputs stops `validate` before
/// the attempt: that validation did not start. The second attempt has the hash of the first.
#[test]
fn validate_adds_an_attempt_before_execute_and_the_certificate_has_it() {
    let execute = "test -f ../anchor/attempts/1 || exit 7\necho answer > outputs/answer.txt";
    let scripts = [execute, "echo \"score 1\"", ""];
    let (project, anchor) = scripts_project("attempt_first", [5, 3, 100], scripts);
    assert!(!anchor.join("attempts").exists());
    let expected = judged(ONE_ANSWER, "8 bytes. score 1\\n", "ACCEPTED");
    assert_eq!(validate(&project, &anchor), (0, expected));
    let manifest = anchor.with_file_name("manifest");
    fs::write(&manifest, work_manifest(false)).unwrap();
    let attempt = |number: u64, before: &str| {
        let submission = sha256_of(&manifest);
        format!(
            "zerotrust attempt 1\nnumber {number}\nseal 1\nsubmission {submission}\nbefore {before}\n"
        )
    };
    let read = |number: u64| fs::read_to_string(anchor.join(format!("attempts/{number}")));
    assert_eq!(read(1).unwrap(), attempt(1, "none"));
    let text = certificate_text(&anchor, 2, 1, 1, "ACCEPTED");
    assert_eq!(entry(&anchor, 2, "certificate"), text);
    let (status, output) = validate(&project, &anchor);
    assert_eq!(status, 2, "{output}");
    assert!(read(2).is_err() && !anchor.join("seals/3").exists());
    fs::remove_dir_all(project.join("outputs")).unwrap();
    assert_eq!(validate(&project, &anchor).0, 0);
    let first = sha256_of(&anchor.join("attempts/1"));
    assert_eq!(read(2).unwrap(), attempt(2, &first));
    let text = certificate_text(&anchor, 3, 1, 2, "ACCEPTED");
    assert_eq!(entry(&anchor, 3, "certificate"), text);
    assert_eq!(fs::read_dir(anchor.join("attempts")).unwrap().count(), 2);
}

/// The anchor keeps a validation that the owner does not sign (SPEC.md, the row of Stage
/// 3). Here the owner gives no passphrase: `validate` adds no certificate, and the attempt
/// stays. `audit` shows that attempt in a line of its own, and its last line has the number
/// of the attempts and the number of the certificates. The next validation is attempt 2.
#[cfg(unix)]
#[test]
fn an_attempt_stays_when_the_owner_does_not_sign() {
    let (project, anchor) = judge_project("attempt_no_signature", "echo \"score 1\"", "");
    let key = owner_key(&anchor);
    let flags = ["validate", "--anchor", anchor.to_str().unwrap(), "--key"];
    let flags = [&flags[..], &[key.to_str().unwrap()]].concat();
    let (status, output) = run_at_terminal(&project, &flags, "");
    assert_eq!(status, 2, "{output}");
    assert!(anchor.join("attempts/1").exists() && !anchor.join("seals/2").exists());
    let key = real_fingerprint(&anchor.join("key.pub"));
    let none = "attempt 1: no certificate\n";
    let expected = format!("seal 1 {key}\n{none}{}", audit_pass(1, 1, 0));
    assert_eq!(audit(&project, &anchor), (0, expected));
    fs::remove_dir_all(project.join("outputs")).unwrap();
    assert_eq!(validate(&project, &anchor).0, 0);
    let text = certificate_text(&anchor, 2, 1, 2, "ACCEPTED");
    assert_eq!(entry(&anchor, 2, "certificate"), text);
    let expected = format!(
        "seal 1 {key}\ncertificate 2 seal 1 ACCEPTED {key}\n{none}{}",
        audit_pass(2, 2, 1)
    );
    assert_eq!(audit(&project, &anchor), (0, expected));
}

/// The anchor keeps a validation that does not end. Here `execute` runs for 5 seconds, and
/// the test stops zerotrust in that time: zerotrust does no cleanup. The attempt is in the
/// anchor, and `audit` shows it. `audit` needs no lock: the lock of that validation is there.
#[cfg(unix)]
#[test]
fn an_attempt_stays_when_validate_does_not_end() {
    let scripts = ["/bin/sleep 5", "echo \"score 1\"", ""];
    let (project, anchor) = scripts_project("attempt_no_end", [20, 3, 100], scripts);
    let mut command = Command::new(env!("CARGO_BIN_EXE_zerotrust"));
    command.args(["validate", "--anchor"]).arg(&anchor);
    command.arg("--key").arg(owner_key(&anchor));
    command.current_dir(&project).stdin(Stdio::null());
    command.stdout(Stdio::null()).stderr(Stdio::null());
    let mut child = command.spawn().unwrap();
    let start = Instant::now();
    let attempt = anchor.join("attempts/1");
    while !attempt.exists() && start.elapsed() < Duration::from_secs(10) {
        std::thread::sleep(Duration::from_millis(5));
    }
    child.kill().unwrap();
    child.wait().unwrap();
    assert!(attempt.exists() && anchor.join("new").exists());
    assert!(!anchor.join("seals/2").exists());
    let key = real_fingerprint(&anchor.join("key.pub"));
    let expected = format!(
        "seal 1 {key}\nattempt 1: no certificate\n{}",
        audit_pass(1, 1, 0)
    );
    assert_eq!(audit(&project, &anchor), (0, expected));
}

/// `audit` examines each attempt (SPEC.md, the row of Stage 3). A certificate signs the hash
/// of its attempt, and each attempt has the hash of the attempt before it. Here the anchor
/// has three attempts with their certificates. An absent attempt, a changed attempt, and a
/// file in a different form give FAIL, and no line says `PASS`. A thing in the folder that is
/// not an attempt gives ERROR. `audit` does not find that the newest attempt is absent, if
/// no certificate has it (SPEC.md, "Limits").
#[cfg(unix)]
#[test]
fn audit_finds_an_attempt_that_is_absent_or_changed() {
    let (project, anchor) = judge_project("attempt_audit", "echo \"score 1\"", "");
    for _ in 1..=3 {
        let _ = fs::remove_dir_all(project.join("outputs"));
        assert_eq!(validate(&project, &anchor).0, 0);
    }
    let key = real_fingerprint(&anchor.join("key.pub"));
    let lines: Vec<String> = [
        format!("seal 1 {key}"),
        format!("certificate 2 seal 1 ACCEPTED {key}"),
        format!("certificate 3 seal 1 ACCEPTED {key}"),
        format!("certificate 4 seal 1 ACCEPTED {key}"),
    ]
    .to_vec();
    let good = (0, format!("{}\n{}", lines.join("\n"), audit_pass(4, 3, 3)));
    assert_eq!(audit(&project, &anchor), good);
    let not_good = |certificate: u64, attempt: u64| {
        format!("FAIL certificate {certificate}: its attempt {attempt} is absent or changed")
    };
    // Each case: the attempt, its new bytes or none, and the lines after the line of seal 1.
    let cases: [(u64, Option<&str>, Vec<String>); 3] = [
        (
            2,
            None,
            vec![
                lines[1].clone(),
                not_good(3, 2),
                lines[3].clone(),
                "FAIL attempt 2: absent".to_string(),
            ],
        ),
        (
            1,
            Some("seal 9"),
            vec![
                not_good(2, 1),
                lines[2].clone(),
                lines[3].clone(),
                "attempt 1: no certificate".to_string(),
                "FAIL attempt 2: it does not have the hash of attempt 1".to_string(),
            ],
        ),
        (
            3,
            Some(""),
            vec![
                lines[1].clone(),
                lines[2].clone(),
                not_good(4, 3),
                "FAIL attempt 3: it is not in the form that zerotrust writes".to_string(),
            ],
        ),
    ];
    for (attempt, change, rest) in cases {
        let path = anchor.join(format!("attempts/{attempt}"));
        let text = fs::read_to_string(&path).unwrap();
        match change {
            None => fs::remove_file(&path).unwrap(),
            Some("") => fs::write(&path, "an attempt\n").unwrap(),
            Some(seal) => fs::write(&path, text.replace("seal 1", seal)).unwrap(),
        }
        let expected = format!("{}\n{}\n{}", lines[0], rest.join("\n"), totals(3, 3));
        assert_eq!(audit(&project, &anchor), (1, expected), "{attempt}");
        fs::write(&path, text).unwrap();
        assert_eq!(audit(&project, &anchor), good, "{attempt}");
    }
    let more = anchor.join("attempts/more");
    fs::write(&more, "").unwrap();
    let error = format!(
        "ERROR `{}` is not an attempt. zerotrust did not make it. Move it out of the anchor.\n",
        more.display()
    );
    assert_eq!(audit(&project, &anchor), (2, error));
    fs::remove_file(&more).unwrap();
    // One more validation, with no signature of the owner: attempt 4 has no certificate.
    fs::remove_dir_all(project.join("outputs")).unwrap();
    let owner = owner_key(&anchor);
    let flags = ["validate", "--anchor", anchor.to_str().unwrap(), "--key"];
    let flags = [&flags[..], &[owner.to_str().unwrap()]].concat();
    assert_eq!(run_at_terminal(&project, &flags, "").0, 2);
    let with_four = format!(
        "{}\nattempt 4: no certificate\n{}",
        lines.join("\n"),
        audit_pass(4, 4, 3)
    );
    assert_eq!(audit(&project, &anchor), (0, with_four));
    // That attempt in a different form: its line is the only FAIL line, and the status is 1.
    fs::write(anchor.join("attempts/4"), "an attempt\n").unwrap();
    let different = format!(
        "{}\nFAIL attempt 4: it is not in the form that zerotrust writes\n{}",
        lines.join("\n"),
        totals(4, 3)
    );
    assert_eq!(audit(&project, &anchor), (1, different));
    fs::remove_file(anchor.join("attempts/4")).unwrap();
    assert_eq!(audit(&project, &anchor), good);
}

/// `--help`, `-h`, and `help` show the usage with the status 0 (SPEC.md, the row of Stage
/// 3): as `--version`, they are not a check. With one more argument, and with no argument,
/// the usage is an error, as before.
#[test]
fn help_shows_the_usage_with_the_status_0() {
    let usage = "Use: zerotrust <init | seal | verify | validate | audit | --version> [--anchor <folder>] [--key <file>] [--fingerprint <fingerprint>] [--seal-at-least <number>] [--certificate <number>]. See SPEC.md.\n";
    let project = folder("help");
    let error = (2, format!("ERROR {usage}"));
    for word in ["--help", "-h", "help"] {
        assert_eq!(run(&project, &[word]), (0, usage.to_string()), "{word}");
        assert_eq!(run(&project, &[word, "verify"]), error, "{word}");
    }
    assert_eq!(run(&project, &[]), error);
    assert_eq!(run(&project, &["-help"]), error);
}

/// Copies each file of a folder, and of the folders in it, to a new place.
fn copy_folder(from: &Path, to: &Path) {
    fs::create_dir_all(to).unwrap();
    for thing in fs::read_dir(from).unwrap() {
        let thing = thing.unwrap();
        let (source, target) = (thing.path(), to.join(thing.file_name()));
        match thing.file_type().unwrap().is_dir() {
            true => copy_folder(&source, &target),
            false => drop(fs::copy(&source, &target).unwrap()),
        }
    }
}

/// The folder `examples/container` is a project with a box of Docker, and the README names
/// it. Its policy must be a policy that this program reads, and each path of that policy
/// must be in the example: `seal` accepts it, and `verify` gives PASS. Each command of its
/// section `validate` is a script of the example that the policy protects. This test starts
/// no command of that section: Docker is not on each computer that runs the tests.
#[test]
fn the_container_example_has_a_policy_that_seal_accepts() {
    let root = folder("container_example");
    let (project, anchor) = (root.join("project"), root.join("anchor"));
    copy_folder(Path::new("examples/container"), &project);
    fs::create_dir(&anchor).unwrap();
    let key = make_key(&root, "owner", "ed25519");
    assert_eq!(init_key(&project, &anchor, &key.with_extension("pub")).0, 0);
    let (status, output) = seal(&project, &anchor);
    assert_eq!(status, 0, "{output}");
    let end = format!(
        "Protected files: 5. Key: {}\n",
        real_fingerprint(&anchor.join("key.pub"))
    );
    assert!(output.ends_with(&end), "{output}");
    assert_eq!(verify(&project, &anchor).0, 0);
    let policy = fs::read_to_string(project.join("zerotrust.yaml")).unwrap();
    for command in ["execute", "evaluate", "stop"] {
        let script = format!("eval/{command}.sh");
        let lines = format!("  {command}:\n    - /bin/sh\n    - {script}\n");
        assert!(policy.contains(&lines), "{command}: {policy}");
        assert!(project.join(&script).is_file(), "{command}");
    }
    assert!(project.join("candidate/run.sh").is_file());
    assert!(!project.join("outputs").exists());
}
