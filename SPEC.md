# zerotrust specification

This file is the law for what zerotrust is. Only the owner changes it. If the code disagrees, the code is wrong.

**Current stage: 3.** Work that is not in the current stage is out of scope.

## Purpose

One agent can get the data, change the data, train the model, do the evaluation, and write the report. No person sees each step. zerotrust is an independent check of that work. It tells you if protected data changed, what changed, and when. Deterministic code gives the verdict. The agent that did the work does not.

An agent can change the research code and try ideas. It must not control the evidence that
judges its work: the protected files and the certificates.

zerotrust examines the work, not the person. An honest user sees one line. It starts with `PASS`.

## North star

- zerotrust protects all the data of a project: each file format, each file size, each number of files.
- It finds a change that is an accident, and it shows where the change is.
- It finds a change that an agent or a person tried to hide.
- It links each result to the code, the data, and the actor that made it.
- A person who is not an engineer can read the verdict and can trust it.
- It finds an old copy of the anchor. A second place that an agent cannot write keeps the number of the newest seal.
- The key of the owner can be a hardware key. Such a key needs a touch of the owner for each seal, and an agent cannot copy it.

## Principles

A change that is against a principle is wrong. No reason makes it correct.

1. **Deterministic.** The same data and the same policy give the same verdict. A model, a
   network, or a clock has no effect on a verdict.
2. **Fail closed.** Exit status 0 means that all checks ran and all checks passed. An error, a
   file that was not read, or a check that is not built is not a pass.
3. **Trust anchor.** A verdict depends on a seal. The owner signs the seal with a key that an
   agent cannot read. zerotrust does not trust a file that an agent can write: the data and the
   policy of the project.
4. **Bytes first.** The core compares records. It does not know file formats. A reader divides
   one file format into records. A new format adds a reader and does not change the core.
5. **Honest report.** A report says what zerotrust examined, what it did not examine, and what it
   cannot know.
6. **Small.** Few lines and few dependencies. The code of zerotrust has no `unsafe` code and no
   build script. A dependency that the owner approved can have them. `ci/guard.sh` holds the limits.
7. **Fast.** zerotrust reads each byte one time and uses all processors. Each stage gives its
   measured speed on a real data set, and it states the data set and the computer.

## Words

One word has one meaning.

| Word | Meaning |
|---|---|
| Owner | The person who has the signing key. |
| Agent | A program or a person that changes files in a project. zerotrust does not trust an agent. |
| Policy | One YAML file. It names the protected files and gives each one a rule. Its section `validate` says how to judge a submission. |
| Protected file | A file that the policy names: data, ground truth, evaluation code. |
| Record | The unit that zerotrust compares: a block of bytes, a line, a row, a cell, a triple. |
| Reader | A pure function. It gets the bytes of one file and gives the records. |
| Rule | How the records of a file can change. `immutable`: no change. `append_only`: new records at the end only. |
| Manifest | The hashes of all records of all protected files. |
| Seal | The signature of the owner on one policy, one manifest, the number of the seal, and the hash of the seal before it. |
| Anchor | A place that an agent cannot write. It keeps the public key of the owner and each seal, with the policy and the manifest of that seal. It also keeps each certificate and each attempt. |
| Verdict | `PASS` (status 0). `FAIL` (status 1): a change that the rules do not permit. `ERROR` (status 2): the check is not complete. |
| Submission | The work of an agent that the owner judges: one folder of the project. It runs in a box: a closed place that the commands of the policy make, for example a container. Its outputs are the files that it writes there, in a second folder. In the two folders, each thing must be plain: a folder, or a file with one name, on the file system of the project. |
| Outcome | The result of one validation. `ACCEPTED` (status 0): the evaluation says that the outputs meet the criteria. `REJECTED` (status 10): it says that they do not. `INCOMPLETE` (status 11): the evaluation gave no judgment. A time limit can give only `INCOMPLETE`. |
| Certificate | The signature of the owner on the record of one validation. The record has a type, a format version, the number of the certificate, and the number of its seal. It has the number and the hash of its attempt. It has the manifest of the submission and the outputs, the measurement, and the outcome. For `INCOMPLETE`, it has the manifest of the submission only, and an empty measurement. It has the hash of the seal or the certificate before it. The measurement is what `evaluate` printed. |
| Attempt | One start of `execute` in a validation, and the file that the anchor keeps for it. The file has a type, a format version, its number, and the number of the seal. It has the hash of the manifest of the submission, and the hash of the attempt before it. |

## Stages

| Stage | What we build | Complete when |
|---|---|---|
| 0 | The repository, the rules, the guardrails. | The checks run on each pull request. |
| 1 | `init`, `seal`, `verify`. The rule `immutable`. The reader for blocks of bytes: it reads all formats. | A change of one bit in a protected file gives `FAIL`. A change of the policy or the manifest with no new seal gives `FAIL`. A seal that is not the newest seal of the anchor gives `FAIL`. |
| 2 | Stage 1, made stronger. The expected fingerprint and the lowest expected number for `verify`. The differences in the output of `seal`. The blocks in a `FAIL` line. The rules of a changed policy in the output of `seal`. Unicode format characters and line separators as codes. Only `/usr/bin/ssh-keygen`, with an empty environment, and a key with a passphrase. A tag for each release. | The owner can give `verify` the expected fingerprint, as a value or with the key file. A different fingerprint gives `FAIL`. The owner can give `verify` the lowest number that the newest seal can have. A lower number gives `FAIL`. `seal` shows each difference from the newest seal before the owner signs. A `FAIL` line names the blocks that changed. For a changed policy, `seal` shows each rule that the policy adds or removes. Each output line shows these characters as codes: the control characters and the format characters of Unicode (the categories Cc and Cf), U+2028, and U+2029. `seal` and `verify --key` run only `/usr/bin/ssh-keygen`, with an empty environment. `seal` refuses a key that has no passphrase. The README installs zerotrust from a tag. |
| 3 | `validate`, `verify --certificate`, and `audit`. The certificate and the attempt. The usage with `--help`. The section `validate` of the policy: the folders `submission` and `outputs`, the limits `seconds`, `files`, and `bytes`, and the commands `execute`, `evaluate`, and `stop`. | `seal` shows each change of the section `validate`. `validate` uses the policy of the newest seal. It examines the project as `verify` does before `execute`, after `execute`, and after `evaluate`. It makes the folder of the outputs, and a folder that is there stops it. Then it adds an attempt to the anchor, and it replaces no attempt. Thus the anchor keeps a validation that the owner does not sign, and a validation that does not end. It runs `stop` before `execute` and after each command. `execute` runs the submission, and `evaluate` runs the evaluation on the outputs. A problem before `execute` starts gives `FAIL` or `ERROR`, and no certificate. After `execute` starts, the owner gets a certificate to sign for each outcome. The certificate has the number and the hash of its attempt. Before the outcome, `validate` says that zerotrust did not examine the box. The status 0 of `evaluate` gives `ACCEPTED`, and the status 10 gives `REJECTED`. For `execute`, each status that is not 0 gives `INCOMPLETE`. For `evaluate`, each status that is not 0 or 10 gives `INCOMPLETE`. A command that does not end in `seconds` gives `INCOMPLETE`. `evaluate` ends when its program ended and its output ended. A status of `stop` that is not 0 gives `INCOMPLETE`. Outputs above a limit, a thing that is not plain, and a file that changed during a command give `INCOMPLETE` also. A measurement above 1048576 bytes gives `INCOMPLETE`. What a submission prints changes no line of zerotrust and no certificate. The certificate is complete before the passphrase, and zerotrust reads no file of the project after it. The anchor has the lock of `seal` during the complete validation. If zerotrust does not have that lock to the end, `validate` gives no judgment and no certificate. `verify --certificate <number>` first does what `verify` does. Then it gives the outcome of that certificate if the certificate names the newest seal, and the certificate, the submission, and the outputs agree. A changed byte in one of them gives `FAIL`. A certificate of an older seal gives `FAIL` also. It runs no command of the policy. `audit` examines each seal and each certificate of the anchor, and shows one line for each. The line of a certificate shows its outcome. `audit` finds one that is absent or changed. It shows the fingerprint of the key that made each one. `audit` examines each attempt also: an attempt that is absent or changed gives `FAIL`. It shows each attempt that has no certificate, and its last line shows the number of the attempts and the number of the certificates. `--help`, `-h`, and `help` show the usage with the status 0: as `--version`, they are not a check. The version 0.1.0-alpha.1 gives `ERROR` for an anchor whose newest number is a certificate. |
| 4 | The rule `append_only`. The reader for lines (text, CSV). | The verdict names each record that changed. |
| 5 | `reproduce`. | A second validation of the submission of a certificate gives the same outputs, the same measurement, and the same outcome, or zerotrust shows the difference. |
| 6 and up | One reader in each stage: XLSX, NPZ, OWL, images, and others. A real data set selects the next reader. | The reader is a pure function. It has tests with real files. |

We build one stage at a time. The owner starts each stage. Each stage must obey the principles.

### Later, with no stage

The owner knows this item. It is in no stage. No agent builds it before the owner puts it into
a stage.

- On ARM, the hashes do not use the SHA-256 hardware of the processor. The crate `sha2` 0.10
  uses it only with the feature `asm`, and that feature adds a dependency.

## Limits

zerotrust assumes:
- An agent cannot read the key of the owner and cannot write to the anchor.
- The zerotrust program that gives a verdict is the real program. The owner or CI runs it. An agent does not report the verdict.

zerotrust cannot:
- Tell you if data was correct before the first seal. It shows a change. It does not show the truth. A certificate shows what the evaluation of the owner measured. It does not show that a method is good.
- Name the actor of a change. It shows between which two seals the change occurred. A certificate has no actor: zerotrust cannot see which agent made a submission.
- Find an old copy of the anchor. A copy with fewer seals gives `PASS` for the old data. The `PASS` line shows the number of the seal. `audit` does not find that the newest seals or certificates are absent. A number shows the order, not the time.
- Find that the newest attempts are absent. The owner can delete each attempt after the attempt of the newest certificate, and can start a new anchor. An attempt has no signature.
- Find a change that an agent makes and takes back while `verify` runs. `verify` compares the bytes that it reads, one file after the other. It does not show that all files agreed with the seal at the same moment. `validate` has this limit between its checks. Thus the box must give the submission each file as read-only, but not the outputs, and no other program must write in the project.
- Examine a box or an evaluation. A seal has the arguments of a box. It does not have its program, its service, its settings, its image, or what it mounts. An evaluation that runs the outputs, or loads objects from them that run code, gives control to the submission. Thus `evaluate` must get the outputs as read-only data, and must not get the submission. zerotrust counts the outputs after `execute`: it does not stop a submission that fills the disk. On Linux, it does not find a bind mount of the same file system.
- Find a change of the permissions or of the times of a file. It compares the path and the bytes.
- Find that an empty protected folder was deleted. The manifest has files only.
- Stop a change. It finds the change. File permissions and containers stop changes.
- Stop each way from `ssh-keygen` to an `ssh-agent`. `seal` and `verify --key` give `ssh-keygen` an empty environment. No other way was tested.
- Know that the owner approved a seal. A program that has the passphrase can type it at a false terminal. A program that has the key with no passphrase can put that key file in place after `seal` examined the key file: `seal` opens the key file two times. Such a program can also sign with no zerotrust.
- Make a new seal after a seal that it cannot read. If the owner signed a policy or a manifest that this program does not read, `seal` and `verify` give `ERROR`. A file of a seal that changed after the signature gives `FAIL`, as the table says. The ways out are the version of zerotrust that made that seal, an older copy of the anchor, or a new anchor. An older copy can give `PASS` for old data, and a new anchor starts a new history.
- Show that two names that look the same are different. zerotrust shows these characters as codes: the categories Cc and Cf of Unicode, U+2028, and U+2029. Each other character goes out with no change, also one that looks like a different character or like a space.
- Protect you from an agent that controls the operating system of the computer that gives the verdict.

### What an agent can do today

Each column is a place where `verify` runs. A result is for the files that this `verify` reads,
and for no other copy of them.

- The computer of the owner. Often the two assumptions above are not true there: an agent can
  write the project and the anchor, and it can read the key file.
- A second computer, for example a CI system. An agent cannot write its zerotrust program or its
  anchor. It examines the copy of the data that it gets.

| What an agent does | `verify` on the computer of the owner | `verify` on the second computer |
|---|---|---|
| Changes a protected file or the policy | `FAIL` | `FAIL`, if the change is in the copy that it gets |
| Changes a file of the newest seal, or the file `seal` of the seal before it | `FAIL` | Not possible |
| Changes a different file of a seal that is not the newest seal | No change of the result: `verify` does not read that file | Not possible |
| Changes the files of a new seal while `seal` waits for the passphrase | `seal` gives `ERROR` and adds no seal | Not possible |
| Puts a false `ssh-keygen` in the PATH, or sets `SSH_ASKPASS` | No change of the result: zerotrust runs only `/usr/bin/ssh-keygen`, with an empty environment | No change of the result |
| Puts its own key and its own seals into the anchor | `PASS` with a different fingerprint. With `--key`: `FAIL` | Not possible |
| Deletes the newest seal and puts the old data back | `PASS` with a lower number | Not possible |
| Has the key file and the passphrase of the owner, and adds a seal | `PASS` with a higher number | Not possible |
| Has them, and makes a new seal in the place of the newest seal | `PASS` with the same fingerprint and number | Not possible |
| Changes the data, uses it, and puts it back before `verify` reads it | `PASS` | `PASS` |
| Puts a false zerotrust in the place of the real program | The line that the agent wants | Not possible |

The flags `--key` and `--fingerprint` find a different key. With no flag, the owner must compare
the fingerprint in the `PASS` line. The number shows a seal that was deleted or added. For that,
the owner must know the correct number from a place that an agent cannot write. No part of the
line shows the last three rows.

On GitHub today:
- A workflow can examine only the data that it can read. Thus the data must be in the repository, or the workflow must get it from a store.
- The anchor must be in a place where an agent cannot push, for example a second repository. An agent in the terminal of the owner can use the credentials of the owner.
- One way to have the real program: the workflow gets zerotrust from a commit that the owner approved, not from the pull request.
- The workflow gives `verify` the flag `--fingerprint` with the fingerprint of the owner. zerotrust does not examine if the number of the newest seal went down: the workflow must compare the number in the `PASS` line.

## Not goals

- No sandbox of its own: the commands of the policy make each box. No storage of data versions, no experiment dashboard, no user interface, no server.
- No model and no network in a verdict.
- No opinion on the quality of data or of a method. zerotrust proves which data and which code gave a result.
- No review process. The Git host does that.

## Decisions

The owner made these decisions:
1. The license is Apache-2.0. The file `LICENSE` has the text.
2. The policy is a YAML file.
3. The signing key is an Ed25519 SSH key with a passphrase.
4. The first anchor is a folder outside the project. It keeps the public key of the owner and
   each seal, with the policy and the manifest of that seal. The project keeps no manifest and no
   seal. `seal` adds a seal there and deletes none. `seal` gives each seal the next number and
   signs that number. `seal` also signs the hash of the seal before it. The first seal signs the
   word `none` in that place. The newest seal is the seal with the highest number. From the anchor, `verify` uses
   only that key, the newest seal, and the hash of the seal before the newest seal. A change of
   the seal before the newest seal gives `FAIL`. `verify` does not use the key that is in the
   seal. It does not use a key, a seal, or a manifest from the project.
   `verify` does the signature check in its own code. The line with `PASS` shows the number of
   the seal and the fingerprint of that key. The fingerprint has the form that `ssh-keygen -l` shows.
5. Stage 1 adds two dependencies: `sha2` for the hashes and `ed25519-compact` for the signature check.
6. zerotrust reads an anchor as a folder. It has no network code. A different tool can copy the
   folder to and from a cloud store.
7. The reader for blocks of bytes divides a file into blocks of 1048576 bytes (1 MiB). The first
   block is block 1. Block N starts after the first `(N - 1) * 1048576` bytes of the file.
8. The owner can give `verify` the expected fingerprint of the key of the anchor. On a second
   computer, the flag `--fingerprint` gives it as a value. On the computer of the owner, the flag
   `--key` gives the key file: `ssh-keygen` asks for the passphrase and gives the public key. A
   different fingerprint gives `FAIL`. With no flag, `verify` does not examine the fingerprint.
   The flag `--seal-at-least <number>` gives the lowest number that the newest seal can have.
   A lower number gives `FAIL`: it shows an old copy of the anchor, or a deleted seal. A second
   computer keeps the highest number that it saw, and gives it at the next run. zerotrust keeps
   no number: it has no place that an agent cannot write. The flag is "this number or higher",
   and not "this number": a new seal of the owner must not give `FAIL`.
9. `seal` and `verify --key` run the program `/usr/bin/ssh-keygen` and no other program.
   zerotrust has no flag and no variable for a different program, and it does not use the
   PATH. On a computer with no `/usr/bin/ssh-keygen`, `seal` and `verify --key` give `ERROR`.
   `ssh-keygen` gets an empty environment: no variable of the shell goes to it. Examples are
   `SSH_AUTH_SOCK`, `SSH_ASKPASS`, and `SSH_ASKPASS_REQUIRE`. This does not show that
   `ssh-keygen` has no other way to an `ssh-agent`: "Limits" says what was tested. `seal`
   refuses a key that has no passphrase, and the tests use a key with a passphrase also.
   `verify --key` does not refuse such a key: it makes no seal. The passphrase is the approval
   of the owner. zerotrust asks no question of its own before a seal: an agent can answer a
   question.
10. A command of the section `validate` is a list of arguments, and the first one is the absolute
    path of a program. zerotrust starts the list as it is: no shell, no change of an argument, an
    empty environment, no input, and the project folder as the working folder. Only the status 0
    of `stop` shows that no box is alive. The owner signs a certificate as a seal, and it gets
    the next number of the anchor. For decision 4, it is "the seal before it", and it is not "the
    newest seal": `verify` and `seal` examine a newest certificate, and use the seal that it names.
