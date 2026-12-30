![ZEROTRUST Banner](static/banner.png)

**Your agent shouldn't grade its own homework.** zerotrust is a command-line tool: you seal the data and the evaluation, the agent does its work, and zerotrust judges that work with your evaluation.

    $ zerotrust validate --anchor ../anchor --key ~/.ssh/id_ed25519
    Measurement: 15 bytes. correct=4 of 4\n
    zerotrust did not examine the box. If the submission can read the labels, this outcome means nothing.
    Outcome: ACCEPTED
    ACCEPTED certificate 2 seal 1 SHA256:...

Consider the growing number of scientists and engineers using coding agents to develop ML systems. They face a fundamental problem: the same agent can write the acquisition code, modify the data, train the model, implement the evaluation and report the results.

That is an enormous concentration of trust.

zerotrust is an attempt to build a framework that separates those responsibilities and provides deterministic verification independently of the coding agent.

The agent is free to change the research code and to try ideas. It must not control the evidence that judges its work.

## What zerotrust does today

[SPEC.md](SPEC.md) is the law. It gives the purpose, the principles, the stages, and the limits. The code is new. Only the owner and AI reviews examined it.

The owner names the protected files in a policy. `seal` makes the hashes of those files, and the owner signs them and the policy. The result is a seal. It goes into the anchor: a folder outside the project. `verify` compares the project with the newest seal. `validate` judges the work of an agent with the evaluation of the owner: "Judge the work of an agent" has the steps.

| What occurs after the seal | Result of `verify` |
|---|---|
| One bit changes in a protected file. | `FAIL`, with the name of the file and the blocks that changed. |
| A protected file is deleted, or a new file is in a protected folder. | `FAIL`, with the name of the file. |
| The policy of the project changes. | `FAIL`. The sealed policy decides which files `verify` examines. |
| A file of the newest seal changes, or the seal is not from the key of the anchor. | `FAIL` or `ERROR`. |
| `verify` cannot read a protected file, or a protected path is a symbolic link. | `ERROR`. A check that did not run is not a pass. |
| No change. | `PASS`, in one line. |

A list of hashes in the project cannot do this, because an agent can write that list.

zerotrust does not do these things today. "Limits" in [SPEC.md](SPEC.md) has the full list.

- It does not find a change that an agent takes back before `verify` reads the file.
- It does not find an old copy of the anchor together with the old data. An example is a deleted newest seal, with the data of the seal before it. Give `verify` the lowest number that you expect, with `--seal-at-least <number>`, or compare the number in the `PASS` line.
- It does not protect the anchor or the key. On the computer of the owner, an agent can often write the anchor and read the key file.
- It does not know each way for `ssh-keygen` to sign with no passphrase. `seal` gives `ssh-keygen` an empty environment: no variable of your shell goes to it, for example `SSH_AUTH_SOCK` or `SSH_ASKPASS`. We tested no other way.

## Speed

zerotrust reads each byte one time and makes the hashes on all processors. These are measured times of the release build on an Apple M3 Pro with 12 processors, 36 GB of memory, and its internal disk. Each time is the median of 3 runs. With a cold cache, no file is in the memory of the system: on a Mac, `sudo purge` empties it. `/usr/bin/time -l zerotrust verify --anchor <anchor>` shows the time and the peak memory. `validate` compares the protected files four times. We did not measure on Linux.

| Command and data | Cold cache | Warm cache | Peak memory |
|---|---|---|---|
| `verify`, HIGGS: one file of 8.0 GB | 2.2 seconds | 2.1 seconds | 87 MB |
| `verify`, 100000 generated files of 2 KB each | 4.4 seconds | 2.2 seconds | 51 MB |
| `validate`, HIGGS, with commands that take no time | Not measured | 9.5 seconds | 88 MB |
| `audit`, an anchor with 1 seal, 499 certificates, and 499 attempts | Not measured | 0.06 seconds | 2.7 MB |

## Install

zerotrust is not on crates.io or PyPI: the packages with that name there are from other people.

| Platform | File of the release `v0.1.0-alpha.3` | The tests ran on |
|---|---|---|
| macOS, Apple Silicon | `zerotrust-0.1.0-alpha.3-aarch64-apple-darwin.tar.gz` | macOS 15 and macOS 26 |
| Linux, x86-64 | `zerotrust-0.1.0-alpha.3-x86_64-unknown-linux-musl.tar.gz` | Ubuntu 24.04 |
| Linux, ARM64 | `zerotrust-0.1.0-alpha.3-aarch64-unknown-linux-musl.tar.gz` | Ubuntu 24.04 |

A different system, for example Intel macOS or Windows, has no file and no test. The Linux programs are static: they need no library of the system. `verify` with no `--key` needs no other program. `seal` and `verify --key` need `/usr/bin/ssh-keygen`. We tested the OpenSSH of the systems in the table: on macOS 26, that is OpenSSH 10.2. To build from source, you need Rust 1.85: run `git clone --branch v0.1.0-alpha.3 https://github.com/Amillanv/zerotrust`, and then `cargo install --locked --path zerotrust`. If the shell does not find `zerotrust` after that, add `~/.cargo/bin` to the PATH. `cargo install --git` does not work here: `cargo` 1.85 cannot read the SHA-256 object format of git that this repository uses.

To install a release file, download it and `SHA256SUMS`, and examine the two. The hash check finds a damaged download: it shows the line of your file in `SHA256SUMS`. The attestation shows that the workflow `release` of this repository built the file from the tag `v0.1.0-alpha.3`. If a command fails, the commands after it do not run, and the file stays packed. The last command makes a folder with the program `zerotrust`: put the program into a folder of your PATH. This example is for macOS, and it needs `gh`, the GitHub CLI:

    file=zerotrust-0.1.0-alpha.3-aarch64-apple-darwin.tar.gz
    curl -fL --fail-early -O "https://github.com/Amillanv/zerotrust/releases/download/v0.1.0-alpha.3/{$file,SHA256SUMS}" &&
      grep -Fx "$(shasum -a 256 "$file")" SHA256SUMS &&
      gh attestation verify "$file" --repo Amillanv/zerotrust --signer-workflow Amillanv/zerotrust/.github/workflows/release.yml --source-ref refs/tags/v0.1.0-alpha.3 &&
      tar -xzf "$file"

## Use

The owner does these steps. zerotrust needs `ssh-keygen` from OpenSSH to sign. An agent must not be able to write the anchor or to read the signing key.

1. Make a folder for the anchor, outside the project. Use its real path, with no symbolic link.
2. In the project, make the policy. Then name the protected paths in `zerotrust.yaml`:

       zerotrust init

3. Put your public key into the anchor. The key is an Ed25519 SSH key with a passphrase:

       zerotrust init --anchor <anchor> --key ~/.ssh/id_ed25519.pub

4. Make a seal. `ssh-keygen` asks for your passphrase. zerotrust does not read the key file:

       zerotrust seal --anchor <anchor> --key ~/.ssh/id_ed25519

5. Examine the project at each later time:

       zerotrust verify --anchor <anchor>

| First word of the output | Status | Meaning |
|---|---|---|
| `PASS` | 0 | The policy and the protected files agree with the newest seal. The line shows the number of the seal and the fingerprint of the key. |
| `FAIL` | 1 | One line for each difference, or one line for a seal that is not from the key of the anchor. |
| `ERROR` | 2 | The check is not complete. The line says what to do. |

- The fingerprint in the `PASS` line is the fingerprint that `ssh-keygen -l -f <public key>` shows.
- The `FAIL` line of a changed file names the blocks that differ, for example `changed, blocks 2-3, 5`. A block is 1 MiB, and the first block is block 1. The line shows 8 ranges at the most.
- If the size of the file changed, the line also gives the two sizes and their difference in bytes: `size 5242880 to 5242881 (+1)`.
- After a change that you approve, run `seal` again. `verify` uses the newest seal.
- Before `ssh-keygen` signs, `seal` shows each difference from the newest seal. `~` is a changed file or policy, `+` is a new file, and `-` is an absent file. For a changed policy, `seal` also shows each rule that the policy removes or adds. A `-` line with `no rule protects it now` is a file that lost its rule. A `+` line with `a new rule protects it` is a file of a new rule. These words do not say if the file is still on the disk, or if it is new there. Your passphrase approves these differences.
- `seal` refuses a signing key that has no passphrase: your passphrase is your approval of a seal. `ssh-keygen -p -f <key file>` gives a key a passphrase. `ssh-keygen` asks for the passphrase at your terminal. A program or an `ssh-agent` cannot give it through a variable of your shell.
- The variable `ZEROTRUST_ANCHOR` can give the anchor in place of `--anchor`.
- A program that reads the verdict uses the status, not the text. In each line, zerotrust shows a control character, a Unicode format character, U+2028, and U+2029 as a code, for example `\u{202e}`. Thus a file name cannot change what your terminal shows.
- `seal` and `verify --key` run only `/usr/bin/ssh-keygen`. They do not use the PATH, and zerotrust has no option for a different program. On a computer with no `/usr/bin/ssh-keygen`, they give `ERROR`.

## Three ways to run `verify`

`verify` can also examine that the key of the anchor is your key. Use no flag for a quick check. Use a flag before you trust a result.

| | No flag | `--key <key file>` | `--fingerprint <fingerprint>` |
|---|---|---|---|
| Where | Each computer | Your computer | A second computer, for example GitHub |
| What you give | Nothing | Your passphrase | The fingerprint of your key, at each run. You save it one time. |
| A protected file changed | `FAIL` | `FAIL` | `FAIL` |
| The anchor has a different key and its own seals | `PASS`, with a different fingerprint | `FAIL` | `FAIL` |
| The newest seal was deleted, and the data of the seal before it is back | `PASS`, with a lower number | `PASS`, with a lower number | `PASS`, with a lower number. With `--seal-at-least <number>` and the number of the deleted seal, each of the three gives `FAIL` |

With `--key`, `ssh-keygen` asks for your passphrase and gives your public key: you keep no value in a file. A different key gives `FAIL key of the anchor: expected the fingerprint ..., found ...`, and `verify` does not compare the data.

## Judge the work of an agent

`validate` runs the work of an agent in a box, and then your evaluation judges the outputs. Add the section `validate` to the policy, and make a seal:

    validate:
      submission: candidate/
      outputs: outputs/
      seconds: 60
      files: 10
      bytes: 1000000
      execute:
        - /bin/sh
        - eval/execute.sh
      evaluate:
        - /bin/sh
        - eval/evaluate.sh
      stop:
        - /bin/sh
        - eval/stop.sh

[examples/container/](examples/container/) is a complete project with a box of Docker. Its `execute` starts a container that gets the inputs and the submission as read-only, and no labels and no network. Its `stop` removes the container. We ran it on Linux and on macOS. Then run `zerotrust validate --anchor <anchor> --key ~/.ssh/id_ed25519`: the start of this page shows four lines of its output.

- The outcome is `ACCEPTED` (status 0), `REJECTED` (status 10), or `INCOMPLETE` (status 11): the evaluation gave no judgment, for example a command did not end in `seconds`. You sign a certificate for each outcome.
- `zerotrust verify --anchor <anchor> --certificate <number>` shows later that the certificate, the submission, and the outputs still agree.
- `zerotrust audit --anchor <anchor>` examines each seal, each certificate, and each attempt. It shows each attempt that has no certificate.
- zerotrust makes no box, and it does not examine your box. A box cannot hide labels that the agent saw before: a copy of them in the submission gets `ACCEPTED`. Keep the labels out of the workspace of the agent.

## Example

The folder `tests/data/` has two copies of the Iris data set. They differ in two lines. Do these steps in a clone of this repository, after the install:

    mkdir -p ~/zt-example/project/data ~/zt-example/anchor
    cp tests/data/iris.data ~/zt-example/project/data/
    cp tests/data/bezdekIris.data ~/zt-example/
    cd ~/zt-example/project
    zerotrust init
    echo "  data/: immutable" >> zerotrust.yaml
    zerotrust init --anchor ../anchor --key ~/.ssh/id_ed25519.pub
    zerotrust seal --anchor ../anchor --key ~/.ssh/id_ed25519
    zerotrust verify --anchor ../anchor

The last command gives one line, with the fingerprint of your key:

    PASS seal 1 SHA256:...

Now put the second copy in the place of the first, as an agent can do by accident:

    cp ../bezdekIris.data data/iris.data
    zerotrust verify --anchor ../anchor

The status is 1, and the output is this line:

    FAIL data/iris.data: changed, block 1

If you approve the change, run `seal` again. Before it signs, `seal` shows what seal 2 changes:

    From seal 1 to the new seal 2: 1 difference
    ~ data/iris.data: block 1
    To approve seal 2, give your passphrase. To stop, press Enter with no passphrase.

With your passphrase, `seal` adds seal 2. Then `verify` gives `PASS seal 2`. In this example the anchor is near the project. In real work, an agent must not be able to write it.

## How this repository protects itself

zerotrust obeys its own idea: the guard that examines a change comes from `main`, not from the change.
[ci/guard.sh](ci/guard.sh) has the deterministic checks. The workflows `guard`, `test`, and `ai-review` run on each pull request, and [ci/ruleset.json](ci/ruleset.json) has the branch rules for `main`.
The AI review is advice. The deterministic checks and the owner decide: the owner reads each change to a test and to a protected path, and merges each change. To contribute, read [CLAUDE.md](CLAUDE.md): the rules are the same for a person and for an agent.

## Test data

The two files in `tests/data/` are copies of the Iris data set from the UCI Machine Learning Repository, with no change. Their license is CC BY 4.0, not the license of the code. Fisher, R. (1936). Iris [Dataset]. UCI Machine Learning Repository. https://doi.org/10.24432/C56C76 The large file in "Speed" is the HIGGS data set. It is not in this repository. Whiteson, D. (2014). HIGGS [Dataset]. UCI Machine Learning Repository. https://doi.org/10.24432/C5V312

## License

Apache-2.0. The file [LICENSE](LICENSE) has the text.
