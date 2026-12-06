//! The policy: one YAML file that names the protected paths (SPEC.md, "Words").
//! zerotrust reads a strict subset of YAML, and each value is text: `007` is not a number.
//! Thus the file has one meaning, and no feature of YAML can hide a path or change a rule.

/// The name of the policy file. It is in the root of the project.
pub const FILE: &str = "zerotrust.yaml";

/// The keys of the section `validate`: two folders, three limits, and three commands.
const FOLDERS: [&str; 2] = ["submission", "outputs"];
const LIMITS: [&str; 3] = ["seconds", "files", "bytes"];
const COMMANDS: [&str; 3] = ["execute", "evaluate", "stop"];

/// What the indent of a line, a line of the section `validate`, and an argument can be. An
/// argument has only what is permitted. Thus no sign of YAML or of a shell can be in it, and
/// the file needs no rule for quotes.
const INDENT: &str = "put no space before a key, two spaces before a path or a line of `validate`, and four spaces before the `-` of an argument.";
const SECTION: &str = "The keys of `validate` are the folders `submission` and `outputs` (a path that ends with `/`), the limits `seconds`, `files`, and `bytes` (a number from 1), and the commands `execute`, `evaluate`, and `stop` (alone on a line, with each argument on a line below).";
const ARGUMENT: &str = "write an argument on a line of its own, after four spaces and `- `. The first argument of a command is the absolute path of a program, with no `.`, `..`, or `//`, and with no `/` at its end. An argument can have only ASCII letters, digits, and the signs `._-/:=@,`. It does not start with `:`, `=`, `@`, or `,`, it does not end with `:`, and it is not `-`. For a different argument, use a script in a protected folder.";

/// What a policy says.
pub struct Rules {
    /// The protected paths. A path that ends with '/' is a folder.
    pub paths: Vec<String>,
    /// One line for each rule, and for each thing that the section `validate` says. `seal`
    /// shows each line that goes away or comes in.
    pub lines: Vec<String>,
    /// The section `validate`, if the policy has it.
    pub validate: Option<Validate>,
}

/// The section `validate` of a policy: how to judge a submission (SPEC.md, decision 10). Each
/// list has the order of its keys.
pub struct Validate {
    /// `submission` and `outputs`.
    pub folders: [String; 2],
    /// `seconds`, `files`, and `bytes`.
    pub limits: [u64; 3],
    /// `execute`, `evaluate`, and `stop`.
    pub commands: [Vec<String>; 3],
}

/// Gives what a policy says.
pub fn parse(text: &str) -> Result<Rules, String> {
    let (mut paths, mut lines): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
    // The values of the section `validate`, in the order of their keys.
    let (mut folders, mut limits, mut commands) = ([""; 2], [0; 3], [const { Vec::new() }; 3]);
    // `seen` has each key that is not a path. `below` is the key above the next lines, and
    // `command` is the place of the command that gets the next arguments.
    let (mut seen, mut below, mut command) = (Vec::new(), "", None::<usize>);
    for (index, raw) in text.lines().enumerate() {
        let fail = |what: String| Err(format!("{FILE}, line {}: {what}", index + 1));
        // The rule has no exception: no tab in a comment, and no tab at the end of a line.
        if raw.contains('\t') {
            return fail("the line has a tab. Use spaces.".into());
        }
        // Only a space is removed. A different white space stays, and it gives an error below.
        let line = raw.trim_end_matches(' ');
        let body = line.trim_start_matches(' ');
        if body.is_empty() || body.starts_with('#') {
            continue;
        }
        let indent = line.len() - body.len();
        // An argument is the text after `- `, as it is: no quotes, and no shell (SPEC.md,
        // decision 10).
        if let (Some(at), Some(argument)) = (command, body.strip_prefix("- ")) {
            // The program is a path from `/` in one form: no empty name, no `.`, and no `..`.
            let plain = |path: &str| !path.split('/').any(|name| matches!(name, "" | "." | ".."));
            let is_program = argument.strip_prefix('/').is_some_and(plain);
            if indent != 4 || !is_argument(argument) || (commands[at].is_empty() && !is_program) {
                return fail(format!("the argument `{argument}`: {ARGUMENT}"));
            }
            commands[at].push(argument);
            // The line has the number of the argument. Thus a changed order is a change.
            let (number, key) = (commands[at].len(), COMMANDS[at]);
            lines.push(format!("the argument {number} of `{key}`: {argument}"));
            continue;
        }
        command = None;
        // As in YAML, the key ends at the first ": ". Thus a key cannot contain ": ".
        let (key, value) = match (body.split_once(": "), body.strip_suffix(':')) {
            (Some((key, value)), _) => (key, value.trim_start_matches(' ')),
            (None, Some(key)) => (key, ""),
            (None, None) => return fail("the line is not `key: value`.".into()),
        };
        let is_path = indent == 2 && below == "protected";
        if !is_path && seen.contains(&key) {
            return fail(format!("the key `{key}` is there two times."));
        }
        let place = |keys: &[&str]| keys.iter().position(|name| *name == key);
        // A limit has one form: no sign, and no `0` at the start.
        let number: Option<u64> = value.parse().ok();
        let is_limit = number.is_some_and(|n| n > 0 && n.to_string() == value);
        match (indent, below, key) {
            (0, _, "version") if value != "1" => return fail("write `version: 1`.".into()),
            (0, _, "version") => below = "",
            (0, _, "protected" | "validate") if value.is_empty() => below = key,
            (0, _, "protected" | "validate") => {
                return fail(format!("`{key}:` must be alone on its line."));
            }
            (0, _, _) => {
                return fail(format!(
                    "unknown key `{key}`. The keys are `version`, `protected`, and `validate`."
                ));
            }
            (2, "protected", _) => {
                let advice = " For a different name, protect its folder.";
                if let Some(problem) = path_problem(key, &paths, advice) {
                    return fail(format!("the path `{key}`: {problem}"));
                }
                match value {
                    "immutable" => paths.push(key.to_string()),
                    "append_only" => {
                        return fail("the rule `append_only` is not built yet.".into());
                    }
                    _ => return fail(format!("unknown rule `{value}`. Write `{key}: immutable`.")),
                }
            }
            (2, "validate", _) => {
                match (place(&FOLDERS), place(&LIMITS), place(&COMMANDS)) {
                    (Some(at), _, _) if value.ends_with('/') => folders[at] = value,
                    (_, Some(at), _) if is_limit => limits[at] = number.unwrap_or_default(),
                    (_, _, Some(at)) if value.is_empty() => command = Some(at),
                    _ => return fail(format!("`{body}` is not a line of `validate`. {SECTION}")),
                }
                if command.is_none() {
                    lines.push(format!("the line `{key}: {value}` of `validate`"));
                }
            }
            (2, _, _) => return fail("a path must be below `protected:`.".into()),
            _ => return fail(INDENT.into()),
        }
        if !is_path {
            seen.push(key);
        }
    }
    if !seen.contains(&"version") {
        return Err(format!(
            "{FILE}: the key `version` is absent. Add the line `version: 1`."
        ));
    }
    if paths.is_empty() {
        let example = "  data/: immutable";
        return Err(format!(
            "{FILE} protects nothing. Add a path below `protected:`, for example `{example}`."
        ));
    }
    let mut validate = None;
    if seen.contains(&"validate") {
        let bad = |what: String| Err(format!("{FILE}: the section `validate`: {what}"));
        // A limit that is absent is not "no limit". Thus each key must be there.
        let mut keys = FOLDERS.iter().chain(&LIMITS).chain(&COMMANDS);
        if let Some(key) = keys.find(|key| !seen.contains(*key)) {
            return bad(format!("the key `{key}` is absent. {SECTION}"));
        }
        if let Some(at) = commands.iter().position(Vec::is_empty) {
            return bad(format!("the command `{}` has no argument.", COMMANDS[at]));
        }
        // A box writes the outputs. Thus that folder has no protected file, and the submission
        // is not in it. The owner can protect a file of the submission.
        let others = [&paths[..], &[folders[0].to_string()]].concat();
        for (folder, others) in [(folders[0], &[][..]), (folders[1], &others[..])] {
            if let Some(problem) = path_problem(folder, others, "") {
                return bad(format!("the folder `{folder}`: {problem}"));
            }
        }
        let texts = |list: Vec<&str>| list.into_iter().map(String::from).collect();
        validate = Some(Validate {
            folders: folders.map(String::from),
            limits,
            commands: commands.map(texts),
        });
    }
    let rule = |path: &String| format!("the rule {path}: immutable");
    let lines = paths.iter().map(rule).chain(lines).collect();
    Ok(Rules {
        paths,
        lines,
        validate,
    })
}

/// Says if a text is an argument in the form that `ARGUMENT` gives.
fn is_argument(text: &str) -> bool {
    let permitted = |c: char| c.is_ascii_alphanumeric() || "._-/:=@,".contains(c);
    let ends = !text.starts_with([':', '=', '@', ',']) && !text.ends_with(':');
    text.chars().all(permitted) && ends && text != "-"
}

/// Says if one of these paths of a policy protects a file: the path is the file, or the path
/// is a folder that has the file.
pub fn protects(paths: &[String], file: &str) -> bool {
    let has = |path: &String| path == file || (path.ends_with('/') && file.starts_with(&**path));
    paths.iter().any(has)
}

/// Says why a path is not permitted, or gives `None`. `advice` is a sentence that says what
/// to do for a name with a different character, or it is empty.
fn path_problem(path: &str, paths: &[String], advice: &str) -> Option<String> {
    let is_inside = |folder: &str, other: &str| folder.ends_with('/') && other.starts_with(folder);
    // This is a list of what is permitted, not of what is not. Thus no sign of YAML can be in
    // a path, and nothing can be forgotten. A file with a different name is protected by its folder.
    let permitted = |c: char| c.is_ascii_alphanumeric() || "._-/".contains(c);
    if !path.chars().all(permitted) || path.starts_with('-') {
        let rule = "ASCII letters, digits, `.`, `_`, `-`, and `/`, and it does not start with `-`";
        return Some(format!("a path can have only {rule}.{advice}"));
    }
    if path.starts_with('/') {
        return Some("use a path that is relative to the project.".into());
    }
    let mut names = path.trim_end_matches('/').split('/');
    if names.any(|name| matches!(name, "" | "." | "..")) || path.ends_with("//") {
        return Some("a path must stay in the project. Do not use `..`, `.`, or `//`.".into());
    }
    for other in paths {
        if other == path {
            return Some("it is there two times. Name each path one time.".into());
        }
        if is_inside(other, path) || is_inside(path, other) {
            return Some(format!(
                "it and `{other}` name the same files: one is inside the other."
            ));
        }
    }
    None
}
