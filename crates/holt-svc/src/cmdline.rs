//! Win32 command-line construction for `CreateProcessAsUserW`.
//!
//! Arguments are quoted so that `CommandLineToArgvW` and the MSVC CRT parse
//! them back into exactly the original values: backslashes are literal unless
//! they precede a `"`, in which case each one must be doubled.

/// Builds `"<exe_path>" <arg> <arg> ...` with every argument quoted only when needed.
pub fn build_command_line(exe_path: &str, args: &[String]) -> String {
    // The program name is parsed up to the closing quote with no escape
    // processing, and a Windows path cannot contain `"`.
    let mut cmd = format!("\"{exe_path}\"");
    for arg in args {
        cmd.push(' ');
        append_quoted_arg(&mut cmd, arg);
    }
    cmd
}

fn append_quoted_arg(cmd: &mut String, arg: &str) {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\x0b', '"']) {
        cmd.push_str(arg);
        return;
    }
    cmd.push('"');
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                push_backslashes(cmd, backslashes * 2 + 1);
                cmd.push('"');
                backslashes = 0;
            }
            _ => {
                push_backslashes(cmd, backslashes);
                cmd.push(c);
                backslashes = 0;
            }
        }
    }
    // Trailing backslashes sit right before the closing quote.
    push_backslashes(cmd, backslashes * 2);
    cmd.push('"');
}

fn push_backslashes(cmd: &mut String, count: usize) {
    for _ in 0..count {
        cmd.push('\\');
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reference splitter implementing the documented `CommandLineToArgvW`
    /// rules for arguments after the program name.
    fn split_args(cmdline: &str) -> Vec<String> {
        let chars: Vec<char> = cmdline.chars().collect();
        let mut i = 0;
        // Program name: quoted, no escapes.
        assert_eq!(chars[0], '"');
        i += 1;
        while chars[i] != '"' {
            i += 1;
        }
        i += 1;

        let mut out = Vec::new();
        loop {
            while i < chars.len() && (chars[i] == ' ' || chars[i] == '\t') {
                i += 1;
            }
            if i >= chars.len() {
                return out;
            }
            let mut arg = String::new();
            let mut in_quotes = false;
            while i < chars.len() {
                let c = chars[i];
                if c == '\\' {
                    let start = i;
                    while i < chars.len() && chars[i] == '\\' {
                        i += 1;
                    }
                    let n = i - start;
                    if i < chars.len() && chars[i] == '"' {
                        arg.extend(std::iter::repeat_n('\\', n / 2));
                        if n % 2 == 1 {
                            arg.push('"');
                            i += 1;
                        }
                    } else {
                        arg.extend(std::iter::repeat_n('\\', n));
                    }
                    continue;
                }
                if c == '"' {
                    if in_quotes && i + 1 < chars.len() && chars[i + 1] == '"' {
                        arg.push('"');
                        i += 2;
                        continue;
                    }
                    in_quotes = !in_quotes;
                    i += 1;
                    continue;
                }
                if !in_quotes && (c == ' ' || c == '\t') {
                    break;
                }
                arg.push(c);
                i += 1;
            }
            out.push(arg);
        }
    }

    fn args(list: &[&str]) -> Vec<String> {
        list.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn keeps_empty_arguments() {
        let a = args(&["", "x", ""]);
        let cmd = build_command_line(r"C:\app.exe", &a);
        assert_eq!(cmd, r#""C:\app.exe" "" x """#);
        assert_eq!(split_args(&cmd), a);
    }

    #[test]
    fn quoted_path_with_trailing_backslash_does_not_absorb_next_argument() {
        let a = args(&[r"C:\Program Files\", "--next"]);
        let cmd = build_command_line(r"C:\app.exe", &a);
        assert_eq!(cmd, r#""C:\app.exe" "C:\Program Files\\" --next"#);
        assert_eq!(split_args(&cmd), a);
    }

    #[test]
    fn backslashes_are_literal_unless_followed_by_a_quote() {
        let a = args(&[r"C:\dir\file", r"a\\b", r#"say "hi""#, r#"x\"y"#, r"tail\\"]);
        let cmd = build_command_line(r"C:\app.exe", &a);
        assert_eq!(
            cmd,
            r#""C:\app.exe" C:\dir\file a\\b "say \"hi\"" "x\\\"y" tail\\"#
        );
        assert_eq!(split_args(&cmd), a);
    }

    #[test]
    fn roundtrips_whitespace_and_quote_mixtures() {
        let a = args(&[
            "plain",
            "two words",
            "\ttab",
            "\"",
            "\\",
            "\\\"",
            " \\ ",
            "a\"b c\\",
            "ünïcode path\\",
        ]);
        let cmd = build_command_line(r"C:\Program Files\app.exe", &a);
        assert_eq!(split_args(&cmd), a);
    }
}
