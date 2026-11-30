//! Turning processes into apps a person recognises: friendly names from
//! version info, grouping of helper processes under their host app, names
//! for Windows services, plus command-line quoting for the elevated
//! relaunch. Plain functions, unit-tested on any OS.

/// The file name part of a Windows path (`C:\a\b.exe` -> `b.exe`).
pub fn exe_file_name(path: &str) -> &str {
    path.rsplit(['\\', '/']).next().unwrap_or(path)
}

/// The file name without its extension (`chrome.exe` -> `chrome`).
pub fn exe_stem(path: &str) -> &str {
    let name = exe_file_name(path);
    match name.rfind('.') {
        Some(i) if i > 0 => &name[..i],
        _ => name,
    }
}

/// A version-info string from UTF-16 units: up to the first NUL, trimmed,
/// `None` when empty.
pub fn clean_version_string(units: &[u16]) -> Option<String> {
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    let s = String::from_utf16_lossy(&units[..end]);
    let s = s.trim();
    (!s.is_empty()).then(|| s.to_string())
}

/// `StringFileInfo` block names to try, in order: each language/code page
/// pair the file lists in `\VarFileInfo\Translation`, then the common
/// fallbacks (US English Unicode, US English Windows-1252, neutral
/// Unicode). Lower-case hex, as `VerQueryValueW` accepts either case.
pub fn version_blocks(translations: &[(u16, u16)]) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    let fallbacks = [
        (0x0409, 0x04b0),
        (0x0409, 0x04e4),
        (0x0000, 0x04b0),
        (0x0409, 0x0000),
    ];
    for (lang, cp) in translations.iter().copied().chain(fallbacks) {
        let key = format!("{lang:04x}{cp:04x}");
        if !out.contains(&key) {
            out.push(key);
        }
    }
    out
}

/// The `\StringFileInfo\<block>\<name>` query path.
pub fn version_query(block: &str, name: &str) -> String {
    format!("\\StringFileInfo\\{block}\\{name}")
}

/// The first value `get` finds for `name` across `blocks`.
pub fn pick_version_string(
    blocks: &[String],
    name: &str,
    mut get: impl FnMut(&str) -> Option<String>,
) -> Option<String> {
    blocks.iter().find_map(|b| get(&version_query(b, name)))
}

/// The name shown for an executable: its file description, unless that is
/// missing or just repeats the file name (`chrome.exe`); then the product
/// name; then the file name without `.exe`.
pub fn friendly_name(description: Option<&str>, product: Option<&str>, path: &str) -> String {
    let file = exe_file_name(path);
    let stem = exe_stem(path);
    let useful = |s: &&str| {
        let s = s.trim();
        !s.is_empty() && !s.eq_ignore_ascii_case(file)
    };
    description
        .filter(useful)
        .or(product.filter(useful))
        .map(|s| s.trim().to_string())
        .unwrap_or_else(|| stem.to_string())
}

/// Processes that do network work on behalf of another app: web views,
/// browser-engine helpers, crash reporters. Matched on the file name.
pub fn is_helper(exe_name: &str) -> bool {
    let n = exe_name.to_ascii_lowercase();
    const EXACT: &[&str] = &[
        "msedgewebview2.exe",
        "webviewhost.exe",
        "qtwebengineprocess.exe",
        "cefsharp.browsersubprocess.exe",
        "crashpad_handler.exe",
        "browser_broker.exe",
    ];
    EXACT.contains(&n.as_str())
        || n.ends_with("helper.exe")
        || n.contains("helper (")
        || n.ends_with("subprocess.exe")
        || n.ends_with("webhelper.exe")
}

/// Processes that start other programs but are not the app the user
/// thinks of: reaching one while walking up from a helper means there is
/// no sensible host app.
pub fn is_launcher(exe_name: &str) -> bool {
    const LAUNCHERS: &[&str] = &[
        "explorer.exe",
        "svchost.exe",
        "services.exe",
        "wininit.exe",
        "winlogon.exe",
        "userinit.exe",
        "sihost.exe",
        "smss.exe",
        "csrss.exe",
        "runtimebroker.exe",
        "dllhost.exe",
        "cmd.exe",
        "powershell.exe",
        "pwsh.exe",
        "conhost.exe",
        "taskhostw.exe",
        "system",
    ];
    LAUNCHERS.contains(&exe_name.to_ascii_lowercase().as_str())
}

/// Given the file names of a helper process and its ancestors (`chain[0]`
/// is the process that owns the connection, `chain[1]` its parent, ...),
/// the index of the app it should be shown under, or `None` to show the
/// process under its own name. Helpers are skipped; a launcher ends the
/// search.
pub fn host_index(chain: &[&str]) -> Option<usize> {
    if !chain.first().is_some_and(|n| is_helper(n)) {
        return None;
    }
    for (i, name) in chain.iter().enumerate().skip(1) {
        if is_launcher(name) {
            return None;
        }
        if !is_helper(name) {
            return Some(i);
        }
    }
    None
}

/// The name for a `svchost.exe` (or other service host) process from the
/// display names of the services it runs.
pub fn service_app_name(display_names: &[String]) -> String {
    match display_names {
        [] => "Windows".to_string(),
        [one] => one.clone(),
        _ => "Windows services".to_string(),
    }
}

/// The name for processes that cannot be opened or are the kernel.
pub const SYSTEM_NAME: &str = "Windows";

/// Quote one argument so `CommandLineToArgvW` (and the Rust runtime) read
/// it back unchanged.
pub fn quote_arg(arg: &str) -> String {
    if !arg.is_empty() && !arg.contains([' ', '\t', '\n', '\u{0b}', '"']) {
        return arg.to_string();
    }
    let mut out = String::with_capacity(arg.len() + 2);
    out.push('"');
    let mut backslashes = 0usize;
    for c in arg.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

/// A command line (without the program) for `ShellExecuteExW`.
pub fn join_args(args: &[&str]) -> String {
    args.iter()
        .map(|a| quote_arg(a))
        .collect::<Vec<_>>()
        .join(" ")
}

/// A sentence for the user when no capture socket could be opened.
pub fn capture_failure_sentence(code: i32) -> String {
    const WSAEACCES: i32 = 10013;
    const WSAEADDRNOTAVAIL: i32 = 10049;
    match code {
        WSAEACCES => "Windows or a security program blocked Cipher Watch from reading network \
             traffic. Allow Cipher Watch in your security software, then start watching again."
            .to_string(),
        WSAEADDRNOTAVAIL => "Your network connection changed while Cipher Watch was starting. \
             It will keep trying; if nothing appears, start watching again."
            .to_string(),
        _ => format!(
            "Cipher Watch couldn't read your network traffic (Windows error {code}). Start \
             watching again, or restart your PC if this keeps happening."
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `CommandLineToArgvW`'s rules, to check the quoting round-trips.
    fn split(cmd: &str) -> Vec<String> {
        let mut args = Vec::new();
        let mut cur = String::new();
        let mut in_q = false;
        let mut have = false;
        let chars: Vec<char> = cmd.chars().collect();
        let mut i = 0;
        while i < chars.len() {
            let c = chars[i];
            if c == '\\' {
                let mut n = 0;
                while i < chars.len() && chars[i] == '\\' {
                    n += 1;
                    i += 1;
                }
                if i < chars.len() && chars[i] == '"' {
                    cur.extend(std::iter::repeat_n('\\', n / 2));
                    if n % 2 == 1 {
                        cur.push('"');
                        i += 1;
                    }
                } else {
                    cur.extend(std::iter::repeat_n('\\', n));
                }
                have = true;
                continue;
            }
            if c == '"' {
                in_q = !in_q;
                have = true;
            } else if (c == ' ' || c == '\t') && !in_q {
                if have {
                    args.push(std::mem::take(&mut cur));
                    have = false;
                }
            } else {
                cur.push(c);
                have = true;
            }
            i += 1;
        }
        if have {
            args.push(cur);
        }
        args
    }

    #[test]
    fn quoting_round_trips() {
        let cases: &[&[&str]] = &[
            &["--watch"],
            &["--watch", "C:\\Program Files\\x"],
            &["a\"b", "", "trailing\\", "sp ace\\", "\\\\server\\share\\"],
        ];
        for args in cases {
            let line = join_args(args);
            assert_eq!(split(&line), args.to_vec(), "line {line}");
        }
        assert_eq!(quote_arg("--watch"), "--watch");
        assert_eq!(quote_arg(""), "\"\"");
    }

    #[test]
    fn file_names() {
        assert_eq!(
            exe_file_name("C:\\Program Files\\Google\\Chrome\\chrome.exe"),
            "chrome.exe"
        );
        assert_eq!(exe_stem("C:\\x\\Teams.EXE"), "Teams");
        assert_eq!(exe_stem("noext"), "noext");
        assert_eq!(exe_stem(".hidden"), ".hidden");
    }

    #[test]
    fn version_block_order() {
        let b = version_blocks(&[(0x0407, 0x04b0), (0x0409, 0x04b0)]);
        assert_eq!(b[0], "040704b0");
        assert_eq!(b[1], "040904b0");
        assert_eq!(b.iter().filter(|k| *k == "040904b0").count(), 1);
        assert!(b.contains(&"040904e4".to_string()));
        assert_eq!(
            version_query("040904b0", "FileDescription"),
            "\\StringFileInfo\\040904b0\\FileDescription"
        );
    }

    #[test]
    fn picks_the_first_language_that_has_the_string() {
        let blocks = version_blocks(&[(0x0407, 0x04b0)]);
        let got = pick_version_string(&blocks, "CompanyName", |q| {
            (q == "\\StringFileInfo\\040904b0\\CompanyName").then(|| "Google LLC".to_string())
        });
        assert_eq!(got.as_deref(), Some("Google LLC"));
        assert_eq!(pick_version_string(&blocks, "X", |_| None), None);
    }

    #[test]
    fn version_strings_are_cleaned() {
        let w = |s: &str| s.encode_utf16().collect::<Vec<u16>>();
        assert_eq!(
            clean_version_string(&w("  Google Chrome \0junk")).as_deref(),
            Some("Google Chrome")
        );
        assert_eq!(clean_version_string(&w(" \0")), None);
        assert_eq!(clean_version_string(&[]), None);
    }

    #[test]
    fn friendly_names() {
        let p = "C:\\x\\chrome.exe";
        assert_eq!(
            friendly_name(Some("Google Chrome"), None, p),
            "Google Chrome"
        );
        assert_eq!(
            friendly_name(Some("chrome.exe"), Some("Chrome"), p),
            "Chrome"
        );
        assert_eq!(friendly_name(Some(" "), None, p), "chrome");
        assert_eq!(friendly_name(None, Some("Chrome"), p), "Chrome");
        assert_eq!(friendly_name(None, None, p), "chrome");
    }

    #[test]
    fn helpers_group_under_their_host() {
        assert!(is_helper("msedgewebview2.exe"));
        assert!(is_helper("steamwebhelper.exe"));
        assert!(is_helper("Code Helper (Renderer).exe"));
        assert!(is_helper("CefSharp.BrowserSubprocess.exe"));
        assert!(!is_helper("chrome.exe"));
        assert!(!is_helper("Teams.exe"));
        // WebView2 network process -> WebView2 browser process -> host app.
        assert_eq!(
            host_index(&[
                "msedgewebview2.exe",
                "msedgewebview2.exe",
                "ms-teams.exe",
                "explorer.exe"
            ]),
            Some(2)
        );
        // A helper started straight from Explorer has no host.
        assert_eq!(host_index(&["steamwebhelper.exe", "explorer.exe"]), None);
        // A non-helper is never regrouped.
        assert_eq!(host_index(&["chrome.exe", "chrome.exe"]), None);
        // Ran out of ancestors.
        assert_eq!(host_index(&["msedgewebview2.exe"]), None);
        assert_eq!(
            host_index(&["msedgewebview2.exe", "svchost.exe", "x.exe"]),
            None
        );
    }

    #[test]
    fn service_names() {
        assert_eq!(service_app_name(&[]), "Windows");
        assert_eq!(
            service_app_name(&["Windows Update".into()]),
            "Windows Update"
        );
        assert_eq!(
            service_app_name(&["A".into(), "B".into()]),
            "Windows services"
        );
    }

    #[test]
    fn failure_sentences_are_plain() {
        assert!(capture_failure_sentence(10013).contains("security"));
        assert!(capture_failure_sentence(5).contains("error 5"));
        for code in [10013, 10049, 1] {
            let s = capture_failure_sentence(code);
            assert!(s.ends_with('.'));
            assert!(!s.contains('!'));
        }
    }
}
