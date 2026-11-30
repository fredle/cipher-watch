//! Windows Firewall filters what a `SIO_RCVALL` raw socket receives: on a
//! network with the Public profile (the default for Wi-Fi), inbound TCP to a
//! program without an allow rule never reaches the socket, so the capture
//! sees every connection's ClientHello but never the server's reply, and
//! TLS over TCP stays unrated. Inbound UDP is not affected.
//!
//! While watching, the elevated capture process therefore keeps one inbound
//! rule for its own executable, TCP only, and removes it when watching
//! stops. Cipher Watch never listens for connections, so the rule opens no
//! port; it only lets the capture socket see replies to this PC's own
//! connections. A rule left behind by a crash is replaced on the next start.

use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::Command;

pub const RULE_NAME: &str = "Cipher Watch (watching)";
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

/// `netsh` arguments that add the rule for `exe`.
pub fn add_args(exe: &Path) -> Vec<String> {
    vec![
        "advfirewall".into(),
        "firewall".into(),
        "add".into(),
        "rule".into(),
        format!("name={RULE_NAME}"),
        "dir=in".into(),
        "action=allow".into(),
        format!("program={}", exe.display()),
        "protocol=tcp".into(),
        "profile=any".into(),
        "enable=yes".into(),
        "description=Lets Cipher Watch see the replies to this PC's own connections while you are watching. Removed when watching stops.".into(),
    ]
}

/// `netsh` arguments that remove every rule with our name.
pub fn delete_args() -> Vec<String> {
    vec![
        "advfirewall".into(),
        "firewall".into(),
        "delete".into(),
        "rule".into(),
        format!("name={RULE_NAME}"),
    ]
}

fn netsh(args: &[String]) -> bool {
    let netsh = std::env::var_os("SystemRoot")
        .map(|r| Path::new(&r).join("System32").join("netsh.exe"))
        .unwrap_or_else(|| "netsh.exe".into());
    Command::new(netsh)
        .args(args)
        .creation_flags(CREATE_NO_WINDOW)
        .output()
        .is_ok_and(|o| o.status.success())
}

/// Adds (or replaces) the rule. Needs elevation. Returns false if it could
/// not be added; watching still works then, but TCP replies may be missing.
pub fn allow_replies() -> bool {
    let Ok(exe) = std::env::current_exe() else { return false };
    netsh(&delete_args()); // fails harmlessly when there is none
    netsh(&add_args(&exe))
}

pub fn remove() {
    netsh(&delete_args());
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rule_is_inbound_tcp_for_our_exe_only() {
        let a = add_args(Path::new(r"C:\Users\x\AppData\Local\CipherWatch\current\cipher_watch.exe"));
        assert!(a.contains(&"dir=in".to_string()));
        assert!(a.contains(&"action=allow".to_string()));
        assert!(a.contains(&"protocol=tcp".to_string()));
        assert!(a.contains(&r"program=C:\Users\x\AppData\Local\CipherWatch\current\cipher_watch.exe".to_string()));
        assert!(!a.iter().any(|s| s.starts_with("localport") || s.starts_with("remoteip")));
        assert_eq!(a[4], format!("name={RULE_NAME}"));
        assert_eq!(delete_args()[4], format!("name={RULE_NAME}"));
    }
}
