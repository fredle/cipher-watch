//! The app's text in every supported language. The language follows Windows'
//! display language unless the user picks one in the footer.
//!
//! The current language is process-wide (`set` / `s`), so painting code,
//! error sentences, the tray menu and the report all read the same one.
//!
//! Placeholders: `{n}`, `{a}`, `{b}`, `{c}`, `{d}` (numbers), `{label}`,
//! `{value}`, `{when}`, `{date}`, `{name}`, `{app}`, `{site}`, `{e}`, ...
//! Counts are never inflected: they are written as "Label: 3" so the text
//! reads correctly for any number, because several of these languages have
//! more than two plural forms. Time spans use abbreviations ("5 min ago").
//!
//! The engine's findings carry English reason sentences (they are saved in
//! the history file). `reason` maps them to the current language at display
//! time.
//!
//! Right-to-left and complex-script languages (Arabic, Hebrew, Hindi, Thai)
//! are left out: egui cannot shape them.

use std::sync::atomic::{AtomicU8, Ordering};

use serde::{Deserialize, Serialize};

mod de;
mod en;
mod es;
mod fr;
mod it;
mod ja;
mod ko;
mod nl;
mod pl;
mod pt;
mod ru;
mod tr;
mod zh_hans;
mod zh_hant;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Lang {
    En,
    De,
    Fr,
    Es,
    It,
    Pt,
    Nl,
    Pl,
    Tr,
    Ru,
    Ja,
    Ko,
    ZhHans,
    ZhHant,
}

impl Lang {
    pub const ALL: [Lang; 14] = [
        Lang::En,
        Lang::De,
        Lang::Fr,
        Lang::Es,
        Lang::It,
        Lang::Pt,
        Lang::Nl,
        Lang::Pl,
        Lang::Tr,
        Lang::Ru,
        Lang::Ja,
        Lang::Ko,
        Lang::ZhHans,
        Lang::ZhHant,
    ];

    /// Name for the language picker. East Asian names are in English because
    /// their glyphs are only loaded once that language is in use.
    pub fn name(self) -> &'static str {
        match self {
            Lang::En => "English",
            Lang::De => "Deutsch",
            Lang::Fr => "Français",
            Lang::Es => "Español",
            Lang::It => "Italiano",
            Lang::Pt => "Português",
            Lang::Nl => "Nederlands",
            Lang::Pl => "Polski",
            Lang::Tr => "Türkçe",
            Lang::Ru => "Русский",
            Lang::Ja => "Japanese",
            Lang::Ko => "Korean",
            Lang::ZhHans => "Chinese (Simplified)",
            Lang::ZhHant => "Chinese (Traditional)",
        }
    }

    /// The BCP 47 tag, for the report's `lang` attribute.
    pub fn code(self) -> &'static str {
        match self {
            Lang::En => "en",
            Lang::De => "de",
            Lang::Fr => "fr",
            Lang::Es => "es",
            Lang::It => "it",
            Lang::Pt => "pt",
            Lang::Nl => "nl",
            Lang::Pl => "pl",
            Lang::Tr => "tr",
            Lang::Ru => "ru",
            Lang::Ja => "ja",
            Lang::Ko => "ko",
            Lang::ZhHans => "zh-Hans",
            Lang::ZhHant => "zh-Hant",
        }
    }

    /// Windows font files that cover this language, best first, each with
    /// how far to shift its glyphs down (as a fraction of the font size) so
    /// they share a baseline with Segoe UI. Empty means egui's
    /// built-in fonts are enough.
    pub fn system_fonts(self) -> &'static [(&'static str, f32)] {
        match self {
            Lang::Ja => &[("YuGothM.ttc", 0.34), ("meiryo.ttc", 0.34), ("msgothic.ttc", 0.16)],
            Lang::Ko => &[("malgun.ttf", 0.16), ("gulim.ttc", 0.16)],
            Lang::ZhHans => &[("msyh.ttc", 0.10), ("simsun.ttc", 0.16)],
            Lang::ZhHant => &[("msjh.ttc", 0.10), ("mingliu.ttc", 0.16)],
            _ => &[],
        }
    }

    /// Maps a Windows locale name such as `pt-BR` or `zh-Hant-TW`.
    pub fn from_locale(locale: &str) -> Lang {
        let lower = locale.to_ascii_lowercase();
        let mut parts = lower.split(['-', '_']);
        let language = parts.next().unwrap_or("");
        let rest: Vec<&str> = parts.collect();
        match language {
            "de" => Lang::De,
            "fr" => Lang::Fr,
            "es" => Lang::Es,
            "it" => Lang::It,
            "pt" => Lang::Pt,
            "nl" => Lang::Nl,
            "pl" => Lang::Pl,
            "tr" => Lang::Tr,
            "ru" => Lang::Ru,
            "ja" => Lang::Ja,
            "ko" => Lang::Ko,
            "zh" => {
                if rest.iter().any(|p| ["hant", "tw", "hk", "mo"].contains(p)) {
                    Lang::ZhHant
                } else {
                    Lang::ZhHans
                }
            }
            _ => Lang::En,
        }
    }

    /// The language Windows is displayed in.
    #[cfg(windows)]
    pub fn system() -> Lang {
        use windows_sys::Win32::Globalization::GetUserDefaultLocaleName;
        let mut buffer = [0u16; 85];
        // SAFETY: the buffer is 85 UTF-16 units, the documented maximum
        // (LOCALE_NAME_MAX_LENGTH), and its length is passed.
        let len = unsafe { GetUserDefaultLocaleName(buffer.as_mut_ptr(), buffer.len() as i32) };
        if len <= 1 {
            return Lang::En;
        }
        Lang::from_locale(&String::from_utf16_lossy(&buffer[..len as usize - 1]))
    }

    /// Off Windows (development under Linux) the `LANG` variable decides.
    #[cfg(not(windows))]
    pub fn system() -> Lang {
        std::env::var("LANG").map(|l| Lang::from_locale(l.split('.').next().unwrap_or(""))).unwrap_or(Lang::En)
    }

    /// The language for a short code such as `de` or `zh-Hant` (the
    /// `--lang` option of screenshot mode).
    pub fn from_code(code: &str) -> Option<Lang> {
        Lang::ALL.into_iter().find(|l| l.code().eq_ignore_ascii_case(code))
    }

    pub fn strings(self) -> &'static Strings {
        match self {
            Lang::En => &en::EN,
            Lang::De => &de::DE,
            Lang::Fr => &fr::FR,
            Lang::Es => &es::ES,
            Lang::It => &it::IT,
            Lang::Pt => &pt::PT,
            Lang::Nl => &nl::NL,
            Lang::Pl => &pl::PL,
            Lang::Tr => &tr::TR,
            Lang::Ru => &ru::RU,
            Lang::Ja => &ja::JA,
            Lang::Ko => &ko::KO,
            Lang::ZhHans => &zh_hans::ZH_HANS,
            Lang::ZhHant => &zh_hant::ZH_HANT,
        }
    }

    fn index(self) -> u8 {
        Lang::ALL.iter().position(|l| *l == self).unwrap_or(0) as u8
    }
}

static CURRENT: AtomicU8 = AtomicU8::new(0);

/// Makes `lang` the language of the whole app.
pub fn set(lang: Lang) {
    CURRENT.store(lang.index(), Ordering::Relaxed);
}

/// The language in use.
pub fn lang() -> Lang {
    Lang::ALL.get(CURRENT.load(Ordering::Relaxed) as usize).copied().unwrap_or(Lang::En)
}

/// The text in the language in use.
pub fn s() -> &'static Strings {
    lang().strings()
}

/// Fills `{key}` placeholders.
pub fn fill(template: &str, values: &[(&str, &str)]) -> String {
    let mut text = template.to_owned();
    for (key, value) in values {
        text = text.replace(&format!("{{{key}}}"), value);
    }
    text
}

/// "Label: value" in the current language's punctuation.
pub fn label_value(label: &str, value: &str) -> String {
    fill(s().label_value, &[("label", label), ("value", value)])
}

/// "Connections: 3".
pub fn connections(n: u64) -> String {
    label_value(s().lbl_connections, &n.to_string())
}

/// "Apps: 3".
pub fn apps(n: u64) -> String {
    label_value(s().lbl_apps, &n.to_string())
}

/// "Sites: 3".
pub fn sites(n: u64) -> String {
    label_value(s().lbl_sites, &n.to_string())
}

/// "Sites and servers: 3".
pub fn sites_servers(n: u64) -> String {
    label_value(s().lbl_sites_servers, &n.to_string())
}

/// Translates one of the engine's English reason sentences to the current
/// language. Anything it does not recognise comes back unchanged.
pub fn reason(text: &str) -> String {
    reason_in(lang(), text)
}

/// `reason` for a given language (the tests use it, as the current language
/// is process-wide).
pub fn reason_in(lang: Lang, text: &str) -> String {
    use cipher_watch_engine::classify as c;
    // History saved before 0.1.4 holds the old "fine today" wording.
    let text = if text == c::R_CLASSICAL_0_1_3 { c::R_CLASSICAL } else { text };
    if lang == Lang::En {
        return text.to_owned();
    }
    let t = lang.strings();
    let fixed = [
        (c::R_POST_QUANTUM, t.r_post_quantum),
        (c::R_CLASSICAL, t.r_classical),
        (c::R_RSA_KEY_TRANSPORT, t.r_rsa),
        (c::R_STATIC_DH, t.r_static_dh),
        (c::R_ANONYMOUS, t.r_anonymous),
        (c::R_NO_REPLY, t.r_no_reply),
        (c::R_UNKNOWN_SUITE, t.r_unknown_suite),
        (c::R_UNKNOWN_KEX, t.r_unknown_kex),
        (c::R_RESUMED, t.r_resumed),
        (c::R_PSK, t.r_psk),
        (c::R_ALREADY_OPEN, t.r_already_open),
        (c::R_NOT_RECOGNISED, t.r_not_recognised),
        (c::R_REFUSED, t.r_refused),
        (c::R_PQ_SIGNATURE, t.r_pq_signature),
        ("The data is not encrypted at all, only protected against tampering.", t.r_null),
        ("The data is not encrypted at all.", t.r_no_encryption),
        ("The connection uses deliberately weakened encryption, which is considered too weak.", t.r_export),
        ("The encryption method (RC4) has known flaws that can expose data.", t.r_rc4),
        ("The encryption method (DES) is short enough to be broken today.", t.r_des),
        ("The server's identity key.", t.server_identity_key),
    ];
    if let Some((_, translated)) = fixed.iter().find(|(english, _)| *english == text) {
        return (*translated).to_owned();
    }
    let strip = |prefix: &str, suffix: &str| text.strip_prefix(prefix).and_then(|r| r.strip_suffix(suffix));
    if let Some(bits) = strip("The key exchange uses a short key (", " bits), which is considered too weak.") {
        return fill(t.r_weak_key, &[("bits", bits)]);
    }
    if let Some(version) = strip("The connection uses ", ", an outdated version with known weaknesses.") {
        return fill(t.r_old_version, &[("version", version)]);
    }
    if let Some(name) = strip("The encryption method (", ") is outdated and can leak data on long connections.") {
        return fill(t.r_old_cipher, &[("name", name)]);
    }
    if let Some((name, bits)) = strip("The server proves its identity with a short ", " bits), which is considered too weak.")
        .and_then(|r| r.split_once(" key ("))
    {
        return fill(t.r_short_id_key, &[("name", name), ("bits", bits)]);
    }
    if let Some(label) = strip(
        "The server's identity key (",
        ") could be forged once quantum computers break it, but that would not expose traffic recorded earlier.",
    ) {
        return fill(t.r_id_classical, &[("label", label)]);
    }
    text.to_owned()
}

/// Every text of the app in one language. Fields documented with
/// placeholders take them; every other field is plain text.
pub struct Strings {
    // ---- verdict labels (pills) and the lower-case legend
    pub v_quantum_safe: &'static str,
    pub v_fine_today: &'static str,
    pub v_exposed: &'static str,
    pub v_unknown: &'static str,
    pub v_already_open: &'static str,
    pub leg_quantum_safe: &'static str,
    pub leg_fine_today: &'static str,
    pub leg_exposed: &'static str,
    pub leg_not_rated: &'static str,
    pub leg_already_open: &'static str,
    pub leg_open_tip: &'static str,
    /// `{a}` `{b}` `{c}` `{d}`: counts of the four verdicts, for a screen reader.
    pub spoken_bar: &'static str,
    /// `{n}`, appended to the spoken bar.
    pub spoken_bar_open: &'static str,

    // ---- labels and small phrases
    pub lbl_apps: &'static str,
    pub lbl_sites: &'static str,
    pub lbl_sites_servers: &'static str,
    pub lbl_connections: &'static str,
    /// `{label}` `{value}`
    pub label_value: &'static str,
    /// `{a}` of `{b}`
    pub n_of: &'static str,
    /// `{when}`
    pub last_seen: &'static str,
    /// `{date}`
    pub since_date: &'static str,
    /// `{a}` `{b}`: "Edge and Teams"
    pub and_two: &'static str,
    /// `{a}` `{n}`: "Edge and 2 more"
    pub and_more: &'static str,
    pub ago_now: &'static str,
    /// `{n}`
    pub ago_min: &'static str,
    /// `{n}`
    pub ago_hour: &'static str,
    pub ago_yesterday: &'static str,
    /// `{n}`
    pub ago_days: &'static str,
    pub unknown_apps: &'static str,
    pub windows_services: &'static str,

    // ---- the one-sentence answer
    pub hl_none: &'static str,
    pub hl_unrated: &'static str,
    /// `{n}` apps, two or more, all quantum safe
    pub hl_safe_all: &'static str,
    pub hl_safe_one: &'static str,
    /// `{a}` of `{b}` apps quantum safe, the rest unrated
    pub hl_safe_part: &'static str,
    /// `{a}` of `{b}` apps harvestable or exposed
    pub hl_some: &'static str,
    pub hl_every: &'static str,
    pub hl_every_one: &'static str,
    /// `{c}` exposed apps, two or more
    pub hl_weak: &'static str,
    pub hl_weak_one: &'static str,
    pub hl_weak_it: &'static str,
    /// `{p}` percent of rated connections harvestable or exposed
    pub hl_share: &'static str,

    // ---- so what, what can I do
    pub so_safe: &'static str,
    pub so_fine: &'static str,
    pub so_exposed: &'static str,
    pub so_unknown: &'static str,
    pub so_already_open: &'static str,
    pub nothing_to_do: &'static str,
    pub adv_fine_ssh: &'static str,
    pub adv_fine_app: &'static str,
    pub adv_fine_site: &'static str,
    pub adv_exp_ssh: &'static str,
    pub adv_exp_short_key: &'static str,
    pub adv_exp_old_app: &'static str,
    pub adv_exp_old_site: &'static str,
    pub adv_exp_rsa: &'static str,
    pub adv_exp_other: &'static str,
    pub adv_unknown_open: &'static str,
    pub adv_unknown: &'static str,
    pub adv_app_safe: &'static str,
    pub adv_fine_ssh_server: &'static str,
    pub adv_fine_app_server: &'static str,
    pub adv_fine_site_server: &'static str,
    pub adv_tls12: &'static str,
    pub adv_browser: &'static str,
    pub blame_client: &'static str,
    pub blame_server: &'static str,
    pub bl_app: &'static str,
    pub bl_server: &'static str,
    pub bl_both: &'static str,
    pub bl_not_seen: &'static str,
    pub fix_windows_title: &'static str,
    pub fix_windows: &'static str,
    pub fix_show_how: &'static str,
    pub fix_run_admin: &'static str,
    pub fix_copy: &'static str,
    pub fix_copied: &'static str,
    pub fix_guide: &'static str,
    pub site_name_not_seen: &'static str,
    pub server_identity_key: &'static str,

    // ---- the engine's reasons (see `reason`)
    pub r_post_quantum: &'static str,
    pub r_classical: &'static str,
    pub r_rsa: &'static str,
    pub r_static_dh: &'static str,
    pub r_anonymous: &'static str,
    pub r_no_reply: &'static str,
    pub r_unknown_suite: &'static str,
    pub r_unknown_kex: &'static str,
    pub r_resumed: &'static str,
    pub r_psk: &'static str,
    pub r_already_open: &'static str,
    pub r_not_recognised: &'static str,
    pub r_refused: &'static str,
    pub r_pq_signature: &'static str,
    /// `{bits}`
    pub r_weak_key: &'static str,
    /// `{version}`
    pub r_old_version: &'static str,
    pub r_null: &'static str,
    pub r_export: &'static str,
    pub r_rc4: &'static str,
    pub r_des: &'static str,
    /// `{name}`
    pub r_old_cipher: &'static str,
    pub r_no_encryption: &'static str,
    /// `{name}` `{bits}`
    pub r_short_id_key: &'static str,
    /// `{label}`
    pub r_id_classical: &'static str,

    // ---- the header
    pub st_not_watching_yet: &'static str,
    pub st_not_watching: &'static str,
    pub st_waiting_windows: &'static str,
    pub st_watching: &'static str,
    pub st_paused: &'static str,
    pub st_permission: &'static str,
    pub st_stopped: &'static str,
    pub st_needs_windows: &'static str,
    pub note_saved: &'static str,
    pub note_sample: &'static str,
    pub note_live: &'static str,
    pub note_kept: &'static str,
    pub h_which_apps: &'static str,
    pub h_choose_yes: &'static str,
    pub h_waiting_first: &'static str,
    pub h_paused_before: &'static str,
    pub h_not_allowed: &'static str,
    pub h_could_not_start: &'static str,
    pub h_windows_only: &'static str,
    pub d_idle: &'static str,
    pub d_prompt_behind: &'static str,
    pub d_waiting: &'static str,
    /// `{sentence}` `{button}`
    pub d_needs_admin: &'static str,
    pub d_sample: &'static str,
    pub b_start: &'static str,
    pub b_pause: &'static str,
    pub b_resume: &'static str,
    pub b_try_again: &'static str,
    pub b_show_sample: &'static str,

    // ---- the list and the detail pane
    pub export_report: &'static str,
    pub seg_session: &'static str,
    pub seg_history: &'static str,
    pub search_apps: &'static str,
    pub search_sites: &'static str,
    pub exposed_only: &'static str,
    pub nothing_exposed: &'static str,
    pub nothing_matches: &'static str,
    pub guide_title: &'static str,
    pub select_app: &'static str,
    pub select_site: &'static str,
    pub close_details: &'static str,
    pub what_you_can_do: &'static str,
    /// `{text}`
    pub what_you_can_do_inline: &'static str,
    /// `{label}` `{note}`
    pub server_key: &'static str,
    pub cert_details: &'static str,
    /// `{n}`
    pub hidden_more: &'static str,

    // ---- first run and waiting
    pub how_it_works: &'static str,
    pub beat1_title: &'static str,
    pub beat1_body: &'static str,
    pub beat2_title: &'static str,
    pub beat2_body: &'static str,
    pub beat3_title: &'static str,
    pub beat3_body: &'static str,
    pub look_around: &'static str,
    pub try_sample: &'static str,
    pub preview_first: &'static str,
    pub waiting_title: &'static str,
    pub waiting_body: &'static str,
    pub waiting_note: &'static str,
    pub preview_waiting: &'static str,
    pub dismiss: &'static str,
    pub show_me: &'static str,
    pub show_in_folder: &'static str,

    // ---- the Pro page
    pub back: &'static str,
    pub pro_free: &'static str,
    pub pro_unlocked: &'static str,
    /// `{date}`
    pub pro_unlocked_until: &'static str,
    /// `{date}`
    pub pro_expired: &'static str,
    pub pro_invalid: &'static str,
    pub what_pro_adds: &'static str,
    pub pro_pitch: &'static str,
    pub pro_org: &'static str,
    pub pro_history: &'static str,
    pub pro_alerts: &'static str,
    pub pro_report: &'static str,
    pub pro_readiness: &'static str,
    pub pro_certs: &'static str,
    pub pro_tray: &'static str,
    pub key_saved: &'static str,
    pub remove_key: &'static str,
    pub no_key_yet: &'static str,
    pub buy_pro: &'static str,
    pub buy_note: &'static str,
    pub licence_key: &'static str,
    pub key_hint: &'static str,
    pub unlock_pro: &'static str,
    pub checked_locally: &'static str,

    // ---- more options and the footer
    pub opt_watching: &'static str,
    pub opt_certs: &'static str,
    pub opt_certs_tip: &'static str,
    pub opt_alerts: &'static str,
    pub opt_tray: &'static str,
    pub opt_start: &'static str,
    pub opt_history: &'static str,
    pub opt_only_session: &'static str,
    pub opt_remove_q: &'static str,
    pub opt_remove: &'static str,
    pub opt_keep: &'static str,
    pub opt_saved_here: &'static str,
    pub opt_clear: &'static str,
    pub auto_update: &'static str,
    pub auto_update_tip: &'static str,
    pub more_options: &'static str,
    pub language: &'static str,

    // ---- alerts, notifications, tray
    /// `{app}` `{site}`
    pub alert_text: &'static str,
    pub alert_title: &'static str,
    /// `{file}` `{folder}`
    pub saved_text: &'static str,
    pub share_result: &'static str,
    pub sc_title: &'static str,
    pub sc_sub: &'static str,
    pub sc_include: &'static str,
    pub sc_note_off: &'static str,
    pub sc_note_on: &'static str,
    pub sc_save: &'static str,
    /// `{file}` `{folder}`
    pub sc_saved_copied: &'static str,
    pub sc_checked: &'static str,
    /// `{n}`
    pub sc_more: &'static str,
    pub note_session: &'static str,
    pub note_all: &'static str,
    /// `{e}`
    pub key_save_failed: &'static str,
    pub tray_title: &'static str,
    pub tray_body: &'static str,
    pub tip_sample: &'static str,
    pub tip_watching: &'static str,
    pub tip_paused: &'static str,
    pub menu_open: &'static str,
    pub menu_quit: &'static str,

    // ---- sentences for problems
    pub e_no_answer: &'static str,
    pub e_no_exe: &'static str,
    pub e_autostart: &'static str,
    /// Only read off Windows (live capture is Windows-only).
    #[cfg_attr(windows, allow(dead_code))]
    pub e_live_windows: &'static str,
    /// `{e}`
    pub e_start_failed: &'static str,
    pub e_no_own_exe: &'static str,
    pub e_declined: &'static str,
    /// `{e}`
    pub e_relaunch: &'static str,
    /// `{dir}` `{e}`
    pub e_report_save: &'static str,
    pub le_empty: &'static str,
    pub le_not_key: &'static str,
    pub le_damaged: &'static str,
    pub le_bad_sig: &'static str,
    pub le_unsupported: &'static str,
    /// `{date}`
    pub le_expired: &'static str,

    // ---- the report
    pub col_app: &'static str,
    pub col_path: &'static str,
    pub col_site: &'static str,
    pub col_port: &'static str,
    pub col_address: &'static str,
    pub col_verdict: &'static str,
    pub col_reason: &'static str,
    pub col_todo: &'static str,
    pub col_blame: &'static str,
    pub col_tech: &'static str,
    pub col_key: &'static str,
    pub col_connections: &'static str,
    pub col_first: &'static str,
    pub col_last: &'static str,
    pub col_protocol: &'static str,
    pub col_why: &'static str,
    /// `{date}`
    pub rpt_title: &'static str,
    /// `{when}` `{scope}`
    pub rpt_meta: &'static str,
    /// `{date}`
    pub rd_title: &'static str,
    pub rd_score: &'static str,
    pub rd_score_note: &'static str,
    pub rd_deadlines: &'static str,
    pub rd_d2028: &'static str,
    pub rd_d2029: &'static str,
    pub rd_d2030: &'static str,
    pub rd_dnist: &'static str,
    pub rd_source: &'static str,
    pub rd_col_status: &'static str,
    pub rd_status_ready: &'static str,
    pub rd_status_move: &'static str,
    pub rd_status_now: &'static str,
    pub rd_status_unrated: &'static str,
    /// `{n}`
    pub rd_todo: &'static str,
    /// `{n}`
    pub rd_fix_first: &'static str,
    pub rd_all_ready: &'static str,
    pub rd_footer: &'static str,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locales_map_to_languages() {
        assert_eq!(Lang::from_locale("de-DE"), Lang::De);
        assert_eq!(Lang::from_locale("pt-BR"), Lang::Pt);
        assert_eq!(Lang::from_locale("zh-CN"), Lang::ZhHans);
        assert_eq!(Lang::from_locale("zh-Hans-CN"), Lang::ZhHans);
        assert_eq!(Lang::from_locale("zh-TW"), Lang::ZhHant);
        assert_eq!(Lang::from_locale("zh-Hant-HK"), Lang::ZhHant);
        assert_eq!(Lang::from_locale("en-GB"), Lang::En);
        assert_eq!(Lang::from_locale("sv-SE"), Lang::En);
        assert_eq!(Lang::from_code("zh-hant"), Some(Lang::ZhHant));
        assert_eq!(Lang::from_code("xx"), None);
    }

    /// Every text of a language, in the order of the struct.
    fn all(t: &Strings) -> Vec<(&'static str, &'static str)> {
        macro_rules! list {
            ($($f:ident),* $(,)?) => { vec![$((stringify!($f), t.$f)),*] };
        }
        list![
            v_quantum_safe, v_fine_today, v_exposed, v_unknown, v_already_open, leg_quantum_safe, leg_fine_today,
            leg_exposed, share_result, sc_title, sc_sub, sc_include, sc_note_off, sc_note_on, sc_save, sc_saved_copied, sc_checked, sc_more, leg_not_rated, leg_already_open, leg_open_tip, spoken_bar, spoken_bar_open, lbl_apps,
            lbl_sites, lbl_sites_servers, lbl_connections, label_value, n_of, last_seen, since_date, and_two,
            and_more, ago_now, ago_min, ago_hour, ago_yesterday, ago_days, unknown_apps, windows_services, hl_none,
            hl_unrated, hl_safe_all, hl_safe_one, hl_safe_part, hl_some, hl_every, hl_every_one, hl_weak, hl_weak_one,
            hl_weak_it, hl_share, so_safe, so_fine,
            so_exposed, so_unknown, so_already_open, nothing_to_do, adv_fine_ssh, adv_fine_app, adv_fine_site,
            adv_exp_ssh, adv_exp_short_key, adv_exp_old_app, adv_exp_old_site, adv_exp_rsa, adv_exp_other,
            adv_unknown_open, adv_unknown, adv_app_safe, adv_fine_ssh_server, adv_fine_app_server, adv_fine_site_server,
            adv_tls12, adv_browser, blame_client, blame_server, bl_app, bl_server, bl_both, bl_not_seen,
            fix_windows_title, fix_windows, fix_show_how, fix_run_admin, fix_copy, fix_copied, fix_guide,
            site_name_not_seen, server_identity_key, r_post_quantum,
            r_classical, r_rsa, r_static_dh, r_anonymous, r_no_reply, r_unknown_suite, r_unknown_kex, r_resumed,
            r_psk, r_already_open, r_not_recognised, r_refused, r_pq_signature, r_weak_key, r_old_version, r_null,
            r_export, r_rc4, r_des, r_old_cipher, r_no_encryption, r_short_id_key, r_id_classical,
            st_not_watching_yet, st_not_watching, st_waiting_windows, st_watching, st_paused, st_permission,
            st_stopped, st_needs_windows, note_saved, note_sample, note_live, note_kept, h_which_apps, h_choose_yes,
            h_waiting_first, h_paused_before, h_not_allowed, h_could_not_start, h_windows_only, d_idle,
            d_prompt_behind, d_waiting, d_needs_admin, d_sample, b_start, b_pause, b_resume, b_try_again,
            b_show_sample, export_report, seg_session, seg_history, search_apps, search_sites, exposed_only,
            nothing_exposed, nothing_matches, guide_title, select_app, select_site, close_details, what_you_can_do,
            what_you_can_do_inline, server_key, cert_details, hidden_more, how_it_works, beat1_title, beat1_body,
            beat2_title, beat2_body, beat3_title, beat3_body, look_around, try_sample, preview_first, waiting_title,
            waiting_body, waiting_note, preview_waiting, dismiss, show_me, show_in_folder, back, pro_free,
            pro_unlocked, pro_unlocked_until, pro_expired, pro_invalid, what_pro_adds, pro_pitch, pro_org,
            pro_history, pro_alerts, pro_report, pro_readiness, pro_certs, pro_tray, key_saved, remove_key, no_key_yet,
            buy_pro, buy_note, licence_key,
            key_hint, unlock_pro, checked_locally, opt_watching, opt_certs, opt_certs_tip, opt_alerts, opt_tray,
            opt_start, opt_history, opt_only_session, opt_remove_q, opt_remove, opt_keep, opt_saved_here, opt_clear,
            auto_update, auto_update_tip, more_options, language, alert_text, alert_title, saved_text, note_session,
            note_all, key_save_failed, tray_title, tray_body, tip_sample, tip_watching, tip_paused, menu_open,
            menu_quit, e_no_answer, e_no_exe, e_autostart, e_live_windows, e_start_failed, e_no_own_exe,
            e_declined, e_relaunch, e_report_save, le_empty, le_not_key, le_damaged, le_bad_sig, le_unsupported,
            le_expired, col_app, col_path, col_site, col_port, col_address, col_verdict, col_reason, col_todo,
            col_blame, col_tech, col_key, col_connections, col_first, col_last, col_protocol, col_why, rpt_title,
            rpt_meta, rd_title, rd_score, rd_score_note, rd_deadlines, rd_d2028, rd_d2029, rd_d2030, rd_dnist,
            rd_source, rd_col_status, rd_status_ready, rd_status_move, rd_status_now, rd_status_unrated, rd_todo,
            rd_fix_first, rd_all_ready, rd_footer,
        ]
    }

    /// Placeholders each text must keep, whatever the language.
    fn placeholders(name: &str) -> &'static [&'static str] {
        match name {
            "spoken_bar" => &["{a}", "{b}", "{c}", "{d}"],
            "spoken_bar_open" | "ago_min" | "ago_hour" | "ago_days" | "hl_safe_all" | "hidden_more" | "rd_todo"
            | "rd_fix_first" => &["{n}"],
            "label_value" => &["{label}", "{value}"],
            "n_of" | "hl_safe_part" | "hl_some" => &["{a}", "{b}"],
            "hl_weak" => &["{c}"],
            "hl_share" => &["{p}"],
            "last_seen" => &["{when}"],
            "since_date" | "pro_unlocked_until" | "pro_expired" | "le_expired" => &["{date}"],
            "and_two" => &["{a}", "{b}"],
            "and_more" => &["{a}", "{n}"],
            "r_weak_key" => &["{bits}"],
            "r_old_version" => &["{version}"],
            "r_old_cipher" => &["{name}"],
            "r_short_id_key" => &["{name}", "{bits}"],
            "r_id_classical" => &["{label}"],
            "d_needs_admin" => &["{sentence}", "{button}"],
            "what_you_can_do_inline" => &["{text}"],
            "server_key" => &["{label}", "{note}"],
            "alert_text" => &["{app}", "{site}"],
            "saved_text" | "sc_saved_copied" => &["{file}", "{folder}"],
            "sc_more" => &["{n}"],
            "key_save_failed" | "e_start_failed" | "e_relaunch" => &["{e}"],
            "e_report_save" => &["{dir}", "{e}"],
            "rpt_title" | "rd_title" => &["{date}"],
            "rpt_meta" => &["{when}", "{scope}"],
            _ => &[],
        }
    }

    #[test]
    fn every_language_is_complete_and_keeps_its_placeholders() {
        let english = all(Lang::En.strings());
        for lang in Lang::ALL {
            let texts = all(lang.strings());
            assert_eq!(texts.len(), english.len());
            for ((name, text), (_, en)) in texts.iter().zip(&english) {
                assert!(!text.trim().is_empty(), "{lang:?}.{name} is empty");
                for p in placeholders(name) {
                    assert!(text.contains(p), "{lang:?}.{name} lacks {p}");
                }
                // Any {placeholder} in the text must also be in English.
                for word in text.split('{').skip(1) {
                    let key = word.split('}').next().unwrap_or("");
                    assert!(en.contains(&format!("{{{key}}}")), "{lang:?}.{name}: unknown placeholder {{{key}}}");
                }
            }
        }
    }

    #[test]
    fn other_languages_are_really_translated() {
        let english = all(Lang::En.strings());
        // Words that legitimately stay the same in many languages.
        let same_ok = [
            "language", "col_port", "lbl_apps", "v_unknown", "leg_exposed", "rd_col_status", "rd_source", "fix_guide",
        ];
        for lang in Lang::ALL.into_iter().skip(1) {
            let same = all(lang.strings())
                .iter()
                .zip(&english)
                .filter(|((name, text), (_, en))| text == en && !same_ok.contains(name))
                .map(|((name, _), _)| *name)
                .collect::<Vec<_>>();
            assert!(same.len() <= 8, "{lang:?} has untranslated texts: {same:?}");
        }
    }

    #[test]
    fn old_classical_reason_reads_as_the_new_one() {
        use cipher_watch_engine::classify as c;
        assert_eq!(reason_in(Lang::En, c::R_CLASSICAL_0_1_3), c::R_CLASSICAL);
        assert_eq!(reason_in(Lang::De, c::R_CLASSICAL_0_1_3), Lang::De.strings().r_classical);
    }

    #[test]
    fn engine_reasons_are_translated_in_every_language() {
        use cipher_watch_engine::classify as c;
        use cipher_watch_engine::model::AuthKey;
        let rsa1024 = c::auth_reason(&AuthKey::rsa(Some(1024))).unwrap().1;
        let ecdsa = c::auth_reason(&AuthKey::ecdsa("P256", Some(256))).unwrap().1;
        let weak_dh = c::ssh_kex("diffie-hellman-group1-sha1", None).2;
        let samples = [
            c::R_POST_QUANTUM.to_owned(),
            c::R_CLASSICAL.to_owned(),
            c::R_RSA_KEY_TRANSPORT.to_owned(),
            c::R_STATIC_DH.to_owned(),
            c::R_ANONYMOUS.to_owned(),
            c::R_NO_REPLY.to_owned(),
            c::R_UNKNOWN_SUITE.to_owned(),
            c::R_UNKNOWN_KEX.to_owned(),
            c::R_RESUMED.to_owned(),
            c::R_PSK.to_owned(),
            c::R_ALREADY_OPEN.to_owned(),
            c::R_NOT_RECOGNISED.to_owned(),
            c::R_REFUSED.to_owned(),
            c::R_PQ_SIGNATURE.to_owned(),
            rsa1024,
            ecdsa,
            weak_dh,
            "The connection uses TLS 1.0, an outdated version with known weaknesses.".to_owned(),
            "The encryption method (3DES) is outdated and can leak data on long connections.".to_owned(),
            "The encryption method (RC4) has known flaws that can expose data.".to_owned(),
            "The encryption method (DES) is short enough to be broken today.".to_owned(),
            "The connection uses deliberately weakened encryption, which is considered too weak.".to_owned(),
            "The data is not encrypted at all, only protected against tampering.".to_owned(),
            "The data is not encrypted at all.".to_owned(),
        ];
        for lang in Lang::ALL.into_iter().skip(1) {
            for text in &samples {
                let out = reason_in(lang, text);
                assert_ne!(&out, text, "{lang:?}: {text}");
                assert!(!out.contains('{'), "{lang:?}: {out}");
            }
        }
        assert_eq!(reason_in(Lang::En, &samples[0]), samples[0]);
        assert_eq!(reason_in(Lang::De, "Something unknown."), "Something unknown.");
    }
}

impl Lang {
    /// The "What would make this better?" box in this language (src/feedback.rs).
    pub fn feedback_texts(self) -> crate::feedback::Texts {
        use crate::feedback::Texts;
        match self {
            Lang::En => Texts::ENGLISH,
            Lang::De => Texts {
                link: "Was würde die App besser machen?",
                title: "Was würde die App besser machen?",
                intro: "Fehlt etwas, ist etwas unklar oder störend? Sagen Sie es dem Entwickler. Gesendet werden nur Ihre Nachricht und die App-Version, nie Ihr Name oder Ihre E-Mail-Adresse.",
                hint: "Besser wäre es, wenn ...",
                send: "Senden",
                sending: "Wird gesendet ...",
                cancel: "Abbrechen",
                close: "Schließen",
                thanks: "Vielen Dank. Jede Nachricht wird gelesen.",
                failed: "Senden fehlgeschlagen. Prüfen Sie Ihre Verbindung und versuchen Sie es erneut.",
            },
            Lang::Fr => Texts {
                link: "Qu'est-ce qui rendrait l'application meilleure ?",
                title: "Qu'est-ce qui rendrait l'application meilleure ?",
                intro: "Quelque chose manque, est déroutant ou agaçant ? Dites-le au développeur. Seuls votre message et la version de l'application sont envoyés, jamais votre nom ni votre adresse e-mail.",
                hint: "Ce serait mieux si...",
                send: "Envoyer",
                sending: "Envoi...",
                cancel: "Annuler",
                close: "Fermer",
                thanks: "Merci. Chaque message est lu.",
                failed: "Échec de l'envoi. Vérifiez votre connexion et réessayez.",
            },
            Lang::Es => Texts {
                link: "¿Qué haría mejor esta aplicación?",
                title: "¿Qué haría mejor esta aplicación?",
                intro: "¿Falta algo, hay algo confuso o molesto? Cuénteselo al desarrollador. Solo se envían su mensaje y la versión de la aplicación, nunca su nombre ni su correo electrónico.",
                hint: "Sería mejor si...",
                send: "Enviar",
                sending: "Enviando...",
                cancel: "Cancelar",
                close: "Cerrar",
                thanks: "Gracias. Se leen todos los mensajes.",
                failed: "No se pudo enviar. Compruebe su conexión e inténtelo de nuevo.",
            },
            Lang::It => Texts {
                link: "Cosa renderebbe l'app migliore?",
                title: "Cosa renderebbe l'app migliore?",
                intro: "Manca qualcosa, c'è qualcosa di poco chiaro o fastidioso? Lo dica allo sviluppatore. Vengono inviati solo il messaggio e la versione dell'app, mai il nome o l'indirizzo email.",
                hint: "Sarebbe meglio se...",
                send: "Invia",
                sending: "Invio in corso...",
                cancel: "Annulla",
                close: "Chiudi",
                thanks: "Grazie. Ogni messaggio viene letto.",
                failed: "Invio non riuscito. Controlli la connessione e riprovi.",
            },
            Lang::Pt => Texts {
                link: "O que tornaria o aplicativo melhor?",
                title: "O que tornaria o aplicativo melhor?",
                intro: "Falta algo, algo está confuso ou incomoda? Conte ao desenvolvedor. Só são enviadas a sua mensagem e a versão do aplicativo, nunca o seu nome ou e-mail.",
                hint: "Seria melhor se...",
                send: "Enviar",
                sending: "Enviando...",
                cancel: "Cancelar",
                close: "Fechar",
                thanks: "Obrigado. Todas as mensagens são lidas.",
                failed: "Não foi possível enviar. Verifique a sua conexão e tente novamente.",
            },
            Lang::Nl => Texts {
                link: "Wat zou de app beter maken?",
                title: "Wat zou de app beter maken?",
                intro: "Mist er iets, is iets onduidelijk of irritant? Laat het de ontwikkelaar weten. Alleen uw bericht en de appversie worden verzonden, nooit uw naam of e-mailadres.",
                hint: "Het zou beter zijn als...",
                send: "Verzenden",
                sending: "Bezig met verzenden...",
                cancel: "Annuleren",
                close: "Sluiten",
                thanks: "Bedankt. Elk bericht wordt gelezen.",
                failed: "Verzenden mislukt. Controleer uw verbinding en probeer het opnieuw.",
            },
            Lang::Pl => Texts {
                link: "Co ulepszyłoby tę aplikację?",
                title: "Co ulepszyłoby tę aplikację?",
                intro: "Czegoś brakuje, coś jest niejasne lub irytujące? Napisz o tym twórcy aplikacji. Wysyłana jest tylko wiadomość i wersja aplikacji, nigdy imię, nazwisko ani adres e-mail.",
                hint: "Byłoby lepiej, gdyby...",
                send: "Wyślij",
                sending: "Wysyłanie...",
                cancel: "Anuluj",
                close: "Zamknij",
                thanks: "Dziękujemy. Czytamy każdą wiadomość.",
                failed: "Nie udało się wysłać. Sprawdź połączenie i spróbuj ponownie.",
            },
            Lang::Tr => Texts {
                link: "Bu uygulamayı ne daha iyi yapar?",
                title: "Bu uygulamayı ne daha iyi yapar?",
                intro: "Eksik, kafa karıştırıcı ya da can sıkıcı bir şey mi var? Geliştiriciye yazın. Yalnızca notunuz ve uygulama sürümü gönderilir; adınız veya e-posta adresiniz asla gönderilmez.",
                hint: "Şöyle olsa daha iyi olurdu...",
                send: "Gönder",
                sending: "Gönderiliyor...",
                cancel: "İptal",
                close: "Kapat",
                thanks: "Teşekkürler. Her not okunur.",
                failed: "Gönderilemedi. Bağlantınızı kontrol edip yeniden deneyin.",
            },
            Lang::Ru => Texts {
                link: "Что сделало бы приложение лучше?",
                title: "Что сделало бы приложение лучше?",
                intro: "Чего-то не хватает, что-то непонятно или раздражает? Напишите разработчику. Отправляются только ваше сообщение и версия приложения, но никогда ваше имя или адрес электронной почты.",
                hint: "Было бы лучше, если бы...",
                send: "Отправить",
                sending: "Отправка...",
                cancel: "Отмена",
                close: "Закрыть",
                thanks: "Спасибо. Мы читаем каждое сообщение.",
                failed: "Не удалось отправить. Проверьте подключение и попробуйте ещё раз.",
            },
            Lang::Ja => Texts {
                link: "このアプリをもっと良くするには？",
                title: "このアプリをもっと良くするには？",
                intro: "足りない機能、わかりにくい点、気になる点はありませんか？開発者にお知らせください。送信されるのはメッセージとアプリのバージョンだけで、名前やメールアドレスは送信されません。",
                hint: "こうなるともっと良い…",
                send: "送信",
                sending: "送信中…",
                cancel: "キャンセル",
                close: "閉じる",
                thanks: "ありがとうございます。すべてのメッセージに目を通しています。",
                failed: "送信できませんでした。接続を確認して、もう一度お試しください。",
            },
            Lang::Ko => Texts {
                link: "이 앱을 더 좋게 만들려면?",
                title: "이 앱을 더 좋게 만들려면?",
                intro: "부족한 점, 헷갈리는 점, 불편한 점이 있나요? 개발자에게 알려 주세요. 메시지와 앱 버전만 전송되며, 이름이나 이메일 주소는 전송되지 않습니다.",
                hint: "이렇게 되면 더 좋겠어요...",
                send: "보내기",
                sending: "보내는 중...",
                cancel: "취소",
                close: "닫기",
                thanks: "감사합니다. 모든 메시지를 읽고 있습니다.",
                failed: "보내지 못했습니다. 연결을 확인하고 다시 시도해 주세요.",
            },
            Lang::ZhHans => Texts {
                link: "怎样能让这个应用更好？",
                title: "怎样能让这个应用更好？",
                intro: "有缺少的功能、令人困惑或烦人的地方吗？请告诉开发者。只会发送您的留言和应用版本，绝不会发送您的姓名或电子邮件地址。",
                hint: "如果……会更好",
                send: "发送",
                sending: "正在发送…",
                cancel: "取消",
                close: "关闭",
                thanks: "谢谢。每条留言都会被阅读。",
                failed: "发送失败。请检查网络连接后重试。",
            },
            Lang::ZhHant => Texts {
                link: "怎樣能讓這個應用程式更好？",
                title: "怎樣能讓這個應用程式更好？",
                intro: "有缺少的功能、令人困惑或惱人的地方嗎？請告訴開發者。只會傳送您的留言和應用程式版本，絕不會傳送您的姓名或電子郵件地址。",
                hint: "如果……會更好",
                send: "傳送",
                sending: "正在傳送…",
                cancel: "取消",
                close: "關閉",
                thanks: "謝謝。每則留言都會被閱讀。",
                failed: "傳送失敗。請檢查網路連線後再試一次。",
            },
        }
    }
}
