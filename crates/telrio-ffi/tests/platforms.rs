//! The phone apps take what they say from the core's table by name. Their sources are not
//! compiled here, so this holds them to the table: a name an app asks for that the table does
//! not have would only show when the app is started.

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use telrio_core::{text, Lang};
use telrio_proto::push::{LOC_CODE_TITLE, LOC_NEW_MESSAGE};

fn workspace() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

/// Every file under `dir` whose name ends in `suffix`, with what it holds.
fn sources(dir: &Path, suffix: &str, out: &mut Vec<(PathBuf, String)>) {
    for entry in fs::read_dir(dir).unwrap_or_else(|e| panic!("{}: {e}", dir.display())) {
        let path = entry.unwrap().path();
        if path.is_dir() {
            sources(&path, suffix, out);
        } else if path.to_string_lossy().ends_with(suffix) {
            let held = fs::read_to_string(&path).unwrap();
            out.push((path, held));
        }
    }
}

/// The names declared in an app's `Texts`: the word between `keyword` and `: String` on a line
/// of its own.
fn declared(texts: &str, keyword: &str) -> Vec<String> {
    texts
        .lines()
        .filter_map(|line| line.trim().strip_prefix(keyword)?.trim_end_matches(',').strip_suffix(": String"))
        .map(str::to_string)
        .collect()
}

/// `tabMessages` as the table spells it, `tab_messages`: what the Kotlin side's JSON does to a name.
fn snake_case(name: &str) -> String {
    let mut out = String::with_capacity(name.len() + 4);
    for c in name.chars() {
        if c.is_ascii_uppercase() {
            out.push('_');
        }
        out.push(c.to_ascii_lowercase());
    }
    out
}

fn uses(sources: &[(PathBuf, String)], name: &str) -> usize {
    let is_word = |c: char| c.is_ascii_alphanumeric() || c == '_';
    sources
        .iter()
        .flat_map(|(_, held)| held.match_indices(name).map(move |(at, _)| (held, at)))
        .filter(|(held, at)| {
            !held[..*at].ends_with(is_word) && !held[at + name.len()..].starts_with(is_word)
        })
        .count()
}

/// An app's `Texts` asks the table only for names it has, and declares none it does not say.
fn check_app(dir: &str, suffix: &str, keyword: &str, spelling: fn(&str) -> String) {
    let mut files = Vec::new();
    sources(&workspace().join(dir), suffix, &mut files);
    let file_name = format!("Texts{suffix}");
    let texts = &files
        .iter()
        .find(|(path, _)| path.file_name().is_some_and(|name| name.to_string_lossy() == file_name))
        .unwrap_or_else(|| panic!("{dir} has no {file_name}"))
        .1;
    let names = declared(texts, keyword);
    assert!(names.len() > 100, "{dir}: {} names read from {file_name}", names.len());

    let table: BTreeMap<_, _> = Lang::En.text().entries().into_iter().collect();
    for name in &names {
        assert!(table.contains_key(spelling(name).as_str()), "{file_name} asks for {name}, which the table does not have");
        assert!(uses(&files, name) > 1, "{file_name} declares {name}, which {dir} never says");
    }
    // Ensure UI source files contain no hardcoded CJK strings outside the localization table.
    for (path, held) in &files {
        let stray: Vec<_> = held.lines().filter(|line| line.chars().any(|c| ('\u{4E00}'..='\u{9FFF}').contains(&c))).collect();
        assert!(stray.is_empty(), "{} says for itself: {stray:#?}", path.display());
    }
}

#[test]
fn the_ios_app_asks_the_table_only_for_what_it_has() {
    check_app("mobile/ios/Telrio", ".swift", "let ", str::to_string);
}

#[test]
fn the_android_app_asks_the_table_only_for_what_it_has() {
    check_app("mobile/android/app/src/main", ".kt", "val ", snake_case);
}

/// `"name" = "sentence";` lines of an Apple strings file.
fn strings_file(path: &Path) -> BTreeMap<String, String> {
    fs::read_to_string(path)
        .unwrap_or_else(|e| panic!("{}: {e}", path.display()))
        .lines()
        .filter_map(|line| {
            let (name, sentence) = line.trim().strip_suffix(';')?.split_once(" = ")?;
            Some((name.trim_matches('"').to_string(), sentence.trim_matches('"').to_string()))
        })
        .collect()
}

#[test]
fn what_ios_says_of_a_push_is_what_the_table_says() {
    // The hub names these sentences, and iOS says them from the app's files without the app
    // running: the files repeat the table, with the places numbered the way APNs fills them.
    let resources = workspace().join("mobile/ios/Telrio/Resources");
    for (lang, folder) in [(Lang::En, "en.lproj"), (Lang::Zh, "zh-Hans.lproj")] {
        let said = strings_file(&resources.join(folder).join("Localizable.strings"));
        let t = lang.text();
        let wanted = [
            (LOC_CODE_TITLE, t.push_code_title("%1$@", "%2$@", "%3$@")),
            (LOC_NEW_MESSAGE, t.push_new_message.to_string()),
        ];
        for (name, sentence) in &wanted {
            assert_eq!(said.get(*name), Some(sentence), "{folder}: {name}");
        }
        assert_eq!(said.len(), wanted.len(), "{folder} says more than the hub names: {said:?}");

        // Verify iOS InfoPlist.strings defines all required permission prompts in every locale.
        let asked = strings_file(&resources.join(folder).join("InfoPlist.strings"));
        for key in [
            "NSCameraUsageDescription",
            "NSLocalNetworkUsageDescription",
            "NSMicrophoneUsageDescription",
        ] {
            assert!(asked.get(key).is_some_and(|why| !why.is_empty()), "{folder}: {key}");
        }
    }
    // The names are the table's own.
    let table: BTreeMap<_, _> = text::t().entries().into_iter().collect();
    assert!(table.contains_key(LOC_CODE_TITLE) && table.contains_key(LOC_NEW_MESSAGE));
}

#[test]
fn a_row_is_dated_by_the_clock_of_its_place() {
    // 2026-12-14 02:30 UTC seen at 03:00 UTC: the same day in London, the day before in New
    // York at the moment of the message but not at the moment of looking.
    let (then, now) = (1_797_215_400, 1_797_217_200);
    assert_eq!(telrio_ffi::row_time(then, 0, now, 0), "02:30");
    assert_eq!(telrio_ffi::row_time(then, 8 * 3600, now, 8 * 3600), "10:30");
    assert_eq!(telrio_ffi::row_time(0, 0, now, 0), "");
    let day_before = telrio_ffi::row_time(then - 86_400, 0, now, 0);
    assert_eq!(day_before, text::t().yesterday_at("02:30"));
}

#[test]
fn every_release_component_declares_a_valid_independent_version() {
    use telrio_proto::SemVer;

    let root = workspace();
    for manifest in [
        "crates/telrio-hub/Cargo.toml",
        "crates/telrio-node/Cargo.toml",
        "desktop/telrio/Cargo.toml",
    ] {
        let text = fs::read_to_string(root.join(manifest)).unwrap();
        let version = text
            .lines()
            .find_map(|line| line.strip_prefix("version = \"")?.strip_suffix('"'))
            .unwrap_or_else(|| panic!("{manifest} has no package version"));
        assert!(version.parse::<SemVer>().is_ok(), "{manifest}: invalid SemVer {version:?}");
    }

    let android_ver = fs::read_to_string(root.join("mobile/android/VERSION")).unwrap();
    assert!(
        android_ver.trim().parse::<SemVer>().is_ok(),
        "mobile/android/VERSION: {android_ver:?}"
    );
}
