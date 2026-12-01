// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The `ceph.conf` file grammar: `doc/spec/rados-client/126-c-abi-config-files.md`.
//!
//! Sections merge across repeats, the last duplicate key of a section wins, and
//! the caller decides precedence by the order it asks for sections. A line
//! continuation ends in `\`; a quoted value keeps `#`/`;` and may escape the next
//! byte; an unquoted value ends at the first `#`/`;`. A `\` escapes the following
//! byte in a key too (`a\=b = c` has the key `a\=b`), and a lone CR ends a line
//! like CRLF. The whole file must be UTF-8 and free of NUL bytes, and must end in
//! a newline unless it is a comment.
//!
//! The daemon deployment contract reads the same file with the lenient rules:
//! a line without `=` is ignored, and a file load reports it on stderr as
//! `WARNING conf <file>:<line>: ignored line without '=': <text>`.
//!
//! Values and section names stay bytes ([`Sections`]) so the librados C ABI can
//! reject a non-UTF-8 file as a whole and still keep the parsed text intact;
//! [`Conf`] is the owned-string view a text caller uses.

use std::collections::BTreeMap;

/// Sections and their keys/values, in sorted order (the order `--show-conf`
/// prints).
pub type Sections = BTreeMap<Vec<u8>, BTreeMap<Vec<u8>, Vec<u8>>>;

/// Why a configuration text did not parse.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// The text is not a valid ceph.conf (grammar, encoding or NUL byte).
    Syntax,
    /// An allocation for the parsed text failed.
    NoMemory,
}

impl Error {
    /// Negative errno a C caller reports for this error.
    pub fn errno(self) -> i32 {
        match self {
            Self::Syntax => -22,
            Self::NoMemory => -12,
        }
    }
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Syntax => "invalid ceph.conf syntax",
            Self::NoMemory => "out of memory",
        })
    }
}

impl std::error::Error for Error {}

/// Whitespace folding of a key: leading/trailing ASCII whitespace dropped,
/// each internal run becomes one `_`. `-` stays literal.
fn fold_whitespace(key: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(key.len());
    let mut pending_space = false;
    for &byte in key {
        if byte.is_ascii_whitespace() {
            pending_space = true;
            continue;
        }
        if pending_space && !out.is_empty() {
            out.push(b'_');
        }
        pending_space = false;
        out.push(byte);
    }
    out
}

/// Key rule of the deployment contract (`osddir`) and of the CephFS client:
/// ASCII whitespace runs and `-` become `_`, leading and trailing whitespace is
/// dropped. A ceph.conf file written for our daemons therefore reads
/// `mon-host` and `mon_host` as one option.
///
/// The librados file grammar is stricter ([`parse`] keeps `-` literal, spec 126
/// s7: `mon-host` is an unknown file key there), so this rule lives in the
/// [`Conf`] text view, not in [`Sections`].
pub fn normalize_key(key: &[u8]) -> Vec<u8> {
    fold_whitespace(key)
        .into_iter()
        .map(|byte| if byte == b'-' { b'_' } else { byte })
        .collect()
}

/// API option-name normalisation of `rados_conf_set`/`rados_conf_get`: ASCII
/// whitespace runs become `_`, and `-` stays literal, so `mon-host` is an
/// unknown option while ` mon  host ` is `mon_host`
/// (`doc/spec/rados-client/config-public-contract.md` s2, spec 126).
pub fn normalize_option(key: &[u8]) -> String {
    fold_whitespace(key).into_iter().map(char::from).collect()
}

fn tail(s: &[u8]) -> bool {
    let s = s.trim_ascii_start();
    s.is_empty() || matches!(s.first(), Some(b'#' | b';'))
}

/// A line the lenient reader ignored because it has no `=` (no section header, no comment): `line` is 1-based,
/// `text` the trimmed line as written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IgnoredLine {
    /// 1-based line number in the file.
    pub line: usize,
    /// The line as written (trimmed).
    pub text: String,
}

impl IgnoredLine {
    /// The startup warning for this line of `path`:
    /// `WARNING conf <file>:<line>: ignored line without '=': <text>`.
    pub fn warning(&self, path: &std::path::Path) -> String {
        format!(
            "WARNING conf {}:{}: ignored line without '=': {}",
            path.display(),
            self.line,
            self.text
        )
    }
}

/// Offset of the key/value separator: the first `=` that no backslash escapes (`a\=b = c` has the key
/// `a\=b`).
fn key_separator(line: &[u8]) -> Option<usize> {
    let mut escaped = false;
    for (pos, &byte) in line.iter().enumerate() {
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if byte == b'=' {
            return Some(pos);
        }
    }
    None
}

/// The strict key of a line: whitespace folded, escapes kept. An unescaped `[`, `#` or `;` cannot be part of a
/// key (it opens a section or ends the line), a `\x` pair is a literal byte (`a\#b`).
fn strict_key(raw: &[u8]) -> Result<Vec<u8>, Error> {
    let mut escaped = false;
    for &byte in raw {
        if escaped {
            escaped = false;
        } else if byte == b'\\' {
            escaped = true;
        } else if matches!(byte, b'[' | b'#' | b';') {
            return Err(Error::Syntax);
        }
    }
    let key = fold_whitespace(raw);
    if key.is_empty() {
        return Err(Error::Syntax);
    }
    Ok(key)
}

fn value(s: &[u8]) -> Result<Vec<u8>, Error> {
    let s = s.trim_ascii_start();
    let quote = s.first().copied().filter(|b| matches!(b, b'\'' | b'"'));
    let mut pos = usize::from(quote.is_some());
    let mut out = Vec::new();
    out.try_reserve(s.len()).map_err(|_| Error::NoMemory)?;
    while let Some(&ch) = s.get(pos) {
        pos += 1;
        if ch == b'\\' {
            out.push(*s.get(pos).ok_or(Error::Syntax)?);
            pos += 1;
        } else if Some(ch) == quote {
            return if tail(&s[pos..]) {
                Ok(out.trim_ascii().to_vec())
            } else {
                Err(Error::Syntax)
            };
        } else if matches!(ch, b'#' | b';') {
            return if quote.is_none() {
                Ok(out.trim_ascii().to_vec())
            } else {
                Err(Error::Syntax)
            };
        } else {
            out.push(ch);
        }
    }
    if quote.is_some() {
        Err(Error::Syntax)
    } else {
        Ok(out.trim_ascii().to_vec())
    }
}

/// Parse ceph.conf text into its sections (the librados file grammar).
pub fn parse(input: impl AsRef<[u8]>) -> Result<Sections, Error> {
    parse_policy(input.as_ref(), Policy::Strict)
}

/// The logical lines of `input`, joined by `\n`. The strict policy validates
/// encoding, NUL bytes, quotes, continuations and the final newline and folds
/// CRLF and a lone CR into `\n`; the lenient policy keeps the text as written
/// (each line is trimmed when it is read).
fn join(input: &[u8], policy: Policy) -> Result<Vec<u8>, Error> {
    if policy == Policy::Lenient {
        return Ok(input.to_vec());
    }
    std::str::from_utf8(input).map_err(|_| Error::Syntax)?;
    if input.contains(&0) {
        return Err(Error::Syntax);
    }
    let mut normalized = Vec::new();
    normalized
        .try_reserve(input.len())
        .map_err(|_| Error::NoMemory)?;
    let mut pos = 0;
    while pos < input.len() {
        if input[pos..].starts_with(b"\r\n") {
            normalized.push(b'\n');
            pos += 2;
        } else if input[pos] == b'\r' {
            // a lone CR ends a line like CRLF (stock reads CR-delimited text too)
            normalized.push(b'\n');
            pos += 1;
        } else {
            normalized.push(input[pos]);
            pos += 1;
        }
    }
    let mut joined = Vec::new();
    joined
        .try_reserve(normalized.len())
        .map_err(|_| Error::NoMemory)?;
    let mut pos = 0;
    let (mut comment, mut record, mut heading, mut seen_equal, mut value_start) =
        (false, false, false, false, false);
    let mut quote = None;
    while let Some(&ch) = normalized.get(pos) {
        pos += 1;
        if ch == b'\n' {
            if quote.is_some() {
                return Err(Error::Syntax);
            }
            joined.push(ch);
            (comment, record, heading, seen_equal, value_start) =
                (false, false, false, false, false);
        } else if comment {
            joined.push(ch);
        } else if ch == b'\\' {
            match normalized.get(pos).copied() {
                Some(b'\n') if quote.is_none() => {
                    pos += 1;
                }
                Some(b'\n') | None => return Err(Error::Syntax),
                Some(next) => {
                    joined.extend([ch, next]);
                    pos += 1;
                    record = true;
                    value_start = false;
                }
            }
        } else if let Some(delimiter) = quote {
            if matches!(ch, b'#' | b';') {
                return Err(Error::Syntax);
            }
            if ch == delimiter {
                quote = None;
            }
            joined.push(ch);
        } else if matches!(ch, b'#' | b';') {
            comment = true;
            joined.push(ch);
        } else {
            if !record && !ch.is_ascii_whitespace() {
                record = true;
                heading = ch == b'[';
            }
            if value_start && !ch.is_ascii_whitespace() {
                if matches!(ch, b'\'' | b'"') {
                    quote = Some(ch);
                }
                value_start = false;
            } else if ch == b'=' && !seen_equal && !heading {
                seen_equal = true;
                value_start = true;
            }
            joined.push(ch);
        }
    }
    if !joined.is_empty() && !joined.ends_with(b"\n") && !(comment && !record) {
        return Err(Error::Syntax);
    }
    Ok(joined)
}

/// A parsed file in file order: every section header (a section without keys
/// still exists) and every `key = value` line with its section.
#[derive(Default)]
struct Parsed {
    sections: Vec<Vec<u8>>,
    entries: Vec<(Vec<u8>, Vec<u8>, Vec<u8>)>,
    /// 1-based line number and trimmed text of every line the lenient rules ignored (always empty under the strict
    /// grammar, which rejects such a line).
    ignored: Vec<(usize, Vec<u8>)>,
}

/// Read `input` with `policy`'s line rules.
fn parse_lines(input: &[u8], policy: Policy) -> Result<Parsed, Error> {
    let joined = join(input, policy)?;
    let mut parsed = Parsed::default();
    let mut section: Option<Vec<u8>> = None;
    let mut bare = false;
    for (num, line) in joined
        .split(|b| *b == b'\n')
        .map(<[u8]>::trim_ascii)
        .enumerate()
    {
        if tail(line) {
            continue;
        }
        if let Some(name) = header(line, policy)? {
            if policy == Policy::Strict && bare {
                return Err(Error::Syntax);
            }
            parsed.sections.push(name.to_vec());
            section = Some(name.to_vec());
            continue;
        }
        let Some(equals) = key_separator(line) else {
            if policy == Policy::Strict {
                return Err(Error::Syntax);
            }
            parsed.ignored.push((num + 1, line.to_vec()));
            continue;
        };
        let key = match policy {
            Policy::Strict => strict_key(&line[..equals])?,
            Policy::Lenient => normalize_key(&line[..equals]),
        };
        if policy == Policy::Strict && section.is_none() {
            if bare {
                return Err(Error::Syntax);
            }
            bare = true;
        }
        let value = match policy {
            Policy::Strict => value(&line[equals + 1..])?,
            Policy::Lenient => lenient_value(&line[equals + 1..]),
        };
        parsed.entries.push((
            section.clone().unwrap_or_else(|| b"global".to_vec()),
            key,
            value,
        ));
    }
    Ok(parsed)
}

/// The byte sections of `input` with the keys exactly as the file spells them.
fn parse_policy(input: &[u8], policy: Policy) -> Result<Sections, Error> {
    let parsed = parse_lines(input, policy)?;
    let mut sections = Sections::new();
    for section in parsed.sections {
        sections.entry(section).or_default();
    }
    for (section, key, value) in parsed.entries {
        sections.entry(section).or_default().insert(key, value);
    }
    Ok(sections)
}

/// The line rules of a ceph.conf reader.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Policy {
    /// The librados file grammar (spec 126): any line it does not describe is
    /// [`Error::Syntax`].
    Strict,
    /// The daemon deployment contract (`osddir`): a line without `=` is
    /// ignored (the file loaders name it with file and line), a section header
    /// ends at its `]`, and a value uses the daemon's comment rule.
    Lenient,
}

/// A trimmed line's `[name]` header. `Ok(None)` is a line that is not a
/// header; `Err` is a header the strict grammar rejects.
fn header(line: &[u8], policy: Policy) -> Result<Option<&[u8]>, Error> {
    let Some(rest) = line.strip_prefix(b"[") else {
        return Ok(None);
    };
    let Some(end) = rest.iter().position(|b| *b == b']') else {
        return Ok(None);
    };
    let name = &rest[..end];
    match policy {
        Policy::Strict => {
            if name.is_empty() || !tail(&rest[end + 1..]) {
                return Err(Error::Syntax);
            }
            Ok(Some(name))
        }
        Policy::Lenient => Ok(Some(name.trim_ascii())),
    }
}

/// The daemon's value rule: a `#`/`;` starts a comment only after whitespace,
/// a leading `"` quotes the value up to the next `"`, and everything else is
/// the value (leading/trailing whitespace dropped).
fn lenient_value(value: &[u8]) -> Vec<u8> {
    let value = value.trim_ascii();
    if let Some(rest) = value.strip_prefix(b"\"")
        && let Some(end) = rest.iter().position(|b| *b == b'"')
    {
        return rest[..end].to_vec();
    }
    let mut comment = false;
    for (pos, byte) in value.iter().enumerate() {
        if matches!(byte, b'#' | b';') && comment {
            return value[..pos].trim_ascii_end().to_vec();
        }
        comment = byte.is_ascii_whitespace();
    }
    value.to_vec()
}

/// Value of `key` in the first of `sections` (in the order given) that sets it,
/// or `None` when none does. The key is folded like a file key (whitespace
/// runs become `_`, `-` stays literal, spec 126 s7).
pub fn section_value<'a>(sections: &'a Sections, order: &[&[u8]], key: &[u8]) -> Option<&'a [u8]> {
    let key = fold_whitespace(key);
    for section in order {
        if let Some(value) = sections.get(*section).and_then(|entries| entries.get(&key)) {
            return Some(value);
        }
    }
    None
}

/// Parsed ceph.conf as owned UTF-8 strings, for callers that work on text.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Conf {
    sections: BTreeMap<String, BTreeMap<String, String>>,
}

impl Conf {
    /// Parse ceph.conf text.
    pub fn parse(text: &str) -> Result<Conf, Error> {
        Self::parse_policy(text, Policy::Strict).map(|(conf, _)| conf)
    }

    /// Parse ceph.conf text with the daemon deployment contract's lenient line
    /// rules (`osddir`): a line without `=` is ignored, a section header ends at
    /// its `]`, and a value uses the daemon's comment rule (a `#`/`;` starts a
    /// comment only after whitespace, a leading `"` quotes the value). Keys are
    /// read with [`normalize_key`], so `mon-host` is `mon_host`.
    ///
    /// The ignored lines are not reported here (the text has no file name);
    /// [`Conf::parse_lenient_reported`] returns them and
    /// [`Conf::load_io_lenient`] warns with the real path.
    pub fn parse_lenient(text: &str) -> Conf {
        Self::parse_lenient_reported(text).0
    }

    /// [`Conf::parse_lenient`] with the lines it ignored for having no `=`
    /// (1-based line number and the line as written).
    pub fn parse_lenient_reported(text: &str) -> (Conf, Vec<IgnoredLine>) {
        // A lenient parse rejects no line, and its text is already UTF-8.
        Self::parse_policy(text, Policy::Lenient)
            .expect("a lenient ceph.conf parse rejects no line")
    }

    /// Build the text view: keys are normalised as they are read, so within one
    /// section the last occurrence in file order wins for every spelling of an
    /// option (`mon_host`, `mon-host`, `mon host`; spec 126).
    fn parse_policy(text: &str, policy: Policy) -> Result<(Conf, Vec<IgnoredLine>), Error> {
        let parsed = parse_lines(text.as_bytes(), policy)?;
        let mut sections: BTreeMap<String, BTreeMap<String, String>> = BTreeMap::new();
        // A section without keys still exists (`[osd.N]` inheriting the host plan).
        for section in parsed.sections {
            sections
                .entry(String::from_utf8(section).map_err(|_| Error::Syntax)?)
                .or_default();
        }
        for (section, key, value) in parsed.entries {
            sections
                .entry(String::from_utf8(section).map_err(|_| Error::Syntax)?)
                .or_default()
                .insert(
                    String::from_utf8(normalize_key(&key)).map_err(|_| Error::Syntax)?,
                    String::from_utf8(value).map_err(|_| Error::Syntax)?,
                );
        }
        let ignored = parsed
            .ignored
            .into_iter()
            .map(|(line, text)| {
                Ok(IgnoredLine {
                    line,
                    text: String::from_utf8(text).map_err(|_| Error::Syntax)?,
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        Ok((Conf { sections }, ignored))
    }

    /// Read and parse `path`; the error names the path.
    pub fn load(path: &std::path::Path) -> Result<Conf, String> {
        Self::load_io(path).map_err(|error| format!("{}: {error}", path.display()))
    }

    /// [`Conf::load`] with the `io::Error` kept, for callers that must tell
    /// "no such file" from "cannot read it".
    pub fn load_io(path: &std::path::Path) -> std::io::Result<Conf> {
        let text = std::fs::read_to_string(path)?;
        Conf::parse(&text)
            .map_err(|error| std::io::Error::new(std::io::ErrorKind::InvalidData, error))
    }

    /// [`Conf::load_io`] with the daemon's lenient line rules
    /// ([`Conf::parse_lenient`]). Every line the lenient rule ignores (no `=`)
    /// is reported on stderr as
    /// `WARNING conf <file>:<line>: ignored line without '=': <text>`; the
    /// start continues.
    pub fn load_io_lenient(path: &std::path::Path) -> std::io::Result<Conf> {
        let text = std::fs::read_to_string(path)?;
        let (conf, ignored) = Conf::parse_lenient_reported(&text);
        for line in &ignored {
            eprintln!("{}", line.warning(path));
        }
        Ok(conf)
    }

    /// Read and parse `path` leniently; the error names the path.
    pub fn load_lenient(path: &std::path::Path) -> Result<Conf, String> {
        Self::load_io_lenient(path).map_err(|error| format!("{}: {error}", path.display()))
    }

    /// Section names, in sorted order (e.g. to enumerate `[osd.N]`).
    pub fn sections(&self) -> impl Iterator<Item = &str> {
        self.sections.keys().map(String::as_str)
    }

    /// Keys of `sections` merged in order (later wins).
    pub fn merged(&self, sections: &[&str]) -> BTreeMap<String, String> {
        let mut merged = BTreeMap::new();
        for section in sections {
            if let Some(entries) = self.sections.get(*section) {
                merged.extend(entries.iter().map(|(k, v)| (k.clone(), v.clone())));
            }
        }
        merged
    }

    /// Value of `key` with `sections` merged in order (later wins), e.g.
    /// `["global", "client", "client.admin"]` for a client option. The key is
    /// normalised like a ceph.conf key (spaces and dashes are underscores).
    pub fn value(&self, sections: &[&str], key: &str) -> Option<&str> {
        let key = normalize_key(key.as_bytes());
        let key = std::str::from_utf8(&key).ok()?;
        let mut found = None;
        for section in sections {
            if let Some(value) = self
                .sections
                .get(*section)
                .and_then(|entries| entries.get(key))
            {
                found = Some(value.as_str());
            }
        }
        found
    }

    /// Value of `key` for entity `entity` with the section chain of a daemon
    /// option: `["global", <type>, <entity>]`, later wins. The type is the part
    /// of `entity` before its first `.` (`client.admin` ->
    /// `["global", "client", "client.admin"]`), a bare name is its own type
    /// (`admin` -> `["global", "admin", "admin"]`).
    pub fn entity_value(&self, entity: &str, key: &str) -> Option<&str> {
        let ty = entity.split('.').next().unwrap_or(entity);
        self.value(&["global", ty, entity], key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_normalisation_folds_spaces_and_dashes() {
        assert_eq!(normalize_key(b"mon host"), b"mon_host");
        assert_eq!(normalize_key(b" mon  host "), b"mon_host");
        assert_eq!(normalize_key(b"mon-host"), b"mon_host");
        assert_eq!(normalize_key(b"a_ b"), b"a__b");
        assert_eq!(normalize_option(b" mon  host "), "mon_host");
        assert_eq!(normalize_option(b"mon-host"), "mon-host");
    }

    #[test]
    fn sections_are_enumerable_including_empty_ones() {
        let conf = Conf::parse_lenient("[global]\nmon-host = a\n[osd.1]\n[osd.2]\nb = c\n");
        assert_eq!(
            conf.sections().collect::<Vec<_>>(),
            ["global", "osd.1", "osd.2"]
        );
    }

    #[test]
    fn sections_merge_last_duplicate_and_keep_quotes_and_comments() {
        let text = "#comment\n[global]\nmon host = global\n[client]\nmon_host = client\n[client.x]\nmon_host = ' selected ' # trailing\n[client.x]\nkeyring = one\\\ntwo\\#x\\;y\\\\z\n";
        let sections = parse(text).expect("parse");
        assert_eq!(
            Conf::parse(text)
                .expect("text")
                .value(&["global", "client", "client.x"], "mon_host"),
            Some("selected")
        );
        assert_eq!(
            sections[b"client.x".as_slice()][b"keyring".as_slice()],
            b"onetwo#x;y\\z"
        );
        assert_eq!(
            sections[b"global".as_slice()][b"mon_host".as_slice()],
            b"global"
        );
        assert_eq!(
            Conf::parse(text)
                .expect("text")
                .value(&["global", "client"], "mon_host"),
            Some("client")
        );
    }

    #[test]
    fn entity_value_takes_the_type_section_between_global_and_the_entity() {
        let text = "[global]\nmon_host = global\n[client]\nmon_host = client\n[client.x]\nmon_host = entity\n";
        let conf = Conf::parse(text).expect("text");
        assert_eq!(conf.entity_value("client.x", "mon_host"), Some("entity"));
        assert_eq!(conf.entity_value("client.y", "mon_host"), Some("client"));
        // an entity without a type is its own type section
        assert_eq!(conf.entity_value("admin", "mon_host"), Some("global"));
    }

    /// One section, one option spelled with a dash and an underscore: the text
    /// view takes the last occurrence in file order, as ceph does, not the
    /// sorted raw-key order (a dash sorts before an underscore).
    #[test]
    fn the_last_spelling_in_file_order_wins_in_the_text_view() {
        for (text, want) in [
            ("[global]\nmon_host = under\nmon-host = dash\n", "dash"),
            ("[global]\nmon-host = dash\nmon_host = under\n", "under"),
            ("[global]\nmon host = space\nmon-host = dash\n", "dash"),
            ("[global]\nmon-host = dash\nmon host = space\n", "space"),
        ] {
            assert_eq!(
                Conf::parse(text)
                    .expect("text")
                    .value(&["global"], "mon_host"),
                Some(want),
                "{text:?}"
            );
        }
        // The byte sections keep both raw keys (spec 126 s7: `mon-host` is
        // unknown to the librados file reader).
        let sections = parse("[global]\nmon_host = under\nmon-host = dash\n").expect("parse");
        assert_eq!(sections[b"global".as_slice()].len(), 2);
    }

    #[test]
    fn a_dash_key_is_one_option_in_the_text_view_and_literal_in_the_file_grammar() {
        // The librados C ABI keeps a file key with a dash literal (spec 126 s7).
        let text = "[global]\nmon-host = v2:192.0.2.1:3300\n";
        let sections = parse(text).expect("parse");
        assert_eq!(
            sections[b"global".as_slice()][b"mon-host".as_slice()],
            b"v2:192.0.2.1:3300"
        );
        assert_eq!(
            section_value(&sections, &[b"global"], b"mon-host"),
            Some(b"v2:192.0.2.1:3300".as_slice())
        );
        // Our daemons and the CephFS client read dashes as underscores.
        let conf = Conf::parse(text).expect("text");
        assert_eq!(
            conf.value(&["global"], "mon_host"),
            Some("v2:192.0.2.1:3300")
        );
        assert_eq!(
            conf.merged(&["global"]).get("mon_host").map(String::as_str),
            Some("v2:192.0.2.1:3300")
        );
    }

    /// Stock key grammar: a backslash escapes the following byte in the key too, so an escaped `=` does not
    /// separate key from value and an escaped `#` is a key byte, not a comment.
    #[test]
    fn escaped_key_separators_and_comment_bytes_are_literal() {
        let sections = parse("[global]\na\\=b = c\n").expect("parse");
        assert_eq!(
            sections[b"global".as_slice()][b"a\\=b".as_slice()],
            b"c",
            "{sections:?}"
        );
        let sections = parse("[global]\na\\#b = c\n").expect("parse");
        assert_eq!(sections[b"global".as_slice()][b"a\\#b".as_slice()], b"c");
        // the escaped form is the key of the text view too
        let conf = Conf::parse("[global]\na\\=b = c\n").expect("text");
        assert_eq!(conf.value(&["global"], "a\\=b"), Some("c"));
        // an unescaped `#` still starts a comment: the line has no `=` left
        assert_eq!(parse("[global]\na#b = c\n"), Err(Error::Syntax));
    }

    /// A lone CR ends a line like CRLF does (stock reads CR-delimited text).
    #[test]
    fn lone_carriage_return_ends_a_line() {
        let sections = parse("[global]\rkey = a\rnext = b\r").expect("parse");
        assert_eq!(sections[b"global".as_slice()][b"key".as_slice()], b"a");
        assert_eq!(sections[b"global".as_slice()][b"next".as_slice()], b"b");
        let conf = Conf::parse("[global]\rkey = a\r").expect("text");
        assert_eq!(conf.value(&["global"], "key"), Some("a"));
    }

    #[test]
    fn malformed_text_is_a_syntax_error() {
        for text in [
            "[global]\nmon_host=eof",
            "mon_host=a\nkey=b\n",
            "[global]\nmon_host=\"a#b\"\n",
            "[global]\nmon_host=\"a\" tail\n",
            "[missing\n",
            "[global]\nmon_host=invalid\\\n",
        ] {
            assert_eq!(parse(text), Err(Error::Syntax), "{text:?}");
        }
        assert_eq!(
            parse(b"[global]\nrbd_default_pool=pool_\xff\n"),
            Err(Error::Syntax)
        );
        assert!(parse("[global]\r\nmon_host=windows\r\n").is_ok());
        assert!(parse("mon_host=bare\n").is_ok());
    }

    #[test]
    fn precedence_is_the_callers_order() {
        let conf =
            Conf::parse("[global]\na=global\n[osd]\na=osd\n[osd.3]\nb=own\n").expect("parse");
        assert_eq!(conf.value(&["global", "osd", "osd.3"], "a"), Some("osd"));
        assert_eq!(conf.value(&["global"], "b"), None);
        assert_eq!(conf.value(&["global", "osd", "osd.4"], "b"), None);
        assert_eq!(
            conf.merged(&["global", "osd"]).get("a").map(String::as_str),
            Some("osd")
        );
    }

    #[test]
    fn lenient_reader_ignores_a_line_without_an_equals_sign() {
        let text = "[global]\nnot an entry\nmon_host = v2:192.0.2.1:3300\n";
        let conf = Conf::parse_lenient(text);
        assert_eq!(
            conf.value(&["global"], "mon_host"),
            Some("v2:192.0.2.1:3300")
        );
        assert_eq!(parse(text), Err(Error::Syntax));
        // the ignored line is the file's second one, as written
        assert_eq!(
            Conf::parse_lenient_reported(text).1,
            [IgnoredLine {
                line: 2,
                text: "not an entry".into()
            }]
        );
    }

    /// A line without `=` is reported with its 1-based line number and text; the lines before and after it (a comment,
    /// a section header, options) parse as usual.
    #[test]
    fn lenient_reader_reports_an_ignored_line_with_its_line_number() {
        let text = "# comment\n[global]\nmon_host = v2:192.0.2.1:3300\nnot an entry\nkeyring = k\n";
        let (conf, ignored) = Conf::parse_lenient_reported(text);
        assert_eq!(
            conf.value(&["global"], "mon_host"),
            Some("v2:192.0.2.1:3300")
        );
        assert_eq!(conf.value(&["global"], "keyring"), Some("k"));
        assert_eq!(
            ignored,
            [IgnoredLine {
                line: 4,
                text: "not an entry".into()
            }]
        );
        // the strict grammar rejects the same text
        assert_eq!(parse(text), Err(Error::Syntax));
    }

    /// The exact startup warning of an ignored line.
    #[test]
    fn an_ignored_line_warns_with_file_line_and_text() {
        let (_, ignored) = Conf::parse_lenient_reported("[global]\nnot an entry\n");
        assert_eq!(
            ignored[0].warning(std::path::Path::new("/etc/ceph/ceph.conf")),
            "WARNING conf /etc/ceph/ceph.conf:2: ignored line without '=': not an entry"
        );
    }

    /// A file load warns (once per ignored line) and still returns every other key.
    #[test]
    fn a_lenient_file_load_keeps_the_other_keys() {
        let path =
            std::env::temp_dir().join(format!("cephconf-ignored-{}.conf", std::process::id()));
        std::fs::write(&path, "[global]\nmon_host = v2:192.0.2.1:3300\nbad line\n").unwrap();
        let conf = Conf::load_lenient(&path).expect("load");
        assert_eq!(
            conf.value(&["global"], "mon_host"),
            Some("v2:192.0.2.1:3300")
        );
        std::fs::remove_file(&path).unwrap();
    }

    #[test]
    fn lenient_reader_trims_a_section_header_and_ignores_its_tail() {
        let text = "[ osd.3 ] after the bracket\nmon_host = v2:192.0.2.9:3300\n";
        let conf = Conf::parse_lenient(text);
        assert_eq!(
            conf.value(&["osd.3"], "mon_host"),
            Some("v2:192.0.2.9:3300")
        );
        assert_eq!(parse(text), Err(Error::Syntax));
    }

    #[test]
    fn lenient_reader_keeps_the_daemon_comment_rule() {
        let text = "[global]\nmon_host = v2:192.0.2.1:3300 # a comment\nkeyring = a#b\n";
        let conf = Conf::parse_lenient(text);
        assert_eq!(
            conf.value(&["global"], "mon_host"),
            Some("v2:192.0.2.1:3300")
        );
        assert_eq!(conf.value(&["global"], "keyring"), Some("a#b"));
        // The strict grammar ends a value at the first `#`/`;`.
        let strict = Conf::parse(text).expect("strict");
        assert_eq!(strict.value(&["global"], "keyring"), Some("a"));
    }

    #[test]
    fn lenient_reader_folds_a_duplicate_key_across_spellings() {
        let text = "[global]\nmon_host = first\nmon-host = second\n";
        let conf = Conf::parse_lenient(text);
        assert_eq!(conf.value(&["global"], "mon_host"), Some("second"));
        // The text view folds both spellings into one option, so the last
        // occurrence in file order wins under the strict grammar too.
        let strict = Conf::parse(text).expect("strict");
        assert_eq!(strict.value(&["global"], "mon_host"), Some("second"));
        // The byte sections keep `-` literal: two raw keys (spec 126 s7).
        assert_eq!(parse(text).expect("parse")[b"global".as_slice()].len(), 2);
    }
}
