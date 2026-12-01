// SPDX-License-Identifier: MPL-2.0 OR LGPL-2.1-only OR LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
//! The one URL parser shared by the `http` and `s3` streams.
//!
//! Spec: `doc/spec/rustyrbd/migration-source-http-s3-nbd.md`, "URL grammar".
//! The grammar is stock's, kept bit-exact, including the parts stock parses
//! and then discards: `user`, `password`, `;params` and `?query` never reach
//! the request. The request target is `"/" + path`, verbatim (no encoding, no
//! normalisation, `..` kept), or `/` when the URL has no path.
//!
//! ```text
//! [scheme "://"] [user [":" password] "@"] host [":" port] ["/" path]
//! [";" params] ["?" query] ["#" fragment]
//! ```

use crate::journal_backend::EINVAL;

/// Default port of a `http` (and empty-scheme) URL.
pub(crate) const DEFAULT_HTTP_PORT: u16 = 80;

/// Default port of a `https` URL.
pub(crate) const DEFAULT_HTTPS_PORT: u16 = 443;

/// One parsed source URL: everything the client needs, nothing it discards.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Url {
    /// `https` (TLS) or plain HTTP.
    pub(crate) tls: bool,
    /// The host exactly as written, never percent-decoded.
    pub(crate) host: String,
    /// The explicit port, or the scheme's default.
    pub(crate) port: u16,
    /// The request target: `"/" + path`.
    pub(crate) target: String,
}

impl Url {
    /// Parse one URL; `-EINVAL` when the string does not match the grammar,
    /// the scheme is neither empty, `http` nor `https`, the port is not a
    /// plain decimal `u16`, or the fragment is not one run of word
    /// characters.
    pub(crate) fn parse(text: &str) -> Result<Self, i32> {
        let (tls, rest) = match text.find("://") {
            Some(at) => {
                let scheme = &text[..at];
                if scheme.contains([':', '/']) {
                    return Err(EINVAL);
                }
                let tls = match scheme {
                    "" | "http" => false,
                    "https" => true,
                    _ => return Err(EINVAL),
                };
                (tls, &text[at + 3..])
            }
            None => (false, text),
        };
        let rest = strip_userinfo(rest);
        let (host, rest) = split_while(rest, |c| !matches!(c, '/' | ';' | '?' | ':' | '#'));
        if host.is_empty() {
            return Err(EINVAL);
        }
        let (port, rest) = match rest.strip_prefix(':') {
            Some(after) => {
                let (port, rest) = split_while(after, |c| !matches!(c, '/' | ';' | '?' | '#'));
                if port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()) {
                    return Err(EINVAL);
                }
                let port = port.parse::<u16>().map_err(|_| EINVAL)?;
                (port, rest)
            }
            None => (
                if tls {
                    DEFAULT_HTTPS_PORT
                } else {
                    DEFAULT_HTTP_PORT
                },
                rest,
            ),
        };
        let (target, rest) = match rest.strip_prefix('/') {
            Some(after) => {
                let (path, rest) = split_while(after, |c| !matches!(c, ';' | '?' | '#'));
                (format!("/{path}"), rest)
            }
            None => ("/".to_owned(), rest),
        };
        // `;params` and `?query` are parsed and discarded.
        let rest = rest.strip_prefix(';').map_or(rest, |after| {
            split_while(after, |c| !matches!(c, '?' | '#')).1
        });
        let rest = rest
            .strip_prefix('?')
            .map_or(rest, |after| split_while(after, |c| c != '#').1);
        if let Some(fragment) = rest.strip_prefix('#')
            && (fragment.is_empty() || !fragment.bytes().all(is_word))
        {
            return Err(EINVAL);
        }
        Ok(Self {
            tls,
            host: host.to_owned(),
            port,
            target,
        })
    }

    /// The scheme as it appears in a request URI.
    pub(crate) fn scheme(&self) -> &'static str {
        if self.tls { "https" } else { "http" }
    }

    /// `host:port`, the authority the client connects to.
    pub(crate) fn authority(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }
}

/// Drop a leading `user[:password]@` when it is one run of word characters
/// each. Anything else (a `.` or `@` in the userinfo, an empty user) leaves
/// the `@` inside the host, where stock's grammar puts it.
fn strip_userinfo(rest: &str) -> &str {
    let Some(at) = rest.find('@') else {
        return rest;
    };
    let candidate = &rest[..at];
    let mut parts = candidate.split(':');
    let user = parts.next().unwrap_or_default();
    let password = parts.next();
    let valid = !user.is_empty()
        && user.bytes().all(is_word)
        && password.is_none_or(|password| !password.is_empty() && password.bytes().all(is_word))
        && parts.next().is_none();
    if valid { &rest[at + 1..] } else { rest }
}

/// Split at the first character that does not match.
fn split_while(text: &str, keep: impl Fn(char) -> bool) -> (&str, &str) {
    match text.find(|c| !keep(c)) {
        Some(at) => (&text[..at], &text[at..]),
        None => (text, ""),
    }
}

/// `[A-Za-z0-9_]`, the grammar's word character.
fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte == b'_'
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parsed(text: &str) -> (bool, String, u16, String) {
        let url = Url::parse(text).expect("url must parse");
        (url.tls, url.host, url.port, url.target)
    }

    /// Spec test vector 2: the URL grammar table.
    #[test]
    fn grammar_table() {
        assert_eq!(parsed("h"), (false, "h".into(), 80, "/".into()));
        assert_eq!(parsed("http://h"), (false, "h".into(), 80, "/".into()));
        assert_eq!(parsed("://h/x"), (false, "h".into(), 80, "/x".into()));
        assert_eq!(parsed("https://h"), (true, "h".into(), 443, "/".into()));
        assert_eq!(
            parsed("http://h:8080/a/b;p?q=1#frag"),
            (false, "h".into(), 8080, "/a/b".into())
        );
        assert_eq!(
            parsed("http://u:p@h/x"),
            (false, "h".into(), 80, "/x".into())
        );
        // A non-word character in the userinfo keeps the `@` in the host.
        assert_eq!(
            parsed("http://a.b@h/x"),
            (false, "a.b@h".into(), 80, "/x".into())
        );
        for text in [
            "HTTP://h",
            "ftp://h",
            "http://h:70000",
            "http://h:x",
            "http://[::1]/x",
            "http://h/x#a-b",
            "",
            "http://",
            "http://h:-1",
            "http://h:+1",
            "http://h:",
            "http://h#",
        ] {
            assert_eq!(Url::parse(text), Err(EINVAL), "{text}");
        }
    }

    #[test]
    fn discards_params_query_and_userinfo_but_keeps_the_path_verbatim() {
        assert_eq!(
            parsed("http://h/a/b/../c?x=1;y=2#f"),
            (false, "h".into(), 80, "/a/b/../c".into())
        );
        // A presigned URL loses its query: the target carries no `?`.
        assert_eq!(
            parsed("https://b.s3.example/k?X-Amz-Signature=abc"),
            (true, "b.s3.example".into(), 443, "/k".into())
        );
        // `;params` before the path is not a path separator.
        assert_eq!(parsed("http://h;x/y"), (false, "h".into(), 80, "/".into()));
        // A `#` inside the path ends it, and the fragment must be words.
        assert_eq!(parsed("http://h/x#f"), (false, "h".into(), 80, "/x".into()));
        // An empty path after the slash is `/`.
        assert_eq!(parsed("http://h/"), (false, "h".into(), 80, "/".into()));
    }

    #[test]
    fn port_zero_parses_and_a_trailing_slash_is_kept_in_the_path() {
        assert_eq!(parsed("http://h:0/x"), (false, "h".into(), 0, "/x".into()));
        assert_eq!(parsed("http://h/a/"), (false, "h".into(), 80, "/a/".into()));
    }

    #[test]
    fn scheme_without_slashes_is_not_a_scheme() {
        // No `://`: the whole string is the authority, so `http:x` has an
        // invalid port.
        assert_eq!(Url::parse("http:x"), Err(EINVAL));
        assert_eq!(parsed("http"), (false, "http".into(), 80, "/".into()));
    }

    #[test]
    fn userinfo_variants() {
        // user only, user with password, and a password with a dot (which
        // makes the whole userinfo alternative fail).
        assert_eq!(parsed("http://u@h/x").1, "h");
        assert_eq!(parsed("http://u:p@h/x").1, "h");
        // A `.` in the password kills the userinfo alternative, and the `:`
        // then starts a port, which fails.
        assert_eq!(Url::parse("http://u:p.q@h/x"), Err(EINVAL));
        assert_eq!(parsed("http://@h/x").1, "@h");
        // An empty password is not a userinfo either: the `:` then starts a
        // port, which fails.
        assert_eq!(Url::parse("http://u:@h/x"), Err(EINVAL));
    }

    #[test]
    fn fragment_and_remainder_rules() {
        assert_eq!(Url::parse("http://h#f#g"), Err(EINVAL));
        assert_eq!(
            Url::parse("http://h/x?q#f"),
            Ok(Url {
                tls: false,
                host: "h".into(),
                port: 80,
                target: "/x".into(),
            })
        );
        // A `?` inside the query is part of the discarded query.
        assert_eq!(parsed("http://h/x?a?b").3, "/x");
        // A `#` inside the query starts the fragment.
        assert_eq!(parsed("http://h/x?a#b").3, "/x");
    }
}
