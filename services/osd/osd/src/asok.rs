// SPDX-License-Identifier: LGPL-3.0-only
// SPDX-FileCopyrightText: 2026 croit GmbH
// SPDX-FileContributor: Martin Verges, croit GmbH
// SPDX-FileContributor: Igor Fedotov, croit GmbH
// SPDX-FileContributor: Mahamudur Rahaman Sajib, croit GmbH
//! The OSD's admin socket (`/var/run/ceph/<cluster>-osd.<id>.asok`, spec/ops-observability.md 1): the shared classic
//! server (crate `asok`: bind/stale-socket handling, accept loop, request parse, length-prefixed reply, worker
//! ownership) with the OSD's command output and its helper-thread placement. Only the command handlers live here and in
//! [`crate::tell`].
use crate::tell::Out;
use std::path::Path;
use std::sync::Arc;

/// `(result, message, output)` of an OSD command.
pub(crate) type CmdResult = asok::CmdResult<Out>;
pub(crate) type AsokRx = asok::AsokRx<Out>;
pub(crate) type Server = asok::AsokServer<Out>;
#[cfg(test)]
pub(crate) use asok::render;
pub(crate) use asok::{format_bytes, mode, pretty, wants_compact};

/// A running admin socket of this daemon: drop ends and joins its worker threads and removes the socket file.
#[derive(Debug)]
pub struct AdminSocket {
    _server: Server,
}

impl AdminSocket {
    /// Bind `path` with the mode the effective config sets and serve its commands from the control core of `osd`.
    ///
    /// `admin_socket_mode` (stock: a `str` whose type-zero default is empty = this daemon's `0660`) is the local
    /// setting above the mon config fetched at boot. A value that is no octal mode is an error naming the option and
    /// creates no socket.
    pub fn start<B: crate::Backend>(osd: &mut crate::Osd<B>, path: &Path) -> std::io::Result<Self> {
        let mode = configured_mode(osd.config())?;
        let (server, rx) = asok::start(path, mode, env())?;
        osd.attach_asok(rx);
        Ok(Self { _server: server })
    }
}

/// The socket mode of the effective config: `admin_socket_mode` (stock: a `str` whose type-zero default is empty =
/// this daemon's `0660`), the local setting above the mon config fetched at boot.
fn configured_mode(conf: &crate::config::ConfigDb) -> std::io::Result<u32> {
    let text = conf
        .get("admin_socket_mode")
        .or_else(|| {
            crate::monboot::boot()
                .get("admin_socket_mode")
                .map(String::as_str)
        })
        .unwrap_or_default();
    mode(text).map_err(|e| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            format!("admin_socket_mode {text:?}: {e}"),
        )
    })
}

/// The OSD's command output: counter documents are serialized by its own snapshot builder.
impl asok::CmdOutput for Out {
    fn render(self, compact: bool) -> Vec<u8> {
        Out::render(self, compact)
    }
}

/// Bind `path` with `mode` for the crate's tests (the daemon goes through [`AdminSocket::start`]).
#[cfg(test)]
pub(crate) fn start(path: &Path, mode: u32) -> std::io::Result<(Server, AsokRx)> {
    asok::start(path, mode, env())
}

/// Texts and thread placement of this daemon's server: every worker moves off the cores' CPUs
/// ([`crate::helper_thread_start`]) and a command cut off by shutdown says which daemon stopped.
fn env() -> asok::Env {
    asok::Env::new("croit-flashstore-osd", "osd is shutting down")
        .with_thread_start(Arc::new(crate::helper_thread_start))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `admin_socket_mode` reaches the socket through the config: a configured octal mode is the created socket's
    /// mode, the stock default (empty) keeps `0660`, and a value that is no octal mode is an error naming the option
    /// that creates no socket (the path stays absent).
    #[test]
    fn the_admin_socket_mode_comes_from_the_config() {
        use crate::config::{ConfigDb, Level};
        use std::os::unix::fs::PermissionsExt as _;
        let d = std::env::temp_dir().join(format!("asok-osd-conf-mode-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir(&d).unwrap();
        let p = d.join("osd.asok");
        let conf = |v: &str| {
            let mut c = ConfigDb::default();
            c.set(Level::Cmdline, "admin_socket_mode", v).unwrap();
            c
        };
        let mode_of = |p: &Path| std::fs::metadata(p).unwrap().permissions().mode() & 0o7777;
        let (srv, _rx) = start(&p, configured_mode(&conf("0600")).unwrap()).unwrap();
        assert_eq!(mode_of(&p), 0o600);
        drop(srv);
        assert!(
            std::fs::symlink_metadata(&p).is_err(),
            "the dropped socket left its path"
        );
        // the schema default is empty: today's 0660
        let (srv, _rx) = start(&p, configured_mode(&ConfigDb::default()).unwrap()).unwrap();
        assert_eq!(mode_of(&p), 0o660);
        drop(srv);
        // no octal mode: an error naming the option, no socket created
        let e = configured_mode(&conf("rw-rw----")).unwrap_err();
        assert!(
            e.to_string().contains("admin_socket_mode"),
            "the error must name the option: {e}"
        );
        assert!(
            std::fs::symlink_metadata(&p).is_err(),
            "an invalid mode created a socket"
        );
        std::fs::remove_dir(d).unwrap();
    }

    /// A command's output is rendered by the OSD's own formatter (counter documents included): the shared server never
    /// sees the OSD's output type.
    #[test]
    fn osd_output_renders_through_the_shared_trait() {
        let pretty_body = render(
            "{}",
            (
                0,
                String::new(),
                Out::Json(serde_json::json!({"osd": {"op": 1}})),
            ),
        );
        assert_eq!(pretty_body, b"{\n  \"osd\": {\n    \"op\": 1\n  }\n}\n");
        let compact = render(
            r#"{"format":"json"}"#,
            (
                0,
                String::new(),
                Out::Json(serde_json::json!({"osd": {"op": 1}})),
            ),
        );
        assert_eq!(compact, br#"{"osd":{"op":1}}"#);
        // An error reply with no output carries no body.
        assert_eq!(
            render("{}", (-22, "bad".into(), Out::default())),
            b"ERROR: (22) Invalid argument\nbad\n"
        );
    }
}
