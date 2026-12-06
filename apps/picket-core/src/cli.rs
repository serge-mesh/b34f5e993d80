//! The command line (core.md §13).
//!
//! ```text
//! picket-core init [--data-dir DIR] [--web-port N] [--edge-port N] [--lanca-zones Z,…]
//! picket-core run [--data-dir DIR]
//! picket-core identity [--data-dir DIR]
//! picket-core probe URL --expect-identity SHA256:…
//! picket-core passwd [--data-dir DIR] [--generate]
//! picket-core edges add [--data-dir DIR] --name N --key SHA256:… [--platform unifi|debian]
//! picket-core backup [--data-dir DIR] --output FILE
//! picket-core recover [--data-dir DIR] --archive FILE
//! picket-core check-feed [--format FORMAT] [--strict-hostnames] FILE
//! picket-core openapi
//! ```

use std::io::{BufRead, IsTerminal, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use clap::{Parser, Subcommand};

use crate::error::ExitError;

pub const DEFAULT_DATA_DIR: &str = "/var/lib/picket-core";

#[derive(Debug, Parser)]
#[command(
    name = "picket-core",
    version = picket_api::release_version(),
    about = "Picket's management app"
)]
pub struct Cli {
    #[command(subcommand)]
    pub cmd: Cmd,
}

#[derive(Debug, Clone, clap::Args)]
pub struct DataDir {
    /// The data directory.
    #[arg(long, env = "PICKET_CORE_DATA_DIR", default_value = DEFAULT_DATA_DIR)]
    pub data_dir: PathBuf,
}

#[derive(Debug, Subcommand)]
pub enum Cmd {
    /// Create an instance: identity, LAN CA, core.db, the first admin password.
    Init {
        #[command(flatten)]
        dir: DataDir,
        /// `web.port` (default 8443).
        #[arg(long)]
        web_port: Option<u16>,
        /// Additional reachable IP literals, comma-separated (default none).
        #[arg(long, value_delimiter = ',')]
        web_addresses: Option<Vec<String>>,
        /// `edge_api.port` (default 7443).
        #[arg(long)]
        edge_port: Option<u16>,
        /// `lanca.zones`, comma-separated (default home.arpa).
        #[arg(long, value_delimiter = ',')]
        lanca_zones: Option<Vec<String>>,
    },
    /// The service entry point; refuses to start without the marker.
    Run {
        #[command(flatten)]
        dir: DataDir,
        /// Tests only: bind every port to 0 instead of the configured ones (the bound addresses
        /// are in the start log line), so parallel test runs never race for a port.
        #[arg(long, hide = true)]
        any_port: bool,
    },
    /// Print core's identity fingerprint, offline.
    Identity {
        #[command(flatten)]
        dir: DataDir,
    },
    /// Connect to a core's edge port and compare its identity (exit 0 match, 3 another identity,
    /// 4 no TLS server certificate seen).
    Probe {
        /// `https://<ip>:7443`
        url: String,
        #[arg(long)]
        expect_identity: String,
    },
    /// Set a new admin password, offline (recovery). Reads it from the terminal (twice) or one
    /// line of stdin.
    Passwd {
        #[command(flatten)]
        dir: DataDir,
        /// Generate a random password and print it.
        #[arg(long)]
        generate: bool,
    },
    /// Write a backup of the instance, offline (core stopped): a .tar.zst file holding key
    /// material, to keep as private as the data directory (decision record 0240).
    Backup {
        #[command(flatten)]
        dir: DataDir,
        /// The file to write; it must not exist.
        #[arg(long)]
        output: PathBuf,
    },
    /// Validate a backup and accept it to replace the instance, offline (core stopped): the next
    /// `picket-core run` installs it, keeping the state it replaces for 7 days (decision record
    /// 0240). Exits 1, changing nothing, when the backup is refused.
    Recover {
        #[command(flatten)]
        dir: DataDir,
        /// The backup file (`picket-core backup`, or Settings → Backup in the UI).
        #[arg(long)]
        archive: PathBuf,
    },
    /// Manage edges offline.
    Edges {
        #[command(subcommand)]
        cmd: EdgesCmd,
    },
    /// Read a feed offline with the ingestion parser and print its parse summary.
    CheckFeed {
        file: PathBuf,
        /// The input format.
        #[arg(long, default_value = "adblock", value_parser = parse_feed_format)]
        format: picket_rules::formats::Format,
        /// Require IDNA2008 for literal hostnames.
        #[arg(long)]
        strict_hostnames: bool,
    },
    /// Print the UI API's OpenAPI document (as `/api/ui/v1/openapi.json` serves it) to stdout,
    /// without an instance: `ui/scripts/update-openapi.sh` writes `ui/src/api/openapi.json` from it.
    Openapi,
}

#[derive(Debug, Subcommand)]
pub enum EdgesCmd {
    /// Register an edge by name and key (from `picket-edge key`).
    Add {
        #[command(flatten)]
        dir: DataDir,
        #[arg(long)]
        name: String,
        #[arg(long)]
        key: String,
        #[arg(long, default_value = "unifi")]
        platform: String,
    },
}

fn parse_feed_format(name: &str) -> Result<picket_rules::formats::Format, String> {
    serde_json::from_value(serde_json::Value::String(name.into())).map_err(|e| e.to_string())
}

/// Runs a command; `Ok` exits 0.
pub fn dispatch(cli: Cli) -> Result<(), ExitError> {
    dispatch_with_modules(cli, Default::default())
}

fn dispatch_with_modules(cli: Cli, modules: crate::modules::Catalogues) -> Result<(), ExitError> {
    match cli.cmd {
        Cmd::Init {
            dir,
            web_port,
            web_addresses,
            edge_port,
            lanca_zones,
        } => {
            let out = crate::instance::init(&crate::instance::InitOptions {
                data_dir: dir.data_dir.clone(),
                web_port,
                web_addresses,
                edge_port,
                lanca_zones,
            })?;
            let mut o = std::io::stdout().lock();
            #[expect(clippy::let_underscore_must_use, reason = "best-effort CLI output write")]
            let _ = writeln!(o, "Created a picket-core instance in {}", dir.data_dir.display());
            if out.restarted {
                #[expect(clippy::let_underscore_must_use, reason = "best-effort CLI output write")]
                let _ = writeln!(o, "(an interrupted init was cleaned up first)");
            }
            #[expect(clippy::let_underscore_must_use, reason = "best-effort CLI output write")]
            let _ = writeln!(
                o,
                "Identity: {}{}",
                out.fingerprint,
                if out.identity_preplaced {
                    " (pre-placed)"
                } else {
                    ""
                }
            );
            #[expect(clippy::let_underscore_must_use, reason = "best-effort CLI output write")]
            let _ = writeln!(
                o,
                "First admin password (user admin), shown once; also in {}:",
                dir.data_dir.join(crate::instance::INITIAL_PASSWORD).display()
            );
            #[expect(clippy::let_underscore_must_use, reason = "best-effort CLI output write")]
            let _ = writeln!(o, "{}", out.password);
            Ok(())
        }
        Cmd::Run { dir, any_port } => {
            reexec_with_env(&dir.data_dir)?;
            let rt = runtime()?;
            let stopped = rt.block_on(crate::run::run_with_modules(dir.data_dir, any_port, modules))?;
            // Every task and blocking job of this run ends (or is given up on) before a restart
            // replaces the process.
            rt.shutdown_timeout(RUNTIME_SHUTDOWN);
            match stopped {
                crate::run::Stopped::Signal => Ok(()),
                crate::run::Stopped::Restart => Err(crate::run::reexec()),
            }
        }
        Cmd::Identity { dir } => {
            let fp =
                crate::identity::fingerprint_from_cert_file(&crate::identity::identity_dir(&dir.data_dir))
                    .map_err(|e| {
                        ExitError::new(1, format!("no identity in {}: {e:#}", dir.data_dir.display()))
                    })?;
            println!("{fp}");
            Ok(())
        }
        Cmd::Probe { url, expect_identity } => {
            if picket_api::ids::parse_fingerprint(&expect_identity).is_none() {
                return Err(ExitError::new(
                    2,
                    "--expect-identity must be a SHA256:… fingerprint",
                ));
            }
            let r = runtime()?.block_on(crate::edge_api::probe(
                &url,
                &expect_identity,
                Duration::from_secs(10),
            ));
            match &r {
                crate::edge_api::ProbeResult::Match => println!("match: {expect_identity}"),
                crate::edge_api::ProbeResult::Other(fp) => eprintln!("another identity: {fp}"),
                crate::edge_api::ProbeResult::NoCert(why) => {
                    eprintln!("no TLS server certificate seen: {why}")
                }
            }
            match r.exit_code() {
                0 => Ok(()),
                c => Err(ExitError::new(c, String::new())),
            }
        }
        Cmd::Passwd { dir, generate } => passwd(&dir.data_dir, generate),
        Cmd::Backup { dir, output } => backup(&dir.data_dir, &output),
        Cmd::Recover { dir, archive } => recover(&dir.data_dir, &archive, &modules),
        Cmd::Edges {
            cmd:
                EdgesCmd::Add {
                    dir,
                    name,
                    key,
                    platform,
                },
        } => edges_add(&dir.data_dir, &name, &key, &platform, &modules),
        Cmd::CheckFeed {
            file,
            format,
            strict_hostnames,
        } => {
            use picket_rules::formats::{DomainsAs, ParseConfig, parse_feed};
            let mut cfg = ParseConfig::new(format, DomainsAs::Exact, jiff::Timestamp::now());
            cfg.strict_hostnames = strict_hostnames;
            let mut notices = picket_rules::formats::ParseStats::default();
            let mut stats = parse_feed(
                || std::fs::File::open(&file).map(std::io::BufReader::new),
                &cfg,
                |entry| {
                    if let Some(reason) = crate::psl::rule_notice(&entry.rule) {
                        notices.notice(entry.line_no, reason, &entry.raw);
                    }
                },
            )
            .map_err(|e| ExitError::failed(format!("{}: {e}", file.display())))?;
            // These reasons are distinct from the parser's own notices.
            stats.notices.extend(notices.notices);
            stats.notice_samples.extend(notices.notice_samples);
            stats.notice_samples.sort_by_key(|sample| sample.line_no);
            stats
                .notice_samples
                .truncate(picket_rules::formats::MAX_NOTICE_SAMPLES);
            let mut summary = serde_json::json!(&stats);
            if stats.notices.contains_key("UndelegatedTld") {
                summary["root_snapshot"] = crate::psl::root_version().into();
            }
            if stats.notices.contains_key("UnknownPublicSuffix") {
                summary["suffix_snapshot"] = crate::psl::suffix_version().into();
            }
            let mut output = std::io::stdout().lock();
            serde_json::to_writer(&mut output, &summary).map_err(|e| ExitError::failed(e.to_string()))?;
            writeln!(output).map_err(|e| ExitError::failed(e.to_string()))?;
            if stats.errors > 0 {
                return Err(ExitError::failed(format!("{} parse errors", stats.errors)));
            }
            Ok(())
        }
        Cmd::Openapi => {
            let mut o = std::io::stdout().lock();
            o.write_all(crate::web::openapi::document_pretty().as_bytes())
                .and_then(|()| o.flush())
                .map_err(|e| ExitError::new(1, format!("write the document: {e}")))
        }
    }
}

/// How long a stopping run waits for its tasks and blocking jobs.
const RUNTIME_SHUTDOWN: std::time::Duration = std::time::Duration::from_secs(10);

fn runtime() -> Result<tokio::runtime::Runtime, ExitError> {
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .thread_name("picket-core")
        .build()
        .map_err(|e| ExitError::new(1, format!("cannot start the runtime: {e}")))
}

/// SQLite spills to `<data_dir>/tmp` (`SQLITE_TMPDIR`) and glibc keeps two arenas
/// (`MALLOC_ARENA_MAX=2`, security.md §4). The units set both; when either is missing (a manual
/// start), `run` re-executes itself once with them set, since both are read at process start.
fn reexec_with_env(data_dir: &Path) -> Result<(), ExitError> {
    use std::os::unix::process::CommandExt;
    let tmp = data_dir.join("tmp");
    let want_tmp = tmp.to_string_lossy().into_owned();
    let tmp_ok = std::env::var("SQLITE_TMPDIR").is_ok_and(|v| v == want_tmp);
    let arena_ok = std::env::var_os("MALLOC_ARENA_MAX").is_some();
    if (tmp_ok && arena_ok) || std::env::var_os("PICKET_CORE_REEXEC").is_some() {
        return Ok(());
    }
    // Without the marker there is nothing to re-execute for: report it now.
    crate::instance::require_marker(data_dir)?;
    let exe = std::env::current_exe().map_err(|e| ExitError::new(1, format!("current_exe: {e}")))?;
    let mut cmd = std::process::Command::new(exe);
    cmd.args(std::env::args_os().skip(1))
        .env("PICKET_CORE_REEXEC", "1")
        .env("SQLITE_TMPDIR", &want_tmp);
    if !arena_ok {
        cmd.env("MALLOC_ARENA_MAX", "2");
    }
    let err = cmd.exec();
    Err(ExitError::new(
        1,
        format!("cannot re-execute with SQLITE_TMPDIR set: {err}"),
    ))
}

fn read_password_tty() -> Result<String, ExitError> {
    let read_hidden = |prompt: &str| -> Result<String, ExitError> {
        eprint!("{prompt}");
        #[expect(clippy::let_underscore_must_use, reason = "best-effort prompt flush")]
        let _ = std::io::stderr().flush();
        let stdin = std::io::stdin();
        let old = rustix::termios::tcgetattr(&stdin)
            .map_err(|e| ExitError::new(1, format!("disable terminal echo: {e}")))?;
        let mut quiet = old.clone();
        quiet.local_modes.remove(rustix::termios::LocalModes::ECHO);
        rustix::termios::tcsetattr(&stdin, rustix::termios::OptionalActions::Now, &quiet)
            .map_err(|e| ExitError::new(1, format!("disable terminal echo: {e}")))?;
        let mut line = String::new();
        let r = stdin.lock().read_line(&mut line);
        #[expect(clippy::let_underscore_must_use, reason = "best-effort terminal echo restore")]
        let _ = rustix::termios::tcsetattr(&stdin, rustix::termios::OptionalActions::Now, &old);
        eprintln!();
        r.map_err(|e| ExitError::new(1, format!("read the password: {e}")))?;
        Ok(line.trim_end_matches(['\n', '\r']).to_string())
    };
    let a = read_hidden("New admin password: ")?;
    let b = read_hidden("Again: ")?;
    if a != b {
        return Err(ExitError::new(1, "the passwords differ; nothing was changed"));
    }
    Ok(a)
}

fn passwd(data_dir: &Path, generate: bool) -> Result<(), ExitError> {
    crate::instance::require_marker(data_dir)?;
    let _lock = crate::instance::lock_data_dir(data_dir)?;
    crate::db::schema::check_databases(data_dir)?;
    let pw = if generate {
        crate::util::random_password(crate::instance::PASSWORD_LEN)
    } else if std::io::stdin().is_terminal() {
        read_password_tty()?
    } else {
        let mut line = String::new();
        std::io::stdin()
            .lock()
            .read_line(&mut line)
            .map_err(|e| ExitError::new(1, format!("read the password: {e}")))?;
        line.trim_end_matches(['\n', '\r']).to_string()
    };
    crate::web::auth::check_new_password(&pw)
        .map_err(|e| ExitError::new(1, format!("{e}; nothing was changed")))?;
    let hash = crate::web::auth::hash_password(&pw).map_err(|e| ExitError::new(1, format!("{e:#}")))?;
    let opts = crate::db::DbOptions::core(data_dir);
    let conn = crate::db::open_connection(&opts, 2048).map_err(|e| ExitError::new(1, format!("{e:#}")))?;
    conn.execute(
        "INSERT INTO ui_account(name, password_argon2id, changed_at) VALUES (?1, ?2, ?3)
         ON CONFLICT(name) DO UPDATE SET password_argon2id = excluded.password_argon2id, changed_at = excluded.changed_at",
        rusqlite::params![crate::instance::ADMIN, hash, crate::util::now_ts()],
    )
    .map_err(|e| ExitError::new(1, format!("cannot store the password: {e}")))?;
    if let Err(e) = conn.execute(
        "INSERT INTO config_changes(at, source_ip, entity, entity_id, diff_json) VALUES (?1, NULL, 'account', ?2, ?3)",
        rusqlite::params![crate::util::now_ts(), crate::instance::ADMIN, r#"{"op":"update","password":"<redacted>","source":"cli"}"#],
    ) {
        eprintln!("warning: cannot record password change in config_changes: {e}");
    }
    crate::web::auth::remove_initial_password(data_dir);
    if generate {
        println!("{pw}");
    } else {
        eprintln!("The admin password was changed.");
    }
    Ok(())
}

fn backup(data_dir: &Path, output: &Path) -> Result<(), ExitError> {
    use std::os::unix::fs::OpenOptionsExt;
    crate::instance::require_marker(data_dir)?;
    let _lock = crate::instance::lock_data_dir(data_dir)?;
    // core.db alone: a backup leaves metrics.db out.
    crate::db::schema::check_core(data_dir)?;
    let snap = crate::recovery::backup::snapshot(&crate::recovery::backup::Origin {
        data_dir: data_dir.to_path_buf(),
        store_root: data_dir.to_path_buf(),
        core: None,
    })
    .map_err(|e| ExitError::failed(format!("cannot take the backup: {e:#}")))?;
    let f = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(output)
        .map_err(|e| ExitError::failed(format!("cannot create {}: {e}", output.display())))?;
    let written = (|| -> anyhow::Result<u64> {
        let mut w = std::io::BufWriter::with_capacity(256 * 1024, f);
        let n = snap.write(&mut w)?;
        let f = w.into_inner().map_err(std::io::IntoInnerError::into_error)?;
        f.sync_all()?;
        // The file's name too, before success is reported.
        let parent = output
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(Path::new("."));
        crate::util::fsync_dir(parent)?;
        Ok(n)
    })();
    match written {
        Ok(n) => {
            println!(
                "Wrote {} ({} MiB): instance {}, {} files. It holds core's keys and secrets.key: keep it as private as the data directory.",
                output.display(),
                n >> 20,
                snap.manifest.instance_id,
                snap.manifest.entries
            );
            Ok(())
        }
        Err(e) => {
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort removal of a partial file"
            )]
            let _ = std::fs::remove_file(output);
            Err(ExitError::failed(format!(
                "cannot write {}: {e:#}",
                output.display()
            )))
        }
    }
}

fn recover(data_dir: &Path, archive: &Path, modules: &crate::modules::Catalogues) -> Result<(), ExitError> {
    crate::instance::require_marker(data_dir)?;
    let _lock = crate::instance::lock_data_dir(data_dir)?;
    let fail = |e: anyhow::Error| ExitError::failed(format!("{e:#}"));
    let mut st = crate::recovery::read_state(data_dir).map_err(fail)?;
    if let Some(op) = st.current.as_ref().filter(|o| !o.phase.is_final()) {
        return Err(ExitError::failed(format!(
            "recovery {} is under way ({:?}); start core to let it finish",
            op.id, op.phase
        )));
    }
    let size = std::fs::metadata(archive)
        .map_err(|e| ExitError::failed(format!("cannot read {}: {e}", archive.display())))?
        .len();
    // Recorded once its validation ends: a recover that stops midway leaves only its candidate,
    // which the next start removes, and nothing for that start to resume.
    let mut op = crate::recovery::Operation::new(crate::recovery::new_id(), "cli", size);
    let out = crate::recovery::candidate_dir(data_dir, &op.id);
    let margins = (crate::recovery::DISK_MARGIN_FLOOR, crate::recovery::DISK_MARGIN);
    let mut room = |more: u64| -> Result<(), crate::recovery::archive::Refusal> {
        let m = crate::recovery::margin_for(more, margins);
        if crate::recovery::has_room(data_dir, more, m) {
            Ok(())
        } else {
            Err(crate::recovery::archive::Refusal::Disk(m >> 20))
        }
    };
    let r = crate::recovery::candidate::validate(archive, &out, &Default::default(), modules, &mut room);
    let accepted = match r {
        Ok(m) => {
            op.backup = Some(crate::recovery::BackupInfo {
                created_at: m.created_at,
                core_version: m.core_version,
                instance_id: m.instance_id,
                fingerprint: m.fingerprint,
                files: m.entries,
                bytes: m.bytes,
            });
            op.accepted_at = Some(crate::util::now_ts());
            op.phase = crate::recovery::Phase::Accepted;
            true
        }
        Err(e) => {
            op.error = Some(e.to_string());
            op.phase = crate::recovery::Phase::Rejected;
            op.finished_at = Some(crate::util::now_ts());
            #[expect(
                clippy::let_underscore_must_use,
                reason = "best-effort removal of a refused candidate"
            )]
            let _ = crate::recovery::remove_any(&out);
            false
        }
    };
    op.updated_at = crate::util::now_ts();
    st.settle();
    st.current = Some(op.clone());
    st.settle();
    crate::recovery::write_state(data_dir, &st).map_err(fail)?;
    // `recovery/` may come from an earlier, interrupted run that never synced its entry here.
    crate::util::fsync_dir(data_dir).map_err(fail)?;
    if accepted {
        println!(
            "Accepted the backup of instance {} taken {}. The next start of core installs it \
             (systemctl restart picket-core, or picket-core run) and keeps the state it replaces for 7 days.",
            op.backup.as_ref().map_or("?", |b| b.instance_id.as_str()),
            op.backup.as_ref().map_or("?", |b| b.created_at.as_str()),
        );
        Ok(())
    } else {
        Err(ExitError::failed(format!(
            "the backup was refused; nothing changed: {}",
            op.error.unwrap_or_default()
        )))
    }
}

fn edges_add(
    data_dir: &Path,
    name: &str,
    key: &str,
    platform: &str,
    modules: &crate::modules::Catalogues,
) -> Result<(), ExitError> {
    crate::instance::require_marker(data_dir)?;
    let _lock = crate::instance::lock_data_dir(data_dir)?;
    crate::db::schema::check_databases(data_dir)?;
    let platform: picket_api::edge_config::Platform =
        serde_json::from_value(serde_json::Value::String(platform.into()))
            .map_err(|_| ExitError::new(2, "--platform is unifi or debian"))?;
    let key = crate::edges::normalize_key(key).map_err(|e| ExitError::new(2, e.to_string()))?;
    let edge = crate::config::model::EdgeDef {
        name: name.into(),
        key: key.clone(),
        platform,
        ..Default::default()
    };
    let opts = crate::db::DbOptions::core(data_dir);
    let mut conn =
        crate::db::open_connection(&opts, 2048).map_err(|e| ExitError::new(1, format!("{e:#}")))?;
    let body = serde_json::to_value(&edge).map_err(|e| ExitError::new(1, e.to_string()))?;
    let out = crate::config::store::with_tx(&mut conn, |tx| {
        let out = crate::config::store::apply_selected(
            tx,
            crate::config::model::EntityKind::Edge,
            crate::config::Op::Create(body),
            &crate::config::Actor::cli(),
            Default::default(),
            modules,
        )?;
        tx.execute("DELETE FROM edge_pending WHERE key_sha256 = ?1", [&key])?;
        Ok(out)
    })
    .map_err(|e| ExitError::new(1, format!("cannot add the edge: {e}")))?;
    println!("{}", out.id);
    Ok(())
}

/// Run the full CLI with the catalogues linked by the application.
pub fn main_with_modules(modules: crate::modules::Catalogues) -> std::process::ExitCode {
    // Everything core creates holds the argon2 hash, configuration, secrets or logs: owner-only,
    // whatever umask the process was started with (a container, a manual start). Directories
    // get 0750 explicitly where they are created (security.md §4, storage.md §2).
    rustix::process::umask(rustix::fs::Mode::from_raw_mode(0o077));
    let filter = tracing_subscriber::EnvFilter::try_from_env("PICKET_CORE_LOG")
        .unwrap_or_else(|_| tracing_subscriber::EnvFilter::new("info"));
    #[expect(
        clippy::let_underscore_must_use,
        reason = "global tracing subscriber may already be initialized"
    )]
    let _ = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_writer(std::io::stderr)
        .try_init();
    let cli = Cli::parse();
    match dispatch_with_modules(cli, modules) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(e) => {
            if !e.message.is_empty() {
                eprintln!("picket-core: {}", e.message);
            }
            std::process::ExitCode::from(e.code)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_flag_uses_release_version() {
        let err = Cli::try_parse_from(["picket-core", "--version"]).unwrap_err();
        assert_eq!(err.kind(), clap::error::ErrorKind::DisplayVersion);
        assert_eq!(
            err.to_string(),
            format!("picket-core {}\n", picket_api::release_version())
        );
    }
}
