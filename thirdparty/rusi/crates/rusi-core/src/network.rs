//! Whether a run may use the network, and how the cargo, rustc and rustup
//! commands are told that it may not.
//!
//! A run is offline with `--offline`, or when Cargo itself would be:
//! `CARGO_NET_OFFLINE`, or `net.offline` in a Cargo configuration file that
//! applies to the analysed directory. Offline means two things beyond
//! Cargo's own flag: rustup must not install a toolchain or component on its
//! own, and a missing crate or toolchain is named in the error.

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicBool, Ordering};

use anyhow::Context;
use cargo_metadata::{Metadata, MetadataCommand};

use crate::read_only::{LOCKFILE_PATH_ENV, PrivateLockfile, is_lockfile_write_error};

/// The values of `runtime.network_mode` in a report.
pub const NETWORK_MODE_DEFAULT: &str = "default";
pub const NETWORK_MODE_OFFLINE: &str = "offline";

/// Set on every command of an offline run. `RUSTUP_AUTO_INSTALL=0` keeps a
/// rustup proxy from installing the toolchain a `rust-toolchain.toml` or a
/// `+toolchain` argument names. A rustup older than 1.28 does not read it, so
/// its download servers are also pointed at a closed local port.
pub const OFFLINE_ENV: [(&str, &str); 4] = [
    ("CARGO_NET_OFFLINE", "true"),
    ("RUSTUP_AUTO_INSTALL", "0"),
    ("RUSTUP_DIST_SERVER", "http://127.0.0.1:9"),
    ("RUSTUP_UPDATE_ROOT", "http://127.0.0.1:9"),
];

/// The variable that names the toolchain rustup's proxies run.
pub(crate) const TOOLCHAIN_ENV: &str = "RUSTUP_TOOLCHAIN";

static REQUESTED: AtomicBool = AtomicBool::new(false);

/// Makes every analysis of this process offline, as `--offline` asks.
pub fn request_offline() {
    REQUESTED.store(true, Ordering::Relaxed);
}

/// Whether the analysis of `dir` runs offline.
pub fn is_offline(dir: &Path) -> bool {
    REQUESTED.load(Ordering::Relaxed)
        || configured_offline(dir, |key| std::env::var(key).ok()).unwrap_or(false)
}

/// The `runtime.network_mode` of a report.
pub fn network_mode(offline: bool) -> &'static str {
    if offline {
        NETWORK_MODE_OFFLINE
    } else {
        NETWORK_MODE_DEFAULT
    }
}

/// Applies [`OFFLINE_ENV`] to a command of an offline run.
pub fn guard(command: &mut Command, offline: bool) {
    if offline {
        command.envs(OFFLINE_ENV);
    }
}

/// What Cargo's own settings say about `net.offline` for a command run in
/// `dir`: the variable first, then the configuration files from `dir` upwards
/// and the one in the cargo home.
fn configured_offline(dir: &Path, var: impl Fn(&str) -> Option<String>) -> Option<bool> {
    if let Some(value) = var("CARGO_NET_OFFLINE") {
        return Some(value == "true");
    }
    let dir = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let cargo_home = var("CARGO_HOME")
        .filter(|value| !value.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            var("HOME")
                .or_else(|| var("USERPROFILE"))
                .map(|home| PathBuf::from(home).join(".cargo"))
        });
    dir.ancestors()
        .map(|ancestor| ancestor.join(".cargo"))
        .chain(cargo_home)
        .find_map(|config_dir| {
            // Cargo reads the extensionless file when both exist.
            let text = fs::read_to_string(config_dir.join("config"))
                .or_else(|_| fs::read_to_string(config_dir.join("config.toml")))
                .ok()?;
            net_offline_setting(&text)
        })
}

/// Reads `net.offline` from a Cargo configuration file, written as a key of
/// the `[net]` table, a dotted key or an inline table.
fn net_offline_setting(config: &str) -> Option<bool> {
    let boolean = |value: &str| match value.trim() {
        "true" => Some(true),
        "false" => Some(false),
        _ => None,
    };
    let mut table = String::new();
    let mut setting = None;
    for line in config.lines() {
        let line = line.split('#').next().unwrap_or_default().trim();
        if let Some(header) = line.strip_prefix('[') {
            table = header.trim_end_matches(']').trim().to_string();
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            continue;
        };
        let key: String = key.chars().filter(|c| !c.is_whitespace()).collect();
        let full = if table.is_empty() {
            key
        } else {
            format!("{table}.{key}")
        };
        if full == "net.offline" {
            setting = boolean(value).or(setting);
        } else if full == "net" {
            let inline = value.trim().trim_start_matches('{').trim_end_matches('}');
            for entry in inline.split(',') {
                if let Some((key, value)) = entry.split_once('=')
                    && key.trim() == "offline"
                {
                    setting = boolean(value).or(setting);
                }
            }
        }
    }
    setting
}

/// Runs `cargo metadata` with the cargo of `toolchain`, or the default one
/// when it is `None`. An `offline` run adds `--offline` and [`OFFLINE_ENV`],
/// and names the crate when that is why it failed. When cargo cannot write
/// the workspace's lock file, it runs again with a private one.
pub fn exec_metadata(
    mut command: MetadataCommand,
    toolchain: Option<&str>,
    offline: bool,
    filter_platform: Option<&str>,
) -> anyhow::Result<Metadata> {
    let mut arguments = Vec::new();
    if let Some(triple) = filter_platform {
        arguments.extend(["--filter-platform".to_string(), triple.to_string()]);
    }
    if offline {
        arguments.push("--offline".to_string());
        for (key, value) in OFFLINE_ENV {
            command.env(key, value);
        }
    }
    if let Some(toolchain) = toolchain {
        // The variable selects a toolchain only through rustup's `cargo`, and
        // `$CARGO`, which cargo sets for the programs it runs, names one
        // toolchain's own binary.
        command.cargo_path("cargo");
        command.env(TOOLCHAIN_ENV, toolchain);
    }
    command.other_options(arguments);
    let mut result = command.exec();
    if let Err(error) = &result
        && is_lockfile_write_error(&error.to_string())
    {
        let mut locate = command.clone();
        locate.no_deps().other_options(if offline {
            vec!["--offline".to_string()]
        } else {
            Vec::new()
        });
        let workspace_root = locate
            .exec()
            .context("cargo metadata failed")?
            .workspace_root
            .into_std_path_buf();
        let lockfile = PrivateLockfile::for_workspace(&workspace_root)?;
        command.env(LOCKFILE_PATH_ENV, lockfile.path());
        result = command.exec();
        if let Err(error) = &result
            && is_lockfile_write_error(&error.to_string())
        {
            anyhow::bail!(
                "cargo metadata failed: {} cannot be written, and this cargo cannot keep \
                 Cargo.lock anywhere else, which takes Cargo 1.97 or newer. Select a newer \
                 toolchain with RUSTUP_TOOLCHAIN, or add an up-to-date Cargo.lock: {error}",
                workspace_root.display()
            );
        }
    }
    result.map_err(|error| {
        match offline
            .then(|| missing_crate_message(&error.to_string()))
            .flatten()
        {
            Some(message) => anyhow::Error::new(MissingCrate(message)),
            None => anyhow::Error::new(error).context("cargo metadata failed"),
        }
    })
}

/// Cargo needs a crate that an offline run does not download.
#[derive(Debug)]
struct MissingCrate(String);

impl std::fmt::Display for MissingCrate {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl std::error::Error for MissingCrate {}

/// Whether [`exec_metadata`] failed because a crate is not there.
pub(crate) fn is_missing_crate(error: &anyhow::Error) -> bool {
    error.is::<MissingCrate>()
}

/// Fails when an offline run would need rustup to install a toolchain: the
/// one `rust-toolchain.toml` or `RUSTUP_TOOLCHAIN` selects in `dir`, or
/// `requested`.
pub fn require_toolchain(dir: &Path, requested: Option<&str>) -> anyhow::Result<()> {
    let mut command = match requested {
        Some(toolchain) => {
            let mut command = Command::new("rustup");
            command.args(["run", toolchain, "rustc", "-V"]);
            command
        }
        None => {
            let mut command = Command::new("rustc");
            command.arg("-V");
            command
        }
    };
    command.current_dir(dir);
    guard(&mut command, true);
    // A missing rustc or rustup is left for the analysis to report.
    let Ok(output) = command.output() else {
        return Ok(());
    };
    if output.status.success() {
        return Ok(());
    }
    match missing_toolchain(&String::from_utf8_lossy(&output.stderr)) {
        Some(toolchain) => Err(anyhow::anyhow!(
            "offline mode: the Rust toolchain '{toolchain}' is not installed, and rusi does not \
             install it offline. Install it with `rustup toolchain install {toolchain}` where the \
             network is allowed, or run without --offline"
        )),
        None => Ok(()),
    }
}

/// The toolchain named by rustup's "toolchain 'x' is not installed".
fn missing_toolchain(stderr: &str) -> Option<&str> {
    stderr.lines().find_map(|line| {
        let rest = line.split("toolchain '").nth(1)?;
        let (name, after) = rest.split_once('\'')?;
        after.contains("is not installed").then_some(name)
    })
}

/// A clear message for a cargo failure that happened because offline mode
/// kept cargo from fetching a crate, or `None` for any other failure.
pub fn missing_crate_message(cargo_output: &str) -> Option<String> {
    if !(cargo_output.contains("--offline") || cargo_output.contains("offline mode")) {
        return None;
    }
    const MARKERS: [&str; 5] = [
        "no matching package named `",
        "failed to download `",
        "searched package name: `",
        "failed to select a version for the requirement `",
        "failed to get `",
    ];
    let name = MARKERS.iter().find_map(|marker| {
        let rest = cargo_output.split(marker).nth(1)?;
        let name = rest.split(['`', ' ']).next()?;
        (!name.is_empty()).then_some(name)
    })?;
    Some(format!(
        "offline mode: the crate '{name}' is needed but is not in the cargo home or a vendor \
         directory, and rusi does not download it. Run `cargo fetch` where the network is \
         allowed, or run without --offline"
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn net_offline_is_read_in_every_spelling() {
        for text in [
            "[net]\noffline = true\n",
            "[ net ]\n  offline=true # why\n",
            "net.offline = true\n",
            "net = { retry = 1, offline = true }\n",
        ] {
            assert_eq!(net_offline_setting(text), Some(true), "{text:?}");
        }
        assert_eq!(net_offline_setting("[net]\noffline = false\n"), Some(false));
        for text in [
            "",
            "[http]\noffline = true\n",
            "# net.offline = true\n",
            "[net]\nretry = 2\n",
        ] {
            assert_eq!(net_offline_setting(text), None, "{text:?}");
        }
    }

    #[test]
    fn the_nearest_setting_wins_and_the_variable_wins_over_files() {
        let root = std::env::temp_dir().join(format!("rusi-network-{}", std::process::id()));
        let _ = fs::remove_dir_all(&root);
        let home = root.join("home");
        let project = root.join("project");
        for dir in [&home, &project.join(".cargo")] {
            fs::create_dir_all(dir).unwrap();
        }
        fs::write(home.join("config.toml"), "[net]\noffline = true\n").unwrap();
        let env = |net: Option<&str>| {
            let home = home.display().to_string();
            let net = net.map(str::to_string);
            move |key: &str| match key {
                "CARGO_HOME" => Some(home.clone()),
                "CARGO_NET_OFFLINE" => net.clone(),
                _ => None,
            }
        };
        assert_eq!(configured_offline(&project, env(None)), Some(true));
        fs::write(
            project.join(".cargo/config.toml"),
            "[net]\noffline = false\n",
        )
        .unwrap();
        assert_eq!(configured_offline(&project, env(None)), Some(false));
        assert_eq!(configured_offline(&project, env(Some("true"))), Some(true));
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn a_guarded_command_forbids_installs_and_downloads() {
        let mut command = Command::new("cargo");
        guard(&mut command, false);
        assert_eq!(command.get_envs().count(), 0);
        guard(&mut command, true);
        let set: Vec<_> = command
            .get_envs()
            .map(|(key, value)| (key.to_str().unwrap(), value.unwrap().to_str().unwrap()))
            .collect();
        assert!(set.contains(&("CARGO_NET_OFFLINE", "true")));
        assert!(set.contains(&("RUSTUP_AUTO_INSTALL", "0")));
    }

    #[test]
    fn missing_crates_and_toolchains_are_named() {
        let crate_error = "error: no matching package named `cdxcanary-dep` found\n\
                           note: offline mode (via `--offline`) can sometimes";
        assert!(
            missing_crate_message(crate_error)
                .unwrap()
                .contains("'cdxcanary-dep'")
        );
        let download = "error: failed to download `cdxcanary-dep v1.0.0`\n\
                        Caused by: attempting to make an HTTP request, but --offline was specified";
        assert!(
            missing_crate_message(download)
                .unwrap()
                .contains("'cdxcanary-dep'")
        );
        assert_eq!(missing_crate_message("error: could not compile `x`"), None);
        assert_eq!(
            missing_toolchain("error: toolchain '1.50.0-x86_64' is not installed"),
            Some("1.50.0-x86_64")
        );
        assert_eq!(missing_toolchain("error: unrelated"), None);
    }
}
