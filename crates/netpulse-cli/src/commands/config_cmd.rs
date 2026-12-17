//! `netpulse config`: show the effective configuration, its path, or write a
//! default file.
//!
//! NetPulse never writes configuration unless the user asks. `--init` refuses to
//! replace an existing file unless `--force` is also given.

use serde_json::json;

use netpulse_core::Result;
use netpulse_core::config::Config;
use netpulse_core::error::CoreError;

use crate::commands::Context;

/// Runs the command and returns its exit code.
pub fn run(context: &Context, path_only: bool, init: bool, force: bool) -> Result<u8> {
    let theme = &context.theme;

    if path_only {
        if context.json() {
            context.emit_json(
                "config",
                json!({
                    "path": context.config_path.display().to_string(),
                    "exists": context.config_existed,
                }),
            );
        } else {
            println!("{}", context.config_path.display());
        }
        return Ok(0);
    }

    if init {
        if context.config_existed && !force {
            return Err(CoreError::Config {
                message: format!(
                    "{} already exists; pass --force to replace it",
                    context.config_path.display()
                ),
            });
        }
        Config::default().save_to(&context.config_path)?;
        if context.json() {
            context.emit_json(
                "config",
                json!({
                    "written": context.config_path.display().to_string(),
                    "replaced": context.config_existed,
                }),
            );
        } else {
            println!(
                "{} wrote default configuration to {}",
                theme.paint(crate::theme::Tone::Green, "✓"),
                context.config_path.display()
            );
        }
        return Ok(0);
    }

    if context.json() {
        context.emit_json(
            "config",
            json!({
                "path": context.config_path.display().to_string(),
                "exists": context.config_existed,
                "config": context.config,
            }),
        );
        return Ok(0);
    }

    context.header();
    println!("{}", theme.heading("configuration"));
    print_row("path", &context.config_path.display().to_string());
    print_row(
        "source",
        if context.config_existed {
            "file"
        } else {
            "defaults (no file found)"
        },
    );
    println!();
    print!("{}", context.config.to_toml()?);
    Ok(0)
}

fn print_row(label: &str, value: &str) {
    println!("{:10}{value}", format!("{label} "));
}
