//! `gdk update` — unified multi-component updater (`--engine`, `--desktop`, `--plugins`, `--self`).

use crate::RuntimeContext;
use crate::commands::{desktop, engine, self_cmd};
use crate::http::resolve_auth_token;
use crate::output::CliError;
use crate::schema::{ComponentUpdateResult, UpdatePayload};

pub fn dispatch(
    ctx: &RuntimeContext,
    want_engine: bool,
    want_desktop: bool,
    want_plugins: bool,
    want_self: bool,
) -> Result<(), CliError> {
    let explicit = want_engine || want_desktop || want_plugins || want_self;
    let do_engine = !explicit || want_engine;
    let do_desktop = !explicit || want_desktop;
    let do_plugins = !explicit || want_plugins;
    let do_self = !explicit || want_self;

    let mut results = Vec::new();
    let has_auth = resolve_auth_token(&ctx.layout).is_some();

    if do_engine {
        if !has_auth && !explicit {
            results.push(ComponentUpdateResult {
                component: "engine".to_string(),
                status: "skipped".to_string(),
                previous_version: engine::resolve_active_engine(ctx).map(|a| a.version),
                new_version: None,
                detail: "not signed in (set GDK_API_KEY or sign in with GDK)".to_string(),
            });
        } else {
            results.push(update_engine(ctx)?);
        }
    }

    if do_desktop {
        if !has_auth && !explicit {
            results.push(ComponentUpdateResult {
                component: "desktop".to_string(),
                status: "skipped".to_string(),
                previous_version: desktop::resolve_active_desktop(ctx).map(|a| a.version),
                new_version: None,
                detail: "not signed in (set GDK_API_KEY or sign in with GDK)".to_string(),
            });
        } else {
            results.push(update_desktop(ctx)?);
        }
    }

    if do_plugins {
        match crate::commands::plugins::update_plugins(ctx, None) {
            Ok(res) => {
                let updated = res.updates.iter().filter(|u| u.status == "updated").count();
                let total = res.updates.len();
                let status = if updated > 0 { "updated" } else { "up_to_date" };
                let detail = if total == 0 {
                    "no installed plugins".to_string()
                } else if updated > 0 {
                    format!("updated {updated} of {total} installed plugin(s)")
                } else {
                    format!("all {total} installed plugin(s) are up to date")
                };
                results.push(ComponentUpdateResult {
                    component: "plugins".to_string(),
                    status: status.to_string(),
                    previous_version: None,
                    new_version: None,
                    detail,
                });
            }
            Err(err) if !explicit => {
                results.push(ComponentUpdateResult {
                    component: "plugins".to_string(),
                    status: "skipped".to_string(),
                    previous_version: None,
                    new_version: None,
                    detail: err.message,
                });
            }
            Err(err) => return Err(err),
        }
    }

    if do_self {
        match self_cmd::run_self_update(ctx, "latest", false) {
            Ok(res) => {
                let status = if res.updated { "updated" } else { "up_to_date" };
                let cur_suffix = res
                    .current_commit
                    .as_deref()
                    .map(|c| format!(" ({c})"))
                    .unwrap_or_default();
                let new_suffix = res
                    .latest_commit
                    .as_deref()
                    .map(|c| format!(" ({c})"))
                    .unwrap_or_default();
                let detail = if res.updated {
                    format!(
                        "updated gdk-cli to v{}{new_suffix}",
                        res.latest_version.as_deref().unwrap_or("latest")
                    )
                } else if res.latest_version.is_none() {
                    format!(
                        "gdk-cli v{}{cur_suffix} is up to date (no remote release published yet)",
                        res.current_version
                    )
                } else {
                    format!(
                        "gdk-cli v{}{cur_suffix} is already up to date",
                        res.current_version
                    )
                };
                results.push(ComponentUpdateResult {
                    component: "self".to_string(),
                    status: status.to_string(),
                    previous_version: Some(res.current_version),
                    new_version: res.latest_version,
                    detail,
                });
            }
            Err(err) if !explicit => {
                results.push(ComponentUpdateResult {
                    component: "self".to_string(),
                    status: "skipped".to_string(),
                    previous_version: Some(env!("CARGO_PKG_VERSION").to_string()),
                    new_version: None,
                    detail: err.message,
                });
            }
            Err(err) => return Err(err),
        }
    }

    let payload = UpdatePayload { results };
    if ctx.output.json {
        return ctx.output.emit_json("update", &payload);
    }

    let lines: Vec<String> = payload
        .results
        .iter()
        .map(|r| format!("{:<8} [{}] {}", r.component, r.status, r.detail))
        .collect();
    ctx.output.emit_text(&lines.join("\n"))
}

fn update_engine(ctx: &RuntimeContext) -> Result<ComponentUpdateResult, CliError> {
    let current = engine::resolve_active_engine(ctx).map(|a| a.version);
    let manifest = engine::fetch_remote_manifest(ctx)?;
    let Some(latest) = manifest.latest else {
        return Ok(ComponentUpdateResult {
            component: "engine".to_string(),
            status: "up_to_date".to_string(),
            previous_version: current,
            new_version: None,
            detail: "no compatible remote engine releases published".to_string(),
        });
    };

    if current
        .as_deref()
        .is_some_and(|cur| gdk_install::compare_versions(cur, &latest) != std::cmp::Ordering::Less)
    {
        return Ok(ComponentUpdateResult {
            component: "engine".to_string(),
            status: "up_to_date".to_string(),
            previous_version: current.clone(),
            new_version: Some(latest.clone()),
            detail: format!(
                "gdk-engine v{} is already active",
                current.as_deref().unwrap_or(&latest)
            ),
        });
    }

    let installed = engine::install_engine_version(ctx, &latest, true)?;
    Ok(ComponentUpdateResult {
        component: "engine".to_string(),
        status: "updated".to_string(),
        previous_version: current,
        new_version: Some(installed.version.clone()),
        detail: format!(
            "installed and activated gdk-engine v{} ({})",
            installed.version, installed.path
        ),
    })
}

fn update_desktop(ctx: &RuntimeContext) -> Result<ComponentUpdateResult, CliError> {
    let current = desktop::resolve_active_desktop(ctx);
    let current_ver = current.as_ref().map(|a| a.version.clone());
    let manifest = desktop::fetch_remote_manifest(ctx)?;
    let Some(latest) = manifest.latest else {
        return Ok(ComponentUpdateResult {
            component: "desktop".to_string(),
            status: "up_to_date".to_string(),
            previous_version: current_ver,
            new_version: None,
            detail: "no remote desktop releases published".to_string(),
        });
    };

    if current_ver
        .as_deref()
        .is_some_and(|cur| gdk_install::compare_versions(cur, &latest) != std::cmp::Ordering::Less)
    {
        return Ok(ComponentUpdateResult {
            component: "desktop".to_string(),
            status: "up_to_date".to_string(),
            previous_version: current_ver.clone(),
            new_version: Some(latest.clone()),
            detail: format!(
                "gdk-desktop v{} is already active",
                current_ver.as_deref().unwrap_or(&latest)
            ),
        });
    }

    let installed = desktop::install_desktop_version(ctx, &latest, false, false, true)?;
    Ok(ComponentUpdateResult {
        component: "desktop".to_string(),
        status: "updated".to_string(),
        previous_version: current_ver,
        new_version: Some(installed.version.clone()),
        detail: format!(
            "installed gdk-desktop v{} [{}] ({})",
            installed.version, installed.mode, installed.path
        ),
    })
}
