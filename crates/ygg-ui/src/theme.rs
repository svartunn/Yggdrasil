//! Yggdrasil's look, taken from its icon: a near-neutral spruce dark, mint for
//! selection and actions, the crown's gold for "needs you", and ember for
//! failure. Everyday states ("Healthy", "Succeeded") are plain text, so the
//! colour on screen is always something that needs you.
//!
//! Restyled on 2026-11-21 (quieter surfaces, two levels, tables drawn with
//! lines only).

use std::cell::OnceCell;

use rune::Color;
use rune_kit::{Kit, PaletteSeed};
use ygg_core::health::Status;
use ygg_core::run::RunStatus;

// Two surface levels: the page (`INSIDE`), and the rail, window edges and
// details pane around it (`OUTSIDE`). Tables sit on the page with lines only.
// OKLCH in the comments; surfaces stay at chroma 0.012 to 0.014.
pub const OUTSIDE: &str = "#121A18"; // oklch(21% 0.013 175)
pub const INSIDE: &str = "#0A110F"; // the page: oklch(17% 0.012 175)
pub const CANOPY: &str = "#121A18"; // forms and wells on the page, the same step as OUTSIDE
/// Every dividing line, and table header rules.
pub const LINE: &str = "#222B28"; // oklch(28% 0.014 175)
/// The lines between table rows: a little quieter than `LINE`.
pub const ROW_LINE: &str = "#1C2522"; // oklch(25% 0.013 175)
pub const LICHEN: &str = "#EAF0EE"; // text: oklch(95% 0.008 170)
pub const MOSS: &str = "#BAC3C0"; // secondary text: oklch(81% 0.012 170), 9.8:1 on OUTSIDE
const FAINT: &str = "#919B97"; // tertiary text: oklch(68% 0.012 170)
pub const MINT: &str = "#65DFAF"; // selection, actions, "on": oklch(82% 0.13 165)
pub const GOLD: &str = "#F3C453"; // needs you
pub const EMBER: &str = "#E26D5A"; // failed, destructive
pub const GLACIER: &str = "#7CB7E8"; // busy, running
pub const BLOOD: &str = "#B8402F"; // solid fill for destructive buttons (white text reads 5.5:1)
/// A selected table row: a step up from the page, not a mint band.
const SELECTED: &str = "#1D362E"; // oklch(31% 0.035 172)

pub fn color(hex: &str) -> Color {
    rune::color::hex(hex).expect("palette colours are valid hex")
}

/// The kit's table look, with the quiet selection.
pub fn table_style(k: &Kit) -> rune_kit::TableStyle {
    let mut st = rune_kit::TableStyle::from_kit(k);
    st.selected = color(SELECTED);
    st.rule = color(LINE);
    st
}

/// IBM Plex Sans for everything read; IBM Plex Mono only for real machine
/// output (command output in run logs, fix commands).
pub const FONTS: &[&[u8]] = &[
    include_bytes!("../assets/fonts/IBMPlexSans-Variable.ttf"),
    include_bytes!("../assets/fonts/IBMPlexMono-Regular.ttf"),
    include_bytes!("../assets/fonts/IBMPlexMono-Medium.ttf"),
];
pub const FAMILIES: (&str, &str) = ("IBM Plex Sans", "IBM Plex Mono");

thread_local! {
    static KIT: OnceCell<Kit> = const { OnceCell::new() };
}

/// The app's kit, built once per (UI) thread.
pub fn kit() -> Kit {
    KIT.with(|k| {
        k.get_or_init(|| {
            // Hover and pressed shades are worked out from the page colour, where
            // nearly everything sits; the outside is a step lighter.
            let mut k = Kit::from_palette(PaletteSeed { bg: color(INSIDE), fg: color(LICHEN), accent: color(MINT) });
            k.c.bg_deep = color(OUTSIDE);
            // Table rules and panel edges.
            k.c.border_weak = color(LINE);
            k.c.border_muted = color(LINE);
            k.c.success.icon = color(MINT);
            k.c.warning.icon = color(GOLD);
            k.c.danger.icon = color(EMBER);
            k.c.info.icon = color(GLACIER);
            // The kit mixes its own greys from the text colour; these keep every
            // muted line the same brightness as `MOSS`.
            k.c.text_muted = color(MOSS);
            k.c.text_faint = color(FAINT);
            k
        })
        .clone()
    })
}

/// The type scale: 13 for interface text (the kit's `ui`), 12 for notes
/// (`text_xsmall`), and these two above it.
pub fn heading() -> rune::TextStyle {
    rune::TextStyle::new(15.0, 600.0).lh(22.0)
}

/// The page's one loud line (who needs you).
pub fn attention() -> rune::TextStyle {
    rune::TextStyle::new(17.0, 500.0).lh(25.0)
}

/// Panels sit one step up from the background.
pub fn panel() -> Color {
    color(CANOPY)
}

pub fn muted() -> Color {
    color(MOSS)
}

/// What a health status means to you, in a word or two.
pub fn status_label(status: Status) -> &'static str {
    ygg_core::accept::describe_status(status)
}

/// A health result's colour and words, accepted risks included: a full disk
/// that's accepted reads "Healthy, accepted" (mint); another accepted problem
/// keeps its name, quietly ("Unreachable, accepted").
pub fn health_status(r: &ygg_core::health::HostHealth) -> (Color, String) {
    match &r.accepted {
        Some(p) if p.status == Status::Degraded => (color(MINT), "Healthy, accepted".to_owned()),
        Some(p) => (color(MOSS), format!("{}, accepted", status_label(p.status))),
        None => (status_color(r.status), status_label(r.status).to_owned()),
    }
}

/// Mint when fine, gold when it needs you, ember when something's broken.
pub fn status_color(status: Status) -> Color {
    color(match status {
        Status::Ok => MINT,
        Status::Degraded | Status::HostKeyUnknown => GOLD,
        Status::Unreachable | Status::AuthFailed | Status::HostKeyChanged | Status::Error => EMBER,
    })
}

pub fn run_status_label(status: RunStatus) -> &'static str {
    match status {
        RunStatus::Running => "Running",
        RunStatus::Succeeded => "Succeeded",
        RunStatus::Partial => "Partial",
        RunStatus::Failed => "Failed",
        RunStatus::Cancelled => "Cancelled",
        RunStatus::Error => "Couldn't run",
    }
}

pub fn run_status_color(status: RunStatus) -> Color {
    match status {
        RunStatus::Succeeded => color(MINT),
        RunStatus::Partial => color(GOLD),
        RunStatus::Running => color(GLACIER),
        RunStatus::Cancelled => muted(),
        RunStatus::Failed | RunStatus::Error => color(EMBER),
    }
}

/// "1 host", "3 hosts".
pub fn count(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}
