//! Table cells with a line under each row.
//!
//! The kit's table only rules its header, and each cell clips what it draws, so
//! every cell draws its own piece of the row's bottom line, out to its edges;
//! side by side they read as one line across the row. Plain text cells look
//! like the kit's own (same font and colours).

use rune::{El, row};
use rune_kit::{Cell, Kit};

use crate::theme;

/// The kit table's cell padding, which the line reaches into.
const CELL_PAD: f32 = 10.0;

fn ruled(content: El, end: bool) -> Cell {
    let line = rune::el().pin(Some(-CELL_PAD), None, Some(-CELL_PAD), Some(0.0)).h(1.0).fill(theme::color(theme::ROW_LINE)).a11y_hidden();
    let mut r = row().w_full().h_full().center_y().child(content).child(line);
    if end {
        r = r.justify_end();
    }
    Cell::el(r)
}

fn label(k: &Kit, t: String, muted: bool) -> El {
    rune::text(t.clone())
        .font(k.ty.text_small)
        .color(if muted { k.c.text_muted } else { k.c.text_base })
        .truncate()
        .shrink()
        .min_w(0.0)
        .help_when_truncated(t)
}

pub fn text(k: &Kit, t: impl Into<String>) -> Cell {
    ruled(label(k, t.into(), false), false)
}

pub fn muted(k: &Kit, t: impl Into<String>) -> Cell {
    ruled(label(k, t.into(), true), false)
}

/// For right-aligned (number) columns.
pub fn text_end(k: &Kit, t: impl Into<String>) -> Cell {
    ruled(label(k, t.into(), false), true)
}

pub fn muted_end(k: &Kit, t: impl Into<String>) -> Cell {
    ruled(label(k, t.into(), true), true)
}

pub fn el(e: El) -> Cell {
    ruled(e, false)
}
