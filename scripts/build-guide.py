#!/usr/bin/env python3
"""Builds docs/guide/Yggdrasil-User-Guide.pdf from docs/guide/user-guide.md.

The guide is written in a small Markdown subset (headings, paragraphs, lists,
tables, code blocks, images) so it stays easy to edit; this turns it into a
PDF with a cover, a table of contents, bookmarks and page numbers.

    pip install reportlab
    python3 scripts/build-guide.py

Screenshots in docs/guide/images come from the window's snapshot mode with
made-up data and a made-up home folder (see docs/guide/README.md).
"""

import os
import re
import sys

from reportlab.graphics.shapes import Drawing, Line, Polygon, Rect, String
from reportlab.lib import colors
from reportlab.lib.enums import TA_LEFT
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import mm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import (Flowable, Image, KeepTogether, ListFlowable, ListItem, PageBreak, Paragraph,
                                Preformatted, SimpleDocTemplate, Spacer, Table, TableStyle)
from reportlab.platypus.tableofcontents import TableOfContents

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GUIDE = os.path.join(ROOT, "docs", "guide")
SOURCE = os.path.join(GUIDE, "user-guide.md")
OUT = os.path.join(GUIDE, "Yggdrasil-User-Guide.pdf")

# Colours: the window's near-neutral greens, darkened for paper.
INK = colors.HexColor("#14201C")
MUTED = colors.HexColor("#5B6A65")
ACCENT = colors.HexColor("#1F7A5A")
RULE = colors.HexColor("#D5DDDA")
TINT = colors.HexColor("#EEF3F1")
CODE_BG = colors.HexColor("#F3F5F4")
DARK = colors.HexColor("#0A110F")

# ---- fonts: Noto Sans if it's installed, else the PDF built-ins ----

FONT_DIRS = ["/usr/share/fonts/google-noto", "/usr/share/fonts/noto", "/run/host/fonts/google-noto",
             "/usr/share/fonts/truetype/noto", os.path.expanduser("~/.local/share/fonts")]


def find_font(name):
    for d in FONT_DIRS:
        p = os.path.join(d, name)
        if os.path.exists(p):
            return p
    return None


def register_fonts():
    wanted = {"Sans": "NotoSans-Regular.ttf", "Sans-Bold": "NotoSans-Bold.ttf", "Sans-Italic": "NotoSans-Italic.ttf",
              "Sans-Medium": "NotoSans-SemiBold.ttf", "Mono": "NotoSansMono-Regular.ttf", "Mono-Bold": "NotoSansMono-Bold.ttf"}
    found = {k: find_font(v) for k, v in wanted.items()}
    if all(found.values()):
        for k, p in found.items():
            pdfmetrics.registerFont(TTFont(k, p))
        from reportlab.pdfbase.pdfmetrics import registerFontFamily
        registerFontFamily("Sans", normal="Sans", bold="Sans-Bold", italic="Sans-Italic", boldItalic="Sans-Bold")
        registerFontFamily("Mono", normal="Mono", bold="Mono-Bold", italic="Mono", boldItalic="Mono-Bold")
        return {"sans": "Sans", "bold": "Sans-Bold", "italic": "Sans-Italic", "medium": "Sans-Medium", "mono": "Mono"}
    print("Noto Sans not found: using the PDF built-in fonts (some symbols may not show)", file=sys.stderr)
    return {"sans": "Helvetica", "bold": "Helvetica-Bold", "italic": "Helvetica-Oblique", "medium": "Helvetica-Bold", "mono": "Courier"}


F = register_fonts()

# ---- styles ----

BODY = ParagraphStyle("body", fontName=F["sans"], fontSize=9.6, leading=14, textColor=INK, spaceAfter=7, alignment=TA_LEFT)
CELL = ParagraphStyle("cell", parent=BODY, fontSize=8.6, leading=11.6, spaceAfter=0)
CELL_HEAD = ParagraphStyle("cellhead", parent=CELL, fontName=F["bold"], textColor=INK)
CAPTION = ParagraphStyle("caption", parent=BODY, fontName=F["italic"], fontSize=8.4, leading=11, textColor=MUTED, spaceBefore=3, spaceAfter=12)
CODE = ParagraphStyle("code", fontName=F["mono"], fontSize=8.2, leading=11, textColor=INK)
H1 = ParagraphStyle("h1", fontName=F["bold"], fontSize=22, leading=27, textColor=INK, spaceAfter=14)
H2 = ParagraphStyle("h2", fontName=F["bold"], fontSize=13.5, leading=18, textColor=INK, spaceBefore=12, spaceAfter=6)
H3 = ParagraphStyle("h3", fontName=F["medium"], fontSize=11, leading=15, textColor=INK, spaceBefore=8, spaceAfter=4)
KICKER = ParagraphStyle("kicker", fontName=F["medium"], fontSize=9, leading=12, textColor=ACCENT, spaceAfter=2)
TOC1 = ParagraphStyle("toc1", fontName=F["medium"], fontSize=10.5, leading=13.5, textColor=INK, leftIndent=0, spaceBefore=4)
TOC2 = ParagraphStyle("toc2", fontName=F["sans"], fontSize=9, leading=11.4, textColor=MUTED, leftIndent=18)

PAGE_W, PAGE_H = A4
MARGIN = 20 * mm
FRAME_W = PAGE_W - 2 * MARGIN

# ---- inline markup ----


def esc(t):
    return t.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


def inline(t):
    """`code`, **bold**, [text](link) → reportlab markup, the rest escaped."""
    parts = re.split(r"(`[^`]+`)", t)
    out = []
    for p in parts:
        if p.startswith("`") and p.endswith("`") and len(p) > 1:
            out.append(f'<font name="{F["mono"]}" size="8.6" color="#1F4D3F">{esc(p[1:-1])}</font>')
        else:
            p = esc(p)
            p = re.sub(r"\*\*(.+?)\*\*", r"<b>\1</b>", p)
            p = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", r"\1", p)
            out.append(p)
    return "".join(out)


# ---- the architecture diagram ----


def architecture():
    w, h = FRAME_W, 150
    d = Drawing(w, h)
    boxes = [
        (0, "Your computer (a device)", ["The window and", "the command line", "(its own device key)"]),
        (1, "The Yggdrasil server", ["sshd and the bridge", "yggdrasild + database", "Ansible and playbooks"]),
        (2, "Your hosts", ["nas, media,", "docker1, …", "(signed in to as root)"]),
    ]
    bw, gap = (w - 2 * 46) / 3, 46
    for i, title, lines in boxes:
        x = i * (bw + gap)
        fill = TINT if i != 1 else colors.HexColor("#E3EFEA")
        d.add(Rect(x, 22, bw, 104, rx=8, ry=8, fillColor=fill, strokeColor=RULE, strokeWidth=1))
        d.add(String(x + bw / 2, 104, title, fontName=F["bold"], fontSize=9.5, fillColor=INK, textAnchor="middle"))
        for n, line in enumerate(lines):
            d.add(String(x + bw / 2, 82 - n * 14, line, fontName=F["sans"], fontSize=8.6, fillColor=MUTED, textAnchor="middle"))
    for i in range(2):
        x0 = (i + 1) * bw + i * gap + 4
        x1 = x0 + gap - 8
        y = 74
        d.add(Line(x0, y, x1 - 6, y, strokeColor=ACCENT, strokeWidth=1.6))
        d.add(Polygon([x1, y, x1 - 7, y + 4, x1 - 7, y - 4], fillColor=ACCENT, strokeColor=ACCENT))
        d.add(String((x0 + x1) / 2, y + 8, "SSH", fontName=F["medium"], fontSize=8, fillColor=ACCENT, textAnchor="middle"))
    d.add(String(w / 2, 4, "Devices reach only the server; only the server reaches your hosts.",
                 fontName=F["italic"], fontSize=8.4, fillColor=MUTED, textAnchor="middle"))
    return d


DIAGRAMS = {"architecture": architecture}

# ---- headings that feed the table of contents and the bookmarks ----


class Heading(Paragraph):
    def __init__(self, text, style, level, key):
        super().__init__(text, style)
        self.level, self.key, self.plain = level, key, re.sub(r"<[^>]+>", "", text)


class Guide(SimpleDocTemplate):
    def afterFlowable(self, f):
        if isinstance(f, Heading):
            self.canv.bookmarkPage(f.key)
            self.canv.addOutlineEntry(f.plain, f.key, level=f.level, closed=f.level > 0)
            self.notify("TOCEntry", (f.level, f.plain, self.page, f.key))


class Rule(Flowable):
    def __init__(self, width, color=RULE, thickness=0.8, space=6):
        super().__init__()
        self.width, self.color, self.thickness, self.space = width, color, thickness, space

    def wrap(self, *_):
        return self.width, self.space

    def draw(self):
        self.canv.setStrokeColor(self.color)
        self.canv.setLineWidth(self.thickness)
        self.canv.line(0, self.space / 2, self.width, self.space / 2)


# ---- Markdown subset → flowables ----


def table(rows):
    header, body = rows[0], rows[1:]
    n = len(header)
    # Each column at least as wide as its longest word (so none breaks mid-word),
    # the rest shared by how much text each column holds.
    def word_width(cell):
        mono = re.findall(r"`([^`]+)`", cell)
        plain = re.sub(r"`[^`]+`", " ", re.sub(r"\*\*", "", cell))
        words = [pdfmetrics.stringWidth(w, F["mono"], 8.6) for m in mono for w in m.split()]
        words += [pdfmetrics.stringWidth(w, F["bold"], 8.6) for w in plain.split()]
        return max(words, default=0) + 12
    cols = [[r[i] if i < len(r) else "" for r in rows] for i in range(n)]
    mins = [max(word_width(c) for c in col) for col in cols]
    if sum(mins) > FRAME_W:
        widths = [FRAME_W * m / sum(mins) for m in mins]
    else:
        lengths = [min(max(len(re.sub(r"[`*]", "", c)) for c in col), 90) + 4 for col in cols]
        spare = FRAME_W - sum(mins)
        widths = [m + spare * l / sum(lengths) for m, l in zip(mins, lengths)]
    data = [[Paragraph(inline(c), CELL_HEAD) for c in header]]
    for r in body:
        r = r + [""] * (n - len(r))
        data.append([Paragraph(inline(c), CELL) for c in r[:n]])
    t = Table(data, colWidths=widths, repeatRows=1, hAlign="LEFT")
    t.setStyle(TableStyle([
        ("BACKGROUND", (0, 0), (-1, 0), TINT),
        ("LINEBELOW", (0, 0), (-1, 0), 0.9, ACCENT),
        ("LINEBELOW", (0, 1), (-1, -1), 0.4, RULE),
        ("VALIGN", (0, 0), (-1, -1), "TOP"),
        ("TOPPADDING", (0, 0), (-1, -1), 4),
        ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ("LEFTPADDING", (0, 0), (-1, -1), 5),
        ("RIGHTPADDING", (0, 0), (-1, -1), 5),
    ]))
    return [t, Spacer(1, 10)]


def image(path, caption):
    full = os.path.join(GUIDE, path)
    img = Image(full)
    scale = min(FRAME_W / img.imageWidth, 470 / img.imageHeight)
    img.drawWidth, img.drawHeight = img.imageWidth * scale, img.imageHeight * scale
    framed = Table([[img]], colWidths=[img.drawWidth + 2], hAlign="CENTER")
    framed.setStyle(TableStyle([("BOX", (0, 0), (-1, -1), 0.6, RULE), ("LEFTPADDING", (0, 0), (-1, -1), 1),
                                ("RIGHTPADDING", (0, 0), (-1, -1), 1), ("TOPPADDING", (0, 0), (-1, -1), 1),
                                ("BOTTOMPADDING", (0, 0), (-1, -1), 1)]))
    return [KeepTogether([Spacer(1, 4), framed, Paragraph(inline(caption), CAPTION)])]


def code(lines):
    box = Table([[Preformatted("\n".join(lines), CODE)]], colWidths=[FRAME_W], hAlign="LEFT")
    box.setStyle(TableStyle([("BACKGROUND", (0, 0), (-1, -1), CODE_BG), ("LEFTPADDING", (0, 0), (-1, -1), 8),
                             ("RIGHTPADDING", (0, 0), (-1, -1), 8), ("TOPPADDING", (0, 0), (-1, -1), 6),
                             ("BOTTOMPADDING", (0, 0), (-1, -1), 6), ("LINEBEFORE", (0, 0), (0, -1), 2, ACCENT)]))
    return [box, Spacer(1, 9)]


def listing(items, ordered):
    flow = ListFlowable(
        [ListItem(Paragraph(inline(t), BODY), leftIndent=14) for t in items],
        bulletType="1" if ordered else "bullet", start="1" if ordered else "•", leftIndent=14, bulletFontName=F["sans"],
        bulletFontSize=9, bulletColor=ACCENT, bulletFormat="%s." if ordered else None,
    )
    return [flow, Spacer(1, 3)]


def parse(text):
    meta = {}
    m = re.match(r"---\n(.*?)\n---\n", text, re.S)
    if m:
        for line in m.group(1).splitlines():
            k, _, v = line.partition(":")
            meta[k.strip()] = v.strip()
        text = text[m.end():]
    lines = text.splitlines()
    story, i, chapter, section = [], 0, 0, 0
    para = []

    def flush():
        if para:
            story.append(Paragraph(inline(" ".join(para)), BODY))
            para.clear()

    while i < len(lines):
        line = lines[i]
        if line.startswith("```"):
            flush()
            lang = line[3:].strip()
            block = []
            i += 1
            while i < len(lines) and not lines[i].startswith("```"):
                block.append(lines[i])
                i += 1
            i += 1
            if lang == "diagram":
                story += [Spacer(1, 4), DIAGRAMS[block[0].strip()](), Spacer(1, 12)]
            else:
                story += code(block)
            continue
        if line.startswith("# "):
            flush()
            chapter += 1
            section = 0
            if chapter > 1:
                story.append(PageBreak())
            story.append(Paragraph(f"CHAPTER {chapter}", KICKER))
            h = Heading(inline(line[2:].strip()), H1, 0, f"c{chapter}")
            h.plain = f"{chapter}   {h.plain}"
            story.append(h)
            story.append(Rule(FRAME_W, ACCENT, 1.4, 10))
            i += 1
            continue
        if line.startswith("## "):
            flush()
            section += 1
            story.append(Heading(inline(line[3:].strip()), H2, 1, f"c{chapter}s{section}"))
            i += 1
            continue
        if line.startswith("### "):
            flush()
            story.append(Paragraph(inline(line[4:].strip()), H3))
            i += 1
            continue
        m = re.match(r"!\[(.*)\]\((.+)\)\s*$", line)
        if m:
            flush()
            story += image(m.group(2), m.group(1))
            i += 1
            continue
        if line.startswith("|"):
            flush()
            rows = []
            while i < len(lines) and lines[i].startswith("|"):
                cells = [c.strip() for c in lines[i].strip().strip("|").split("|")]
                if not all(re.fullmatch(r":?-{2,}:?", c) for c in cells):
                    rows.append(cells)
                i += 1
            story += table(rows)
            continue
        m = re.match(r"(\s*)(- |\d+\. )(.*)", line)
        if m and not m.group(1):
            flush()
            ordered = m.group(2) != "- "
            items = []
            while i < len(lines):
                m = re.match(r"(- |\d+\. )(.*)", lines[i])
                if m and (m.group(1) != "- ") == ordered:
                    items.append(m.group(2))
                elif lines[i].startswith("   ") or (lines[i].startswith("  ") and not ordered):
                    items[-1] += " " + lines[i].strip()
                else:
                    break
                i += 1
            story += listing(items, ordered)
            continue
        if not line.strip():
            flush()
        else:
            para.append(line.strip())
        i += 1
    flush()
    return meta, story


# ---- pages ----


def cover(canvas, doc, meta):
    canvas.saveState()
    canvas.setFillColor(DARK)
    canvas.rect(0, 0, PAGE_W, PAGE_H, fill=1, stroke=0)
    logo = os.path.join(GUIDE, "images", "logo.png")
    if os.path.exists(logo):
        canvas.drawImage(logo, MARGIN, PAGE_H - 92 * mm, 42 * mm, 42 * mm, mask="auto")
    canvas.setFillColor(colors.HexColor("#EAF0EE"))
    canvas.setFont(F["bold"], 34)
    canvas.drawString(MARGIN, PAGE_H - 120 * mm, meta.get("title", "Yggdrasil"))
    canvas.setFont(F["sans"], 13)
    canvas.setFillColor(colors.HexColor("#BAC3C0"))
    canvas.drawString(MARGIN, PAGE_H - 132 * mm, meta.get("subtitle", ""))
    canvas.setFillColor(colors.HexColor("#65DFAF"))
    canvas.rect(MARGIN, PAGE_H - 142 * mm, 28 * mm, 1.6, fill=1, stroke=0)
    canvas.setFillColor(colors.HexColor("#BAC3C0"))
    canvas.setFont(F["sans"], 10)
    canvas.drawString(MARGIN, 24 * mm, meta.get("version", ""))
    canvas.restoreState()


def page(canvas, doc):
    canvas.saveState()
    canvas.setStrokeColor(RULE)
    canvas.setLineWidth(0.6)
    canvas.line(MARGIN, 14 * mm, PAGE_W - MARGIN, 14 * mm)
    canvas.setFont(F["sans"], 8)
    canvas.setFillColor(MUTED)
    canvas.drawString(MARGIN, 9.5 * mm, "Yggdrasil User Guide")
    canvas.drawRightString(PAGE_W - MARGIN, 9.5 * mm, str(doc.page))
    canvas.restoreState()


def build():
    meta, body = parse(open(SOURCE, encoding="utf-8").read())
    toc = TableOfContents()
    toc.levelStyles = [TOC1, TOC2]
    toc.dotsMinLevel = 0
    story = [PageBreak(), Paragraph("Contents", H1), Rule(FRAME_W, ACCENT, 1.4, 10), toc, PageBreak()] + body
    doc = Guide(OUT, pagesize=A4, leftMargin=MARGIN, rightMargin=MARGIN, topMargin=18 * mm, bottomMargin=22 * mm,
                title=meta.get("title", "Yggdrasil User Guide"), author="Yggdrasil", subject=meta.get("subtitle", ""))
    doc.multiBuild(story, onFirstPage=lambda c, d: cover(c, d, meta), onLaterPages=page)
    print(f"wrote {os.path.relpath(OUT, ROOT)}")


if __name__ == "__main__":
    build()
