#!/usr/bin/env python3
"""Writes docs/code-map.md from Graphify's graph of the code.

The hand-written docs explain why and how; this page only says what is where,
so it's generated and never goes stale. Run it from the repository root:

    python3 scripts/code-map.py            # refresh the graph (if Graphify is found), then write the page

Graphify is found as $GRAPHIFY, on PATH, or in ~/.local/share/graphify-venv. It
runs in code-only mode: a local parse of the source, nothing sent anywhere.
Without it, the existing graphify-out/graph.json is used.
"""

import collections
import json
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
GRAPH = os.path.join(ROOT, "graphify-out", "graph.json")
OUT = os.path.join(ROOT, "docs", "code-map.md")
PER_FILE = 6  # main pieces listed per file


def graphify():
    for candidate in (os.environ.get("GRAPHIFY"), shutil.which("graphify"),
                      os.path.expanduser("~/.local/share/graphify-venv/bin/graphify")):
        if candidate and os.path.exists(candidate):
            return candidate
    return None


def refresh():
    tool = graphify()
    if not tool:
        print("Graphify not found; using the existing graph", file=sys.stderr)
        return
    subprocess.run([tool, "extract", ".", "--code-only", "--cargo"], cwd=ROOT, check=True,
                   stdout=subprocess.DEVNULL)


def tests_start(path, cache={}):
    """The line where a file's tests begin (`#[cfg(test)]`), or a huge number."""
    if path not in cache:
        cache[path] = 10**9
        try:
            for i, line in enumerate(open(os.path.join(ROOT, path)), 1):
                if line.strip() == "#[cfg(test)]":
                    cache[path] = i
                    break
        except OSError:
            pass
    return cache[path]


def line_of(node):
    m = re.match(r"L(\d+)", node.get("source_location", ""))
    return int(m.group(1)) if m else 0


def main():
    refresh()
    g = json.load(open(GRAPH))
    nodes = {n["id"]: n for n in g["nodes"]}
    degree = collections.Counter()
    for link in g["links"]:
        degree[link["source"]] += 1
        degree[link["target"]] += 1

    crates = sorted(n["label"] for n in g["nodes"] if n.get("type") == "package")
    deps = sorted((nodes[l["source"]]["label"], nodes[l["target"]]["label"])
                  for l in g["links"] if l["relation"] == "depends_on")

    by_file = collections.defaultdict(list)
    for n in g["nodes"]:
        path = n.get("source_file", "")
        label = n["label"]
        if not (path.startswith("crates/") and path.endswith(".rs")):
            continue
        if label.endswith(".rs") or label.startswith(".") or line_of(n) >= tests_start(path):
            continue  # the file itself, methods, and tests
        by_file[path].append(n)

    out = [
        "# Code map",
        "",
        "Part of [How Yggdrasil works](how-it-works.md). **Generated** by `scripts/code-map.py`",
        "from [Graphify](https://github.com/Graphify-Labs/graphify)'s graph of the code (a local",
        "parse; nothing sent anywhere); don't edit it by hand, run the script again.",
        "",
        f"{len(g['nodes'])} nodes and {len(g['links'])} connections in the graph; each file lists",
        f"its {PER_FILE} most connected types and functions (tests left out), most connected first.",
        "",
        "## Crates",
        "",
        "```mermaid",
        "flowchart LR",
    ]
    out += [f"    {a.replace('-', '_')}[{a}] --> {b.replace('-', '_')}[{b}]" for a, b in deps]
    out += ["```", ""]

    for crate in crates:
        files = sorted(p for p in by_file if p.startswith(f"crates/{crate}/"))
        if not files:
            continue
        out += [f"## {crate}", "", "| File | Main pieces |", "|---|---|"]
        for path in files:
            pieces = sorted(by_file[path], key=lambda n: (-degree[n["id"]], n["label"]))[:PER_FILE]
            links = [f"[`{n['label']}`](../{path}#L{line_of(n)})" for n in pieces]
            short = path[len(f"crates/{crate}/"):]
            out.append(f"| [{short}](../{path}) | {', '.join(links)} |")
        out.append("")

    with open(OUT, "w") as f:
        f.write("\n".join(out).rstrip("\n") + "\n")
    print(f"wrote {os.path.relpath(OUT, ROOT)}: {len(crates)} crates, {len(by_file)} files")


if __name__ == "__main__":
    main()
