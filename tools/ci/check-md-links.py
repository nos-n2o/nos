#!/usr/bin/env python3
"""Fail on a broken relative Markdown link, a broken #anchor, or a docs/ page no link reaches (#1715).

Usage: python3 -I tools/ci/check-md-links.py [repo-root]
Scans tracked *.md (git ls-files, minus .claude/); external URLs are not checked.
Orphans: every docs/**/*.md must be reachable from docs/README.md through links.
"""
import os, re, subprocess, sys
from urllib.parse import unquote

root = os.path.abspath(sys.argv[1] if len(sys.argv) > 1 else os.path.join(os.path.dirname(__file__), "../.."))
INDEX = "docs/README.md"
# Pages that are not docs pages (no link needed). One reason per entry.
ORPHAN_OK = {
    "docs/assets/logo/README.md",  # brand-asset readme, not a doc page
}
files = [f for f in subprocess.check_output(["git", "-C", root, "ls-files", "*.md"], text=True).split("\n")
         if f and not f.startswith(".claude/")]
FENCE = re.compile(r"^\s*(```|~~~)")
LINK = re.compile(r"!?\[(?:[^\]\\]|\\.)*\]\(\s*<?([^)\s>]+)>?(?:\s+[^)]*)?\)|^\s*\[[^\]]+\]:\s*<?(\S+?)>?\s*$")
HEAD = re.compile(r"^ {0,3}(#{1,6})\s+(.*?)\s*#*\s*$")


def scan(path):
    """Return (anchors, links[(line, target)]) outside code."""
    anchors, links, seen, fenced = set(), [], {}, False
    for n, line in enumerate(open(os.path.join(root, path), encoding="utf-8"), 1):
        if FENCE.match(line):
            fenced = not fenced
            continue
        if fenced:
            continue
        h = HEAD.match(line)
        if h:
            t = re.sub(r"!?\[([^\]]*)\]\([^)]*\)", r"\1", h.group(2)).replace("`", "")
            s = re.sub(r"[^\w\- ]", "", t.lower()).replace(" ", "-")
            k = seen.get(s, 0)
            seen[s] = k + 1
            anchors.add(s if k == 0 else f"{s}-{k}")
        for m in LINK.finditer(re.sub(r"`[^`]*`", "", line)):
            links.append((n, m.group(1) or m.group(2)))
    return anchors, links


info = {f: scan(f) for f in files}
errs, edges = [], {f: set() for f in files}
for f, (_, links) in info.items():
    for n, tgt in links:
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*:", tgt):
            continue
        path, _, frag = tgt.partition("#")
        dest = f if not path else os.path.normpath(os.path.join(os.path.dirname(f), unquote(path)))
        full = os.path.join(root, dest)
        if not os.path.exists(full):
            errs.append(f"{f}:{n}: broken link {tgt}")
            continue
        if os.path.isdir(full):
            dest = os.path.join(dest, "README.md")
        if dest in info:
            edges[f].add(dest)
            if frag and unquote(frag).lower() not in info[dest][0]:
                errs.append(f"{f}:{n}: broken anchor {tgt}")
reached, todo = {INDEX}, [INDEX]
while todo:
    for d in edges.get(todo.pop(), ()):
        if d not in reached:
            reached.add(d)
            todo.append(d)
for f in files:
    if f.startswith("docs/") and f not in reached and f not in ORPHAN_OK:
        errs.append(f"{f}:1: orphan page, not linked from {INDEX} (directly or transitively)")
if errs:
    print("\n".join(errs))
    sys.exit(1)
print(f"check-md-links: {len(files)} files ok")
