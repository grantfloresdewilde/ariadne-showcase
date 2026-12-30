"""Ariadne showcase: local, review-only duplicate inventory (Python 3.10+)."""
from __future__ import annotations

import argparse
from collections import defaultdict
import hashlib
import html
import json
import os
from pathlib import Path
import stat
import tempfile


BLOCK = 1024 * 1024


def unsafe(s):
    """Skip symbolic links and Windows reparse points, including junctions."""
    return stat.S_ISLNK(s.st_mode) or bool(getattr(s, "st_file_attributes", 0) & 0x400)


def signature(s):
    return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns


def hash_file(path, expected):
    # O_NOFOLLOW protects the final path component where supported. Also
    # compare path and opened-file signatures before and after streaming.
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    before = path.lstat()
    if unsafe(before) or not stat.S_ISREG(before.st_mode) or signature(before) != expected:
        raise OSError("File changed after inventory")
    fd = os.open(path, flags)
    with os.fdopen(fd, "rb") as stream:
        opened = os.fstat(stream.fileno())
        if not stat.S_ISREG(opened.st_mode) or signature(opened) != expected:
            raise OSError("File changed before hashing")
        digest = hashlib.sha256()
        while block := stream.read(BLOCK):
            digest.update(block)
        after = os.fstat(stream.fileno())
    final = path.lstat()
    if unsafe(final) or signature(after) != expected or signature(final) != expected:
        raise OSError("File changed during hashing")
    return digest.hexdigest()


def inventory(root):
    """Catalog regular files, then hash candidates sharing a size.

    No source files are created, modified, moved, or deleted.
    Report paths are relative to the explicit root.
    """
    root = Path(root).expanduser()
    root_stat = root.lstat()
    if unsafe(root_stat) or not stat.S_ISDIR(root_stat.st_mode):
        raise ValueError("Choose a real directory, not a symbolic link")
    root = root.resolve(strict=True)
    by_size = defaultdict(list)
    errors, skipped = [], []
    def issue(path, reason):
        try:
            rel = Path(path).relative_to(root).as_posix()
        except ValueError:
            rel = "."
        errors.append({"path": rel, "reason": reason})
    def onerror(exc):
        issue(exc.filename or root, type(exc).__name__)
    for dirname, dirs, names in os.walk(root, followlinks=False, onerror=onerror):
        folder = Path(dirname)
        for name in sorted(dirs[:]):
            p = folder / name
            try:
                st = p.lstat()
                if unsafe(st) or not stat.S_ISDIR(st.st_mode):
                    dirs.remove(name)
                    skipped.append(p.relative_to(root).as_posix())
            except OSError as exc:
                dirs.remove(name)
                issue(p, type(exc).__name__)
        dirs.sort()
        for name in sorted(names):
            p = folder / name
            try:
                st = p.lstat()
                if unsafe(st) or not stat.S_ISREG(st.st_mode):
                    skipped.append(p.relative_to(root).as_posix())
                    continue
                by_size[st.st_size].append((p, signature(st)))
            except OSError as exc:
                issue(p, type(exc).__name__)
    grouped = defaultdict(list)
    hashed = 0
    for size, candidates in sorted(by_size.items()):
        if len(candidates) < 2:
            continue
        for p, sig in candidates:
            try:
                digest = hash_file(p, sig)
                hashed += 1
                grouped[(size, digest)].append(p.relative_to(root).as_posix())
            except OSError as exc:
                issue(p, type(exc).__name__)
    groups = [
        {"bytes_per_file": size, "sha256": digest, "paths": sorted(paths)}
        for (size, digest), paths in sorted(grouped.items()) if len(paths) > 1
    ]
    return {
        "files_inventoried": sum(len(v) for v in by_size.values()),
        "logical_bytes_inventoried": sum(size * len(v) for size, v in by_size.items()),
        "files_hashed": hashed,
        "duplicate_groups": groups,
        "skipped": sorted(skipped),
        "errors": sorted(errors, key=lambda row: (row["path"], row["reason"])),
    }


def demo(root):
    """Create a deterministic, synthetic fixture in a temporary directory."""
    fixtures = {
        "design/board.txt": b"mechanical drawing example",
        "backup/board-copy.txt": b"mechanical drawing example",
        "design/other.txt": b"x" * len(b"mechanical drawing example"),
        "notes/readme.txt": b"independent notes",
        "exports/empty.bin": b"",
        "backup/empty-copy.bin": b"",
    }
    for name, data in fixtures.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return inventory(root)


def render(result):
    esc = lambda value: html.escape(str(value), quote=True)
    groups = result["duplicate_groups"]
    rows = "".join(
        f'<tr><td>{esc(g["bytes_per_file"])} B</td><td><code>{esc(g["sha256"][:16])}…</code></td>'
        f'<td>{"<br>".join(esc(p) for p in g["paths"])}</td></tr>' for g in groups
    ) or '<tr><td colspan="3">No duplicate groups found.</td></tr>'
    issues = result["errors"]
    issue_rows = "".join(f'<li>{esc(e["path"])} — {esc(e["reason"])}</li>' for e in issues)
    skip_rows = "".join(f'<li>{esc(p)}</li>' for p in result["skipped"])
    return f'''<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">
<title>Ariadne | Review-only audit</title>
<style>body{{margin:0;background:#edf2f7;color:#182941;font:16px/1.5 system-ui,sans-serif}}
header{{background:#183453;color:white;padding:44px 7vw 28px}}header small{{letter-spacing:.16em}}
main{{max-width:1040px;margin:auto;padding:24px}}h1{{margin:.3em 0;font-size:2.6rem}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:16px}}
.card{{background:white;border-radius:12px;padding:20px;border:1px solid #dce5ee}}
.card b{{display:block;font-size:2.2rem;color:#174b67}}table{{width:100%;border-collapse:collapse;background:white}}
th,td{{padding:12px;text-align:left;border-bottom:1px solid #dce5ee;overflow-wrap:anywhere}}
.note{{background:#fffbea;border-left:5px solid #c79525;padding:16px;margin:24px 0}}
</style></head><body><header><small>ARIADNE / PORTFOLIO DEMO</small><h1>Storage audit</h1>
<p>Local inventory · SHA-256 · Review only</p></header><main>
<section class="grid"><div class="card">Files inventoried<b>{esc(result["files_inventoried"])}</b></div>
<div class="card">Logical bytes<b>{esc(result["logical_bytes_inventoried"])}</b></div>
<div class="card">Files hashed<b>{esc(result["files_hashed"])}</b></div>
<div class="card">Duplicate groups<b>{len(groups)}</b></div></section>
<aside class="note"><b>Do not delete files based on this report.</b> Matching file content is not proof
of redundancy, recoverability, or safe physical space savings.</aside>
<h2>Matching content</h2><table><thead><tr><th>File size</th><th>SHA-256 prefix</th><th>Relative paths</th></tr></thead>
<tbody>{rows}</tbody></table><h2>Coverage</h2>
<p>{len(issues)} errors; {len(result["skipped"])} skipped entries. Errors may imply incomplete coverage.</p>
<ul>{issue_rows}{skip_rows}</ul></main></body></html>'''


def write_report(path, scanned_root, result):
    path = Path(path).expanduser().resolve()
    if scanned_root is not None and path.is_relative_to(Path(scanned_root).resolve()):
        raise ValueError("Report must be outside the scanned directory")
    # Exclusive create; never overwrite an existing file.
    with path.open("x", encoding="utf-8") as stream:
        stream.write(render(result))


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("root", nargs="?", help="Explicit local directory to audit; omit for synthetic demo")
    parser.add_argument("--report", metavar="HTML", help="Create a new report outside the scan root")
    args = parser.parse_args(argv)
    try:
        if args.root is None:
            with tempfile.TemporaryDirectory(prefix="ariadne-fixture-") as tmp:
                result = demo(Path(tmp))
        else:
            result = inventory(args.root)
        if args.report:
            write_report(args.report, args.root, result)
        print(json.dumps(result, indent=2, ensure_ascii=False))
        return 1 if result["errors"] else 0
    except (OSError, ValueError) as exc:
        parser.exit(2, f"Error: {exc}\n")


if __name__ == "__main__":
    raise SystemExit(main())
