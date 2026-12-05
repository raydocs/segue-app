#!/usr/bin/env python3
"""Verify Xcode 26.6 / Swift 6.3 struct memberwise-init compatibility.

Structs with non-property-wrapped `private let` or `private var` stored
properties get a private synthesized memberwise init on Swift 6.3, which
breaks callers even when the struct is constructed within the module or file
if an explicit `init` is expected. Require an explicit `init(` on any such struct.
"""

from __future__ import annotations

import pathlib
import re
import sys

STRUCT_RE = re.compile(r"\bstruct\s+([A-Za-z_][A-Za-z0-9_]*)\b")
PRIVATE_PROP_RE = re.compile(r"^(?:@\w+(?:\([^)]*\))?\s+)*private\s+(let|var)\s+[A-Za-z_][A-Za-z0-9_]*\b")
PROPERTY_WRAPPER_RE = re.compile(r"^@(?:State|StateObject|ObservedObject|Environment|EnvironmentObject|AppStorage|SceneStorage|FocusState|Binding|Published)\b")
INIT_RE = re.compile(r"\binit\s*\(")


def strip_comments_and_strings(line: str, in_block_comment: bool) -> tuple[str, bool]:
    out = []
    i = 0
    n = len(line)
    in_str = False
    while i < n:
        if in_block_comment:
            if line[i : i + 2] == "*/":
                in_block_comment = False
                i += 2
            else:
                i += 1
            continue
        if in_str:
            if line[i] == "\\" and i + 1 < n:
                i += 2
            elif line[i] == '"':
                in_str = False
                i += 1
            else:
                i += 1
            continue
        if line[i : i + 2] == "/*":
            in_block_comment = True
            i += 2
        elif line[i : i + 2] == "//":
            break
        elif line[i] == '"':
            in_str = True
            out.append('"')
            i += 1
        else:
            out.append(line[i])
            i += 1
    return "".join(out), in_block_comment


def scan_swift_text(text: str, filename: str) -> list[str]:
    violations: list[str] = []
    lines = text.splitlines()
    in_block = False
    # Track stack of (brace_depth, struct_name, start_line, has_private_stored, has_init)
    stack: list[dict] = []
    depth = 0
    pending_struct: tuple[str, int] | None = None

    for idx, raw in enumerate(lines, 1):
        clean, in_block = strip_comments_and_strings(raw, in_block)
        stripped = clean.strip()

        if not stack or depth >= stack[-1]["body_depth"]:
            m = STRUCT_RE.search(stripped)
            if m and not stripped.startswith("import "):
                pending_struct = (m.group(1), idx)

        if pending_struct and "{" in stripped:
            name, start_line = pending_struct
            pending_struct = None
            open_depth = depth + clean.count("{") - clean.count("}")
            # Handle single-line struct definitions `{ ... }` cleanly
            if "{" in clean:
                first_open = depth + 1
                stack.append(
                    {
                        "name": name,
                        "line": start_line,
                        "body_depth": first_open,
                        "private_props": [],
                        "has_init": INIT_RE.search(stripped) is not None,
                    }
                )
        elif stack and depth == stack[-1]["body_depth"]:
            raw_stripped = raw.strip()
            if PRIVATE_PROP_RE.match(stripped) and not PROPERTY_WRAPPER_RE.match(raw_stripped):
                if "static " not in stripped:
                    # Exclude computed property whose `{` starts on this line after `:`
                    after_colon = stripped.split(":", 1)[1] if ":" in stripped else ""
                    if "{" not in after_colon or "=" in after_colon.split("{", 1)[0]:
                        stack[-1]["private_props"].append(idx)
            if INIT_RE.search(stripped):
                stack[-1]["has_init"] = True

        depth += clean.count("{") - clean.count("}")
        while stack and depth < stack[-1]["body_depth"]:
            top = stack.pop()
            if top["private_props"] and not top["has_init"]:
                violations.append(
                    f"{filename}:{top['line']}: struct `{top['name']}` has private stored property at line(s) "
                    f"{top['private_props']} without an explicit `init(...)` (Swift 6.3 / Xcode 26.6 compatibility)"
                )
    return violations


def run_self_test() -> None:
    bad = """
    struct Bad {
        private let secret: String
        var ok: Int
    }
    """
    good = """
    struct Good {
        private let secret: String
        @State private var toggle = false
        private static let shared = 1
        private var computed: Int { 1 }
        init(secret: String) { self.secret = secret }
    }
    """
    assert len(scan_swift_text(bad, "bad.swift")) == 1, "expected violation for Bad struct"
    assert scan_swift_text(good, "good.swift") == [], f"unexpected violations: {scan_swift_text(good, 'good.swift')}"


def main(argv: list[str]) -> int:
    if "--self-test" in argv:
        run_self_test()
        print("check-swift-compat self-test: OK")
        return 0

    repo_root = pathlib.Path(__file__).resolve().parents[3]
    macos_root = repo_root / "apps" / "macos"
    violations: list[str] = []
    for folder in ("Sources", "Tests"):
        base = macos_root / folder
        if not base.exists():
            continue
        for swift_file in sorted(base.rglob("*.swift")):
            violations.extend(
                scan_swift_text(swift_file.read_text(encoding="utf-8"), str(swift_file.relative_to(repo_root)))
            )

    if violations:
        print("\n".join(violations), file=sys.stderr)
        return 1
    print("check-swift-compat: OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
