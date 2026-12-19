#!/usr/bin/env python3
"""Regenerate extension/js/public-suffixes.js from the Public Suffix List."""

import re
import urllib.request
from pathlib import Path

try:
    import idna
except ImportError:
    idna = None

SOURCE = "https://publicsuffix.org/list/public_suffix_list.dat"
OUTPUT = Path(__file__).resolve().parent.parent / "extension" / "js" / "public-suffixes.js"

# The rules end up inside a JavaScript template literal, so nothing but host names
RULE = re.compile(r"(\*\.)?[a-z0-9-]+(\.[a-z0-9-]+)*")
# The list has about 10000 rules. Far fewer means the download is not the list
MIN_RULES = 8000
EXPECTED = {"com", "co.uk", "github.io"}
# Last line of a complete list
END_MARKER = "// ===END PRIVATE DOMAINS==="

HEADER = """/*
 * Public Suffix List rules.
 *
 * Derived from {source}
 * VERSION: {version}
 * COMMIT: {commit}
 *
 * This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at https://mozilla.org/MPL/2.0/.
 */

// Exact and wildcard rules (a leading "*." matches one label)
const PUBLIC_SUFFIX_RULES = new Set(`
"""

MIDDLE = """`.trim().split("\\n"));

// Exception rules: these names are registrable, not public suffixes
const PUBLIC_SUFFIX_EXCEPTIONS = new Set(`
"""

FOOTER = """`.trim().split("\\n"));
"""


def to_ascii(name):
    if not any(ord(char) > 127 for char in name):
        return name
    if idna is not None:
        # UTS46 is what browsers use for URL host names
        return idna.encode(name, uts46=True).decode("ascii")
    # Fallback to Python's built-in IDNA2003 codec
    return name.encode("idna").decode()


def main():
    with urllib.request.urlopen(SOURCE, timeout=30) as response:
        text = response.read().decode("utf-8")

    version = commit = "unknown"
    rules = []
    exceptions = []

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if line.startswith("// VERSION:"):
            version = line.split(":", 1)[1].strip()
            continue
        if line.startswith("// COMMIT:"):
            commit = line.split(":", 1)[1].strip()
            continue
        if not line or line.startswith("//"):
            continue

        is_exception = line.startswith("!")
        name = line[1:] if is_exception else line
        prefix = ""
        if name.startswith("*."):
            prefix = "*."
            name = name[2:]

        entry = prefix + to_ascii(name)
        (exceptions if is_exception else rules).append(entry)

    # Refuse to replace a working list with something else, e.g. an error page
    invalid = [entry for entry in rules + exceptions if not RULE.fullmatch(entry)]
    if END_MARKER not in text or invalid or len(rules) < MIN_RULES or not EXPECTED.issubset(rules):
        raise SystemExit(f"Not a Public Suffix List, {OUTPUT.name} is unchanged")
    for value in (version, commit):
        if not re.fullmatch(r"[\w.:-]+", value):
            raise SystemExit(f"Unexpected version line, {OUTPUT.name} is unchanged")

    # Written beside the old list and renamed, so an interrupted run leaves it intact
    partial = OUTPUT.with_name(OUTPUT.name + ".tmp")
    try:
        partial.write_text(
            HEADER.format(source=SOURCE, version=version, commit=commit)
            + "\n".join(rules)
            + MIDDLE
            + "\n".join(exceptions)
            + FOOTER,
            encoding="utf-8",
        )
        partial.replace(OUTPUT)
    finally:
        partial.unlink(missing_ok=True)
    print(f"Wrote {OUTPUT} ({len(rules)} rules, {len(exceptions)} exceptions)")


if __name__ == "__main__":
    main()
