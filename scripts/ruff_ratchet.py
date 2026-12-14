# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2025-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Ruff "ratchet": fail a pull request only on lint/format problems it ADDS.

Why this exists: the repository inherited hundreds of ruff findings from
upstream, so `ruff check .` is permanently red and teaches people to ignore CI.
Fixing them all at once would bury real changes and make upstream merges
painful. Instead, this check looks only at the Python files a PR changes and
compares each one against its version on the base branch:

* lint: for every (file, rule) pair, the PR may not have MORE findings than the
  base version had. New files must be clean.
* format: a file that was formatted on base (or is new) must stay formatted.
  A file that was already unformatted may stay so (reported as a warning).
* the Okta license header is exempt from E501 (line too long): every source
  file must carry it verbatim, and two of its lines exceed the line limit.

The count only ever goes down over time, so the check can tighten but never
loosen: that is the "ratchet".

Usage (CI): BASE_SHA=<base commit> python scripts/ruff_ratchet.py
Exit code: 0 = nothing new, 1 = new findings, 2 = usage/git/ruff error.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

# The license header is read from THIS file's first lines, so the exemption
# always matches the header the project actually uses (no second copy to drift).
_HEADER_LINES = 6
LICENSE_HEADER = frozenset(Path(__file__).read_text(encoding="utf-8").splitlines()[:_HEADER_LINES])


@dataclass(frozen=True)
class Finding:
    """One ruff finding, reduced to what the comparison and the report need."""

    code: str
    row: int
    message: str


def is_header_exemption(finding: Finding, lines: list[str]) -> bool:
    """True if this is E501 on a line that is exactly a license-header line.

    Both the position (first lines of the file) and the exact text must match,
    so a long line elsewhere, or an edited header, is still reported.
    """
    if finding.code != "E501" or finding.row > _HEADER_LINES:
        return False
    return lines[finding.row - 1] in LICENSE_HEADER


def new_findings(base: list[Finding], head: list[Finding]) -> list[Finding]:
    """Return the head findings for every rule whose count went UP versus base.

    Line numbers shift whenever code is edited, so findings can't be matched
    one-to-one. Counting per rule is stable: if a rule has more hits than on
    base, the PR added at least one, and all hits of that rule are shown so the
    author can find the new one.
    """
    base_counts = Counter(f.code for f in base)
    head_counts = Counter(f.code for f in head)
    grew = {code for code, n in head_counts.items() if n > base_counts.get(code, 0)}
    return [f for f in head if f.code in grew]


def _run(cmd: list[str], stdin: str | None = None) -> subprocess.CompletedProcess[str]:
    """Run a command without a shell (file names are never shell-interpreted)."""
    return subprocess.run(cmd, input=stdin, capture_output=True, text=True, check=False)


def lint(path: str, source: str) -> list[Finding]:
    """Lint `source` as if it lived at `path` (so the repo's .ruff.toml applies)."""
    proc = _run(["ruff", "check", "--no-cache", "--output-format", "json", "--stdin-filename", path, "-"], source)
    # ruff exits 1 when it finds problems; 2+ means ruff itself failed.
    if proc.returncode not in (0, 1):
        raise RuntimeError(f"ruff check failed on {path!r}: {proc.stderr.strip()}")
    lines = source.splitlines()
    findings = [
        # A syntax error has no rule code; give it one so it is still counted.
        Finding(item.get("code") or "syntax-error", item["location"]["row"], item["message"])
        for item in json.loads(proc.stdout or "[]")
    ]
    return [f for f in findings if not is_header_exemption(f, lines)]


def is_formatted(path: str, source: str) -> bool:
    """True if `ruff format` would leave `source` unchanged."""
    proc = _run(["ruff", "format", "--no-cache", "--check", "--stdin-filename", path, "-"], source)
    if proc.returncode not in (0, 1):
        raise RuntimeError(f"ruff format failed on {path!r}: {proc.stderr.strip()}")
    return proc.returncode == 0


def changed_python_files(base_sha: str) -> list[tuple[str, str | None]]:
    """List (head_path, base_path) for .py files added, modified or renamed.

    base_path is None for a new file. Uses the merge base (three-dot diff), so
    only the PR's own changes count, not commits that landed on main since.
    """
    proc = _run(["git", "diff", "--name-status", "-z", "-M", "--diff-filter=ACMR", f"{base_sha}...HEAD"])
    if proc.returncode != 0:
        raise RuntimeError(f"git diff failed: {proc.stderr.strip()}")
    fields = [f for f in proc.stdout.split("\0") if f]
    result: list[tuple[str, str | None]] = []
    i = 0
    while i < len(fields):
        status = fields[i]
        if status.startswith("R"):  # rename: status, old path, new path
            old, new = fields[i + 1], fields[i + 2]
            i += 3
            if new.endswith(".py"):
                result.append((new, old if old.endswith(".py") else None))
        else:
            path = fields[i + 1]
            i += 2
            if path.endswith(".py"):
                result.append((path, None if status.startswith("A") else path))
    return result


def base_source(base_sha: str, path: str) -> str:
    """The file's content at the merge base (what the PR started from)."""
    merge_base = _run(["git", "merge-base", base_sha, "HEAD"])
    if merge_base.returncode != 0:
        raise RuntimeError(f"git merge-base failed: {merge_base.stderr.strip()}")
    proc = _run(["git", "show", f"{merge_base.stdout.strip()}:{path}"])
    if proc.returncode != 0:
        raise RuntimeError(f"git show failed for {path!r}: {proc.stderr.strip()}")
    return proc.stdout


def _escape_property(value: str) -> str:
    """Escape a value for a GitHub workflow-command property (file=...).

    File names come from the PR, so they are attacker-controlled: without
    escaping, a name containing a newline could inject workflow commands.
    """
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A").replace(":", "%3A").replace(",", "%2C")


def _escape_data(value: str) -> str:
    """Escape the message part of a GitHub workflow command."""
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def main() -> int:
    base_sha = os.environ.get("BASE_SHA", "").strip()
    if not base_sha:
        print("BASE_SHA is not set (the pull request's base commit).", file=sys.stderr)
        return 2
    try:
        files = changed_python_files(base_sha)
        failures = 0
        for head_path, old_path in files:
            head_src = Path(head_path).read_text(encoding="utf-8")
            base_src = base_source(base_sha, old_path) if old_path else None
            name = _escape_property(head_path)

            added = new_findings(lint(old_path, base_src) if base_src is not None else [], lint(head_path, head_src))
            for f in added:
                print(f"::error file={name},line={f.row},title=ruff {f.code} (new)::{_escape_data(f.message)}")
            failures += len(added)

            if not is_formatted(head_path, head_src):
                if base_src is None or is_formatted(old_path, base_src):
                    print(f"::error file={name},title=ruff format::File is not formatted (run: ruff format FILE)")
                    failures += 1
                else:
                    print(f"::warning file={name},title=ruff format::Already unformatted on base; not blocking")
    except (RuntimeError, OSError, json.JSONDecodeError) as exc:
        # Fail closed: if the check can't run, the PR doesn't get a green light.
        print(f"ruff ratchet could not run: {exc}", file=sys.stderr)
        return 2

    print(f"ruff ratchet: {len(files)} changed Python file(s), {failures} new problem(s).")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
