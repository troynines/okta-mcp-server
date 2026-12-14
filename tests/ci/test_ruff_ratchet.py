# The Okta software accompanied by this notice is provided pursuant to the following terms:
# Copyright © 2025-Present, Okta, Inc.
# Licensed under the Apache License, Version 2.0 (the "License"); you may not use this file except in compliance with the License.
# You may obtain a copy of the License at http://www.apache.org/licenses/LICENSE-2.0.
# Unless required by applicable law or agreed to in writing, software distributed under the License is distributed on an "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and limitations under the License.

"""Tests for scripts/ruff_ratchet.py, the CI lint check that blocks only NEW findings.

The end-to-end tests build a throwaway git repository (base commit + PR commit)
and run the real script and the real ruff against it, so they prove the check
fails on a planted problem and passes on untouched legacy debt.
"""

import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parents[2]
SCRIPT = REPO / "scripts" / "ruff_ratchet.py"
HEADER = "".join(SCRIPT.read_text(encoding="utf-8").splitlines(keepends=True)[:6])

_spec = importlib.util.spec_from_file_location("ruff_ratchet", SCRIPT)
ratchet = importlib.util.module_from_spec(_spec)
sys.modules["ruff_ratchet"] = ratchet  # dataclasses look their module up here
_spec.loader.exec_module(ratchet)
F = ratchet.Finding

# Legacy code with existing debt: an unused import (F401) and bad formatting.
LEGACY = HEADER + "\nimport os\nx  =  1\n"


# --- pure comparison logic ---------------------------------------------------


def test_only_rules_whose_count_grew_are_reported():
    base = [F("F401", 3, "a"), F("E711", 9, "b")]
    head = [F("F401", 4, "a"), F("E711", 9, "b"), F("E711", 12, "c")]
    assert {f.code for f in ratchet.new_findings(base, head)} == {"E711"}


def test_shifted_line_numbers_are_not_new():
    assert ratchet.new_findings([F("F401", 3, "a")], [F("F401", 40, "a")]) == []


def test_fixing_debt_is_allowed():
    assert ratchet.new_findings([F("F401", 3, "a"), F("F401", 5, "b")], [F("F401", 3, "a")]) == []


def test_new_file_must_be_clean():
    assert ratchet.new_findings([], [F("F401", 8, "a")]) == [F("F401", 8, "a")]


def test_header_exemption_requires_exact_header_text_and_position():
    lines = [*HEADER.splitlines(), "# " + "x" * 200]
    long_header_row = next(i for i, line in enumerate(lines, 1) if len(line) > 119)
    assert ratchet.is_header_exemption(F("E501", long_header_row, "long"), lines)
    # The same rule on a non-header long line is still reported.
    assert not ratchet.is_header_exemption(F("E501", len(lines), "long"), lines)
    # An edited header line is no longer exempt.
    edited = list(lines)
    edited[long_header_row - 1] += " tampered"
    assert not ratchet.is_header_exemption(F("E501", long_header_row, "long"), edited)


def test_annotation_escaping_blocks_workflow_command_injection():
    hostile = "a.py\n::add-mask::x,line=1:"
    escaped = ratchet._escape_property(hostile)
    assert "\n" not in escaped and "::" not in escaped and "," not in escaped


# --- end to end: real git + real ruff ---------------------------------------


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", *args],
        cwd=repo,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()


@pytest.fixture
def repo(tmp_path: Path) -> Path:
    """A git repo whose base commit has one legacy file with existing debt."""
    shutil.copy(REPO / ".ruff.toml", tmp_path / ".ruff.toml")
    (tmp_path / "legacy.py").write_text(LEGACY, encoding="utf-8")
    _git(tmp_path, "init", "-q", "-b", "main")
    _git(tmp_path, "add", ".")
    _git(tmp_path, "commit", "-q", "-m", "base")
    _git(tmp_path, "switch", "-q", "-c", "pr")
    return tmp_path


def _run_ratchet(repo: Path) -> subprocess.CompletedProcess[str]:
    _git(repo, "add", "-A")
    _git(repo, "commit", "-q", "--allow-empty", "-m", "pr")
    env = {**os.environ, "BASE_SHA": _git(repo, "rev-parse", "main")}
    return subprocess.run([sys.executable, str(SCRIPT)], cwd=repo, env=env, capture_output=True, text=True)


def test_untouched_legacy_debt_passes(repo: Path):
    # Edit the legacy file without adding a finding: its old debt doesn't block.
    (repo / "legacy.py").write_text(LEGACY + "y = 2\n", encoding="utf-8")
    proc = _run_ratchet(repo)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert "Already unformatted on base" in proc.stdout


def test_planted_finding_in_legacy_file_fails(repo: Path):
    (repo / "legacy.py").write_text(LEGACY + "import sys\n", encoding="utf-8")  # a second F401
    proc = _run_ratchet(repo)
    assert proc.returncode == 1
    assert "ruff F401 (new)" in proc.stdout


def test_new_file_with_finding_fails_and_clean_new_file_passes(repo: Path):
    (repo / "fresh.py").write_text(HEADER + "\nimport json\n", encoding="utf-8")
    assert _run_ratchet(repo).returncode == 1

    (repo / "fresh.py").write_text(HEADER + '\nVALUE = "ok"\n', encoding="utf-8")
    proc = _run_ratchet(repo)
    assert proc.returncode == 0, proc.stdout + proc.stderr


def test_new_unformatted_file_fails(repo: Path):
    (repo / "fresh.py").write_text(HEADER + "\nVALUE  =  1\n", encoding="utf-8")
    proc = _run_ratchet(repo)
    assert proc.returncode == 1
    assert "title=ruff format::File is not formatted" in proc.stdout


def test_missing_base_sha_fails_closed(repo: Path):
    env = {k: v for k, v in os.environ.items() if k != "BASE_SHA"}
    proc = subprocess.run([sys.executable, str(SCRIPT)], cwd=repo, env=env, capture_output=True, text=True)
    assert proc.returncode == 2
