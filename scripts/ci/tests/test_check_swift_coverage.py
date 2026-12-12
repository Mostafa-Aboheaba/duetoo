#!/usr/bin/env python3
"""Unit tests for Spec 010 coverage / warning / diff scripts (TDD)."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[3]
SCRIPT = ROOT / "scripts" / "ci" / "check-swift-coverage.py"
WARN_SCRIPT = ROOT / "scripts" / "ci" / "check-swift-warnings.py"
GIT_CHANGED = ROOT / "scripts" / "ci" / "git-changed-lines.py"
FIXTURES = Path(__file__).resolve().parent / "fixtures"


def _run(args: list[str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        capture_output=True,
        text=True,
        cwd=str(ROOT),
    )


def _write_json(path: Path, data: object) -> None:
    path.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")


def _gates(
    *,
    baseline_name: str = "DuetooCore",
    threshold: float = 90.0,
    tolerance: float = 0.1,
    enforce_absolute_90: bool = False,
) -> dict:
    return {
        "threshold_percent": threshold,
        "tolerance_pp": tolerance,
        "platforms": {
            "macos": {
                "layers": [
                    {
                        "name": "DuetooCore",
                        "role": "gated",
                        "baseline_key": baseline_name,
                        "path_prefixes": ["Sources/DuetooCore/"],
                        "enforce_absolute_90": enforce_absolute_90,
                    },
                    {
                        "name": "Duetoo",
                        "role": "tracked",
                        "path_prefixes": ["Sources/Duetoo/"],
                    },
                ]
            }
        },
    }


def _baseline(core: float) -> dict:
    return {"macos": {"DuetooCore": core}}


class CheckSwiftCoverageTests(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self.tmp.name)
        self.gates_path = self.dir / "gates.json"
        self.baseline_path = self.dir / "baseline.json"
        self.report = FIXTURES / "swift_core_ok.lcov"
        self.report_low = FIXTURES / "swift_core_low.lcov"
        self.report_tracked_only = FIXTURES / "swift_tracked_only.lcov"
        self.report_gated_empty = FIXTURES / "swift_gated_empty.lcov"
        self.report_diff_60 = FIXTURES / "swift_diff_60.lcov"

    def tearDown(self) -> None:
        self.tmp.cleanup()

    def test_script_exists(self) -> None:
        self.assertTrue(SCRIPT.is_file())

    def test_layer_above_baseline_passes(self) -> None:
        _write_json(self.gates_path, _gates())
        _write_json(self.baseline_path, _baseline(80.0))
        result = _run(
            [
                "--report",
                str(self.report),
                "--gates",
                str(self.gates_path),
                "--baseline",
                str(self.baseline_path),
            ]
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("DuetooCore", result.stdout)

    def test_layer_below_baseline_minus_tolerance_fails(self) -> None:
        _write_json(self.gates_path, _gates())
        _write_json(self.baseline_path, _baseline(60.0))
        result = _run(
            [
                "--report",
                str(self.report_low),
                "--gates",
                str(self.gates_path),
                "--baseline",
                str(self.baseline_path),
            ]
        )
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        combined = result.stdout + result.stderr
        self.assertIn("DuetooCore", combined)
        self.assertRegex(combined, r"(?i)baseline|required")

    def test_exact_baseline_minus_tolerance_boundary_passes(self) -> None:
        # report_low is 5/20 = 25.0%; floor = 25.0 - 0.1 = 24.9 → pass ratchet
        _write_json(self.gates_path, _gates(enforce_absolute_90=False))
        _write_json(self.baseline_path, _baseline(25.0))
        result = _run(
            [
                "--report",
                str(self.report_low),
                "--gates",
                str(self.gates_path),
                "--baseline",
                str(self.baseline_path),
            ]
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_above_baseline_but_below_absolute_90_fails(self) -> None:
        _write_json(self.gates_path, _gates(enforce_absolute_90=True))
        _write_json(self.baseline_path, _baseline(20.0))
        result = _run(
            [
                "--report",
                str(self.report_low),
                "--gates",
                str(self.gates_path),
                "--baseline",
                str(self.baseline_path),
            ]
        )
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertRegex(result.stdout + result.stderr, r"(?i)absolute|90")

    def test_new_lines_under_90_fail(self) -> None:
        _write_json(self.gates_path, _gates())
        _write_json(self.baseline_path, _baseline(40.0))
        changed = self.dir / "changed.json"
        # 10 executable DA lines, 6 covered => 60%
        _write_json(
            changed,
            {
                "Sources/DuetooCore/Handshake.swift": list(range(10, 20)),
            },
        )
        result = _run(
            [
                "--report",
                str(self.report_diff_60),
                "--gates",
                str(self.gates_path),
                "--baseline",
                str(self.baseline_path),
                "--changed-lines",
                str(changed),
            ]
        )
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        combined = result.stdout + result.stderr
        self.assertRegex(combined, r"(?i)diff|changed|90")
        self.assertRegex(combined, r"(?i)uncovered|not covered")
        self.assertRegex(combined, r"60\.0+%")

    def test_diff_coverage_at_least_90_passes(self) -> None:
        _write_json(self.gates_path, _gates())
        _write_json(self.baseline_path, _baseline(40.0))
        changed = self.dir / "changed.json"
        # 10 lines, first 9 covered in fixture → craft covered set via ok report
        # Use report with all covered lines 1-10
        _write_json(
            changed,
            {"Sources/DuetooCore/Handshake.swift": list(range(1, 10))},
        )
        result = _run(
            [
                "--report",
                str(self.report),
                "--gates",
                str(self.gates_path),
                "--baseline",
                str(self.baseline_path),
                "--changed-lines",
                str(changed),
            ]
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertRegex(result.stdout, r"(?i)diff coverage")

    def test_empty_diff_passes(self) -> None:
        _write_json(self.gates_path, _gates())
        _write_json(self.baseline_path, _baseline(80.0))
        changed = self.dir / "changed.json"
        _write_json(changed, {})
        result = _run(
            [
                "--report",
                str(self.report),
                "--gates",
                str(self.gates_path),
                "--baseline",
                str(self.baseline_path),
                "--changed-lines",
                str(changed),
            ]
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_tracked_layer_never_fails(self) -> None:
        _write_json(self.gates_path, _gates())
        _write_json(self.baseline_path, _baseline(0.0))
        result = _run(
            [
                "--report",
                str(self.report_tracked_only),
                "--gates",
                str(self.gates_path),
                "--baseline",
                str(self.baseline_path),
            ]
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("tracked", result.stdout.lower())

    def test_tracked_layer_zero_lines_prints_na(self) -> None:
        _write_json(self.gates_path, _gates())
        _write_json(self.baseline_path, _baseline(80.0))
        # report has gated lines but no Sources/Duetoo entries with DA? use ok which has Duetoo 0/2
        # Create report with gated only
        report = self.dir / "gated_only.lcov"
        report.write_text(
            "TN:\nSF:Sources/DuetooCore/Handshake.swift\nDA:1,1\nLF:1\nLH:1\nend_of_record\n",
            encoding="utf-8",
        )
        result = _run(
            [
                "--report",
                str(report),
                "--gates",
                str(self.gates_path),
                "--baseline",
                str(self.baseline_path),
            ]
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertRegex(result.stdout, r"(?i)n/a")

    def test_gated_layer_zero_lines_exits_2(self) -> None:
        _write_json(self.gates_path, _gates())
        _write_json(self.baseline_path, _baseline(80.0))
        result = _run(
            [
                "--report",
                str(self.report_gated_empty),
                "--gates",
                str(self.gates_path),
                "--baseline",
                str(self.baseline_path),
            ]
        )
        self.assertEqual(result.returncode, 2, result.stdout + result.stderr)
        combined = result.stdout + result.stderr
        self.assertRegex(combined, r"(?i)0 lines|empty|no coverage|missing")

    def test_missing_report_fails_loudly(self) -> None:
        _write_json(self.gates_path, _gates())
        _write_json(self.baseline_path, _baseline(80.0))
        missing = self.dir / "nope.lcov"
        result = _run(
            [
                "--report",
                str(missing),
                "--gates",
                str(self.gates_path),
                "--baseline",
                str(self.baseline_path),
            ]
        )
        self.assertNotEqual(result.returncode, 0)
        combined = result.stdout + result.stderr
        self.assertRegex(combined, r"(?i)missing|not found|no such|cannot")

    def test_new_gated_file_without_baseline_held_to_90(self) -> None:
        _write_json(self.gates_path, _gates(enforce_absolute_90=False))
        _write_json(self.baseline_path, {"macos": {}})
        result = _run(
            [
                "--report",
                str(self.report_low),
                "--gates",
                str(self.gates_path),
                "--baseline",
                str(self.baseline_path),
            ]
        )
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("90", result.stdout + result.stderr)

    def test_summary_appends_not_overwrites(self) -> None:
        _write_json(self.gates_path, _gates())
        _write_json(self.baseline_path, _baseline(80.0))
        summary = self.dir / "summary.md"
        summary.write_text("## Existing\n\nkeep me\n", encoding="utf-8")
        result = _run(
            [
                "--report",
                str(self.report),
                "--gates",
                str(self.gates_path),
                "--baseline",
                str(self.baseline_path),
                "--summary-out",
                str(summary),
            ]
        )
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        text = summary.read_text(encoding="utf-8")
        self.assertIn("keep me", text)
        self.assertIn("Swift coverage", text)


class DiffCoverageHelperTests(unittest.TestCase):
    HELPER = ROOT / "scripts" / "ci" / "diff_coverage.py"

    def test_helper_exists(self) -> None:
        self.assertTrue(self.HELPER.is_file())

    def test_diff_cover_percent_under_threshold_fails(self) -> None:
        covered = {("Sources/DuetooCore/Handshake.swift", n) for n in range(10, 16)}
        executable = {("Sources/DuetooCore/Handshake.swift", n) for n in range(10, 20)}
        changed = {"Sources/DuetooCore/Handshake.swift": list(range(10, 20))}
        sys.path.insert(0, str(ROOT / "scripts" / "ci"))
        import importlib

        import diff_coverage

        importlib.reload(diff_coverage)
        pct, uncovered = diff_coverage.diff_line_coverage(
            changed, covered, executable_lines=executable
        )
        self.assertAlmostEqual(pct, 60.0)
        self.assertEqual(len(uncovered), 4)
        self.assertFalse(diff_coverage.passes_threshold(pct, 90.0))

    def test_non_executable_changed_lines_ignored(self) -> None:
        # Changed includes comment/blank lines 11,13,15 that have no DA records
        covered = {
            ("Sources/DuetooCore/Handshake.swift", 10),
            ("Sources/DuetooCore/Handshake.swift", 12),
        }
        executable = {
            ("Sources/DuetooCore/Handshake.swift", 10),
            ("Sources/DuetooCore/Handshake.swift", 12),
            ("Sources/DuetooCore/Handshake.swift", 14),
            ("Sources/DuetooCore/Handshake.swift", 16),
        }
        changed = {
            "Sources/DuetooCore/Handshake.swift": [10, 11, 12, 13, 14, 15, 16],
        }
        sys.path.insert(0, str(ROOT / "scripts" / "ci"))
        import importlib

        import diff_coverage

        importlib.reload(diff_coverage)
        pct, uncovered = diff_coverage.diff_line_coverage(
            changed, covered, executable_lines=executable
        )
        # Only 10,12,14,16 count → 2/4 = 50%
        self.assertAlmostEqual(pct, 50.0)
        self.assertEqual(
            uncovered,
            [
                ("Sources/DuetooCore/Handshake.swift", 14),
                ("Sources/DuetooCore/Handshake.swift", 16),
            ],
        )


class GitChangedLinesTests(unittest.TestCase):
    def test_parser_handles_quoted_paths_and_hunks(self) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "git_changed_lines", GIT_CHANGED
        )
        gcl = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(gcl)
        diff = """\
diff --git a/macos/Sources/DuetooCore/Handshake.swift b/macos/Sources/DuetooCore/Handshake.swift
--- a/macos/Sources/DuetooCore/Handshake.swift
+++ b/macos/Sources/DuetooCore/Handshake.swift
@@ -10,0 +11,3 @@
+line a
+line b
+line c
diff --git "a/macos/Sources/DuetooCore/Weird Name.swift" "b/macos/Sources/DuetooCore/Weird Name.swift"
--- "a/macos/Sources/DuetooCore/Weird Name.swift"
+++ "b/macos/Sources/DuetooCore/Weird Name.swift"
@@ -1 +1,2 @@
+added
"""
        parsed = gcl.parse_unified_diff(diff)
        self.assertEqual(
            parsed["macos/Sources/DuetooCore/Handshake.swift"], [11, 12, 13]
        )
        self.assertIn("macos/Sources/DuetooCore/Weird Name.swift", parsed)
        self.assertEqual(parsed["macos/Sources/DuetooCore/Weird Name.swift"], [1, 2])


class WarningScriptTests(unittest.TestCase):
    def test_count_core_warnings_fixture(self) -> None:
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "check_swift_warnings", WARN_SCRIPT
        )
        mod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(mod)
        clean = (FIXTURES / "swift_warnings_clean.log").read_text(encoding="utf-8")
        dirty = (FIXTURES / "swift_warnings_dirty.log").read_text(encoding="utf-8")
        self.assertEqual(mod.count_core_warnings(clean), 0)
        self.assertEqual(mod.count_core_warnings(dirty), 1)

    def test_warnings_as_errors_mode_flag_exists(self) -> None:
        # Script must expose --warnings-as-errors when baseline is 0
        help_out = subprocess.run(
            [sys.executable, str(WARN_SCRIPT), "--help"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(help_out.returncode, 0)
        self.assertIn("warnings-as-errors", help_out.stdout)

    def test_scratch_path_flag_exists(self) -> None:
        help_out = subprocess.run(
            [sys.executable, str(WARN_SCRIPT), "--help"],
            capture_output=True,
            text=True,
        )
        self.assertEqual(help_out.returncode, 0)
        self.assertIn("scratch-path", help_out.stdout)


class AndroidGatedHelperTests(unittest.TestCase):
    HELPER = ROOT / "scripts" / "ci" / "android_gated_from_gates.py"
    GATES = ROOT / "ci" / "coverage-gates.json"

    def _load(self):
        import importlib.util

        spec = importlib.util.spec_from_file_location(
            "android_gated_from_gates", self.HELPER
        )
        mod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        spec.loader.exec_module(mod)
        return mod

    def test_diff_cover_include_args_keeps_all_gated_globs(self) -> None:
        mod = self._load()
        globs = mod.gated_file_globs(self.GATES)
        # Spec 010 baseline (10) + Spec 012 protocol/fixture globs.
        self.assertEqual(len(globs), 18)
        args = mod.diff_cover_include_args(globs)
        # Exactly one --include, followed by every glob (diff-cover store+nargs=+)
        self.assertEqual(args[0], "--include")
        self.assertEqual(args.count("--include"), 1)
        self.assertEqual(args[1:], globs)
        self.assertIn("**/Handshake.kt", args)
        self.assertIn("**/AnimationPlayback.kt", args)
        self.assertIn("**/protocol/AuthFrames.kt", args)
        self.assertIn("**/protocol/ClientAuthMachine.kt", args)
        self.assertIn("protocol/fixtures/**", args)

    def test_diff_cover_include_args_rejects_empty(self) -> None:
        mod = self._load()
        with self.assertRaises(ValueError):
            mod.diff_cover_include_args([])


class PathSegmentMatchTests(unittest.TestCase):
    def test_segment_match_rejects_bare_substring(self) -> None:
        sys.path.insert(0, str(ROOT / "scripts" / "ci"))
        import importlib

        import diff_coverage

        importlib.reload(diff_coverage)
        # "Core" must not match "DuetooCore" via raw substring
        self.assertFalse(
            diff_coverage.path_segment_match(
                "Sources/DuetooCore/Handshake.swift", "Core"
            )
        )
        self.assertTrue(
            diff_coverage.path_segment_match(
                "/abs/macos/Sources/DuetooCore/Handshake.swift",
                "Sources/DuetooCore/",
            )
        )

    def test_layer_totals_does_not_use_substring_fallback(self) -> None:
        import importlib.util

        # Register before exec_module: Python 3.14 dataclasses look up
        # sys.modules[cls.__module__] while decorating LayerResult.
        mod_name = "check_swift_coverage_under_test"
        spec = importlib.util.spec_from_file_location(mod_name, SCRIPT)
        mod = importlib.util.module_from_spec(spec)
        assert spec.loader is not None
        sys.modules[mod_name] = mod
        try:
            spec.loader.exec_module(mod)
        finally:
            sys.modules.pop(mod_name, None)
        hits = {
            "Sources/OtherCore/NotGated.swift": {1: 1, 2: 1},
            "Sources/DuetooCore/Handshake.swift": {1: 1},
        }
        covered, total, _, _ = mod.layer_totals(hits, ["Sources/DuetooCore/"])
        self.assertEqual(total, 1)
        self.assertEqual(covered, 1)
        covered2, total2, _, _ = mod.layer_totals(hits, ["Core/"])
        self.assertEqual(total2, 0)


if __name__ == "__main__":
    unittest.main()
