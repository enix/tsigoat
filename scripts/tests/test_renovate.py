"""Tests of renovate.py, on logs and answers of GitHub made for them."""

import contextlib
import importlib.util
import io
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SCRIPT = Path(__file__).resolve().parents[1] / "renovate.py"
spec = importlib.util.spec_from_file_location("renovate", SCRIPT)
renovate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(renovate)

OLD, NEW = "sha256:" + "a" * 64, "sha256:" + "b" * 64
MAIN = "c" * 40


def dep(name="demo", old="v1", new="v2", **fields):
    update = {"newValue": new, "updateType": "minor", "branchName": f"renovate/{name}"}
    update.update(fields.pop("update", {}))
    return {
        "depName": name,
        "currentValue": old,
        "replaceString": f"{name}:{old}",
        "updates": [update],
        **fields,
    }


def log(*deps, result="done", extra=()):
    files = [{"packageFile": "versions", "deps": [d]} for d in deps]
    return [
        {"msg": f"Current branch SHA: {MAIN}", "level": 20},
        {"msg": "packageFiles with updates", "level": 20, "config": {"regex": files}},
        *extra,
        {"msg": "Repository finished", "level": 30, "result": result},
    ]


def run(function, *args):
    output = io.StringIO()
    with contextlib.redirect_stdout(output):
        status = function(*args)
    return status, output.getvalue()


class ReadTest(unittest.TestCase):
    def test_keeps_the_events_alone(self):
        event = '{"name":"renovate","msg":"one"}'
        lines = ["starting", event, f"2026-01-01T00:00:00.0Z {event}", '{"other": 1}']
        self.assertEqual([e["msg"] for e in renovate.read_log(lines)], ["one", "one"])

    def test_refuses_a_line_that_was_cut(self):
        with self.assertRaisesRegex(renovate.Incomplete, "is cut"):
            renovate.read_log(['{"name":"renovate","msg":"o'])

    def test_refuses_a_run_that_stopped(self):
        for events in ([], log(dep())[:-1], log(dep())[2:]):
            with self.subTest(events=len(events)), self.assertRaises(renovate.Incomplete):
                renovate.plan(events)

    def test_tells_why_a_run_stopped(self):
        cause = {"msg": "Host error", "level": 40, "err": {"message": "Request failed: 429"}}
        with self.assertRaisesRegex(renovate.Incomplete, r"\(Host error: Request failed: 429\)"):
            renovate.plan([cause])


class PlanTest(unittest.TestCase):
    def test_lists_the_updates_by_group(self):
        pinned = dep("image", currentDigest=OLD, update={"newDigest": NEW, "newValue": "v1"})
        major = dep("tool", update={"updateType": "major", "branchName": "renovate/demo"})
        status, output = run(renovate.plan, log(dep(), pinned, major))
        self.assertEqual(status, 0)
        self.assertEqual(
            [" ".join(line.split()) for line in output.splitlines()],
            [
                "demo",
                "versions demo v1 -> v2",
                "versions tool v1 -> v2 (major)",
                "image",
                "versions image v1 @ " + "b" * 12,
            ],
        )

    def test_names_what_was_not_looked_up(self):
        events = log(
            {"depName": "pinned", "skipReason": "disabled"},
            {"depName": "x/net", "skipReason": "disabled", "depType": "indirect"},
        )
        status, output = run(renovate.plan, events)
        self.assertEqual(status, 0)
        self.assertIn("No update.", output)
        self.assertIn("1 indirect requirements", output)
        self.assertIn("disabled: pinned", output)

    def test_fails_on_a_lookup_or_a_lock_file_that_failed(self):
        lookup = {"depName": "demo", "warnings": [{"message": "Failed to look up demo"}]}
        lock = {
            "msg": "lock file error",
            "level": 20,
            "err": {"stderr": "npm warn this will error later\nnpm error code EALLOWREMOTE\nmore"},
        }
        warning = {
            "msg": "Branch not created because artifact update failed",
            "level": 40,
            "errors": [{"stderr": "npm error"}],
        }
        for events, expected in (
            (log(lookup), "versions: demo: Failed to look up demo"),
            (log(extra=[lock]), "lock file error: npm error code EALLOWREMOTE"),
            (log(extra=[warning]), "artifact update failed: npm error"),
        ):
            with self.subTest(expected=expected):
                status, output = run(renovate.plan, events)
                self.assertEqual(status, 1)
                self.assertIn(expected, output)


class PatchTest(unittest.TestCase):
    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.addCleanup(os.chdir, Path.cwd())
        os.chdir(work.name)
        self.file = Path("versions")

    def patch(self, content, *deps, groups=()):
        self.file.write_bytes(content)
        _, output = run(renovate.patch, log(*deps), list(groups))
        return self.file.read_bytes(), output

    def test_changes_nothing_else(self):
        content, _ = self.patch(b"# caf\xc3\xa9\r\ndemo:v1\r\nother:v1\nlast", dep())
        self.assertEqual(content, b"# caf\xc3\xa9\r\ndemo:v2\r\nother:v1\nlast")

    def test_takes_the_groups_given_or_all_but_the_majors(self):
        major = dep("tool", update={"updateType": "major"})
        content = b"demo:v1 image:v1 tool:v1"
        for groups, expected in (
            ((), b"demo:v2 image:v2 tool:v1"),
            (("tool", "renovate/image"), b"demo:v1 image:v2 tool:v2"),
        ):
            with self.subTest(groups=groups):
                changed, _ = self.patch(content, dep(), dep("image"), major, groups=groups)
                self.assertEqual(changed, expected)
        with self.assertRaisesRegex(SystemExit, "No update in nope"):
            self.patch(content, dep(), groups=["nope"])

    def test_moves_a_version_and_its_digest_together(self):
        # The version, 1, also appears in the digest.
        old, new = "sha256:" + "1" * 64, "sha256:" + "2" * 64
        text = f"demo:1@{old}"
        update = dep(old="1", new="3", replaceString=text, currentDigest=old)
        update["updates"][0]["newDigest"] = new
        content, _ = self.patch(text.encode(), update)
        self.assertEqual(content.decode(), f"demo:3@{new}")

    def test_skips_what_it_cannot_place(self):
        pinned = f"demo:v1@{OLD}"
        for content, update, reason in (
            (b"demo:v1 demo:v1", dep(), "not once in the file"),
            (b"demo:v3", dep(), "not once in the file"),
            (b"demo:v1", dep(replaceString=None), "no text to replace"),
            (pinned.encode(), dep(replaceString=pinned, currentDigest=OLD), "without a new digest"),
            (b"demo:v1", dep(update={"updateType": "pinDigest", "newDigest": NEW}), "a pinDigest"),
            (b"demo:v1", dep(update={"updateType": "rollback"}), "a rollback"),
        ):
            with self.subTest(content=content, reason=reason):
                changed, output = self.patch(content, update)
                self.assertEqual(changed, content)
                self.assertIn(reason, output)
                self.assertIn("1 to update by hand", output)

    def test_an_update_cannot_match_what_another_wrote(self):
        content, _ = self.patch(b"demo:v1", dep(), dep(old="v2", new="v3"))
        self.assertEqual(content, b"demo:v2")

    def test_skips_two_updates_of_the_same_bytes(self):
        content, output = self.patch(b"demo:v1", dep(), dep(new="v3"))
        self.assertEqual(content, b"demo:v1")
        self.assertEqual(output.count("overlaps another update"), 2)


class ReportTest(unittest.TestCase):
    def setUp(self):
        self.run = {"html_url": "https://example.test/run", "head_sha": MAIN}
        self.branches = {
            "msg": "branches info extended",
            "level": 20,
            "branchesInformation": [
                {
                    "branchName": "renovate/demo",
                    "prNo": 7,
                    "result": "done",
                    "upgrades": [{"depName": "demo"}, {"updateType": "lockFileMaintenance"}],
                }
            ],
        }
        self.answers = {
            "commits/main": {"sha": MAIN},
            "pulls": [
                {"user": {"login": renovate.BOT}, "number": 7, "title": "deps: demo", "head": {"sha": MAIN}},
                {"user": {"login": "someone"}, "number": 8, "title": "feat: x", "head": {"sha": MAIN}},
            ],
            "dependabot/alerts": [
                {
                    "number": 9,
                    "dependency": {"package": {"name": "pkg"}, "manifest_path": "go.mod"},
                    "security_vulnerability": {"severity": "high", "first_patched_version": None},
                }
            ],
            "issues": [
                {
                    "title": "Dependency Dashboard",
                    "updated_at": "today",
                    "body": "## Open\n#7\n## Detected Dependencies\nall",
                }
            ],
        }

    def report(self, events):
        def api(path, *flags):
            answer = self.answers[path.partition("?")[0]]
            return [answer] if "--slurp" in flags else answer

        with patch.object(renovate, "api", side_effect=api):
            return run(renovate.summarize, self.run, events)

    def test_shows_the_state_of_the_repository(self):
        status, output = self.report(log(dep(), extra=[self.branches]))
        self.assertEqual(status, 0)
        for expected in (
            "#7 renovate/demo (done): demo, lockFileMaintenance",
            "#7 deps: demo",
            "#9 high pkg in go.mod, fixed in no version",
            "## Open\n#7",
        ):
            self.assertIn(expected, output)
        for unexpected in ("feat: x", "Detected Dependencies"):
            self.assertNotIn(unexpected, output)

    def test_fails_when_renovate_gave_up_or_read_another_commit(self):
        status, output = self.report(log(result="repository-changed"))
        self.assertEqual(status, 1)
        self.assertIn("Renovate gave up: repository-changed", output)
        self.answers["commits/main"] = {"sha": "d" * 40}
        status, output = self.report(log())
        self.assertEqual(status, 1)
        self.assertIn(f"did not read main at {'d' * 40}", output)

    def test_needs_the_dashboard(self):
        self.answers["issues"] = []
        with self.assertRaisesRegex(renovate.Incomplete, "0 open Dependency Dashboards"):
            self.report(log())

    def test_refuses_another_workflow_or_a_run_that_failed(self):
        good = {"path": ".github/workflows/renovate.yaml", "status": "completed", "conclusion": "success"}
        for field, value in (("path", "tag.yaml"), ("status", "queued"), ("conclusion", "failure")):
            with (
                self.subTest(field=field),
                patch.object(renovate, "api", return_value={**good, field: value}),
                self.assertRaises(renovate.Incomplete),
            ):
                renovate.report(1)


if __name__ == "__main__":
    unittest.main()
