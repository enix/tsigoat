#!/usr/bin/env python3
"""List, apply and check the updates that Renovate finds, from its JSON log.

    renovate.py plan LOG              list the updates of a run, by group
    renovate.py patch LOG [GROUP...]  write them to the working tree
    renovate.py report RUN            check a run of the Renovate workflow, with
                                      the dashboard, pull requests and alerts

`task renovate:plan`, `renovate:patch` and `renovate:report` run it. A plan
that hides something is worse than none: the exit status is 1 when Renovate
did not finish, when a lookup failed, or when a branch could not be built.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections.abc import Iterable
from pathlib import Path

REPO = "enix/tsigoat"
BOT = "enix-renovate[bot]"
WARNING = 40  # the level of the warnings of bunyan, the logger of Renovate

# A dry run reports the lock files that it could not write at the debug level
# alone, and gives their branch the result of a new one.
FAILURES = ("lock file error", "Failed to update go.sum")

# Original byte offsets (end exclusive) and replacement bytes.
Edit = tuple[int, int, bytes]


class Incomplete(Exception):
    """The log or the run does not hold a whole inventory."""


# ─── The log ────────────────────────────────────────────────────────────────


def read_log(lines: Iterable[str]) -> list[dict]:
    """The events of a log, where GitHub puts the time before each line."""
    events = []
    for line in lines:
        start = line.find('{"name":"renovate"')
        if start >= 0:
            try:
                events.append(json.loads(line[start:]))
            except json.JSONDecodeError:
                raise Incomplete(f"a line of the log is cut: {line[:80]}") from None
    return events


def find(events: list[dict], message: str) -> dict:
    found = [e for e in events if e.get("msg") == message]
    if not found:
        reasons = [f" ({e['msg']}{detail(e)})" for e in events if e.get("level", 0) >= WARNING]
        reason = reasons[-1] if reasons else ""
        raise Incomplete(f"Renovate logged no {message!r}: it stopped before the end{reason}")
    return found[-1]


def packages(events: list[dict]) -> list[tuple[str, dict]]:
    """The dependencies that Renovate read, each with its file."""
    config = find(events, "packageFiles with updates").get("config") or {}
    find(events, "Repository finished")
    return [
        (file["packageFile"], dep)
        for files in config.values()
        for file in files or []
        for dep in file.get("deps") or []
    ]


def problems(events: list[dict]) -> list[str]:
    found = []
    for event in events:
        message = event.get("msg", "")
        if event.get("level", 0) >= WARNING or message in FAILURES:
            found.append(f"{message}{detail(event)}")
    for file, dep in packages(events):
        for warning in dep.get("warnings") or []:
            found.append(f"{file}: {dep.get('depName')}: {warning.get('message')}")
    return list(dict.fromkeys(found))


def detail(event: dict) -> str:
    """What went wrong in an event, which may carry a whole npm output."""
    errors = event.get("errors") or event.get("artifactErrors") or [event.get("err") or {}]
    texts = [e.get("stderr") or e.get("message") or "" for e in errors if isinstance(e, dict)]
    lines = [line.strip() for text in texts for line in text.splitlines() if line.strip()]
    faults = [line for line in lines if re.match(r"(npm )?(error|fatal)\b", line, re.IGNORECASE)]
    return f": {(faults or lines)[0][:200]}" if lines else ""


def group_of(update: dict) -> str:
    return (update.get("branchName") or "(no group)").removeprefix("renovate/")


def describe(dep: dict, update: dict) -> str:
    old, new = dep.get("currentValue") or "", update.get("newValue") or ""
    text = f"{old} -> {new}" if new and new != old else old
    if update.get("newDigest") and dep.get("currentDigest") != update["newDigest"]:
        text += f" @ {update['newDigest'].removeprefix('sha256:')[:12]}"
    return text


# ─── plan ───────────────────────────────────────────────────────────────────


def plan(events: list[dict]) -> int:
    groups: dict[str, list[tuple[str, str, str]]] = {}
    skipped: dict[str, set[str]] = {}
    for file, dep in packages(events):
        name = dep.get("depName") or "?"
        for update in dep.get("updates") or []:
            kind = " (major)" if update.get("updateType") == "major" else ""
            row = (file, name, describe(dep, update) + kind)
            groups.setdefault(group_of(update), []).append(row)
        if reason := dep.get("skipReason"):
            if dep.get("depType") == "indirect":
                name, reason = f"{file} {name}", "indirect"
            skipped.setdefault(reason, set()).add(name)

    rows = [row for group in groups.values() for row in group]
    widths = [max((len(row[i]) for row in rows), default=0) for i in (0, 1)]
    for group in sorted(groups):
        print(group)
        for file, name, change in groups[group]:
            print(f"  {file:{widths[0]}}  {name:{widths[1]}}  {change}")
    if not groups:
        print("No update.")
    if skipped:
        print("\nNot looked up:")
        # `go list -m -u all` lists the updates of the indirect requirements.
        if indirect := skipped.pop("indirect", None):
            print(f"  {len(indirect)} indirect requirements of the Go modules")
        for reason in sorted(skipped):
            print(f"  {reason}: {', '.join(sorted(skipped[reason]))}")
    return print_problems(problems(events))


def print_problems(found: list[str]) -> int:
    if not found:
        return 0
    print("\nProblems, which make this inventory incomplete:")
    for problem in found:
        print(f"  {problem}")
    return 1


# ─── patch ──────────────────────────────────────────────────────────────────


def patch(events: list[dict], groups: list[str]) -> int:
    """Edit the versions and digests in place, or leave the file as it is.

    Each edit replaces the old value inside the text that Renovate matched,
    at its place in the original file: whatever is missing or ambiguous is
    skipped, with the reason.
    """
    wanted = {group.removeprefix("renovate/") for group in groups}
    chosen: dict[str, list[tuple[dict, dict]]] = {}
    known = set()
    for file, dep in packages(events):
        updates = dep.get("updates") or []
        known.update(group_of(update) for update in updates)
        for update in updates:
            if group_of(update) in wanted if wanted else update.get("updateType") != "major":
                chosen.setdefault(file, []).append((dep, update))
                break
    if unknown := wanted - known:
        sys.exit(f"No update in {', '.join(sorted(unknown))}: the plan has {', '.join(sorted(known))}")

    skipped = 0
    for file, updates in chosen.items():
        path = Path(file)
        content = path.read_bytes() if path.is_file() else b""
        results = [edits_of(content, dep, update) for dep, update in updates]
        clashes = overlapping(results)
        accepted = []
        for i, (dep, update) in enumerate(updates):
            reason = "overlaps another update" if i in clashes else results[i]
            if isinstance(reason, str):
                print(f"skipped  {file}: {dep.get('depName')}: {reason}")
                skipped += 1
            else:
                print(f"updated  {file}: {dep.get('depName')} {describe(dep, update)}")
                accepted.extend(reason)
        if accepted:
            path.write_bytes(replace(content, accepted))
    if skipped:
        print(f"\n{skipped} to update by hand.")
    return 0


def edits_of(content: bytes, dep: dict, update: dict) -> list[Edit] | str:
    """The edits of an update in its file, or the reason to skip it."""
    if update.get("updateType") in ("rollback", "pin", "pinDigest"):
        return f"a {update['updateType']}, left to Renovate"
    matched = (dep.get("replaceString") or "").encode()
    if not matched:
        return "its manager gives no text to replace"
    old, new = dep.get("currentValue") or "", update.get("newValue") or ""
    old_digest, new_digest = dep.get("currentDigest") or "", update.get("newDigest") or ""
    if old_digest and not new_digest:
        return "pinned by digest, without a new digest"

    edits, context = [], matched
    if old_digest:
        digest = old_digest.encode()
        if matched.count(digest) != 1:
            return "its digest is not once in the text to replace"
        at = matched.index(digest)
        edits.append((at, at + len(digest), new_digest.encode()))
        # A short version may also appear inside the digest.
        context = matched.replace(digest, b"\xff" * len(digest))
    if new and new != old:
        value = old.encode()
        if not value or context.count(value) != 1:
            return "its version is not once in the text to replace"
        at = context.index(value)
        edits.append((at, at + len(value), new.encode()))
    if not edits:
        return "nothing to replace"
    if content.count(matched) != 1:
        return "the text to replace is not once in the file"
    start = content.index(matched)
    return [(start + a, start + b, value) for a, b, value in edits]


def overlapping(results: list[list[Edit] | str]) -> set[int]:
    """The updates that would change the same bytes as another one."""
    spans = sorted(
        (a, b, i) for i, edits in enumerate(results) if isinstance(edits, list) for a, b, _ in edits
    )
    clashes, end, owner = set(), -1, -1
    for start, stop, i in spans:
        if start < end:
            clashes.update((owner, i))
        if stop > end:
            end, owner = stop, i
    return clashes


def replace(content: bytes, edits: list[Edit]) -> bytes:
    result = bytearray(content)
    for start, end, value in sorted(edits, reverse=True):
        result[start:end] = value
    return bytes(result)


# ─── report ─────────────────────────────────────────────────────────────────


def api(path: str, *flags: str):
    return json.loads(
        subprocess.check_output(["gh", "api", f"repos/{REPO}/{path}", *flags], encoding="utf-8")
    )


def pages(path: str) -> list[dict]:
    found = api(f"{path}&per_page=100", "--paginate", "--slurp")
    return [item for page in found for item in page]


def download(run: int) -> list[dict]:
    jobs = [job for job in api(f"actions/runs/{run}/jobs")["jobs"] if job["name"] == "Renovate"]
    if len(jobs) != 1:
        raise Incomplete(f"run {run} has {len(jobs)} Renovate jobs")
    command = ["gh", "api", f"repos/{REPO}/actions/jobs/{jobs[0]['id']}/logs"]
    log = subprocess.check_output(command, encoding="utf-8", errors="replace")
    events = read_log(log.split("\n"))
    if not events:
        raise Incomplete(f"run {run} has no JSON log: dispatch it with ignoreSchedule=true")
    return events


def report(run_id: int) -> int:
    run = api(f"actions/runs/{run_id}")
    if run["path"] != ".github/workflows/renovate.yaml":
        raise Incomplete(f"run {run_id} is one of {run['path']}")
    if run["status"] != "completed" or run["conclusion"] != "success":
        raise Incomplete(f"run {run_id} is {run['status']}, {run['conclusion']}")
    return summarize(run, download(run_id))


def summarize(run: dict, events: list[dict]) -> int:
    found = problems(events)
    finished = find(events, "Repository finished")
    if finished.get("result") != "done":
        found.insert(0, f"Renovate gave up: {finished.get('result')}")
    main = api("commits/main")["sha"]
    if not any(e.get("msg") == f"Current branch SHA: {main}" for e in events):
        found.insert(0, f"the run did not read main at {main}")
    print(f"{run['html_url']} on {run['head_sha'][:12]}\n")

    # Renovate leaves this event out when it has no branch at all.
    branches = [e for e in events if e.get("msg") == "branches info extended"]
    print("Branches of the run:")
    for branch in branches[-1]["branchesInformation"] if branches else []:
        names = sorted({u.get("depName") or u.get("updateType") for u in branch["upgrades"]})
        number = f"#{branch['prNo']} " if branch.get("prNo") else ""
        print(f"  {number}{branch['branchName']} ({branch.get('result')}): {', '.join(names)}")

    print("\nOpen pull requests of Renovate:")
    for pull in pages("pulls?state=open&base=main"):
        if pull["user"]["login"] == BOT:
            print(f"  #{pull['number']} {pull['title']} ({pull['head']['sha'][:12]})")

    print("\nOpen Dependabot alerts:")
    for alert in pages("dependabot/alerts?state=open"):
        dependency, flaw = alert["dependency"], alert["security_vulnerability"]
        fixed = (flaw["first_patched_version"] or {}).get("identifier", "no version")
        print(
            f"  #{alert['number']} {flaw['severity']} {dependency['package']['name']}"
            f" in {dependency['manifest_path']}, fixed in {fixed}"
        )

    dashboards = [
        issue
        for issue in pages("issues?state=open&creator=enix-renovate%5Bbot%5D")
        if "pull_request" not in issue and issue["title"] == "Dependency Dashboard"
    ]
    if len(dashboards) != 1:
        raise Incomplete(f"{len(dashboards)} open Dependency Dashboards")
    body = dashboards[0]["body"].partition("## Detected Dependencies")[0].strip()
    print(f"\nDependency Dashboard, of {dashboards[0]['updated_at']}:\n\n{body}")
    return print_problems(found)


def main() -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    commands = parser.add_subparsers(dest="command", required=True)
    for name in ("plan", "patch"):
        command = commands.add_parser(name)
        command.add_argument("log", type=Path)
        if name == "patch":
            command.add_argument("group", nargs="*", help="every group but the majors by default")
    commands.add_parser("report").add_argument("run", type=int)
    args = parser.parse_args()
    try:
        if args.command == "report":
            return report(args.run)
        with args.log.open(encoding="utf-8", errors="replace") as log:
            events = read_log(log)
        return plan(events) if args.command == "plan" else patch(events, args.group)
    except (Incomplete, OSError, subprocess.CalledProcessError) as error:
        sys.exit(f"Incomplete inventory: {error}")


if __name__ == "__main__":
    sys.exit(main())
