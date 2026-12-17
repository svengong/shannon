#!/usr/bin/env python3
"""Index saved Shannon evidence and optionally run a developer-selected local test."""

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path


MAX_EVIDENCE_BYTES = 32 * 1024 * 1024
RECON_ROW = re.compile(r"^[ \t]*\|[ \t]*`?(AUTHZ-CAND-\d+)`?[ \t]*\|")


def sarif_results(document):
    if not isinstance(document, dict) or document.get("version") != "2.1.0":
        raise ValueError("expected a SARIF 2.1.0 document")
    runs = document.get("runs")
    if not isinstance(runs, list):
        raise ValueError("SARIF runs must be an array")
    for run_index, run in enumerate(runs, start=1):
        if not isinstance(run, dict) or not isinstance(run.get("results", []), list):
            raise ValueError(f"SARIF run {run_index} has invalid results")
        for result_index, result in enumerate(run.get("results", []), start=1):
            finding_id = f"{run_index}:{result_index}"
            if not isinstance(result, dict):
                raise ValueError(f"SARIF result {finding_id} must be an object")
            flows = result.get("codeFlows", [])
            if not isinstance(flows, list):
                raise ValueError(f"SARIF result {finding_id} codeFlows must be an array")
            rule_id = result.get("ruleId")
            yield {
                "id": finding_id,
                "rule_id": rule_id if isinstance(rule_id, str) else None,
                "code_flow_count": len(flows),
            }


def recon_results(contents):
    seen = set()
    for line_number, line in enumerate(contents.splitlines(), start=1):
        match = RECON_ROW.match(line)
        if match is None:
            continue
        candidate_id = match[1]
        if candidate_id in seen:
            raise ValueError(f"duplicate Recon candidate ID: {candidate_id}")
        seen.add(candidate_id)
        yield {"id": candidate_id, "report_line": line_number}


def read_evidence(path, kind):
    if not path.is_file():
        raise ValueError("evidence must be a local file")
    with path.open("rb") as evidence:
        data = evidence.read(MAX_EVIDENCE_BYTES + 1)
    if len(data) > MAX_EVIDENCE_BYTES:
        raise ValueError("evidence exceeds 32 MiB")
    digest = hashlib.sha256(data).hexdigest()
    contents = data.decode("utf-8-sig")
    if kind == "sarif":
        return digest, list(sarif_results(json.loads(contents)))
    return digest, list(recon_results(contents))


def git_read(repo, *args):
    try:
        return subprocess.check_output(
            ["git", "-C", str(repo), *args],
            text=True,
            stderr=subprocess.DEVNULL,
            timeout=10,
        ).strip()
    except subprocess.CalledProcessError as error:
        raise ValueError("--repo must be a Git worktree with a checked-out commit") from error


def run_regression(repo, command, timeout):
    info = {"tested_commit": git_read(repo, "rev-parse", "HEAD")}
    info["worktree_dirty"] = bool(git_read(repo, "status", "--porcelain"))
    try:
        result = subprocess.run(command, cwd=repo, stdout=sys.stderr, timeout=timeout, check=False)
    except subprocess.TimeoutExpired:
        return {**info, "status": "test_timed_out"}, 124
    except OSError as error:
        print(f"cannot start test: {error}", file=sys.stderr)
        return {**info, "status": "test_start_failed"}, 2
    status = "test_passed" if result.returncode == 0 else "test_failed"
    return {**info, "status": status, "test_exit_code": result.returncode}, int(result.returncode != 0)


def main(argv):
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--sarif", type=Path, help="local SARIF 2.1.0 artifact")
    source.add_argument("--recon", type=Path, help="local recon_deliverable.md")
    parser.add_argument("--id", help="Recon candidate ID or SARIF 1-based run:result")
    parser.add_argument("--expect-digest", help="expected SHA-256 of the evidence file")
    parser.add_argument("--repo", type=Path, help="worktree for a developer-selected regression test")
    parser.add_argument("--timeout", type=int, default=120, help="test timeout in seconds (default 120)")
    parser.epilog = "To run a focused local test, supply --id and --repo, then -- followed by its argv."

    if "--" in argv:
        boundary = argv.index("--")
        options, command = argv[:boundary], argv[boundary + 1:]
        if not command:
            parser.error("expected a test command after --")
    else:
        options, command = argv, []
    args = parser.parse_args(options)
    if command and (not args.id or args.repo is None):
        parser.error("running a local test requires --id and --repo")
    if args.timeout <= 0:
        parser.error("--timeout must be positive")

    kind = "sarif" if args.sarif is not None else "recon"
    try:
        digest, findings = read_evidence(args.sarif or args.recon, kind)
        if args.expect_digest and args.expect_digest.lower() != digest:
            raise ValueError("evidence SHA-256 does not match --expect-digest")
        output = {"source": kind, "evidence_sha256": digest, "total": len(findings)}
        if args.id is None:
            print(json.dumps({**output, "status": "listed", "findings": findings}))
            return 0
        selected = next((finding for finding in findings if finding["id"] == args.id), None)
        if selected is None:
            raise ValueError("finding ID was not found in this evidence artifact")
        if command:
            result, exit_code = run_regression(args.repo, command, args.timeout)
        else:
            result, exit_code = {"status": "selected_only"}, 0
        print(json.dumps({**output, "finding": selected, **result}))
        return exit_code
    except (OSError, ValueError, subprocess.TimeoutExpired) as error:
        print(f"review-finding: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
