#!/usr/bin/env python3
"""Run local CodeQL and measure location overlap with SARIF or Recon reports."""

import argparse
from collections import Counter, defaultdict
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
from urllib.parse import unquote, urlsplit


def git(repo, *args):
    return subprocess.check_output(["git", "-C", str(repo), *args], text=True).strip("\n")


def verify_checkout(repo, expected):
    head = git(repo, "rev-parse", "HEAD")
    if head != git(repo, "rev-parse", "--verify", f"{expected}^{{commit}}"):
        raise ValueError(f"checkout must be at {expected}; found {head}")
    if git(repo, "status", "--porcelain"):
        raise ValueError("checkout must have a clean worktree")
    return head


def repository_path(artifact, run, repo, tracked):
    if "uri" not in artifact and isinstance(artifact.get("index"), int):
        index = artifact["index"]
        artifacts = run.get("artifacts", [])
        if 0 <= index < len(artifacts):
            artifact = {**artifacts[index].get("location", {}), **artifact}
    uri = artifact.get("uri")
    if not isinstance(uri, str) or artifact.get("uriBaseId") not in {None, "%SRCROOT%"}:
        return None
    parsed = urlsplit(uri)
    if parsed.scheme not in {"", "file"} or parsed.netloc or parsed.query or parsed.fragment:
        return None
    decoded = unquote(parsed.path)
    path = PurePosixPath(decoded)
    if ".." in path.parts or "\\" in decoded:
        return None
    if path.is_absolute():
        try:
            path = path.relative_to(PurePosixPath(repo))
        except ValueError:
            return None
    relative = path.as_posix()
    return relative if relative in tracked else None


def read_sarif(path, repo, tracked, commit, suffixes):
    payload = path.read_bytes()
    document = json.loads(payload)
    if document.get("version") != "2.1.0" or not isinstance(document.get("runs"), list):
        raise ValueError(f"{path.name}: expected SARIF 2.1.0 runs")
    counts = Counter()
    findings = []
    tools = set()
    commit_recorded = False
    for run_index, run in enumerate(document["runs"], 1):
        tools.add(run["tool"]["driver"]["name"])
        for vcp in run.get("versionControlProvenance", []):
            revision = vcp.get("revisionId")
            if revision:
                if revision != commit:
                    raise ValueError(f"{path.name}: SARIF revision differs from the checkout")
                commit_recorded = True
        for result_index, result in enumerate(run.get("results", []), 1):
            counts["total"] += 1
            physical = next(iter(result.get("locations", [])), {}).get("physicalLocation", {})
            source = repository_path(physical.get("artifactLocation", {}), run, repo, tracked)
            line = physical.get("region", {}).get("startLine")
            if source is None or type(line) is not int or line < 1:
                counts["unresolved_location"] += 1
                continue
            if PurePosixPath(source).suffix not in suffixes:
                counts["outside_scope"] += 1
                continue
            counts["in_scope"] += 1
            flow_count = len(result.get("codeFlows", []))
            counts["with_code_flows"] += bool(flow_count)
            findings.append({
                "id": f"{run_index}:{result_index}", "file": source, "line": line,
                "rule": result.get("ruleId"), "code_flows": flow_count,
            })
    return {
        "file": path.name, "sha256": hashlib.sha256(payload).hexdigest(), "tools": sorted(tools),
        "commit_recorded": commit_recorded,
        "counts": {key: counts[key] for key in (
            "total", "unresolved_location", "outside_scope", "in_scope", "with_code_flows",
        )},
    }, findings


def read_recon(path, tracked, suffixes):
    payload = path.read_bytes()
    sources = sorted((name for name in tracked if PurePosixPath(name).suffix in suffixes), key=len, reverse=True)
    references = []
    if sources:
        pattern = re.compile(r"(?<![\w./\\-])(" + "|".join(map(re.escape, sources)) + r")(?![\w./\\-])(?::([1-9]\d*))?")
        for report_line, text in enumerate(payload.decode("utf-8-sig").splitlines(), 1):
            for source, source_line in set(pattern.findall(text)):
                references.append({
                    "id": f"line:{report_line}", "file": source,
                    "line": int(source_line) if source_line else None,
                })
    references.sort(key=lambda row: (row["file"], row["line"] or 0, row["id"]))
    return {
        "file": path.name, "kind": "recon", "sha256": hashlib.sha256(payload).hexdigest(),
        "unique_source_files": len({row["file"] for row in references}),
        "references_with_line": sum(row["line"] is not None for row in references),
        "references_without_line": sum(row["line"] is None for row in references),
    }, references


def compare(args, repo, commit):
    tracked = set(git(repo, "ls-files", "-z").split("\0"))
    options = (repo, tracked, commit, set(args.suffix))
    candidate, findings = read_sarif(args.candidate, *options)
    if candidate["tools"] != ["CodeQL"]:
        raise ValueError("the candidate SARIF must be produced by CodeQL")
    if args.candidate_manifest:
        manifest = json.loads(args.candidate_manifest.read_bytes())
        if manifest["source_commit"] != commit or manifest["sarif_sha256"] != candidate["sha256"]:
            raise ValueError("the candidate manifest does not bind this SARIF to the checkout")
    candidate["manifest_verified"] = args.candidate_manifest is not None
    baselines = []
    locations = defaultdict(list)
    for baseline_index, path in enumerate(args.recon or args.baseline, 1):
        if args.recon:
            metadata, rows = read_recon(path, tracked, set(args.suffix))
        else:
            metadata, rows = read_sarif(path, *options)
        baselines.append(metadata)
        for row in rows:
            locations[row["file"]].append((baseline_index, row["id"], row["line"]))

    counts = Counter()
    matched = set()
    for finding in findings:
        same_file = locations[finding["file"]]
        close = [
            {"baseline": report, "id": row_id, "line": line}
            for report, row_id, line in same_file
            if line is not None and abs(line - finding["line"]) <= args.line_window
        ]
        relation = "location_overlap" if close else "same_file_only" if same_file else "outside_reference_files"
        finding.update(relation=relation, reference_locations=close)
        matched.update((row["baseline"], row["id"]) for row in close)
        counts[relation] += 1

    return {
        "source_commit": commit, "suffixes": sorted(set(args.suffix)), "line_window": args.line_window,
        "candidate": candidate, "baselines": baselines, "findings": findings,
        "counts": {key: counts[key] for key in (
            "location_overlap", "same_file_only", "outside_reference_files",
        )},
        "reference_rows_with_location_overlap": len(matched),
    }


def scan(args, repo, commit):
    executable = args.codeql
    version = subprocess.check_output([executable, "version", "--format=json"], text=True)
    options = []
    language = args.language
    if language == "go":
        if not (repo / "api" / "go.mod").is_file():
            raise ValueError("the Go benchmark expects the Photoview api/go.mod")
        options.append("--command=go -C api build ./...")
    output = args.output.resolve()
    if output.is_relative_to(repo):
        raise ValueError("CodeQL output must be outside the source checkout")
    output.mkdir(parents=True)
    database = output / "database"
    sarif = output / "codeql.sarif"
    subprocess.run([
        executable, "database", "create", str(database), f"--language={language}",
        f"--source-root={repo}", *options,
    ], cwd=repo, check=True, stdout=sys.stderr)
    subprocess.run([
        executable, "database", "analyze", str(database), args.query_suite,
        "--format=sarifv2.1.0", f"--output={sarif}", "--no-sarif-add-snippets",
    ], cwd=repo, check=True, stdout=sys.stderr)
    verify_checkout(repo, commit)
    manifest = {
        "source_commit": commit, "language": language, "query_suite": args.query_suite,
        "codeql": json.loads(version), "sarif_sha256": hashlib.sha256(sarif.read_bytes()).hexdigest(),
    }
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest="mode", required=True)
    scan_args = subparsers.add_parser("scan", help="execute a local CodeQL scan")
    compare_args = subparsers.add_parser("compare", help="compare SARIF primary locations with stored evidence")
    for subparser in (scan_args, compare_args):
        subparser.add_argument("--repo", type=Path, required=True)
        subparser.add_argument("--commit", required=True, help="expected Git commit or tag")
    scan_args.add_argument("--codeql", default="codeql")
    scan_args.add_argument("--language", choices=["go", "javascript-typescript"], required=True)
    scan_args.add_argument("--query-suite", required=True)
    scan_args.add_argument("--output", type=Path, required=True, help="new output directory")
    compare_args.add_argument("--candidate", type=Path, required=True)
    compare_args.add_argument("--candidate-manifest", type=Path)
    references = compare_args.add_mutually_exclusive_group(required=True)
    references.add_argument("--baseline", type=Path, action="append", help="reference SARIF")
    references.add_argument("--recon", type=Path, action="append", help="saved Recon Markdown")
    compare_args.add_argument("--suffix", action="append", required=True)
    compare_args.add_argument("--line-window", type=int, default=5)
    args = parser.parse_args()
    try:
        repo = args.repo.resolve()
        commit = verify_checkout(repo, args.commit)
        if args.mode == "compare" and args.line_window < 0:
            raise ValueError("line window must be non-negative")
        result = scan(args, repo, commit) if args.mode == "scan" else compare(args, repo, commit)
        print(json.dumps(result, indent=2))
    except (OSError, ValueError, KeyError, TypeError, subprocess.CalledProcessError) as error:
        print(f"codeql-evidence: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
