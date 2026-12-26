#!/usr/bin/env python3
"""Build a NIST / ISO / CIS compliance scorecard and SHA-256 evidence manifest.

Reads frameworks/nist-iso-cis-mapping.yaml and optional Checkov JSON results.
Writes:
  evidence/compliance-scorecard.md
  evidence/compliance-scorecard.json
  evidence/evidence-manifest.sha256
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[1]
DEFAULT_MAPPING = REPO_ROOT / "frameworks" / "nist-iso-cis-mapping.yaml"
DEFAULT_EVIDENCE_DIR = REPO_ROOT / "evidence"


def utc_now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def load_yaml(path: Path) -> Any:
    text = path.read_text(encoding="utf-8")
    try:
        import yaml  # type: ignore

        return yaml.safe_load(text)
    except ImportError:
        return _minimal_yaml_load(text)


def _minimal_yaml_load(text: str) -> Any:
    """Tiny YAML subset parser for this repository's mapping file.

    Supports nested mappings, lists of scalars, lists of mappings, comments,
    quoted/unquoted scalars, and folded '>' strings. Not a general YAML engine.
    """

    lines: list[tuple[int, str]] = []
    pending_fold: list[str] | None = None
    pending_indent = 0
    pending_key: str | None = None

    raw_lines = text.splitlines()
    i = 0
    expanded: list[str] = []
    while i < len(raw_lines):
        raw = raw_lines[i]
        stripped = raw.split("#", 1)[0].rstrip()
        if not stripped.strip():
            i += 1
            continue
        indent = len(raw) - len(raw.lstrip(" "))
        if stripped.rstrip().endswith(": >") or stripped.rstrip().endswith(":>"):
            key = stripped.strip()[:-1].strip()
            if key.endswith(":"):
                key = key[:-1].strip()
            fold: list[str] = []
            i += 1
            while i < len(raw_lines):
                nxt = raw_lines[i]
                nxt_stripped = nxt.split("#", 1)[0].rstrip()
                if not nxt_stripped.strip():
                    i += 1
                    continue
                nxt_indent = len(nxt) - len(nxt.lstrip(" "))
                if nxt_indent <= indent:
                    break
                fold.append(nxt_stripped.strip())
                i += 1
            expanded.append(" " * indent + f"{key}: {' '.join(fold)}")
            continue
        expanded.append(stripped)
        i += 1

    # silence unused placeholders kept for readability of the fold logic above
    _ = (pending_fold, pending_indent, pending_key, lines)

    root: dict[str, Any] = {}
    stack: list[tuple[int, Any]] = [(-1, root)]

    def current_container() -> Any:
        return stack[-1][1]

    for raw in expanded:
        indent = len(raw) - len(raw.lstrip(" "))
        content = raw.strip()
        while len(stack) > 1 and indent <= stack[-1][0]:
            stack.pop()
        container = current_container()

        if content.startswith("- "):
            item_text = content[2:].strip()
            if not isinstance(container, list):
                raise ValueError(f"List item found outside a list: {content}")
            if ":" in item_text and not item_text.startswith(("'", '"')):
                key, _, rest = item_text.partition(":")
                node: dict[str, Any] = {}
                container.append(node)
                stack.append((indent, node))
                rest = rest.strip()
                if rest:
                    node[key.strip()] = _parse_scalar(rest)
                else:
                    # nested block follows; peek is handled by later lines
                    pass
            else:
                container.append(_parse_scalar(item_text))
            continue

        if ":" not in content:
            raise ValueError(f"Unsupported YAML line: {content}")

        key, _, rest = content.partition(":")
        key = key.strip()
        rest = rest.strip()

        if rest == "":
            # Determine whether the next meaningful line is a list or a mapping.
            next_is_list = _next_content_is_list(expanded, raw)
            child: Any = [] if next_is_list else {}
            if isinstance(container, dict):
                container[key] = child
            elif isinstance(container, list) and container and isinstance(container[-1], dict):
                container[-1][key] = child
            else:
                raise ValueError(f"Cannot attach key {key}")
            stack.append((indent, child))
        else:
            value = _parse_scalar(rest)
            if isinstance(container, dict):
                container[key] = value
            elif isinstance(container, list) and container and isinstance(container[-1], dict):
                container[-1][key] = value
            else:
                raise ValueError(f"Cannot set {key} on {type(container)}")

    return root


def _next_content_is_list(expanded: list[str], current: str) -> bool:
    try:
        idx = expanded.index(current)
    except ValueError:
        return False
    current_indent = len(current) - len(current.lstrip(" "))
    for raw in expanded[idx + 1 :]:
        indent = len(raw) - len(raw.lstrip(" "))
        if indent <= current_indent:
            return False
        return raw.strip().startswith("- ")
    return False


def _parse_scalar(value: str) -> Any:
    if value in {"[]", ""}:
        return [] if value == "[]" else ""
    if value in {"true", "True"}:
        return True
    if value in {"false", "False"}:
        return False
    if value in {"null", "Null", "~"}:
        return None
    if (value.startswith('"') and value.endswith('"')) or (
        value.startswith("'") and value.endswith("'")
    ):
        return value[1:-1]
    if value.startswith("[") and value.endswith("]"):
        inner = value[1:-1].strip()
        if not inner:
            return []
        return [_parse_scalar(part.strip()) for part in inner.split(",")]
    return value


def find_checkov_report(explicit: Path | None, evidence_dir: Path) -> Path | None:
    candidates: list[Path] = []
    if explicit:
        candidates.append(explicit)
    candidates.extend(
        [
            evidence_dir / "results_json.json",
            evidence_dir / "results.json",
            REPO_ROOT / "results_json.json",
        ]
    )
    for path in candidates:
        if path.is_file():
            return path
    return None


def parse_checkov(path: Path | None) -> dict[str, str]:
    """Return check_id -> PASS/FAIL/SKIPPED. Later FAIL wins over PASS."""
    outcomes: dict[str, str] = {}
    if path is None:
        return outcomes

    payload = json.loads(path.read_text(encoding="utf-8"))
    reports = payload if isinstance(payload, list) else [payload]
    for report in reports:
        results = report.get("results", report)
        for status_key, label in (
            ("passed_checks", "PASS"),
            ("failed_checks", "FAIL"),
            ("skipped_checks", "SKIPPED"),
        ):
            for check in results.get(status_key, []) or []:
                check_id = check.get("check_id")
                if not check_id:
                    continue
                previous = outcomes.get(check_id)
                if previous == "FAIL":
                    continue
                if label == "FAIL" or previous is None:
                    outcomes[check_id] = label
                elif previous == "SKIPPED" and label == "PASS":
                    outcomes[check_id] = "PASS"
    return outcomes


IMPLEMENTED_OPA_RULES = {
    "s3_public_access_block_required",
    "s3_encryption_required",
    "s3_tls_only_required",
    "iam_password_min_length",
    "iam_password_complexity",
    "iam_password_reuse",
    "iam_password_max_age",
    "deny_static_iam_access_keys",
    "deny_administrator_access_policy",
    "mandatory_tag_required",
}


def load_opa_denies(path: Path | None) -> list[str] | None:
    if path is None or not path.is_file():
        return None
    payload = json.loads(path.read_text(encoding="utf-8"))
    if payload.get("errors"):
        return ["opa_eval_error"]
    result = payload.get("result") or []
    if not result:
        return []
    value = result[0]["expressions"][0].get("value") or []
    return [str(item) for item in value]


def evaluate_control(
    control: dict[str, Any],
    checkov: dict[str, str],
    opa_denies: list[str] | None = None,
) -> dict[str, Any]:
    preventive = control.get("preventive_checks") or {}
    check_ids = list(preventive.get("checkov") or [])
    opa_rules = list(preventive.get("opa") or [])
    observed = {cid: checkov[cid] for cid in check_ids if cid in checkov}
    opa_hits = []
    if opa_denies is not None:
        opa_hits = [
            rule
            for rule in opa_rules
            if any(rule in message for message in opa_denies)
        ]
        if "opa_eval_error" in opa_denies:
            opa_hits.append("opa_eval_error")

    if opa_hits:
        status = "fail"
        reason = "Failed OPA rules: " + ", ".join(sorted(set(opa_hits)))
    elif any(result == "FAIL" for result in observed.values()):
        status = "fail"
        failed = sorted(cid for cid, result in observed.items() if result == "FAIL")
        reason = "Failed Checkov checks: " + ", ".join(failed)
    elif any(result == "PASS" for result in observed.values()):
        status = "pass"
        reason = "Mapped Checkov checks passed."
    elif (
        opa_denies is not None
        and opa_rules
        and set(opa_rules).issubset(IMPLEMENTED_OPA_RULES)
    ):
        status = "pass"
        reason = "Mapped OPA rules passed."
    elif not check_ids:
        status = "not-evaluated"
        reason = "No Checkov check IDs are mapped; live detective evidence is required."
    elif not observed:
        status = "not-evaluated"
        reason = "Mapped Checkov checks did not run against resources in this revision."
    else:
        status = "not-evaluated"
        reason = "Mapped Checkov checks were skipped."

    return {
        "control_id": control.get("control_id"),
        "title": control.get("title"),
        "domain": control.get("domain"),
        "status": status,
        "reason": reason,
        "nist_csf_2": list(control.get("nist_csf_2") or []),
        "nist_800_53_r5": list(control.get("nist_800_53_r5") or []),
        "iso_27001_2022": list(control.get("iso_27001_2022") or []),
        "cis_aws_v3": control.get("cis_aws_v3"),
        "preventive_checks": preventive,
        "detective_checks": control.get("detective_checks") or {},
        "checkov_results": observed,
        "opa_failures": opa_hits,
    }


def rollup(items: list[dict[str, Any]], key: str) -> dict[str, dict[str, int]]:
    summary: dict[str, dict[str, int]] = {}
    for item in items:
        values = item.get(key) or []
        if isinstance(values, str):
            values = [values]
        for value in values:
            bucket = summary.setdefault(str(value), {"pass": 0, "fail": 0, "not-evaluated": 0})
            bucket[item["status"]] = bucket.get(item["status"], 0) + 1
    return dict(sorted(summary.items()))


def markdown_table(rows: list[list[str]], headers: list[str]) -> str:
    line = "| " + " | ".join(headers) + " |"
    sep = "| " + " | ".join("---" for _ in headers) + " |"
    body = ["| " + " | ".join(row) + " |" for row in rows]
    return "\n".join([line, sep, *body])


def render_markdown(scorecard: dict[str, Any]) -> str:
    totals = scorecard["totals"]
    lines = [
        "# Compliance scorecard",
        "",
        f"- Generated (UTC): `{scorecard['generated_at_utc']}`",
        f"- Mapping: `{scorecard['mapping_file']}`",
        f"- Checkov report: `{scorecard['checkov_report'] or 'not provided'}`",
        f"- Controls evaluated: **{totals['controls']}**",
        f"- Pass: **{totals['pass']}** · Fail: **{totals['fail']}** · Not evaluated: **{totals['not-evaluated']}**",
        "",
        "Deterministic scanners own the pass/fail decision. This scorecard is evidence, not a substitute for Checkov, OPA, or Prowler.",
        "",
        "## Control results",
        "",
        markdown_table(
            [
                [
                    item["control_id"],
                    item["title"],
                    item["cis_aws_v3"] or "",
                    item["status"],
                    item["reason"].replace("|", "/"),
                ]
                for item in scorecard["controls"]
            ],
            ["Control", "Title", "CIS AWS v3", "Status", "Reason"],
        ),
        "",
        "## NIST CSF 2.0 roll-up",
        "",
        _rollup_markdown(scorecard["rollups"]["nist_csf_2"]),
        "",
        "## ISO/IEC 27001:2022 roll-up",
        "",
        _rollup_markdown(scorecard["rollups"]["iso_27001_2022"]),
        "",
        "## CIS AWS Foundations v3.0 roll-up",
        "",
        _rollup_markdown(scorecard["rollups"]["cis_aws_v3"]),
        "",
    ]
    return "\n".join(lines)


def _rollup_markdown(rollup_data: dict[str, dict[str, int]]) -> str:
    if not rollup_data:
        return "_No mapped identifiers._"
    rows = [
        [key, str(vals.get("pass", 0)), str(vals.get("fail", 0)), str(vals.get("not-evaluated", 0))]
        for key, vals in rollup_data.items()
    ]
    return markdown_table(rows, ["ID", "Pass", "Fail", "Not evaluated"])


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def write_manifest(evidence_dir: Path, extra_paths: list[Path]) -> Path:
    manifest_path = evidence_dir / "evidence-manifest.sha256"
    timestamp = utc_now()
    records: list[str] = [
        f"# SHA-256 evidence manifest generated {timestamp}",
        "# format: sha256  utc_timestamp  relative_path",
    ]

    files: list[Path] = []
    if evidence_dir.is_dir():
        for path in sorted(evidence_dir.rglob("*")):
            if path.is_file() and path.name != manifest_path.name and path.name != ".gitkeep":
                files.append(path)
    for extra in extra_paths:
        if extra.is_file() and extra not in files:
            files.append(extra)

    for path in files:
        try:
            relative = path.relative_to(REPO_ROOT).as_posix()
        except ValueError:
            relative = path.as_posix()
        records.append(f"{sha256_file(path)}  {timestamp}  {relative}")

    manifest_path.write_text("\n".join(records) + "\n", encoding="utf-8")
    return manifest_path


def build_scorecard(
    mapping_path: Path,
    checkov_path: Path | None,
    evidence_dir: Path,
    opa_path: Path | None = None,
) -> dict[str, Any]:
    mapping = load_yaml(mapping_path)
    controls_in = mapping.get("controls") or []
    checkov = parse_checkov(checkov_path)
    opa_denies = load_opa_denies(opa_path)
    evaluated = [evaluate_control(control, checkov, opa_denies) for control in controls_in]

    totals = {
        "controls": len(evaluated),
        "pass": sum(1 for item in evaluated if item["status"] == "pass"),
        "fail": sum(1 for item in evaluated if item["status"] == "fail"),
        "not-evaluated": sum(1 for item in evaluated if item["status"] == "not-evaluated"),
    }

    scorecard = {
        "generated_at_utc": utc_now(),
        "mapping_file": mapping_path.relative_to(REPO_ROOT).as_posix()
        if mapping_path.is_relative_to(REPO_ROOT)
        else str(mapping_path),
        "checkov_report": (
            checkov_path.relative_to(REPO_ROOT).as_posix()
            if checkov_path and checkov_path.is_relative_to(REPO_ROOT)
            else (str(checkov_path) if checkov_path else None)
        ),
        "opa_report": (
            opa_path.relative_to(REPO_ROOT).as_posix()
            if opa_path and opa_path.is_file() and opa_path.is_relative_to(REPO_ROOT)
            else (str(opa_path) if opa_path and opa_path.is_file() else None)
        ),
        "metadata": mapping.get("metadata") or {},
        "totals": totals,
        "controls": evaluated,
        "rollups": {
            "nist_csf_2": rollup(evaluated, "nist_csf_2"),
            "iso_27001_2022": rollup(evaluated, "iso_27001_2022"),
            "cis_aws_v3": rollup(evaluated, "cis_aws_v3"),
            "nist_800_53_r5": rollup(evaluated, "nist_800_53_r5"),
        },
    }

    evidence_dir.mkdir(parents=True, exist_ok=True)
    json_path = evidence_dir / "compliance-scorecard.json"
    md_path = evidence_dir / "compliance-scorecard.md"
    json_path.write_text(json.dumps(scorecard, indent=2) + "\n", encoding="utf-8")
    md_path.write_text(render_markdown(scorecard), encoding="utf-8")
    write_manifest(evidence_dir, [mapping_path])
    return scorecard


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--mapping", type=Path, default=DEFAULT_MAPPING)
    parser.add_argument("--checkov", type=Path, default=None)
    parser.add_argument("--opa", type=Path, default=None)
    parser.add_argument("--evidence-dir", type=Path, default=DEFAULT_EVIDENCE_DIR)
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    mapping_path = args.mapping if args.mapping.is_absolute() else (REPO_ROOT / args.mapping)
    evidence_dir = args.evidence_dir if args.evidence_dir.is_absolute() else (REPO_ROOT / args.evidence_dir)
    checkov_path = args.checkov
    if checkov_path and not checkov_path.is_absolute():
        checkov_path = REPO_ROOT / checkov_path
    checkov_path = find_checkov_report(checkov_path, evidence_dir)
    opa_path = args.opa
    if opa_path and not opa_path.is_absolute():
        opa_path = REPO_ROOT / opa_path
    if opa_path is None:
        candidate = evidence_dir / "opa-eval.json"
        opa_path = candidate if candidate.is_file() else None

    if not mapping_path.is_file():
        print(f"Mapping file not found: {mapping_path}", file=sys.stderr)
        return 2

    scorecard = build_scorecard(mapping_path, checkov_path, evidence_dir, opa_path)
    totals = scorecard["totals"]
    print(
        "Scorecard written: "
        f"{totals['pass']} pass, {totals['fail']} fail, {totals['not-evaluated']} not-evaluated"
    )
    print(f"Markdown: {evidence_dir / 'compliance-scorecard.md'}")
    print(f"JSON:     {evidence_dir / 'compliance-scorecard.json'}")
    print(f"Manifest: {evidence_dir / 'evidence-manifest.sha256'}")
    return 1 if totals["fail"] else 0


if __name__ == "__main__":
    sys.exit(main())
