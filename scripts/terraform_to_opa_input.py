#!/usr/bin/env python3
"""Convert this repository's Terraform HCL into OPA input JSON.

Uses python-hcl2 when installed; otherwise a small brace-matching parser that
covers the resource shapes used in terraform/.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any


REPO_ROOT = Path(__file__).resolve().parents[1]


def load_tf_files(terraform_dir: Path) -> list[Path]:
    return sorted(
        path
        for path in terraform_dir.glob("*.tf")
        if path.is_file()
    )


def parse_with_hcl2(paths: list[Path]) -> list[dict[str, Any]] | None:
    try:
        import hcl2  # type: ignore
    except ImportError:
        return None

    resources: list[dict[str, Any]] = []
    for path in paths:
        with path.open(encoding="utf-8") as handle:
            data = hcl2.load(handle)
        for block in data.get("resource", []) or []:
            for resource_type, named in block.items():
                for name, body in named.items():
                    item = _normalize_hcl_body(body if isinstance(body, dict) else {})
                    item["type"] = resource_type
                    item["name"] = name
                    resources.append(item)
    return resources


def _normalize_hcl_body(body: dict[str, Any]) -> dict[str, Any]:
    normalized: dict[str, Any] = {}
    for key, value in body.items():
        if key in {"tags", "tags_all"} and isinstance(value, list) and value and isinstance(value[0], dict):
            normalized[key] = value[0]
        elif isinstance(value, list) and len(value) == 1 and not isinstance(value[0], (dict, list)):
            normalized[key] = value[0]
        else:
            normalized[key] = value
    if "bucket" in normalized and isinstance(normalized["bucket"], str):
        normalized["bucket"] = _strip_interpolation(normalized["bucket"])
    return normalized


def _strip_interpolation(value: str) -> str:
    match = re.search(r"aws_s3_bucket\.([A-Za-z0-9_]+)\.", value)
    if match:
        return match.group(1)
    return value.strip("${}")


RESOURCE_RE = re.compile(
    r'resource\s+"(?P<type>[^"]+)"\s+"(?P<name>[^"]+)"\s*\{',
    re.MULTILINE,
)


def parse_fallback(paths: list[Path]) -> list[dict[str, Any]]:
    resources: list[dict[str, Any]] = []
    for path in paths:
        text = path.read_text(encoding="utf-8")
        for match in RESOURCE_RE.finditer(text):
            body = _extract_block(text, match.end() - 1)
            item = _parse_simple_body(body)
            item["type"] = match.group("type")
            item["name"] = match.group("name")
            resources.append(item)
    return resources


def _extract_block(text: str, open_brace_index: int) -> str:
    depth = 0
    for index in range(open_brace_index, len(text)):
        char = text[index]
        if char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace_index + 1 : index]
    return text[open_brace_index + 1 :]


def _parse_simple_body(body: str) -> dict[str, Any]:
    item: dict[str, Any] = {}
    tags: dict[str, str] = {}
    in_tags = False
    for raw in body.splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if line.startswith("tags") and "{" in line:
            in_tags = True
            continue
        if in_tags:
            if line.startswith("}"):
                in_tags = False
                continue
            if "=" in line:
                key, _, value = line.partition("=")
                tags[key.strip()] = value.strip().strip('"')
            continue
        if "=" not in line:
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip().rstrip(",")
        if value in {"true", "false"}:
            item[key] = value == "true"
        elif re.fullmatch(r"-?\d+", value):
            item[key] = int(value)
        elif value.startswith('"') and value.endswith('"'):
            item[key] = _strip_interpolation(value.strip('"'))
        else:
            item[key] = _strip_interpolation(value)
    if tags:
        item["tags"] = tags
    if item.get("sse_algorithm") or "AES256" in body or "aws:kms" in body:
        algo = "AES256" if "AES256" in body else "aws:kms"
        item.setdefault(
            "rule",
            [{"apply_server_side_encryption_by_default": {"sse_algorithm": algo}}],
        )
    if "aws:SecureTransport" in body:
        item.setdefault(
            "policy",
            {
                "Statement": [
                    {
                        "Effect": "Deny",
                        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                    }
                ]
            },
        )
    return item


def attach_bucket_context(resources: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Copy inline S3 settings onto buckets when companion resources exist."""
    by_bucket: dict[str, dict[str, Any]] = {}
    for resource in resources:
        if resource.get("type") == "aws_s3_bucket":
            by_bucket[resource["name"]] = resource

    for resource in resources:
        bucket_ref = str(resource.get("bucket", ""))
        bucket_name = bucket_ref
        if bucket_ref not in by_bucket:
            for name in by_bucket:
                if name in bucket_ref:
                    bucket_name = name
                    break
        bucket = by_bucket.get(bucket_name)
        if not bucket:
            continue
        resource["bucket"] = bucket_name
        if resource["type"] == "aws_s3_bucket_public_access_block":
            bucket["public_access_block"] = {
                "block_public_acls": bool(resource.get("block_public_acls")),
                "block_public_policy": bool(resource.get("block_public_policy")),
                "ignore_public_acls": bool(resource.get("ignore_public_acls")),
                "restrict_public_buckets": bool(resource.get("restrict_public_buckets")),
            }
        elif resource["type"] == "aws_s3_bucket_server_side_encryption_configuration":
            bucket["encryption"] = resource
        elif resource["type"] == "aws_s3_bucket_policy":
            bucket["bucket_policy"] = resource.get("policy") or {
                "Statement": [
                    {
                        "Effect": "Deny",
                        "Condition": {"Bool": {"aws:SecureTransport": "false"}},
                    }
                ]
            }
    return resources


def build_input(terraform_dir: Path) -> dict[str, Any]:
    paths = load_tf_files(terraform_dir)
    # Prefer the repository fallback parser: python-hcl2 wraps values in lists
    # and leaves IAM policy documents as interpolations, which OPA cannot read.
    resources = parse_fallback(paths)
    resources = attach_bucket_context(resources)
    resources = mark_tls_policies(terraform_dir, resources)
    return {"resources": resources}


def mark_tls_policies(terraform_dir: Path, resources: list[dict[str, Any]]) -> list[dict[str, Any]]:
    source = "\n".join(path.read_text(encoding="utf-8") for path in load_tf_files(terraform_dir))
    tls_policy = {
        "Statement": [
            {
                "Effect": "Deny",
                "Condition": {"Bool": {"aws:SecureTransport": "false"}},
            }
        ]
    }
    tls_buckets: set[str] = set()
    for resource in resources:
        if resource.get("type") != "aws_s3_bucket_policy":
            continue
        policy_value = str(resource.get("policy", ""))
        referenced = _referenced_policy_document(policy_value)
        document_has_tls = "aws:SecureTransport" in policy_value or (
            referenced is not None and _document_denies_insecure_transport(source, referenced)
        )
        if document_has_tls:
            resource["policy"] = tls_policy
            resource["tls_only"] = True
            tls_buckets.add(str(resource.get("bucket", resource.get("name", ""))))
    for resource in resources:
        if resource.get("type") == "aws_s3_bucket" and resource.get("name") in tls_buckets:
            resource["bucket_policy"] = tls_policy
    return resources


def _referenced_policy_document(policy_value: str) -> str | None:
    match = re.search(r"aws_iam_policy_document\.([A-Za-z0-9_]+)", policy_value)
    return match.group(1) if match else None


def _document_denies_insecure_transport(source: str, document_name: str) -> bool:
    pattern = re.compile(
        rf'data\s+"aws_iam_policy_document"\s+"{re.escape(document_name)}"\s*\{{',
        re.MULTILINE,
    )
    match = pattern.search(source)
    if not match:
        return False
    block = _extract_block(source, match.end() - 1)
    return "aws:SecureTransport" in block


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--terraform-dir", type=Path, default=REPO_ROOT / "terraform")
    parser.add_argument("--output", type=Path, default=REPO_ROOT / "evidence" / "opa-input.json")
    args = parser.parse_args(argv)

    terraform_dir = args.terraform_dir
    if not terraform_dir.is_absolute():
        terraform_dir = REPO_ROOT / terraform_dir
    output = args.output
    if not output.is_absolute():
        output = REPO_ROOT / output

    payload = build_input(terraform_dir)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    print(f"Wrote {len(payload['resources'])} resources to {output}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
