#!/usr/bin/env python3
"""Scan a Terraform state file for plaintext secret-looking values, offline.

Terraform state stores resource attribute values as they are, including values
that came from variables, data sources or provider responses. This tool walks a
state file and reports attributes that look like credentials.

It never prints the value. Every hit carries the resource address, the attribute
path, and a short fingerprint of the value so the same value can be found again
without copying it into a ticket.

Standard library only. Educational prototype, not a secrets scanner replacement.
"""

import argparse
import hashlib
import json
import re
import sys

SECRET_KEY_PATTERN = re.compile(
    r"(password|passwd|passphrase|secret|token|api[_-]?key|apikey|private[_-]?key"
    r"|access[_-]?key|client[_-]?secret|connection[_-]?string|credentials?|auth[_-]?key)",
    re.IGNORECASE,
)

VALUE_RULES = [
    (
        "aws-access-key-id",
        "high",
        re.compile(r"\b(?:AKIA|ASIA|AGPA|AIDA|AROA)[0-9A-Z]{16}\b"),
    ),
    (
        "private-key-block",
        "critical",
        re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH |PGP )?PRIVATE KEY-----"),
    ),
    (
        "url-with-password",
        "high",
        re.compile(r"[a-z][a-z0-9+.\-]*://[^/\s:@]+:[^/\s@]+@", re.IGNORECASE),
    ),
    (
        "github-token",
        "high",
        re.compile(r"\b(?:ghp|gho|ghs|ghu)_[A-Za-z0-9]{36}\b"),
    ),
    (
        "slack-token",
        "high",
        re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}"),
    ),
]

SEVERITY_ORDER = {"low": 0, "medium": 1, "high": 2, "critical": 3}


def fingerprint(value):
    digest = hashlib.sha256(value.encode("utf-8", "replace")).hexdigest()
    return digest[:10]


def short(value, limit=0):
    """Describe a value without revealing it."""
    return "%d chars, fp %s" % (len(value), fingerprint(value))


def walk(node, path=()):
    """Yield (attribute_path_tuple, key, value) for every leaf string."""
    if isinstance(node, dict):
        for key, value in node.items():
            yield from walk(value, path + (str(key),))
    elif isinstance(node, list):
        for index, value in enumerate(node):
            yield from walk(value, path + ("[%d]" % index,))
    elif isinstance(node, str):
        yield (path, path[-1] if path else "", node)


def resource_address(resource, index_label):
    kind = resource.get("mode", "managed")
    if kind == "data":
        prefix = "data."
    else:
        prefix = ""
    address = "%s%s.%s" % (prefix, resource.get("type", "?"), resource.get("name", "?"))
    if index_label is not None:
        address += "[%s]" % index_label
    return address


def scan_instance(address, attributes, findings):
    for path, key, value in walk(attributes):
        if not isinstance(value, str) or not value.strip():
            continue
        dotted = ".".join(path)
        if SECRET_KEY_PATTERN.search(key):
            findings.append(
                {
                    "address": address,
                    "attribute": dotted,
                    "rule": "secret-named-attribute",
                    "severity": "high",
                    "detail": "attribute name suggests a credential and the value is stored in plaintext (%s)" % short(value),
                }
            )
            continue
        for rule, severity, pattern in VALUE_RULES:
            if pattern.search(value):
                findings.append(
                    {
                        "address": address,
                        "attribute": dotted,
                        "rule": rule,
                        "severity": severity,
                        "detail": "value matches the %s pattern (%s)" % (rule, short(value)),
                    }
                )
                break


def scan_state(state):
    findings = []
    resources = state.get("resources") or []
    if not isinstance(resources, list):
        raise ValueError("resources is not a list")
    for resource in resources:
        if not isinstance(resource, dict):
            continue
        instances = resource.get("instances") or []
        if not isinstance(instances, list):
            continue
        for instance in instances:
            if not isinstance(instance, dict):
                continue
            attributes = instance.get("attributes")
            if not isinstance(attributes, dict):
                continue
            index_label = instance.get("index_key")
            address = resource_address(resource, index_label)
            scan_instance(address, attributes, findings)
    findings.sort(key=lambda f: (-SEVERITY_ORDER[f["severity"]], f["address"], f["attribute"]))
    return findings


def load_state(path):
    with open(path, encoding="utf-8") as handle:
        state = json.load(handle)
    if not isinstance(state, dict):
        raise ValueError("state file is not a JSON object")
    if "resources" not in state:
        raise ValueError("state file has no 'resources' key; is this a Terraform state file?")
    return state


def summarize(findings):
    counts = {name: 0 for name in ("critical", "high", "medium", "low")}
    for finding in findings:
        counts[finding["severity"]] += 1
    return counts


def render_text(state, findings):
    counts = summarize(findings)
    resources = state.get("resources") or []
    lines = [
        "tfstate-secret-scan: %d resource(s), %d finding(s)" % (len(resources), len(findings))
    ]
    lines.append(
        "  critical %d | high %d | medium %d | low %d"
        % (counts["critical"], counts["high"], counts["medium"], counts["low"])
    )
    if findings:
        lines.append("")
        for finding in findings:
            lines.append(
                "%-8s %-40s %-28s %s"
                % (finding["severity"].upper(), finding["address"], finding["attribute"], finding["rule"])
            )
            lines.append("         %s" % finding["detail"])
    lines.append("")
    lines.append("Values are never printed. Rotate anything confirmed here, then clean the state.")
    return "\n".join(lines)


def main(argv=None):
    parser = argparse.ArgumentParser(
        description="Scan a Terraform state file for plaintext secret-looking values."
    )
    parser.add_argument("path", help="terraform.tfstate file")
    parser.add_argument("--json", action="store_true", help="print findings as JSON")
    parser.add_argument(
        "--fail-on",
        default="high",
        choices=["low", "medium", "high", "critical", "never"],
        help="exit 1 when a finding at or above this severity exists (default: high)",
    )
    args = parser.parse_args(argv)

    try:
        state = load_state(args.path)
    except (OSError, ValueError) as error:
        print("error: %s" % error, file=sys.stderr)
        return 2

    findings = scan_state(state)
    if args.json:
        print(
            json.dumps(
                {
                    "resources": len(state.get("resources") or []),
                    "findings": findings,
                    "summary": summarize(findings),
                },
                indent=2,
            )
        )
    else:
        print(render_text(state, findings))

    if args.fail_on == "never":
        return 0
    threshold = SEVERITY_ORDER[args.fail_on]
    if any(SEVERITY_ORDER[f["severity"]] >= threshold for f in findings):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
