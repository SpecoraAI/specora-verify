"""What the reviewer reads: a text report or the fields of one JSON document.

A package that fails shows only the failure. Nothing inside it has been
verified, so none of its contents are printed as fact.
"""

from __future__ import annotations

from typing import Any

from .archive import PACKAGE_SCHEMA
from .canonical import canonical_bytes
from .errors import STEPS, PackageCheckError
from .text import quoted, safe_text
from .verify import OUTCOMES, EvidencePackageResult, VerifiedPackage

# Section 12 of the format, in plain words. Part of every report on a package
# that passes.
PROVEN = [
    "The holder of the key you gave signed this package's manifest.",
    "Every file and record in the package is the one the manifest names, in that order, "
    "with nothing added or removed since signing.",
    "The counts in the manifest are the counts of the records in the package.",
    "Every record stays inside the stated organization, agent name, provider and period.",
    "Each entry copied from Specora's ledger is consistent with its own hashes.",
]
NOT_PROVEN = [
    "That the key you used is Specora's. Get the public key, its key id and its "
    "fingerprint from Specora directly, not from the package or from the person who "
    "sent it to you, and give the fingerprint with --expect-fingerprint.",
    "That every request was captured. The package is Specora's own statement about the "
    "requests its proxy received on the paths that keep a record of every request. It is "
    "not reconciled against the provider's logs; to test it without relying on Specora, "
    "compare it with those logs yourself.",
    "What the attempt numbers missing from this package were. Specora numbers attempts "
    "across the whole organization, and states that the missing ones belong to other "
    "agents or providers, or fell just outside the period. They are counted, not listed.",
    "That the agent made no calls by routes that do not pass through Specora's proxy.",
    "Who the agent really was. The agent name is whatever the caller declared.",
    "That the sealed payloads match their hashes. The payloads are not in the package, "
    "so their hashes can be compared but not recomputed.",
    "That the ledger entries link to each other. Each entry is checked on its own, "
    "because the entries before it are not in the package.",
    "That any control works, or that any AI output was correct.",
    "That this is the latest package for this scope. A correction names the package it "
    "replaces, but the replaced package cannot name its correction. Ask Specora whether "
    "a newer package exists.",
]
GAP_LINES_SHOWN = 200


def _row(label: str, value: str) -> str:
    return f"  {label:<18} {value}"


def _failure_lines(failure: PackageCheckError) -> list[str]:
    return [
        "Status:         FAIL",
        f"Failed at:      step {failure.step} of {STEPS} ({failure.step_name})",
        f"Reason:         {failure.message}",
        f"Code:           {failure.code}",
        "",
        "Do not rely on this package. Nothing in a package that fails a check has been",
        "verified, so this report shows none of its contents. Ask the sender for the",
        "original file, and check that you used the key and key id Specora gave you.",
    ]


def _attempt_lines(package: VerifiedPackage) -> list[str]:
    counts = package.manifest["counts"]["proxy_attempts"]
    total = counts["total"]
    lines = [
        f"Requests the Specora proxy received: {total}",
        "  Counted on the proxy paths that keep a record of every request. The limitations below "
        "name the paths that do not.",
    ]
    if total == 0:
        lines.append(
            "  This package is Specora's signed statement that its proxy received no request "
            "for this agent name, provider and period on the paths that keep such a record."
        )
        return lines
    reasons = {
        "denied": counts["denied_by_reason"],
        "provider_error": counts["provider_error_by_reason"],
    }
    for outcome in OUTCOMES:
        detail = ""
        if reasons.get(outcome):
            detail = "   " + ", ".join(
                f"{safe_text(reason, 80)}: {n}" for reason, n in sorted(reasons[outcome].items())
            )
        elif outcome in ("seal_failed", "abandoned") and counts[outcome]:
            detail = "   (gap)"
        lines.append(f"  {outcome:<16} {counts[outcome]:>6}{detail}")
    return lines


def _gap_lines(package: VerifiedPackage) -> list[str]:
    counts = package.manifest["counts"]["proxy_attempts"]
    gaps = package.gaps
    lines = [
        f"Gaps: {len(gaps)}",
        "  A gap is a request that may have reached the provider but has no sealed record: the "
        "seal failed (seal_failed), or no outcome had been recorded when the package was built "
        "(abandoned).",
    ]
    for reason, n in sorted(counts["gaps_by_reason"].items()):
        lines.append(f"  reason {quoted(reason, 80)}: {n}")
    for gap in gaps[:GAP_LINES_SHOWN]:
        lines.append(
            f"  attempt {gap['seq']}  {gap['outcome']:<11}  reason {quoted(gap['reason'], 80)}  "
            f"attempted {gap['attempted_at']}  record {gap['record_id']}"
        )
    if len(gaps) > GAP_LINES_SHOWN:
        lines.append(
            f"  ... and {len(gaps) - GAP_LINES_SHOWN} more. Use --format json for the full list."
        )
    if not gaps and counts["total"]:
        lines.append(
            "  Every request in this package has a recorded outcome, and none failed to seal."
        )
    return lines


def _stated_lines(package: VerifiedPackage) -> list[str]:
    origins = package.manifest["executions_by_origin"]
    seq = package.manifest["sequence"]
    lines = [
        "Counts Specora states that this package cannot show",
        "  Executions the proxy saw on paths that write no attempt record: "
        f"{origins['proxy_observed_without_attempt_record']}",
        f"  Executions built from a provider's own log: {origins['provider_log']}",
    ]
    if seq["org_window_first"] is None:
        lines.append("  The organization had no attempts in this period on any agent or provider.")
    else:
        lines.append(
            f"  Attempts numbered {seq['org_window_first']} to {seq['org_window_last']} across the "
            f"organization: {seq['org_window_size']} (in this package: {seq['in_scope_rows']}, "
            f"not in it: {seq['out_of_scope_rows']})"
        )
    return lines


def _limitation_lines(package: VerifiedPackage) -> list[str]:
    items = package.limitations["items"]
    lines = [f"Limitations stated in the package: {len(items)}"]
    for i, item in enumerate(items, start=1):
        unknown = item["code"] in package.unknown_limitation_codes
        lines.append(
            f"  {i}. {safe_text(item['code'], 120)}"
            + ("  (not a code version 1 defines)" if unknown else "")
        )
        lines.append(f"     {safe_text(item['text'], 2000)}")
        for key in sorted(k for k in item if k not in ("code", "text")):
            value = canonical_bytes(item[key]).decode("ascii")
            lines.append(f"     {safe_text(key, 80)}: {safe_text(value, 2000)}")
    return lines


def _package_lines(package: VerifiedPackage) -> list[str]:
    sig = package.signature
    scope = package.manifest["scope"]
    lines = [
        "Status:         PASS",
        "",
        "Signed statement",
        _row("Package id", sig["package_id"]),
        _row("Signed at", sig["signed_at"]),
        _row("Signing key id", quoted(sig["key_id"])),
    ]
    if sig["supersedes_package_id"] is None:
        lines.append(_row("Corrects", "nothing (this package is not a correction)"))
    else:
        lines.append(_row("Corrects", f"package {sig['supersedes_package_id']}"))
        lines.append(_row("Reason given", quoted(sig["supersede_reason"], 500)))
    lines += [
        "",
        "Scope",
        _row("Organization", scope["org_id"]),
        _row(
            "Agent name",
            f"{quoted(scope['agent_name'])} (declared by the caller; Specora cannot confirm "
            "which agent sent a request)",
        ),
        _row("Provider", quoted(scope["provider"])),
        _row(
            "Period",
            f"from {scope['period_start']} up to, not including, {scope['period_end']} (UTC)",
        ),
        "",
        *_attempt_lines(package),
        "",
        *_gap_lines(package),
        "",
        f"Self-reported executions: {package.manifest['counts']['self_reported']}",
        "  These were reported by the caller. Specora's proxy did not see them, and they are not "
        "counted in the requests above.",
        "",
        *_stated_lines(package),
        "",
        *_limitation_lines(package),
        "",
        "What this check shows",
        *(f"  - {line}" for line in PROVEN),
        "",
        "What this check does not show",
        *(f"  - {line}" for line in NOT_PROVEN),
    ]
    return lines


def text_lines(result: EvidencePackageResult) -> list[str]:
    """The body of the text report, without the banner and the verdict line."""
    if result.failure is not None:
        return _failure_lines(result.failure)
    assert result.package is not None
    return _package_lines(result.package)


def _package_document(package: VerifiedPackage) -> dict[str, Any]:
    sig, manifest = package.signature, package.manifest
    return {
        "package_id": sig["package_id"],
        "signed_at": sig["signed_at"],
        "key_id": sig["key_id"],
        "manifest_sha256": sig["manifest_sha256"],
        "supersedes_package_id": sig["supersedes_package_id"],
        "supersede_reason": sig["supersede_reason"],
        "scope": manifest["scope"],
        "population": manifest["population"],
        "proxy_attempts": manifest["counts"]["proxy_attempts"],
        "self_reported": manifest["counts"]["self_reported"],
        "gaps": package.gaps,
        "executions_by_origin": manifest["executions_by_origin"],
        "sequence": manifest["sequence"],
        "gap_rule": manifest["gap_rule"],
        "request_hash_schemes": manifest["request_hash_schemes"],
        "limitations": package.limitations["items"],
        "unknown_limitation_codes": package.unknown_limitation_codes,
    }


def result_document(result: EvidencePackageResult) -> dict[str, Any]:
    """The JSON report. ``package.limitations`` is the package's own list."""
    failure, package = result.failure, result.package
    return {
        "verdict": result.verdict,
        "limitations": result.limitations,
        "valid": result.valid,
        "format": PACKAGE_SCHEMA,
        "failure": None
        if failure is None
        else {
            "step": failure.step,
            "step_name": failure.step_name,
            "code": failure.code,
            "message": failure.message,
        },
        "package": _package_document(package) if package is not None else None,
        "proves": PROVEN if package is not None else None,
        "does_not_prove": NOT_PROVEN if package is not None else None,
    }
