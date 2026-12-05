"""Render CycloneDX 1.6 JSON and a human-readable triage report."""

import html
import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile
from urllib.parse import quote

from .coverage import TEXT
from .scanner import Inventory

CBOM = "cbom.json"
REPORT = "quantum-readiness.md"

SECTIONS = {
    "migration-candidate": (
        "Classical public-key migration candidates",
        "Trace each call to its protocol and owner. For key establishment, prioritize "
        "data that must stay confidential for years. For signatures, inventory verifiers, "
        "trust anchors, and how long signatures must remain verifiable.",
    ),
    "pqc-observed": (
        "Post-quantum algorithm calls",
        "Confirm the deployed parameter set, peer support, and any fallback path. "
        "A source reference alone cannot establish deployment readiness.",
    ),
    "review-parameters": (
        "Symmetric encryption, hashing, and MACs",
        "Check key size, digest length, and purpose against the security needs of the application.",
    ),
    "identify-use": (
        "Cryptographic libraries",
        "Trace each dependency or import to its call sites. Check which algorithms the deployed "
        "provider enables and whether the dependency is used only in tests or development.",
    ),
}


def cbom(repository: str, inventory: Inventory) -> str:
    components = []
    for asset, occurrences in sorted(inventory.assets.items()):
        evidence = []
        for item in sorted(occurrences):
            observation = {"location": item.path, "additionalContext": item.detail}
            if item.line:
                observation["line"] = item.line
            evidence.append(observation)
        component = {
            "type": asset.kind,
            "bom-ref": f"{asset.kind}/{quote(asset.name, safe='')}",
            "name": asset.name,
            "properties": [{"name": "argus:assessment", "value": asset.assessment}],
            "evidence": {"occurrences": evidence},
        }
        if asset.kind == "cryptographic-asset":
            component["cryptoProperties"] = {
                "assetType": "algorithm",
                "algorithmProperties": {"primitive": asset.primitive},
            }
        components.append(component)
    document = {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "version": 1,
        "metadata": {
            "component": {"type": "application", "name": repository},
            "properties": [
                {"name": "argus:file-coverage", "value": json.dumps(inventory.coverage.rows())},
                {"name": "argus:skipped-files", "value": json.dumps(inventory.coverage.skipped, sort_keys=True)},
                {"name": "argus:excluded-directories", "value": str(inventory.excluded_dirs)},
                {"name": "argus:review-leads", "value": str(sum(map(len, inventory.coverage.leads.values())))},
                {"name": "argus:scanned-files", "value": str(inventory.scanned)},
                {"name": "argus:scan-warnings", "value": str(len(inventory.warnings))},
            ],
        },
        "components": components,
    }
    return json.dumps(document, indent=2) + "\n"


def display(text):
    # Keep repository-controlled paths literal in rendered Markdown.
    visible = "".join(c if c.isprintable() else ascii(c)[1:-1] for c in text)
    return "<code>" + html.escape(visible) + "</code>"


def report(repository: str, inventory: Inventory) -> str:
    candidates = sum(a.assessment == "migration-candidate" for a in inventory.assets)
    lines = ["# Quantum-readiness report", "", f"Repository {display(repository)}", ""]
    if candidates:
        lines.append(f"**Migration review needed.** Distinct classical public-key findings: {candidates}.")
    elif inventory.assets:
        lines.append("**Deployment readiness undetermined.** No supported classical public-key calls were observed.")
    else:
        lines.append("**Insufficient evidence to assess readiness.** No catalogued assets were observed.")
    if not any(a.assessment == "pqc-observed" for a in inventory.assets):
        lines += ["", "No supported post-quantum algorithm use was observed in source. "
                  "Provider-managed cryptography and negotiated TLS groups require deployment evidence."]
    if any(a.name == "RS256" and any("Firebase Auth" in e.detail for e in occurrences)
           for a, occurrences in inventory.assets.items()):
        lines += ["", "Firebase ID-token verification depends on provider-issued RSA signatures. "
                  "Track Firebase support for a successor signing algorithm and compatible verifier SDKs. "
                  "[Firebase ID-token specification](https://firebase.google.com/docs/auth/admin/verify-id-tokens)"]
    lines += ["", "## Scan coverage", "",
              f"Parsed {inventory.scanned} supported files with dedicated source or dependency rules. "
              f"Excluded {inventory.excluded_dirs} directories. Scan warnings: {len(inventory.warnings)}."]
    coverage = inventory.coverage
    if not coverage.has_source_rules():
        lines += ["", "**No files received dedicated source analysis.** Algorithm use remains unassessed."]
    if coverage.rows():
        lines += ["", "| Input | Analysis | Files |", "| --- | --- | ---: |"]
        for row in coverage.rows():
            lines.append(f"| {row['input']} | {row['method']} | {row['files']} |")
    if coverage.skipped:
        lines += ["", "Skipped files by reason", ""]
        lines.extend(f"- {reason} ({count})" for reason, count in sorted(coverage.skipped.items()))
    if any(method == TEXT for _, method in coverage.counts):
        lines += ["", "Text search looks for catalogued cryptographic API references. "
                  "Comments and examples can match. Zero matches leave algorithm use undetermined."]
    if coverage.leads:
        lines += ["", "## Text references to verify", "",
                  "Inspect these lines to determine the algorithm and whether production calls it. "
                  "These leads are omitted from the CBOM component inventory.", ""]
        for group, items in sorted(coverage.leads.items()):
            lines.append(f"- **{group}**")
            for item in sorted(items):
                lines.append(f"  - {display(f'{item.path}:{item.line}')}")
    if inventory.warnings:
        lines += ["", "**Incomplete scan.** Inspect these paths and rerun.", ""]
        lines.extend(f"- {display(warning)}" for warning in sorted(inventory.warnings))
    for category, (title, advice) in SECTIONS.items():
        matches = [(a, e) for a, e in sorted(inventory.assets.items()) if a.assessment == category]
        if matches:
            lines += ["", f"## {title}", "", advice, ""]
            for asset, evidence in matches:
                lines.append(f"- **{asset.name}**")
                for item in sorted(evidence):
                    location = f"{item.path}:{item.line}" if item.line else item.path
                    lines.append(f"  - {display(location)} — {display(item.detail)}")
    lines += ["", "## Migration references", "",
              "For key establishment, see [FIPS 203 (ML-KEM)](https://doi.org/10.6028/NIST.FIPS.203). "
              "For signatures, see [FIPS 204 (ML-DSA)](https://doi.org/10.6028/NIST.FIPS.204) "
              "and [FIPS 205 (SLH-DSA)](https://doi.org/10.6028/NIST.FIPS.205)."]
    return "\n".join(lines) + "\n"


def write_outputs(directory: Path, repository: str, inventory: Inventory):
    directory.mkdir(parents=True, exist_ok=True)
    staged = []
    try:
        for name, render in ((CBOM, cbom), (REPORT, report)):
            destination = directory / name
            if destination.is_dir():
                raise ValueError(f"output path is a directory: {destination}")
            with NamedTemporaryFile(dir=directory, mode="w", encoding="utf-8", delete=False) as tmp:
                staged.append((Path(tmp.name), destination))
                tmp.write(render(repository, inventory))
        for temporary, destination in staged:
            os.replace(temporary, destination)
    finally:
        for temporary, _ in staged:
            temporary.unlink(missing_ok=True)
