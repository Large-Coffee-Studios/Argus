import argparse
import sys
from pathlib import Path

from .coverage import TEXT
from .output import CBOM, REPORT, write_outputs
from .scanner import scan


def main(argv=None):
    parser = argparse.ArgumentParser(prog="argus", description="Inventory repository cryptography offline.")
    commands = parser.add_subparsers(dest="command", required=True)
    command = commands.add_parser("scan", help="generate a CycloneDX CBOM and quantum-readiness report")
    command.add_argument("repository", nargs="?", type=Path, default=Path("."), help="local directory (default: .)")
    command.add_argument("-o", "--output", type=Path, default=Path("argus-results"),
                         help="output directory (default: ./argus-results)")
    command.add_argument("--fail-on-classical", action="store_true",
                         help="return 3 when a classical public-key migration candidate is found")
    command.add_argument("--require-source-rules", action="store_true",
                         help="return 4 for recognized source languages lacking dedicated coverage or zero analyzed source files")
    args = parser.parse_args(argv)
    try:
        root = args.repository.resolve()
        output = args.output.resolve()
        inventory = scan(root, {output / CBOM, output / REPORT})
        write_outputs(output, root.name or "filesystem-root", inventory)
    except (OSError, ValueError, RuntimeError) as error:
        print(f"argus: {error}", file=sys.stderr)
        return 2
    text_count = sum(count for (_, method), count in inventory.coverage.counts.items() if method == TEXT)
    print(f"{len(inventory.assets)} distinct assets. Dedicated rules examined {inventory.scanned} files. "
          f"Text search examined {text_count} more. "
          f"Wrote {output / CBOM} and {output / REPORT}.")
    coverage = inventory.coverage
    gaps = coverage.source_gaps()
    if gaps:
        print("Source coverage gaps: " + ", ".join(gaps) + ". See the scan coverage table.", file=sys.stderr)
    if not coverage.has_source_rules():
        print("No files received dedicated source analysis.", file=sys.stderr)
    if coverage.leads:
        print(f"Text references to verify: {sum(map(len, coverage.leads.values()))}. See the readiness report.")
    if inventory.warnings:
        print(f"Incomplete scan: {len(inventory.warnings)} warning(s). See the readiness report.", file=sys.stderr)
        return 1
    if args.fail_on_classical and any(a.assessment == "migration-candidate" for a in inventory.assets):
        return 3
    if args.require_source_rules and (gaps or not coverage.has_source_rules()):
        return 4
    return 0
