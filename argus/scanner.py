"""Read supported files without importing or executing repository code."""

import ast
import json
import os
import re
import tomllib
from collections import defaultdict
from dataclasses import dataclass, field
from pathlib import Path

from .catalog import CALLS, IMPORTS, NPM, PYPI, Asset, library

from .coverage import Coverage, MANIFEST, NON_SOURCE, TEXT, input_label, references
from .source_rules import go_findings, go_module_findings, web_findings

SKIP_DIRS = {".git", ".hg", ".svn", ".idea", "__pycache__", "node_modules",
             ".venv", "venv", ".tox", ".nox", "build", "dist", "vendor", ".next", "playwright-report", "storybook-static"}
LIMIT = 2 * 1024 * 1024


@dataclass(frozen=True, order=True)
class Evidence:
    path: str
    line: int = 0
    detail: str = ""


@dataclass
class Inventory:
    assets: dict[Asset, set[Evidence]] = field(default_factory=lambda: defaultdict(set))
    scanned: int = 0
    coverage: Coverage = field(default_factory=Coverage)
    excluded_dirs: int = 0
    warnings: list[str] = field(default_factory=list)


class PythonCalls(ast.NodeVisitor):
    def __init__(self, path, inventory):
        self.path = path
        self.inventory = inventory
        self.names = {}

    def bind(self, alias, qualified, local, target):
        root = qualified.split(".")[0]
        self.names[local] = target
        if root in IMPORTS:
            self.inventory.assets[library(IMPORTS[root])].add(
                Evidence(self.path, alias.lineno, "import")
            )

    def visit_Import(self, node):
        for alias in node.names:
            root = alias.name.split(".")[0]
            self.bind(alias, alias.name, alias.asname or root, alias.name if alias.asname else root)

    def visit_ImportFrom(self, node):
        for alias in node.names:
            qualified = "." * node.level + (node.module or "") + "." + alias.name
            self.bind(alias, qualified, alias.asname or alias.name, qualified)

    def visit_Name(self, node):
        if isinstance(node.ctx, (ast.Store, ast.Del)):
            self.names.pop(node.id, None)

    def visit_Call(self, node):
        parts = []
        expr = node.func
        while isinstance(expr, ast.Attribute):
            parts.append(expr.attr)
            expr = expr.value
        if isinstance(expr, ast.Name) and expr.id in self.names:
            symbol = ".".join([self.names[expr.id], *reversed(parts)])
            if symbol in CALLS:
                self.inventory.assets[CALLS[symbol]].add(Evidence(self.path, node.lineno, symbol))
        self.generic_visit(node)

    def visit_FunctionDef(self, node):
        self.names.pop(node.name, None)
        outer = self.names
        self.names = outer.copy()
        for arg in ast.walk(node.args):
            if isinstance(arg, ast.arg):
                self.names.pop(arg.arg, None)
        self.generic_visit(node)
        self.names = outer

    visit_AsyncFunctionDef = visit_FunctionDef

    def visit_ClassDef(self, node):
        self.names.pop(node.name, None)
        outer = self.names
        self.names = outer.copy()
        self.generic_visit(node)
        self.names = outer


def record_requirement(value, path, line, assets):
    match = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)(?=\s|\[|[<>=!~;@]|$)", value)
    if match:
        name = re.sub(r"[-_.]+", "-", match[1]).lower()
        if name in PYPI:
            # Only retain version expressions. URLs and index credentials stay private.
            version = re.match(r"(?:\[[^\]]+\])?\s*((?:[><=!~]=?\s*[\w.*+-]+\s*,?\s*)+)", value[match.end():])
            detail = "declared" + (" " + version[1].strip() if version else "")
            assets[library(name)].add(Evidence(path, line, detail))


def read_manifest(name, data, path, assets):
    if name == "package.json":
        manifest = json.loads(data)
        if not isinstance(manifest, dict):
            raise ValueError("expected a JSON object")
        for group in ("dependencies", "devDependencies", "optionalDependencies", "peerDependencies"):
            entries = manifest.get(group, {})
            if not isinstance(entries, dict):
                raise ValueError("expected a dependency object")
            for package in NPM.intersection(entries):
                value = entries[package]
                version = value if isinstance(value, str) and re.fullmatch(r"[\d\s.vxX*~^<>=|-]+", value) else ""
                assets[library(package)].add(Evidence(path, detail=f"{group} {version}".strip()))
    elif name == "pyproject.toml":
        project = tomllib.loads(data.decode("utf-8")).get("project", {})
        if not isinstance(project, dict) or not isinstance(project.get("optional-dependencies", {}), dict):
            raise ValueError("expected dependency tables")
        groups = [project.get("dependencies", []), *project.get("optional-dependencies", {}).values()]
        for entries in groups:
            if not isinstance(entries, list) or not all(isinstance(s, str) for s in entries):
                raise ValueError("expected a dependency list")
            for req in entries:
                record_requirement(req, path, 0, assets)
    else:
        for line, req in enumerate(data.decode("utf-8-sig").splitlines(), start=1):
            record_requirement(req, path, line, assets)


def scan(root: Path, outputs: set[Path] | None = None) -> Inventory:
    if not root.is_dir():
        raise ValueError("scan target must be a local directory")
    result = Inventory()

    def directory_error(error):
        result.warnings.append(f"{Path(error.filename).relative_to(root)} (directory unreadable)")

    for directory, dirs, files in os.walk(root, onerror=directory_error):
        base = Path(directory)
        included = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".next-") and not (base / d).is_symlink()]
        result.excluded_dirs += len(dirs) - len(included)
        dirs[:] = sorted(included)
        for name in sorted(files):
            file = base / name
            if outputs and file in outputs:
                continue
            label, method = input_label(file)
            if method == TEXT and file.suffix.lower() in NON_SOURCE:
                result.coverage.skip(label, "Documentation, media, logs or generated data")
                continue
            path = file.relative_to(root).as_posix()
            try:
                if file.is_symlink() or not file.is_file():
                    if method == TEXT:
                        result.coverage.skip(label, "Linked or nonregular files")
                    else:
                        result.warnings.append(f"{path} (linked or nonregular file)")
                        result.coverage.counts[label, "Unexamined"] += 1
                    continue
                with file.open("rb") as stream:
                    prefix = stream.read(8192)
                    if method == TEXT and b"\x00" in prefix:
                        result.coverage.skip(label, "Binary files")
                        continue
                    data = prefix + stream.read(LIMIT + 1 - len(prefix))
                if len(data) > LIMIT:
                    if method == TEXT:
                        result.coverage.skip(label, "Text-search inputs exceeding 2 MiB")
                    else:
                        result.warnings.append(f"{path} (exceeds 2 MiB)")
                        result.coverage.counts[label, "Unexamined"] += 1
                    continue
                if method == TEXT:
                    if b"\x00" in data:
                        result.coverage.skip(label, "Binary files")
                        continue
                    try:
                        source = data.decode("utf-8-sig")
                    except UnicodeDecodeError:
                        result.coverage.skip(label, "Non-UTF-8 text or binary files")
                        continue
                    for group, line in references(source):
                        result.coverage.leads.setdefault(group, set()).add(Evidence(path, line))
                elif method == MANIFEST and name != "go.mod":
                    assets = defaultdict(set)
                    read_manifest(name, data, path, assets)
                    for asset, evidence in assets.items():
                        result.assets[asset].update(evidence)
                elif label == "Python":
                    PythonCalls(path, result).visit(ast.parse(data, filename=path))
                else:
                    rules = web_findings
                    if name == "go.mod":
                        rules = go_module_findings
                    elif label == "Go":
                        rules = go_findings
                    for asset, line, detail in rules(data.decode("utf-8-sig")):
                        result.assets[asset].add(Evidence(path, line, detail))
                result.coverage.counts[label, method] += 1
                if method != TEXT:
                    result.scanned += 1
            except (OSError, SyntaxError, ValueError, RecursionError) as error:
                result.warnings.append(f"{path} ({type(error).__name__})")
                result.coverage.counts[label, "Unexamined"] += 1
    return result
