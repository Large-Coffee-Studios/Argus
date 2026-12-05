import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from argus.scanner import LIMIT


class ScanTests(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name) / "repository"
        self.root.mkdir()
        self.out = self.root / "reports"

    def write(self, name, text):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")

    def run_cli(self, *args, expected=0):
        result = subprocess.run(
            [sys.executable, "-m", "argus", "scan", str(self.root), "-o", str(self.out), *args],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, expected, result.stderr)
        return result

    def outputs(self):
        bom = json.loads((self.out / "cbom.json").read_text())
        self.assertEqual((bom["bomFormat"], bom["specVersion"]), ("CycloneDX", "1.6"))
        return {c["name"]: c for c in bom["components"]}, (self.out / "quantum-readiness.md").read_text()

    def test_mixed_repository(self):
        self.write("service/keys.py", """from cryptography.hazmat.primitives.asymmetric import rsa as r
from pqcrypto.kem.ml_kem_768 import generate_keypair as kem
r.generate_private_key(public_exponent=65537, key_size=3072)
kem()
raise Exception("the target must never execute")
""")
        self.write("requirements.txt", "cryptography>=43\npqcrypto==0.3.4\nflask\n")
        self.write("web/package.json", '{"devDependencies":{"@noble/post-quantum":"^0.5","other":"1"}}')
        self.run_cli("--fail-on-classical", expected=3)
        assets, report = self.outputs()
        self.assertEqual(set(assets), {"cryptography", "pqcrypto", "RSA", "ML-KEM-768", "@noble/post-quantum"})
        self.assertEqual(assets["RSA"]["evidence"]["occurrences"][0]["line"], 3)
        self.assertEqual(assets["ML-KEM-768"]["cryptoProperties"]["algorithmProperties"]["primitive"], "kem")
        self.assertIn("service/keys.py:4", report)
        self.assertIn("Migration review needed", report)
        self.run_cli()
        self.assertEqual((assets, report), self.outputs())

    def test_manifest_alone_and_source_near_misses(self):
        self.write("pyproject.toml", '[project.optional-dependencies]\ntest=["PyNaCl>=1","requests"]')
        self.write("requirements-dev.txt", "cryptography @ https://user:secret@example.org/private\n")
        self.write("sample.py", """from cryptography.hazmat.primitives.asymmetric import rsa
# rsa.generate_private_key()
message = "rsa.generate_private_key()"
def unrelated(rsa):
    return rsa.generate_private_key()
""")
        self.run_cli("--fail-on-classical")
        assets, report = self.outputs()
        self.assertEqual(set(assets), {"pynacl", "cryptography"})
        self.assertIn("readiness undetermined", report)
        self.assertNotIn("secret", (self.out / "cbom.json").read_text() + report)

    def test_import_scopes_and_rebinding(self):
        self.write("sample.py", """import hashlib as h
def first():
    from cryptography.hazmat.primitives.asymmetric import ed25519 as ed
    ed.Ed25519PrivateKey.generate()
def unrelated():
    ed.Ed25519PrivateKey.generate()
h.sha256(b'data')
h = other
h.sha256(b'other')
""")
        self.run_cli()
        assets, _ = self.outputs()
        for name, line in (("Ed25519", 4), ("SHA-256", 7)):
            self.assertEqual([e["line"] for e in assets[name]["evidence"]["occurrences"]], [line])

    def test_partial_scan_writes_valid_outputs(self):
        self.write("bad.py", "if (")
        self.write("package.json", '{"dependencies":[]}')
        self.write("pyproject.toml", "[broken")
        self.write("big.py", " " * (LIMIT + 1))
        self.write("ok.py", "import hashlib\nhashlib.sha384()")
        os.symlink(self.root / "ok.py", self.root / "linked.py")
        self.run_cli(expected=1)
        assets, report = self.outputs()
        self.assertIn("SHA-384", assets)
        self.assertIn("Scan warnings: 5", report)
        self.assertIn("Incomplete scan", report)

    def test_empty_or_excluded(self):
        self.write("node_modules/pkg/package.json", '{"dependencies":{"jose":"*"}}')
        self.write("notes.md", "RSA")
        self.run_cli("--fail-on-classical")
        assets, report = self.outputs()
        self.assertFalse(assets)
        self.assertIn("Insufficient evidence", report)
        self.assertIn("Parsed 0 supported files", report)

    def test_invalid_input_and_output(self):
        self.root.rmdir()
        self.run_cli(expected=2)
        self.assertFalse(self.out.exists())
        self.root.mkdir()
        self.out.mkdir()
        (self.out / "quantum-readiness.md").mkdir()
        self.run_cli(expected=2)
        self.assertFalse((self.out / "cbom.json").exists())

    def test_provider_inference_and_javascript_evidence(self):
        self.write("server.go", """package app
import (
    sdk "firebase.google.com/go/v4/auth"
    digest "crypto/sha256"
)
var client *sdk.Client
func check() {
    client.VerifyIDToken(ctx, token)
    unrelated.VerifyIDToken(ctx, token)
    digest.Sum256(data)
    // client.VerifyIDTokenAndCheckRevoked(ctx, token)
}
""")
        self.write("ui.tsx", """// crypto.subtle.generateKey("ECDSA")
const text = "crypto.subtle.generateKey('RSA-PSS')"
const digest = await window.crypto.subtle.digest('SHA-256', data)
""")
        self.write("go.mod", "require (\n github.com/golang-jwt/jwt/v4 v4.5.2 // indirect\n)")
        self.run_cli("--fail-on-classical", expected=3)
        assets, report = self.outputs()
        self.assertEqual([e["line"] for e in assets["RS256"]["evidence"]["occurrences"]], [8])
        self.assertIn("RS256 inferred from provider", report)
        self.assertIn("go.mod indirect requirement v4.5.2", report)
        self.assertIn("ui.tsx:3", report)
        self.assertIn("No supported post-quantum", report)
        self.assertFalse({"ECDSA", "RSA"} & assets.keys())

    def test_provider_import_and_lookalike_are_inconclusive(self):
        self.write("main.go", """package app
import _ "firebase.google.com/go/v4/auth"
func f(client *other.Client) { client.VerifyIDToken(ctx, token) }
""")
        self.write("main.ts", "const algo = 'ECDSA'; crypto.subtle.generateKey(algo)")
        self.run_cli("--fail-on-classical")
        assets, report = self.outputs()
        self.assertEqual(set(assets), {"firebase.google.com/go/v4/auth"})
        self.assertIn("readiness undetermined", report)

    def test_direct_classical_and_post_quantum_calls_coexist(self):
        self.write("kem.go", 'package app\nimport "crypto/mlkem"\nfunc keys() { mlkem.GenerateKey768() }')
        self.write("sign.ts", "await crypto.subtle.generateKey(\n  {name: 'ECDSA', namedCurve: 'P-256'}, false, ['sign'])")
        self.run_cli("--fail-on-classical", expected=3)
        assets, report = self.outputs()
        self.assertIn("ECDSA", assets)
        self.assertIn("ML-KEM-768", assets)
        self.assertNotIn("No supported post-quantum", report)

    def test_unknown_ecosystems_surface_leads_and_gaps(self):
        self.write("backend/Signer.java", 'var signer = Signature.getInstance("SHA256withRSA");')
        self.write("native/file.unfamiliar", "EVP_PKEY_RSA_PSS")
        self.write("keys.cs", '// RSA.Create() is only in a comment')
        self.write("ui/package.json", '{"dependencies":{"jose":"*"}}')
        self.write("bin/tool", "opaque\x00EVP_PKEY_RSA")
        self.write("notes.md", "EVP_PKEY_RSA")
        self.write("other.cs", "sample")
        result = self.run_cli("--fail-on-classical")
        self.assertIn("Source coverage gaps: C#, Java", result.stderr)
        self.assertIn("No files received dedicated source analysis", result.stderr)
        assets, report = self.outputs()
        self.assertEqual(set(assets), {"jose"})
        self.assertIn("backend/Signer.java:1", report)
        self.assertIn("native/file.unfamiliar:1", report)
        self.assertIn("| C# | Text search only | 2 |", report)
        self.assertIn("| npm manifest | Dependency rules | 1 |", report)
        self.assertNotIn("bin/tool:1", report)
        self.assertNotIn("notes.md:1", report)
        self.run_cli("--require-source-rules", expected=4)
        bom = json.loads((self.out / "cbom.json").read_text())
        props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
        self.assertEqual(props["argus:review-leads"], "3")
        self.assertIn({"input": "Java", "method": "Text search only", "files": 1},
                      json.loads(props["argus:file-coverage"]))

    def test_mixed_coverage_preserves_ci_outcomes(self):
        self.write("api/sign.go", 'package api\nimport "crypto/ed25519"\nfunc sign() { ed25519.Sign(key, msg) }')
        self.run_cli("--require-source-rules")
        self.write("other/unreadable.rs", " " * (LIMIT + 1))
        self.run_cli("--require-source-rules", expected=4)
        self.run_cli("--require-source-rules", "--fail-on-classical", expected=3)
        assets, report = self.outputs()
        self.assertIn("Ed25519", assets)
        self.assertIn("| Rust | Unexamined | 1 |", report)
        self.write("bad.py", "invalid <<(")
        self.run_cli("--require-source-rules", "--fail-on-classical", expected=1)
