"""Describe file coverage independently of whether a crypto rule matched."""

import re
from collections import Counter
from dataclasses import dataclass, field
from pathlib import Path


LANGUAGES = {
    "Python": ".py .pyw", "Go": ".go", "JavaScript": ".js .jsx .mjs .cjs",
    "TypeScript": ".ts .tsx .mts .cts", "Java": ".java", "Kotlin": ".kt .kts",
    "C/C++": ".c .h .cc .cpp .cxx .hpp .hh .hxx", "C#": ".cs .csx",
    "F#": ".fs .fsi .fsx", "Visual Basic": ".vb", "Rust": ".rs", "Ruby": ".rb",
    "PHP": ".php .phtml", "Swift": ".swift", "Objective-C": ".m .mm",
    "Scala": ".scala .sc", "Dart": ".dart", "Shell": ".sh .bash .zsh .fish",
    "PowerShell": ".ps1 .psm1", "Terraform": ".tf .tfvars .hcl", "SQL": ".sql",
    "Elixir": ".ex .exs", "Erlang": ".erl .hrl", "Lua": ".lua", "Perl": ".pl .pm",
    "Haskell": ".hs .lhs", "Clojure": ".clj .cljs .cljc", "Zig": ".zig",
    "Solidity": ".sol", "Vue": ".vue", "Svelte": ".svelte",
}
LANGUAGE = {suffix: lang for lang, suffixes in LANGUAGES.items() for suffix in suffixes.split()}
SOURCE = "Selected API rules"
MANIFEST = "Dependency rules"
TEXT = "Text search only"
# Documentation, media, logs and generated data do not provide source-level evidence.
NON_SOURCE = set((".md .rst .png .jpg .jpeg .gif .webp .ico .svg .pdf .mp4 .webm .woff .woff2 "
                  ".zip .gz .tar .7z .jar .class .exe .dll .so .o .a .pyc .log .jsonl .tfstate "
                  ".tfplan .ldb .tsbuildinfo .pprof").split())

# A lexical match can occur in a comment, a test or dead code. Never promote it to a
# confirmed algorithm, include raw source text, or use it to trigger the classical gate.
REFERENCE_GROUPS = {
    "OpenSSL RSA": r"(?:EVP_PKEY_RSA(?:_PSS)?|RSA_(?:generate_key_ex|public_encrypt|private_decrypt|sign|verify))\b",
    "OpenSSL key agreement": r"(?:EVP_PKEY_(?:EC|X25519|X448|DH)|ECDH_compute_key)\b",
    "Java cryptography": r'(?:KeyPairGenerator|Signature|Cipher|KeyAgreement)\s*\.\s*getInstance\s*\(\s*"(?:RSA[^"\n]*|[^"\n]*withRSA|EC|ECDSA|[^"\n]*withECDSA|ECDH|Ed25519|X25519|ML-KEM[^"\n]*|ML-DSA[^"\n]*)"',
    ".NET public-key cryptography": r"(?:RSA|ECDsa|ECDiffieHellman)\s*\.\s*Create\s*\(",
    "Rust RSA": r"(?:rsa\s*::\s*(?:RsaPrivateKey|RsaPublicKey)|RsaPrivateKey\s*::\s*new\s*\()",
    "Ruby OpenSSL": r"OpenSSL\s*::\s*PKey\s*::\s*(?:RSA|EC|DH)",
    "PHP OpenSSL": r"(?:openssl_pkey_new|openssl_public_encrypt|openssl_private_decrypt)\s*\(",
    "libsodium public-key cryptography": r"(?:crypto_sign_(?:ed25519_keypair|keypair)|crypto_box_keypair|crypto_scalarmult_curve25519)\s*\(",
    "Open Quantum Safe": r"OQS_(?:KEM|SIG)_(?:new|keypair|encaps|decaps|sign|verify)\s*\(",
}
REFERENCE = re.compile(r"\b(?:" + "|".join(f"(?P<r{i}>{rule})" for i, rule in enumerate(REFERENCE_GROUPS.values())) + ")")
REFERENCE_NAMES = tuple(REFERENCE_GROUPS)


def references(source):
    # Fast literal rejection before running the full patterns on logs or generated text.
    if not any(marker in source for marker in ("EVP_PKEY_", "RSA", "ECD", "getInstance", "Rsa",
                                                "OpenSSL", "openssl_", "crypto_", "OQS_")):
        return
    for number, line in enumerate(source.splitlines(), 1):
        for match in REFERENCE.finditer(line):
            yield REFERENCE_NAMES[match.lastindex - 1], number


@dataclass
class Coverage:
    counts: Counter = field(default_factory=Counter)
    skipped: Counter = field(default_factory=Counter)
    leads: dict[str, set] = field(default_factory=dict)

    def skip(self, label, reason):
        self.skipped[reason] += 1
        if label in LANGUAGES:
            self.counts[label, "Unexamined"] += 1

    def rows(self):
        return [{"input": name, "method": method, "files": count}
                for (name, method), count in sorted(self.counts.items())]

    def source_gaps(self):
        return sorted({name for (name, method) in self.counts
                       if method in {TEXT, "Unexamined"} and name in LANGUAGES})

    def has_source_rules(self):
        return any(method == SOURCE for _, method in self.counts)


def input_label(file: Path):
    if file.name == "package.json":
        return "npm manifest", MANIFEST
    if file.name == "go.mod":
        return "Go manifest", MANIFEST
    if file.name == "pyproject.toml" or file.match("requirements*.txt"):
        return "Python manifest", MANIFEST
    language = LANGUAGE.get(file.suffix.lower())
    if language in {"Python", "JavaScript", "TypeScript", "Go"}:
        return language, SOURCE
    if language:
        return language, TEXT
    suffix = file.suffix
    if re.fullmatch(r"\.[A-Za-z0-9_+-]{1,20}", suffix):
        return f"{suffix} files", TEXT
    return "Other or extensionless files", TEXT
