"""Lexical rules for selected Go and Web Crypto APIs; no build or dependency resolution."""

import re

from .catalog import AES, ECDH, ECDSA, RSA, algorithm, library

FIREBASE_AUTH = re.compile(r"firebase\.google\.com/go/(?:v[0-9]+/)?auth")
FIREBASE_RS256 = algorithm("RS256", "migration-candidate", "signature")
SHA256 = algorithm("SHA-256", "review-parameters", "hash")
HMAC = algorithm("HMAC", "review-parameters", "mac")
GO_CALLS = {
    "crypto/sha256": {"New": SHA256, "Sum256": SHA256},
    "crypto/hmac": {"New": HMAC},
    "crypto/aes": {"NewCipher": AES},
    "crypto/rsa": dict.fromkeys(("GenerateKey", "SignPSS", "SignPKCS1v15", "VerifyPSS",
                                "VerifyPKCS1v15", "EncryptOAEP", "DecryptOAEP"), RSA),
    "crypto/ecdsa": dict.fromkeys(("GenerateKey", "Sign", "SignASN1", "Verify", "VerifyASN1"), ECDSA),
    "crypto/ecdh": dict.fromkeys(("P256", "P384", "P521", "X25519"), ECDH),
    "crypto/ed25519": dict.fromkeys(("GenerateKey", "Sign", "Verify"),
                                    algorithm("Ed25519", "migration-candidate", "signature")),
    "crypto/mlkem": {f"{method}{size}": algorithm(f"ML-KEM-{size}", "pqc-observed", "kem")
                     for size in (768, 1024) for method in ("GenerateKey", "NewDecapsulationKey", "NewEncapsulationKey")},
}
GO_MODULE = re.compile(r"(?:github\.com/(?:golang-jwt/jwt|go-jose/go-jose|cloudflare/circl)"
                       r"|firebase\.google\.com/go)(?:/v\d+)?|golang\.org/x/crypto")
WEB_KEYS = {
    "ECDSA": ECDSA, "ECDH": ECDH, "RSA-PSS": RSA, "RSA-OAEP": RSA, "RSASSA-PKCS1-V1_5": RSA,
    "ED25519": algorithm("Ed25519", "migration-candidate", "signature"),
    "X25519": algorithm("X25519", "migration-candidate", "key-agree"),
}
# Keep quoted literals as single tokens. Ignore whitespace and comments but preserve line numbers.
TOKEN = re.compile(r"""//[^\n]*|/\*[\s\S]*?\*/|"(?:\\[\s\S]|[^"\\])*"|'(?:\\[\s\S]|[^'\\])*'|`[^`]*`|[\w$]+|\s+|.""")


def tokenize(source):
    tokens = []
    lines = []
    line = 1
    for match in TOKEN.finditer(source):
        value = match[0]
        if not value.isspace() and not value.startswith(("//", "/*")):
            tokens.append(value)
            lines.append(line)
        line += value.count("\n")
    return tokens, lines


def go_imports(tokens):
    """Yield (path token index, package, alias) only within import declarations."""
    for i, token in enumerate(tokens):
        if token != "import":
            continue
        i += 1
        grouped = tokens[i:i + 1] == ["("]
        if grouped:
            i += 1
        while i < len(tokens) and tokens[i] != ")":
            if tokens[i] == ";":
                i += 1
                continue
            alias = ""
            if not tokens[i].startswith(('"', '`')):
                alias = tokens[i]
                i += 1
            if i >= len(tokens) or not tokens[i].startswith(('"', '`')):
                break
            literal = tokens[i].strip('`"')
            if re.fullmatch(r"crypto/[\w/]+", literal) or FIREBASE_AUTH.fullmatch(literal):
                yield i, literal, alias or literal.rsplit("/", 1)[-1]
            i += 1
            if not grouped:
                break


def go_findings(source):
    tokens, lines = tokenize(source)
    packages = {}
    for index, path, alias in go_imports(tokens):
        yield library(path), lines[index], "Go import"
        packages[alias] = path

    # Match explicit client types in this file. A method name alone cannot identify the provider.
    clients = set()
    for i, token in enumerate(tokens):
        if FIREBASE_AUTH.fullmatch(packages.get(token, "")) and tokens[i+1:i+3] == [".", "Client"]:
            if i >= 2 and tokens[i-1] == "*" and tokens[i-2].isidentifier():
                clients.add(tokens[i-2])
    for i in range(len(tokens) - 3):
        receiver, dot, method, opening = tokens[i:i+4]
        if dot != "." or opening != "(" or (i and tokens[i-1] == "."):
            continue
        package = packages.get(receiver, "")
        asset = GO_CALLS.get(package, {}).get(method)
        if asset:
            yield asset, lines[i], f"{package}.{method}"
        elif receiver in clients and method in {"VerifyIDToken", "VerifyIDTokenAndCheckRevoked"}:
            yield FIREBASE_RS256, lines[i], f"Firebase Auth {method} (RS256 inferred from provider token specification)"


def go_module_findings(source):
    in_require = False
    for line, text in enumerate(source.splitlines(), 1):
        declaration, _, comment = text.partition("//")
        fields = declaration.split()
        if fields == ["require", "("]:
            in_require = True
        elif fields == [")"]:
            in_require = False
        else:
            if fields[:1] == ["require"]:
                fields = fields[1:]
            elif not in_require:
                continue
            if len(fields) == 2 and GO_MODULE.fullmatch(fields[0]) and re.fullmatch(r"v[\w.+-]+", fields[1]):
                kind = "indirect" if comment.strip() == "indirect" else "direct"
                yield library(fields[0]), line, f"go.mod {kind} requirement {fields[1]}"


def web_findings(source):
    if "subtle" not in source:
        return
    tokens, lines = tokenize(source)
    for i, token in enumerate(tokens):
        if token != "crypto" or tokens[i+1:i+4] != [".", "subtle", "."]:
            continue
        if i and tokens[i-1] == "." and (i < 2 or tokens[i-2] not in {"window", "globalThis", "self"}):
            continue
        if tokens[i+5:i+6] != ["("]:
            continue
        method = tokens[i+4]
        j = i + 6
        if tokens[j:j+3] == ["{", "name", ":"]:
            j += 3
        if j >= len(tokens) or tokens[j][:1] not in {"'", '"'}:
            continue
        name = tokens[j][1:-1].upper()
        if method == "digest" and name == "SHA-256":
            yield SHA256, lines[i], "Web Crypto subtle.digest(SHA-256)"
        elif method == "generateKey" and name in WEB_KEYS:
            yield WEB_KEYS[name], lines[i], f"Web Crypto subtle.generateKey({name})"
