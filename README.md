# Argus

Argus scans a local repository for cryptographic dependencies and selected algorithm calls in Python, Go, JavaScript, and TypeScript. It writes a [CycloneDX 1.6 cryptography bill of materials](https://cyclonedx.org/capabilities/cbom/) and a Markdown report with evidence and migration priorities. Scans run offline using the Python standard library and never import the target project.

## Run a scan

From this checkout, use Python 3.11 or newer. The target can be any local directory, including a repository without Git metadata.

```sh
python3 -m argus scan /path/to/repository -o ./argus-results
```

To use the CLI across projects, run `python3 -m pip install /path/to/Argus` in an active virtual environment. From any target checkout, run `argus scan .`. The default output directory is `./argus-results` relative to the invoking directory. Each run replaces its two reports.

| File | Contents |
| --- | --- |
| `cbom.json` | Library and algorithm components, assessment labels, relative paths, declaration details, and source line numbers where available |
| `quantum-readiness.md` | Migration candidates, observed PQC calls, library follow-up, coverage, and unreadable or malformed inputs |

For CI, add `--fail-on-classical`. Argus returns `0` for a completed scan, `1` for a partial scan with warnings, `2` for invalid input or output errors, and `3` when the CI flag finds a classical public-key candidate. Use `--require-source-rules` to return `4` if a recognized source language has files with only text search or skipped analysis, or if zero source files received dedicated rules. When both CI gates apply, scan warnings take precedence, followed by classical findings. Exit zero indicates successful processing.

## Detection coverage

| Input | What Argus recognizes |
| --- | --- |
| Python source | Known library imports and selected calls, including aliases. Rules cover RSA, DH, DSA, EC, EdDSA, X25519/X448, AES, SHA-2, and pqcrypto ML-KEM and ML-DSA parameter sets. |
| Python manifests | Known packages in named entries in `requirements*.txt` and PEP 621 dependencies and optional dependencies in `pyproject.toml` |
| Go source and modules | Standard-library crypto imports, selected classical and ML-KEM calls, and known direct and indirect requirements in `go.mod`. Firebase ID-token verification on an explicitly typed Auth client in the same file produces a provider-inferred RS256 finding. |
| JavaScript and TypeScript | Literal `crypto.subtle.digest` (SHA-256) and selected `crypto.subtle.generateKey` algorithms, including in JSX and TSX |
| npm manifests | Known packages in the dependency, development, optional, and peer sections of `package.json` |

Argus also searches other UTF-8 text files, including extensionless files and unfamiliar source formats, for API references such as OpenSSL, Java JCA, .NET RSA, and Rust RSA. A match produces a review lead with a path and line. Inspect the surrounding code before treating it as cryptographic use. The scanner excludes documentation formats such as Markdown, common media, build artifacts, and logs. Size and binary checks bound the remaining reads.

The coverage table records how many files of each input type received source rules, dependency rules, or text search. File counts measure which rules ran. They cannot establish that every cryptographic operation was detected. CBOM metadata includes the same coverage rows in `argus:file-coverage`. The report lists text leads separately from the CBOM components.

For example, a declaration of `cryptography` produces a library entry. A call to `rsa.generate_private_key` imported from that library adds an RSA migration candidate with a file and line. A call to `pqcrypto.kem.ml_kem_768.generate_keypair` adds an ML-KEM-768 observation. Both findings remain visible when a repository contains both algorithms.

The inventory includes examples, tests, and optional dependencies encountered in scope. Confirm production use and data lifetime before setting migration priorities. Static rules can miss dynamic dispatch, wrappers, transitive dependencies, algorithms selected through configuration, and code in other languages. Go and Web Crypto source rules use lexical matching. They can miss cross-file types or aliases and can misidentify shadowed names. TLS groups, provider-side configuration, and production use need separate evidence. Argus skips common dependency, build, and VCS directories and directory symlinks. Supported files over 2 MiB, malformed inputs, and linked source files produce warnings.

## Contributing

Run `python3 -m unittest discover -s tests -v` from the checkout. Add detection rules in `argus/catalog.py` or `argus/source_rules.py` and cover new positives and near misses in `tests/`. Repository traversal and parsing live in `argus/scanner.py`, and report rendering lives in `argus/output.py`.

Argus is licensed under the [MIT License](LICENSE).
