#!/usr/bin/env python3
"""Liebreich Zero-Egress Security & EU Compliance Gate.

Pure Python 3 standard-library static security & EU compliance scanner
(DORA, NIS2, EU AI Act, ISO 27001) designed for 100% offline/zero-egress
execution inside GitHub Actions runners.
"""

from __future__ import annotations

import argparse
import ast
from dataclasses import dataclass
from datetime import datetime, timezone
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys
from typing import Any, Iterable

GATE_VERSION = "1.0.0"
TOOL_NAME = "Liebreich Zero-Egress Security & EU Compliance Gate"
TOOL_URI = "https://github.com/liebreich-software/zero-egress-compliance-gate"
NIS2_CHECK_URL = "https://liebreichsoftware.com/tools/de/audit-beauftragen/?paket=nis2-199&src=gh-action"
QUICK_FIX_39_URL = "https://liebreichsoftware.com/tools/de/audit-beauftragen/?paket=quick-fix-39&src=gh-action"
FAIL_HINT_LINE = (
    "Optional click-only help (zero auto-egress, Steuerbefreiung für Kleinunternehmer gemäß § 19 UStG.): "
    f"Quick-Fix (€39) {QUICK_FIX_39_URL} | NIS2/Security Check (€199) {NIS2_CHECK_URL}"
)
SARIF_SCHEMA = "https://json.schemastore.org/sarif-2.1.0.json"

MAX_FILE_BYTES = 2 * 1024 * 1024  # 2 MiB

SKIP_DIRS = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        "node_modules",
        ".venv",
        "venv",
        "__pycache__",
        ".mypy_cache",
        ".pytest_cache",
        ".ruff_cache",
        "dist",
        "build",
        "target",
        ".next",
        ".nuxt",
        "vendor",
    }
)

FIXTURE_DIR_MARKERS = frozenset({"fixtures", "__fixtures__", "testdata", "test_fixtures"})

CODE_EXTENSIONS = frozenset(
    {
        ".py",
        ".js",
        ".jsx",
        ".mjs",
        ".cjs",
        ".ts",
        ".tsx",
        ".go",
        ".rs",
        ".rb",
        ".java",
        ".kt",
        ".php",
        ".cs",
        ".sh",
        ".bash",
        ".zsh",
        ".yml",
        ".yaml",
        ".json",
        ".toml",
        ".ini",
        ".cfg",
        ".conf",
        ".env",
        ".tf",
        ".hcl",
        ".sql",
        ".xml",
    }
)

IGNORE_COMMENT_MARKERS = ("liebreich:ignore", "nosec", "gitleaks:allow")

PLACEHOLDER_SUBSTRINGS = (
    "example",
    "your_key",
    "your-key",
    "your_token",
    "your-token",
    "your_secret",
    "your-secret",
    "your_api_key",
    "changeme",
    "change_me",
    "placeholder",
    "dummy",
    "redacted",
    "sample",
    "fake_",
    "test_secret",
    "xxxx",
    "00000000",
    "12345678",
    "abcdef1234",
)

SEVERITY_ORDER = {"HIGH": 0, "MEDIUM": 1, "LOW": 2}
SEVERITY_TO_SARIF_LEVEL = {"HIGH": "error", "MEDIUM": "warning", "LOW": "note"}
SEVERITY_TO_SCORE = {"HIGH": "8.5", "MEDIUM": "5.5", "LOW": "2.5"}

# ---------------------------------------------------------------------------
# Pure Python RFC 8032 Ed25519 (Zero-Dependency Standard Library)
# ---------------------------------------------------------------------------

_ED25519_P = 2**255 - 19
_ED25519_L = 2**252 + 27742317777372353535851937790883648493
_ED25519_D = (-121665 * pow(121666, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
_ED25519_I = pow(2, (_ED25519_P - 1) // 4, _ED25519_P)


def _ed_recover_x(y: int, sign: int) -> int | None:
    if y >= _ED25519_P:
        return None
    x2 = ((y * y - 1) * pow((_ED25519_D * y * y + 1) % _ED25519_P, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
    if x2 == 0:
        return 0 if sign == 0 else None
    x = pow(x2, (_ED25519_P + 3) // 8, _ED25519_P)
    if (x * x - x2) % _ED25519_P != 0:
        x = (x * _ED25519_I) % _ED25519_P
    if (x * x - x2) % _ED25519_P != 0:
        return None
    if (x & 1) != sign:
        x = _ED25519_P - x
    return x


def _ed_base_point() -> tuple[int, int, int, int]:
    by = (4 * pow(5, _ED25519_P - 2, _ED25519_P)) % _ED25519_P
    bx = _ed_recover_x(by, 0)
    assert bx is not None
    return (bx, by, 1, (bx * by) % _ED25519_P)


_ED25519_G = _ed_base_point()
_ED25519_ID = (0, 1, 1, 0)


def _ed_add(p1: tuple[int, int, int, int], p2: tuple[int, int, int, int]) -> tuple[int, int, int, int]:
    x1, y1, z1, t1 = p1
    x2, y2, z2, t2 = p2
    p = _ED25519_P
    a = ((y1 - x1) * (y2 - x2)) % p
    b = ((y1 + x1) * (y2 + x2)) % p
    c = (2 * _ED25519_D * t1 * t2) % p
    d = (2 * z1 * z2) % p
    e = (b - a) % p
    f = (d - c) % p
    g = (d + c) % p
    h = (b + a) % p
    return ((e * f) % p, (g * h) % p, (f * g) % p, (e * h) % p)


def _ed_scalarmult(point: tuple[int, int, int, int], scalar: int) -> tuple[int, int, int, int]:
    res = _ED25519_ID
    addend = point
    k = scalar
    while k > 0:
        if k & 1:
            res = _ed_add(res, addend)
        addend = _ed_add(addend, addend)
        k >>= 1
    return res


def _ed_encode(point: tuple[int, int, int, int]) -> bytes:
    x, y, z, _ = point
    inv_z = pow(z, _ED25519_P - 2, _ED25519_P)
    xp = (x * inv_z) % _ED25519_P
    yp = (y * inv_z) % _ED25519_P
    encoded = bytearray(yp.to_bytes(32, "little"))
    encoded[31] |= (xp & 1) << 7
    return bytes(encoded)


def _ed_decode(data: bytes) -> tuple[int, int, int, int] | None:
    if len(data) != 32:
        return None
    y = int.from_bytes(data, "little") & ((1 << 255) - 1)
    sign = data[31] >> 7
    x = _ed_recover_x(y, sign)
    if x is None:
        return None
    return (x, y, 1, (x * y) % _ED25519_P)


def _ed_clamp(seed: bytes) -> tuple[int, bytes]:
    if len(seed) != 32:
        raise ValueError("Ed25519 seed must be exactly 32 bytes")
    digest = hashlib.sha512(seed).digest()
    a_bytes = bytearray(digest[:32])
    a_bytes[0] &= 248
    a_bytes[31] &= 127
    a_bytes[31] |= 64
    return int.from_bytes(a_bytes, "little"), digest[32:]


def ed25519_public_key(seed: bytes) -> bytes:
    """Derive 32-byte RFC 8032 Ed25519 public key from a 32-byte seed."""
    s, _ = _ed_clamp(seed)
    return _ed_encode(_ed_scalarmult(_ED25519_G, s))


def ed25519_sign(seed: bytes, message: bytes) -> tuple[bytes, bytes]:
    """Sign message with 32-byte RFC 8032 Ed25519 seed -> (public_key, signature)."""
    s, prefix = _ed_clamp(seed)
    pub = _ed_encode(_ed_scalarmult(_ED25519_G, s))
    r = int.from_bytes(hashlib.sha512(prefix + message).digest(), "little") % _ED25519_L
    r_enc = _ed_encode(_ed_scalarmult(_ED25519_G, r))
    k = int.from_bytes(hashlib.sha512(r_enc + pub + message).digest(), "little") % _ED25519_L
    sig_s = (r + k * s) % _ED25519_L
    return pub, r_enc + sig_s.to_bytes(32, "little")


def ed25519_verify(public_key: bytes, message: bytes, signature: bytes) -> bool:
    """Verify a 64-byte RFC 8032 Ed25519 signature."""
    if len(public_key) != 32 or len(signature) != 64:
        return False
    a_pt = _ed_decode(public_key)
    r_pt = _ed_decode(signature[:32])
    s_val = int.from_bytes(signature[32:], "little")
    if a_pt is None or r_pt is None or s_val >= _ED25519_L:
        return False
    k = int.from_bytes(hashlib.sha512(signature[:32] + public_key + message).digest(), "little") % _ED25519_L
    lhs = _ed_scalarmult(_ED25519_G, s_val)
    rhs = _ed_add(r_pt, _ed_scalarmult(a_pt, k))
    # Multiply both sides by cofactor 8 per RFC 8032 cofactored verification
    lhs8 = _ed_scalarmult(lhs, 8)
    rhs8 = _ed_scalarmult(rhs, 8)
    return _ed_encode(lhs8) == _ed_encode(rhs8)


# ---------------------------------------------------------------------------
# Rule Metadata & Finding Model
# ---------------------------------------------------------------------------


@dataclass(frozen=True)
class RuleDef:
    rule_id: str
    title: str
    severity: str
    category: str
    cwe: str
    frameworks: tuple[str, ...]
    description: str
    remediation: str


RULES: dict[str, RuleDef] = {
    "LSEC-001": RuleDef(
        "LSEC-001",
        "Hardcoded Cloud or SaaS API Credential",
        "HIGH",
        "secret",
        "CWE-798",
        ("DORA", "NIS2", "ISO27001"),
        "Detected a structured cloud, VCS, payment, or AI provider credential in source files.",
        "Revoke and rotate the credential immediately, and load it from GitHub Secrets or a runtime vault.",
    ),
    "LSEC-002": RuleDef(
        "LSEC-002",
        "Private Cryptographic Key Material",
        "HIGH",
        "secret",
        "CWE-321",
        ("DORA", "NIS2", "ISO27001"),
        "Detected an embedded PEM private key block in repository files.",
        "Remove private key material from Git history/working tree and store it in an HSM or secret manager.",
    ),
    "LSEC-003": RuleDef(
        "LSEC-003",
        "Hardcoded Database URL With Embedded Password",
        "HIGH",
        "secret",
        "CWE-798",
        ("DORA", "NIS2", "ISO27001"),
        "Detected a connection URI containing embedded non-placeholder credentials.",
        "Replace embedded credentials with environment variable placeholders and inject DSNs at runtime.",
    ),
    "LSEC-004": RuleDef(
        "LSEC-004",
        "Embedded JWT or High-Entropy Secret Assignment",
        "HIGH",
        "secret",
        "CWE-798",
        ("DORA", "NIS2", "ISO27001"),
        "Detected a hardcoded JWT or high-entropy secret literal assigned to a sensitive identifier.",
        "Move tokens and secret literals out of source code into environment-injected secrets.",
    ),
    "LINV-001": RuleDef(
        "LINV-001",
        "TLS Certificate Verification Disabled",
        "HIGH",
        "invariant",
        "CWE-295",
        ("DORA", "NIS2", "ISO27001"),
        "TLS peer certificate verification is explicitly disabled (e.g., verify=False, InsecureSkipVerify: true, rejectUnauthorized: false).",
        "Remove TLS verification bypass flags and pin or configure a valid CA bundle instead.",
    ),
    "LINV-002": RuleDef(
        "LINV-002",
        "Cloud Metadata SSRF Endpoint or Unbound All-Interface Listener",
        "HIGH",
        "invariant",
        "CWE-918",
        ("DORA", "NIS2", "ISO27001"),
        "Detected reference to cloud instance metadata IP/hostname or unguarded 0.0.0.0 network bind.",
        "Block link-local metadata IP ranges in outbound HTTP clients and bind internal listeners to loopback.",
    ),
    "LINV-003": RuleDef(
        "LINV-003",
        "Unsafe Archive Extraction or Unvalidated Path Join",
        "HIGH",
        "invariant",
        "CWE-22",
        ("DORA", "NIS2", "ISO27001"),
        "Archive extraction or path join lacks member containment/filter guards (Zip Slip / path traversal risk).",
        "Use tarfile filter='data', verify canonical realpath prefix containment before writing, or use filepath.Rel guards.",
    ),
    "LINV-004": RuleDef(
        "LINV-004",
        "Code Execution, Shell Injection, XSS Sink, or SQL Interpolation",
        "HIGH",
        "invariant",
        "CWE-94",
        ("DORA", "NIS2", "ISO27001"),
        "Detected dynamic eval/exec, shell=True, dangerouslySetInnerHTML, or interpolated SQL query string.",
        "Use parameterized SQL queries, avoid eval/exec/shell=True, and sanitize or escape HTML rendering.",
    ),
    "LINV-005": RuleDef(
        "LINV-005",
        "Weak Cryptographic Primitive or Insecure PRNG",
        "MEDIUM",
        "invariant",
        "CWE-327",
        ("DORA", "NIS2", "ISO27001"),
        "Detected deprecated hash/cipher algorithm (MD5/SHA1/DES/RC4/ECB) or non-CSPRNG in security context.",
        "Use SHA-256/SHA-3, AES-GCM/ChaCha20-Poly1305, and secrets/crypto.randomBytes for security tokens.",
    ),
    "LEUC-001": RuleDef(
        "LEUC-001",
        "Missing or Incomplete SECURITY.md Vulnerability Disclosure Policy",
        "MEDIUM",
        "compliance",
        "CWE-1059",
        ("NIS2", "DORA", "ISO27001"),
        "Repository lacks a fresh SECURITY.md with a vulnerability reporting channel required for NIS2/DORA hygiene.",
        "Add SECURITY.md at the repo root or .github/SECURITY.md with a contact channel and review date.",
    ),
    "LEUC-002": RuleDef(
        "LEUC-002",
        "Missing Lockfile or SBOM for Dependency Manifest",
        "MEDIUM",
        "compliance",
        "CWE-1357",
        ("DORA", "NIS2", "ISO27001"),
        "Dependency manifests exist without a pinned lockfile or CycloneDX/SPDX SBOM artifact.",
        "Commit reproducible lockfiles (package-lock.json, uv.lock, go.sum, Cargo.lock) or generate an SBOM.",
    ),
    "LEUC-003": RuleDef(
        "LEUC-003",
        "Unpinned GitHub Action Reference or Workflow Expression Injection",
        "HIGH",
        "compliance",
        "CWE-829",
        ("DORA", "NIS2", "ISO27001"),
        "GitHub Actions workflow uses unpinned action tags/branches, write-all permissions, or untrusted event interpolation in run steps.",
        "Pin third-party actions to full 40-char commit SHAs, scope permissions minimally, and pass event inputs via env.",
    ),
    "LEUC-004": RuleDef(
        "LEUC-004",
        "AI System Detected Without EU AI Act Provenance / Inventory Marker",
        "MEDIUM",
        "compliance",
        "CWE-1059",
        ("EU-AI-Act", "DORA"),
        "AI SDK or foundation model usage detected without EU AI Act Art. 50/27 provenance or AI inventory documentation.",
        "Add AI_INVENTORY.md or MODEL_CARD.md documenting Art. 50 transparency/disclosure and Art. 27 risk controls.",
    ),
}


@dataclass(frozen=True)
class Finding:
    rule_id: str
    severity: str
    file: str
    line: int
    column: int
    message: str
    evidence_snippet: str = ""

    def sort_key(self) -> tuple[int, str, int, int, str]:
        return (SEVERITY_ORDER.get(self.severity, 9), self.file, self.line, self.column, self.rule_id)


# ---------------------------------------------------------------------------
# Helpers: Redaction, Entropy, Git Metadata, File Traversal
# ---------------------------------------------------------------------------


def redact_secret(value: str) -> str:
    """Redact matched secret values so scanner outputs never exfiltrate credentials."""
    clean = value.strip()
    if len(clean) <= 10:
        return "[REDACTED]"
    return f"{clean[:4]}...{clean[-4:]}"


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _is_placeholder(text: str) -> bool:
    lowered = text.lower()
    if any(marker in lowered for marker in PLACEHOLDER_SUBSTRINGS):
        return True
    if "${{" in text or "${" in text or "<" in text and ">" in text:
        return True
    if len(set(text)) <= 4 and len(text) >= 8:
        return True
    return False


def _line_ignored(line: str) -> bool:
    lowered = line.lower()
    return any(marker in lowered for marker in IGNORE_COMMENT_MARKERS)


def _is_fixture_path(rel_posix: str) -> bool:
    parts = PurePosixPath(rel_posix).parts
    return any(part.lower() in FIXTURE_DIR_MARKERS for part in parts[:-1])


def _is_binary_bytes(sample: bytes) -> bool:
    return b"\x00" in sample


def _collect_files(root: Path, exclude_paths: set[Path]) -> tuple[list[tuple[Path, str, str]], int]:
    """Safely walk root without following symlinks outside root."""
    root_real = root.resolve()
    collected: list[tuple[Path, str, str]] = []
    skipped_count = 0

    for dirpath, dirnames, filenames in os.walk(root_real, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        for fname in sorted(filenames):
            full_path = Path(dirpath) / fname
            if full_path.is_symlink():
                try:
                    resolved = full_path.resolve(strict=True)
                    resolved.relative_to(root_real)
                except (OSError, ValueError):
                    skipped_count += 1
                    continue
            else:
                resolved = full_path.resolve()

            if resolved in exclude_paths:
                continue

            try:
                stat = resolved.stat()
            except OSError:
                skipped_count += 1
                continue

            if not os.path.isfile(resolved) or stat.st_size > MAX_FILE_BYTES:
                skipped_count += 1
                continue

            try:
                raw = resolved.read_bytes()
            except OSError:
                skipped_count += 1
                continue

            if _is_binary_bytes(raw[:8192]):
                skipped_count += 1
                continue

            rel_posix = resolved.relative_to(root_real).as_posix()
            text = raw.decode("utf-8", errors="replace")
            collected.append((resolved, rel_posix, text))

    return collected, skipped_count


def _git_metadata(root: Path) -> tuple[str | None, str | None]:
    if not (root / ".git").exists():
        return None, None
    try:
        commit = subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3,
        ).strip()
        branch = subprocess.check_output(
            ["git", "-C", str(root), "rev-parse", "--abbrev-ref", "HEAD"],
            stderr=subprocess.DEVNULL,
            text=True,
            timeout=3,
        ).strip()
        return commit or None, branch or None
    except (OSError, subprocess.SubprocessError):
        return None, None


# ---------------------------------------------------------------------------
# 1. Secret & Credential Leak Patterns
# ---------------------------------------------------------------------------

STRUCTURED_SECRET_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("LSEC-001", "AWS Access Key ID", re.compile(r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b")),
    ("LSEC-001", "GitHub Token", re.compile(r"\b((?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,255})\b")),
    ("LSEC-001", "Stripe Live Secret Key", re.compile(r"\b((?:sk|rk)_live_[0-9A-Za-z]{20,})\b")),
    ("LSEC-001", "Slack Token", re.compile(r"\b(xox[baprs]-[0-9A-Za-z-]{12,})\b")),
    ("LSEC-001", "Resend API Key", re.compile(r"\b(re_[0-9A-Za-z_]{20,})\b")),
    ("LSEC-001", "OpenAI API Key", re.compile(r"\b(sk-(?:proj-[A-Za-z0-9_-]{20,}|[A-Za-z0-9]{20,}T3BlbkFJ[A-Za-z0-9]{20,}))\b")),
    ("LSEC-001", "Azure Storage AccountKey", re.compile(r"AccountKey=([A-Za-z0-9+/]{40,}={0,2})")),
    ("LSEC-002", "Private PEM Key Header", re.compile(r"(-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----)")),
)

DB_URL_PATTERN = re.compile(
    r"\b((?:postgres|postgresql|mysql|mariadb|mongodb(?:\+srv)?|redis|rediss|amqp|amqps)://[^:\s/@'\"`]+:([^@\s/'\"`]{3,})@[^\s/'\"`]+)"
)
JWT_PATTERN = re.compile(r"\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b")
GENERIC_ASSIGNMENT_PATTERN = re.compile(
    r"""(?i)\b(?:api_?key|secret_?key|client_?secret|access_?token|auth_?token|private_?key|db_?password|password)\b\s*[:=]\s*["']([A-Za-z0-9+/=_-]{20,})["']"""
)
AWS_SECRET_KEY_PATTERN = re.compile(
    r"""(?i)\baws_secret_access_key\b\s*[:=]\s*["']([A-Za-z0-9/+=]{40})["']"""
)


def _scan_secrets(rel_posix: str, lines: list[str], include_fixtures: bool) -> list[Finding]:
    if not include_fixtures and _is_fixture_path(rel_posix):
        return []
    # Skip markdown docs for generic entropy/DB URL placeholders unless structured live key? Still check structured keys outside markdown examples? Keep checking structured keys everywhere except placeholders.
    findings: list[Finding] = []
    seen: set[tuple[int, str]] = set()

    for idx, line in enumerate(lines, start=1):
        if _line_ignored(line):
            continue

        for rule_id, label, pattern in STRUCTURED_SECRET_PATTERNS:
            for match in pattern.finditer(line):
                secret = match.group(1)
                if _is_placeholder(secret):
                    continue
                key = (idx, rule_id)
                if key in seen:
                    continue
                seen.add(key)
                findings.append(
                    Finding(
                        rule_id=rule_id,
                        severity=RULES[rule_id].severity,
                        file=rel_posix,
                        line=idx,
                        column=match.start(1) + 1,
                        message=f"{label} detected ({redact_secret(secret)}).",
                        evidence_snippet=redact_secret(secret),
                    )
                )

        m_aws_sec = AWS_SECRET_KEY_PATTERN.search(line)
        if m_aws_sec:
            sec = m_aws_sec.group(1)
            if not _is_placeholder(sec) and shannon_entropy(sec) >= 3.2 and (idx, "LSEC-001") not in seen:
                seen.add((idx, "LSEC-001"))
                findings.append(
                    Finding(
                        rule_id="LSEC-001",
                        severity="HIGH",
                        file=rel_posix,
                        line=idx,
                        column=m_aws_sec.start(1) + 1,
                        message=f"AWS Secret Access Key detected ({redact_secret(sec)}).",
                        evidence_snippet=redact_secret(sec),
                    )
                )

        for match in DB_URL_PATTERN.finditer(line):
            full_uri, password = match.group(1), match.group(2)
            if _is_placeholder(password) or _is_placeholder(full_uri):
                continue
            if (idx, "LSEC-003") in seen:
                continue
            seen.add((idx, "LSEC-003"))
            findings.append(
                Finding(
                    rule_id="LSEC-003",
                    severity="HIGH",
                    file=rel_posix,
                    line=idx,
                    column=match.start(1) + 1,
                    message=f"Hardcoded database URI with embedded password ({redact_secret(password)}).",
                    evidence_snippet=redact_secret(password),
                )
            )

        for match in JWT_PATTERN.finditer(line):
            jwt_val = match.group(1)
            if _is_placeholder(jwt_val) or (idx, "LSEC-004") in seen:
                continue
            seen.add((idx, "LSEC-004"))
            findings.append(
                Finding(
                    rule_id="LSEC-004",
                    severity="HIGH",
                    file=rel_posix,
                    line=idx,
                    column=match.start(1) + 1,
                    message=f"Embedded JWT token literal detected ({redact_secret(jwt_val)}).",
                    evidence_snippet=redact_secret(jwt_val),
                )
            )

        for match in GENERIC_ASSIGNMENT_PATTERN.finditer(line):
            val = match.group(1)
            if _is_placeholder(val) or shannon_entropy(val) < 3.6 or (idx, "LSEC-004") in seen:
                continue
            seen.add((idx, "LSEC-004"))
            findings.append(
                Finding(
                    rule_id="LSEC-004",
                    severity="HIGH",
                    file=rel_posix,
                    line=idx,
                    column=match.start(1) + 1,
                    message=f"High-entropy hardcoded secret assignment ({redact_secret(val)}).",
                    evidence_snippet=redact_secret(val),
                )
            )

    return findings


# ---------------------------------------------------------------------------
# 2. High-Signal Security Invariant Rules
# ---------------------------------------------------------------------------

TLS_BYPASS_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("Python requests/httpx verify=False", re.compile(r"\bverify\s*=\s*False\b")),
    ("Go InsecureSkipVerify: true", re.compile(r"\bInsecureSkipVerify\s*:\s*true\b")),
    ("Node.js rejectUnauthorized: false", re.compile(r"\brejectUnauthorized\s*:\s*false\b")),
    ("Ruby OpenSSL VERIFY_NONE", re.compile(r"\bVERIFY_NONE\b")),
    ("Python unverified SSL context", re.compile(r"\bssl\._create_unverified_context\b")),
)

METADATA_SSRF_PATTERN = re.compile(
    r"(169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200)"
)
ALL_INTERFACE_BIND_PATTERN = re.compile(
    r"""(?i)(?:host\s*[:=]\s*["']0\.0\.0\.0["']|ListenAndServe\(\s*["']0\.0\.0\.0:|app\.run\([^)]*host\s*=\s*["']0\.0\.0\.0["']|bind\s*[:=]\s*["']0\.0\.0\.0)"""
)

ARCHIVE_EXTRACT_PATTERN = re.compile(r"\b(tarfile\.open|zipfile\.ZipFile|\.extractall\s*\()")
TARFILE_SAFE_FILTER_PATTERN = re.compile(r"""filter\s*=\s*["'](?:data|tar)["']""")
GO_FILEPATH_JOIN_PATTERN = re.compile(r"\bfilepath\.Join\s*\(")
GO_CONTAINMENT_GUARD_PATTERN = re.compile(r"(filepath\.Rel|strings\.HasPrefix|filepath\.Clean)")

PY_EVAL_EXEC_PATTERN = re.compile(r"(?<!\.)(?<!def\s)\b(eval|exec)\s*\(")
JS_EVAL_PATTERN = re.compile(r"(?<!\.)\beval\s*\(|child_process\.exec\s*\(")
SHELL_TRUE_PATTERN = re.compile(r"\bsubprocess\.[A-Za-z_]+\([^)]*shell\s*=\s*True|\bos\.system\s*\(")
DANGEROUS_HTML_PATTERN = re.compile(r"\bdangerouslySetInnerHTML\b")  # liebreich:ignore
SQL_INTERP_PATTERN = re.compile(
    r"""(?i)(?:execute|query|raw)\s*\(\s*(?:f["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b|`[^`]*\$\{[^`]*(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b|`[^`]*(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^`]*\$\{|["'][^"']*(?:SELECT|INSERT|UPDATE|DELETE|DROP)\b[^"']*["']\s*(?:\+|%|\.(?:format)\())"""
)

WEAK_CRYPTO_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("MD5 hash usage", re.compile(r"\b(?:hashlib\.md5|crypto\.createHash\(\s*['\"]md5['\"]|md5\.New\()")),
    ("SHA-1 hash usage", re.compile(r"\b(?:hashlib\.sha1|crypto\.createHash\(\s*['\"]sha1['\"]|sha1\.New\()")),
    ("DES/RC4/ECB weak cipher", re.compile(r"\b(?:DES\.new|ARC4\.new|MODE_ECB|AES/ECB|des\.NewCipher|rc4\.NewCipher)\b")),
)
INSECURE_PRNG_PATTERN = re.compile(
    r"(?i)(?:token|secret|password|key|nonce|session|auth).{0,40}\b(?:random\.random|random\.randint|random\.choice|Math\.random)\s*\("
)


def _is_comment_line(ext: str, stripped: str) -> bool:
    if not stripped:
        return True
    if ext in {".py", ".sh", ".bash", ".zsh", ".rb", ".yml", ".yaml", ".toml", ".ini", ".cfg", ".conf"}:
        return stripped.startswith("#")
    if ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".go", ".rs", ".java", ".kt", ".cs", ".php"}:
        return stripped.startswith("//") or stripped.startswith("/*") or stripped.startswith("*")
    return False


SQL_KEYWORDS_RE = re.compile(r"\b(?:SELECT|INSERT|UPDATE|DELETE|DROP|ALTER|CREATE|MERGE)\b", re.IGNORECASE)


def _node_contains_sql_literal(node: ast.AST) -> bool:
    for sub in ast.walk(node):
        if isinstance(sub, ast.Constant) and isinstance(sub.value, str) and SQL_KEYWORDS_RE.search(sub.value):
            return True
    return False


def _scan_python_ast_invariants(rel_posix: str, lines: list[str], full_text: str) -> list[Finding] | None:
    try:
        tree = ast.parse(full_text)
    except SyntaxError:
        return None

    findings: list[Finding] = []
    seen: set[tuple[str, int, str]] = set()

    def _emit(rule_id: str, severity: str, lineno: int, col: int, message: str) -> None:
        if 1 <= lineno <= len(lines) and _line_ignored(lines[lineno - 1]):
            return
        key = (rule_id, lineno, message)
        if key not in seen:
            seen.add(key)
            findings.append(
                Finding(
                    rule_id=rule_id,
                    severity=severity,
                    file=rel_posix,
                    line=lineno,
                    column=max(1, col + 1),
                    message=message,
                )
            )

    for node in ast.walk(tree):
        lineno = getattr(node, "lineno", None)
        col = getattr(node, "col_offset", 0)
        if lineno is None:
            continue

        if isinstance(node, ast.Call):
            kw_map = {kw.arg: kw.value for kw in node.keywords if kw.arg is not None}

            if "verify" in kw_map and isinstance(kw_map["verify"], ast.Constant) and kw_map["verify"].value is False:
                _emit("LINV-001", "HIGH", lineno, col, "TLS certificate verification disabled (verify=False).")

            if isinstance(node.func, ast.Name) and node.func.id in ("eval", "exec"):
                _emit("LINV-004", "HIGH", lineno, col, f"Dynamic Python {node.func.id}() invocation detected.")

            elif isinstance(node.func, ast.Attribute):
                attr = node.func.attr
                owner = node.func.value.id if isinstance(node.func.value, ast.Name) else ""

                if owner == "ssl" and attr == "_create_unverified_context":
                    _emit("LINV-001", "HIGH", lineno, col, "TLS certificate verification disabled (ssl._create_unverified_context).")

                if owner == "os" and attr == "system":
                    _emit("LINV-004", "HIGH", lineno, col, "Shell command execution via os.system() detected.")

                if owner == "subprocess" and "shell" in kw_map:
                    sh_val = kw_map["shell"]
                    if isinstance(sh_val, ast.Constant) and sh_val.value is True:
                        _emit("LINV-004", "HIGH", lineno, col, "Shell command execution via subprocess(..., shell=True) detected.")

                if attr == "extractall":
                    filt = kw_map.get("filter")
                    safe_filter = isinstance(filt, ast.Constant) and filt.value in ("data", "tar")
                    window = "\n".join(lines[max(0, lineno - 4) : min(len(lines), lineno + 3)])
                    if not safe_filter and "commonpath" not in window and "realpath" not in window:
                        _emit(
                            "LINV-003",
                            "HIGH",
                            lineno,
                            col,
                            "Archive extractall() called without containment check or tarfile filter='data'.",
                        )

                if attr in ("execute", "query", "raw") and node.args:
                    arg0 = node.args[0]
                    is_interp = (
                        isinstance(arg0, ast.JoinedStr)
                        or (isinstance(arg0, ast.BinOp) and isinstance(arg0.op, (ast.Add, ast.Mod)))
                        or (
                            isinstance(arg0, ast.Call)
                            and isinstance(arg0.func, ast.Attribute)
                            and arg0.func.attr == "format"
                        )
                    )
                    if is_interp and _node_contains_sql_literal(arg0):
                        _emit(
                            "LINV-004",
                            "HIGH",
                            lineno,
                            col,
                            "Potential SQL injection via string interpolation/concatenation in query execution.",
                        )

                if owner == "hashlib" and attr in ("md5", "sha1"):
                    used_sec = kw_map.get("usedforsecurity")
                    if not (isinstance(used_sec, ast.Constant) and used_sec.value is False):
                        _emit("LINV-005", "MEDIUM", lineno, col, f"Weak cryptographic primitive detected (hashlib.{attr}).")

                if owner in ("DES", "ARC4") and attr == "new":
                    _emit("LINV-005", "MEDIUM", lineno, col, f"Weak cryptographic primitive detected ({owner}.new).")

                if owner == "random" and attr in ("random", "randint", "choice"):
                    line_txt = lines[lineno - 1] if 1 <= lineno <= len(lines) else ""
                    if re.search(r"(?i)\b(?:token|secret|password|key|nonce|session|auth)", line_txt):
                        _emit("LINV-005", "MEDIUM", lineno, col, "Non-cryptographic PRNG used in security/token/secret context.")

        elif isinstance(node, ast.Attribute) and node.attr == "MODE_ECB":
            _emit("LINV-005", "MEDIUM", lineno, col, "Weak cryptographic primitive detected (ECB mode).")

        elif isinstance(node, ast.Constant) and isinstance(node.value, str):
            m_meta = METADATA_SSRF_PATTERN.search(node.value)
            if m_meta:
                _emit(
                    "LINV-002",
                    "HIGH",
                    lineno,
                    col,
                    f"Cloud instance metadata endpoint reference ({m_meta.group(1)}) — SSRF risk.",
                )
            elif node.value == "0.0.0.0" or node.value.startswith("0.0.0.0:"):
                line_txt = lines[lineno - 1] if 1 <= lineno <= len(lines) else ""
                if ALL_INTERFACE_BIND_PATTERN.search(line_txt):
                    _emit(
                        "LINV-002",
                        "MEDIUM",
                        lineno,
                        col,
                        "Service binds to all interfaces (0.0.0.0); verify network exposure and auth.",
                    )

    return findings


def _scan_invariants(rel_posix: str, lines: list[str]) -> list[Finding]:
    ext = Path(rel_posix).suffix.lower()
    if ext not in CODE_EXTENSIONS:
        return []

    full_text = "\n".join(lines)
    if ext == ".py":
        ast_findings = _scan_python_ast_invariants(rel_posix, lines, full_text)
        if ast_findings is not None:
            return ast_findings

    findings: list[Finding] = []

    for idx, line in enumerate(lines, start=1):
        stripped = line.strip()
        if _line_ignored(line) or _is_comment_line(ext, stripped):
            continue

        # LINV-001: TLS verification disabled
        for desc, pat in TLS_BYPASS_PATTERNS:
            m = pat.search(line)
            if m:
                findings.append(
                    Finding(
                        rule_id="LINV-001",
                        severity="HIGH",
                        file=rel_posix,
                        line=idx,
                        column=m.start() + 1,
                        message=f"TLS certificate verification disabled ({desc}).",
                    )
                )
                break

        # LINV-002: Metadata SSRF / 0.0.0.0 bind
        m_meta = METADATA_SSRF_PATTERN.search(line)
        if m_meta:
            findings.append(
                Finding(
                    rule_id="LINV-002",
                    severity="HIGH",
                    file=rel_posix,
                    line=idx,
                    column=m_meta.start() + 1,
                    message=f"Cloud instance metadata endpoint reference ({m_meta.group(1)}) — SSRF risk.",
                )
            )
        else:
            m_bind = ALL_INTERFACE_BIND_PATTERN.search(line)
            if m_bind:
                findings.append(
                    Finding(
                        rule_id="LINV-002",
                        severity="MEDIUM",
                        file=rel_posix,
                        line=idx,
                        column=m_bind.start() + 1,
                        message="Service binds to all interfaces (0.0.0.0); verify network exposure and auth.",
                    )
                )

        # LINV-003: Unsafe archive extraction / path traversal
        if ".extractall(" in line:
            window = "\n".join(lines[max(0, idx - 4) : min(len(lines), idx + 3)])
            if not TARFILE_SAFE_FILTER_PATTERN.search(window) and "commonpath" not in window and "realpath" not in window:
                col = line.find(".extractall(") + 1
                findings.append(
                    Finding(
                        rule_id="LINV-003",
                        severity="HIGH",
                        file=rel_posix,
                        line=idx,
                        column=col,
                        message="Archive extractall() called without containment check or tarfile filter='data'.",
                    )
                )
        elif ext == ".go" and GO_FILEPATH_JOIN_PATTERN.search(line):
            # Flag filepath.Join only when paired with untrusted-looking path vars and no Rel/HasPrefix guard nearby
            if re.search(r"filepath\.Join\([^)]*(?:header|entry|name|path|filename|rel|req|input|param)", line, re.IGNORECASE):
                window = "\n".join(lines[max(0, idx - 3) : min(len(lines), idx + 8)])
                if not GO_CONTAINMENT_GUARD_PATTERN.search(window):
                    col = line.find("filepath.Join") + 1
                    findings.append(
                        Finding(
                            rule_id="LINV-003",
                            severity="HIGH",
                            file=rel_posix,
                            line=idx,
                            column=col,
                            message="Go filepath.Join() with dynamic entry/input lacks filepath.Rel/HasPrefix containment guard.",
                        )
                    )

        # LINV-004: eval/exec, shell=True, dangerouslySetInnerHTML, SQL interpolation
        if ext == ".py":
            m_eval = PY_EVAL_EXEC_PATTERN.search(line)
            if m_eval:
                findings.append(
                    Finding(
                        rule_id="LINV-004",
                        severity="HIGH",
                        file=rel_posix,
                        line=idx,
                        column=m_eval.start() + 1,
                        message=f"Dynamic Python {m_eval.group(1)}() invocation detected.",
                    )
                )
            m_sh = SHELL_TRUE_PATTERN.search(line)
            if m_sh:
                findings.append(
                    Finding(
                        rule_id="LINV-004",
                        severity="HIGH",
                        file=rel_posix,
                        line=idx,
                        column=m_sh.start() + 1,
                        message="Shell command execution via shell=True or os.system() detected.",
                    )
                )
        elif ext in {".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs"}:
            m_js = JS_EVAL_PATTERN.search(line)
            if m_js:
                findings.append(
                    Finding(
                        rule_id="LINV-004",
                        severity="HIGH",
                        file=rel_posix,
                        line=idx,
                        column=m_js.start() + 1,
                        message="Dynamic eval() or child_process.exec() detected.",
                    )
                )
            m_xss = DANGEROUS_HTML_PATTERN.search(line)
            if m_xss:
                findings.append(
                    Finding(
                        rule_id="LINV-004",
                        severity="HIGH",
                        file=rel_posix,
                        line=idx,
                        column=m_xss.start() + 1,
                        message="React dangerouslySetInnerHTML sink detected without sanitization review.",
                    )
                )

        m_sql = SQL_INTERP_PATTERN.search(line)
        if m_sql:
            findings.append(
                Finding(
                    rule_id="LINV-004",
                    severity="HIGH",
                    file=rel_posix,
                    line=idx,
                    column=m_sql.start() + 1,
                    message="Potential SQL injection via string interpolation/concatenation in query execution.",
                )
            )

        # LINV-005: Weak crypto / insecure PRNG
        for desc, pat in WEAK_CRYPTO_PATTERNS:
            m_wc = pat.search(line)
            if m_wc:
                if "usedforsecurity=False" in line or "usedforsecurity = False" in line:
                    continue
                findings.append(
                    Finding(
                        rule_id="LINV-005",
                        severity="MEDIUM",
                        file=rel_posix,
                        line=idx,
                        column=m_wc.start() + 1,
                        message=f"Weak cryptographic primitive detected ({desc}).",
                    )
                )
                break
        else:
            m_prng = INSECURE_PRNG_PATTERN.search(line)
            if m_prng:
                findings.append(
                    Finding(
                        rule_id="LINV-005",
                        severity="MEDIUM",
                        file=rel_posix,
                        line=idx,
                        column=m_prng.start() + 1,
                        message="Non-cryptographic PRNG used in security/token/secret context.",
                    )
                )

    # Suppress unused variable lint if needed; full_text kept for potential multi-line checks
    _ = full_text
    return findings


# ---------------------------------------------------------------------------
# 3. EU Compliance Evidence Checks (DORA / NIS2 / EU AI Act)
# ---------------------------------------------------------------------------

SHA_PIN_RE = re.compile(r"^[0-9a-f]{40}$")
ACTION_USES_RE = re.compile(r"^\s*-?\s*uses\s*:\s*['\"]?([^'\"#\s]+)['\"]?")
UNTRUSTED_GHA_EXPR_RE = re.compile(
    r"\$\{\{\s*github\.event\.(?:pull_request\.(?:title|body|head\.ref|head\.label)|issue\.(?:title|body)|comment\.body|discussion\.(?:title|body)|review\.body|head_commit\.message|commits\[)"
)
WRITE_ALL_PERM_RE = re.compile(r"^\s*permissions\s*:\s*write-all\b")

AI_DETECTION_RE = re.compile(
    r"(?i)\b(?:openai|anthropic|google\.generativeai|google\.genai|from\s+langchain|import\s+langchain|llama_index|transformers|bedrock-runtime|vertexai|gpt-4o?|claude-3|claude-sonnet|gemini-(?:1\.5|2\.0|2\.5|3|4)|llama-3)\b"  # liebreich:ignore
)
AI_PROVENANCE_MARKER_RE = re.compile(
    r"(?i)(?:eu[\s_-]*ai[\s_-]*act|art\.?\s*50|art\.?\s*27|ai_inventory|model_card|ai[\s_-]*disclosure|x-ai-generated|ai[\s_-]*provenance|c2pa)"
)

LOCKFILE_PAIRS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("package.json", ("package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb", "bun.lock")),
    ("pyproject.toml", ("poetry.lock", "uv.lock", "pdm.lock", "pipfile.lock", "requirements.lock")),
    ("go.mod", ("go.sum",)),
    ("Cargo.toml", ("Cargo.lock",)),
    ("Gemfile", ("Gemfile.lock",)),
)
SBOM_NAMES = ("sbom.json", "bom.json", "sbom.cdx.json", "sbom.spdx.json")


def _scan_workflows(files: list[tuple[Path, str, str]]) -> tuple[list[Finding], dict[str, Any]]:
    findings: list[Finding] = []
    workflow_files = 0
    unpinned_count = 0

    for _, rel_posix, text in files:
        if not rel_posix.startswith(".github/workflows/") or not rel_posix.endswith((".yml", ".yaml")):
            continue
        workflow_files += 1
        lines = text.splitlines()
        in_run_block = False
        run_indent = 0

        for idx, line in enumerate(lines, start=1):
            if _line_ignored(line):
                continue

            m_uses = ACTION_USES_RE.match(line)
            if m_uses:
                ref = m_uses.group(1)
                if not ref.startswith("./") and not ref.startswith("docker://"):
                    if "@" in ref:
                        action_name, version = ref.rsplit("@", 1)
                        if not SHA_PIN_RE.match(version):
                            sev = "HIGH" if version.lower() in {"main", "master", "latest", "head"} else "MEDIUM"
                            unpinned_count += 1
                            findings.append(
                                Finding(
                                    rule_id="LEUC-003",
                                    severity=sev,
                                    file=rel_posix,
                                    line=idx,
                                    column=line.find(ref) + 1,
                                    message=f"GitHub Action '{action_name}@{version}' is not pinned to a 40-char commit SHA.",
                                )
                            )
                    else:
                        unpinned_count += 1
                        findings.append(
                            Finding(
                                rule_id="LEUC-003",
                                severity="HIGH",
                                file=rel_posix,
                                line=idx,
                                column=line.find(ref) + 1,
                                message=f"GitHub Action '{ref}' has no version or commit SHA pin.",
                            )
                        )

            if WRITE_ALL_PERM_RE.match(line):
                findings.append(
                    Finding(
                        rule_id="LEUC-003",
                        severity="MEDIUM",
                        file=rel_posix,
                        line=idx,
                        column=1,
                        message="Workflow grants 'permissions: write-all'; apply least-privilege permissions.",
                    )
                )

            stripped = line.lstrip()
            indent = len(line) - len(stripped)
            if re.match(r"^-?\s*run\s*:", stripped):
                in_run_block = True
                run_indent = indent
                if UNTRUSTED_GHA_EXPR_RE.search(line):
                    findings.append(
                        Finding(
                            rule_id="LEUC-003",
                            severity="HIGH",
                            file=rel_posix,
                            line=idx,
                            column=line.find("${{") + 1,
                            message="Untrusted github.event expression interpolated directly inside workflow run step.",
                        )
                    )
            elif in_run_block:
                if stripped and indent <= run_indent:
                    in_run_block = False
                elif UNTRUSTED_GHA_EXPR_RE.search(line):
                    findings.append(
                        Finding(
                            rule_id="LEUC-003",
                            severity="HIGH",
                            file=rel_posix,
                            line=idx,
                            column=line.find("${{") + 1,
                            message="Untrusted github.event expression interpolated directly inside workflow run block.",
                        )
                    )

    return findings, {
        "workflow_files_scanned": workflow_files,
        "unpinned_actions": unpinned_count,
        "status": "PASS" if not findings else "WARN",
    }


def _check_security_md(files: list[tuple[Path, str, str]], root: Path) -> tuple[list[Finding], dict[str, Any]]:
    candidates = ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md")
    by_rel = {rel: (path, text) for path, rel, text in files}
    for cand in candidates:
        if cand in by_rel:
            path, text = by_rel[cand]
            has_contact = bool(
                re.search(r"(@|https?://|mailto:|security|advisories)", text, re.IGNORECASE)
            )
            age_days = (datetime.now(timezone.utc).timestamp() - path.stat().st_mtime) / 86400.0
            if not has_contact:
                return (
                    [
                        Finding(
                            rule_id="LEUC-001",
                            severity="LOW",
                            file=cand,
                            line=1,
                            column=1,
                            message="SECURITY.md exists but lacks an explicit vulnerability reporting contact or advisory URL.",
                        )
                    ],
                    {"status": "WARN", "path": cand, "age_days": round(age_days, 1)},
                )
            if age_days > 365:
                return (
                    [
                        Finding(
                            rule_id="LEUC-001",
                            severity="LOW",
                            file=cand,
                            line=1,
                            column=1,
                            message=f"SECURITY.md appears stale ({int(age_days)} days since last modification > 365d).",
                        )
                    ],
                    {"status": "WARN", "path": cand, "age_days": round(age_days, 1)},
                )
            return [], {"status": "PASS", "path": cand, "age_days": round(age_days, 1)}

    return (
        [
            Finding(
                rule_id="LEUC-001",
                severity="MEDIUM",
                file="SECURITY.md",
                line=1,
                column=1,
                message="No SECURITY.md found at root, .github/SECURITY.md, or docs/SECURITY.md (NIS2/DORA disclosure gap).",
            )
        ],
        {"status": "FAIL", "path": None, "age_days": None},
    )


def _check_sbom_and_lockfiles(files: list[tuple[Path, str, str]]) -> tuple[list[Finding], dict[str, Any]]:
    rel_lower_map = {rel.lower(): rel for _, rel, _ in files}
    basenames_lower = {PurePosixPath(rel).name.lower() for _, rel, _ in files}
    has_sbom = any(
        name in basenames_lower or name.endswith((".cdx.json", ".spdx.json"))
        for name in basenames_lower
        if name in SBOM_NAMES or name.endswith((".cdx.json", ".spdx.json"))
    )

    findings: list[Finding] = []
    manifests_checked: list[str] = []

    for manifest, lockfiles in LOCKFILE_PAIRS:
        m_lower = manifest.lower()
        if m_lower in basenames_lower:
            manifests_checked.append(manifest)
            if not any(lf.lower() in basenames_lower for lf in lockfiles) and not has_sbom:
                rel_manifest = next(
                    (rel for _, rel, _ in files if PurePosixPath(rel).name.lower() == m_lower),
                    manifest,
                )
                findings.append(
                    Finding(
                        rule_id="LEUC-002",
                        severity="MEDIUM",
                        file=rel_manifest,
                        line=1,
                        column=1,
                        message=f"Dependency manifest '{manifest}' has no lockfile ({', '.join(lockfiles)}) or SBOM.",
                    )
                )

    # Check unpinned requirements.txt if present
    for _, rel, text in files:
        if PurePosixPath(rel).name.lower() == "requirements.txt":
            manifests_checked.append(rel)
            unpinned_lines: list[int] = []
            for idx, raw_line in enumerate(text.splitlines(), start=1):
                line = raw_line.strip()
                if not line or line.startswith(("#", "-r", "--", "-e")):
                    continue
                if "==" not in line and " @ " not in line and not line.startswith("git+"):
                    unpinned_lines.append(idx)
            if unpinned_lines and not has_sbom:
                findings.append(
                    Finding(
                        rule_id="LEUC-002",
                        severity="LOW",
                        file=rel,
                        line=unpinned_lines[0],
                        column=1,
                        message=f"requirements.txt has {len(unpinned_lines)} unpinned dependency line(s) without '==' pinning.",
                    )
                )

    _ = rel_lower_map
    return findings, {
        "manifests_checked": sorted(set(manifests_checked)),
        "has_sbom": has_sbom,
        "status": "PASS" if not findings else "WARN",
    }


def _check_eu_ai_act(files: list[tuple[Path, str, str]]) -> tuple[list[Finding], dict[str, Any]]:
    ai_hits: list[tuple[str, int, int, str]] = []
    provenance_markers_found: list[str] = []

    for _, rel, text in files:
        name_lower = PurePosixPath(rel).name.lower()
        if name_lower in {"ai_inventory.md", "model_card.md", "ai_compliance.md", "eu_ai_act.md"}:
            provenance_markers_found.append(rel)

        if AI_PROVENANCE_MARKER_RE.search(text):
            provenance_markers_found.append(rel)

        ext = Path(rel).suffix.lower()
        if ext in {".py", ".js", ".jsx", ".ts", ".tsx", ".go", ".rs", ".json", ".toml", ".yml", ".yaml"}:
            for idx, line in enumerate(text.splitlines(), start=1):
                if _line_ignored(line) or _is_comment_line(ext, line.strip()):
                    continue
                m = AI_DETECTION_RE.search(line)
                if m:
                    ai_hits.append((rel, idx, m.start() + 1, m.group(0)))
                    break

    provenance_markers_found = sorted(set(provenance_markers_found))
    if not ai_hits:
        return [], {
            "ai_detected": False,
            "provenance_markers": provenance_markers_found,
            "status": "NOT_APPLICABLE",
        }

    if provenance_markers_found:
        return [], {
            "ai_detected": True,
            "ai_references_count": len(ai_hits),
            "provenance_markers": provenance_markers_found,
            "status": "PASS",
        }

    first_file, first_line, first_col, matched = ai_hits[0]
    return (
        [
            Finding(
                rule_id="LEUC-004",
                severity="MEDIUM",
                file=first_file,
                line=first_line,
                column=first_col,
                message=(
                    f"AI model/SDK usage ('{matched}') detected across {len(ai_hits)} file(s) without "
                    "EU AI Act Art. 50/27 provenance or AI_INVENTORY.md documentation."
                ),
            )
        ],
        {
            "ai_detected": True,
            "ai_references_count": len(ai_hits),
            "provenance_markers": [],
            "status": "FAIL",
        },
    )


# ---------------------------------------------------------------------------
# Scanning Orchestrator
# ---------------------------------------------------------------------------


@dataclass
class ScanReport:
    target_path: str
    files_scanned: int
    files_skipped: int
    findings: list[Finding]
    counts: dict[str, int]
    decision: str
    fail_on: str
    compliance_controls: dict[str, Any]
    file_manifest_sha256: str
    git_commit: str | None
    git_branch: str | None
    scanned_at_utc: str


def _evaluate_gate(counts: dict[str, int], fail_on: str) -> str:
    if fail_on == "none":
        return "PASS"
    if fail_on == "high" and counts["HIGH"] > 0:
        return "FAIL"
    if fail_on == "medium" and (counts["HIGH"] > 0 or counts["MEDIUM"] > 0):
        return "FAIL"
    if fail_on == "low" and (counts["HIGH"] > 0 or counts["MEDIUM"] > 0 or counts["LOW"] > 0):
        return "FAIL"
    return "PASS"


def scan_repository(
    target_path: Path,
    *,
    fail_on: str = "high",
    include_fixtures: bool = False,
    exclude_paths: Iterable[Path] = (),
) -> ScanReport:
    root = target_path.resolve()
    if not root.is_dir():
        raise ValueError(f"Scan target is not a directory: {root}")

    excluded = {p.resolve() for p in exclude_paths}
    files, skipped = _collect_files(root, excluded)

    manifest_hasher = hashlib.sha256()
    findings: list[Finding] = []

    for path, rel_posix, text in files:
        file_digest = hashlib.sha256(text.encode("utf-8")).hexdigest()
        manifest_hasher.update(f"{rel_posix}:{file_digest}\n".encode("utf-8"))

        lines = text.splitlines()
        findings.extend(_scan_secrets(rel_posix, lines, include_fixtures=include_fixtures))
        findings.extend(_scan_invariants(rel_posix, lines))

    sec_findings, sec_meta = _check_security_md(files, root)
    sbom_findings, sbom_meta = _check_sbom_and_lockfiles(files)
    wf_findings, wf_meta = _scan_workflows(files)
    ai_findings, ai_meta = _check_eu_ai_act(files)

    findings.extend(sec_findings)
    findings.extend(sbom_findings)
    findings.extend(wf_findings)
    findings.extend(ai_findings)

    findings.sort(key=lambda f: f.sort_key())

    counts = {
        "HIGH": sum(1 for f in findings if f.severity == "HIGH"),
        "MEDIUM": sum(1 for f in findings if f.severity == "MEDIUM"),
        "LOW": sum(1 for f in findings if f.severity == "LOW"),
        "TOTAL": len(findings),
    }

    git_commit, git_branch = _git_metadata(root)
    decision = _evaluate_gate(counts, fail_on)

    return ScanReport(
        target_path=str(root),
        files_scanned=len(files),
        files_skipped=skipped,
        findings=findings,
        counts=counts,
        decision=decision,
        fail_on=fail_on,
        compliance_controls={
            "zero_egress": True,
            "security_policy": sec_meta,
            "sbom_lockfiles": sbom_meta,
            "workflow_supply_chain": wf_meta,
            "eu_ai_act": ai_meta,
        },
        file_manifest_sha256=manifest_hasher.hexdigest(),
        git_commit=git_commit,
        git_branch=git_branch,
        scanned_at_utc=datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
    )


# ---------------------------------------------------------------------------
# Output Generators: SARIF 2.1.0, Markdown Summary, Tamper-Evident Evidence JSON
# ---------------------------------------------------------------------------


def build_sarif(report: ScanReport) -> dict[str, Any]:
    """Generate a deterministic SARIF 2.1.0 document compatible with GitHub Code Scanning."""
    used_rule_ids = sorted({f.rule_id for f in report.findings})
    rules_meta = []
    for rid in used_rule_ids:
        r = RULES[rid]
        rules_meta.append(
            {
                "id": r.rule_id,
                "name": r.title,
                "shortDescription": {"text": r.title},
                "fullDescription": {"text": r.description},
                "help": {
                    "text": r.remediation,
                    "markdown": f"**Remediation:** {r.remediation}\n\n**Frameworks:** {', '.join(r.frameworks)} ({r.cwe})",
                },
                "defaultConfiguration": {"level": SEVERITY_TO_SARIF_LEVEL[r.severity]},
                "properties": {
                    "tags": ["security", "zero-egress", *r.frameworks, r.cwe],
                    "precision": "high",
                    "security-severity": SEVERITY_TO_SCORE[r.severity],
                },
            }
        )

    results = []
    for f in report.findings:
        fp_src = f"{f.rule_id}:{f.file}:{f.line}:{f.column}:{f.message}".encode("utf-8")
        fingerprint = hashlib.sha256(fp_src).hexdigest()[:32]
        results.append(
            {
                "ruleId": f.rule_id,
                "level": SEVERITY_TO_SARIF_LEVEL[f.severity],
                "message": {"text": f.message},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": f.file,
                                "uriBaseId": "%SRCROOT%",
                            },
                            "region": {
                                "startLine": max(1, f.line),
                                "startColumn": max(1, f.column),
                            },
                        }
                    }
                ],
                "partialFingerprints": {
                    "primaryLocationLineHash": fingerprint,
                },
                "properties": {
                    "severity": f.severity,
                    "frameworks": list(RULES[f.rule_id].frameworks),
                },
            }
        )

    return {
        "$schema": SARIF_SCHEMA,
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": TOOL_NAME,
                        "version": GATE_VERSION,
                        "informationUri": TOOL_URI,
                        "rules": rules_meta,
                    }
                },
                "automationDetails": {
                    "id": "liebreich-zero-egress-gate/",
                },
                "results": results,
                "properties": {
                    "zero_egress": True,
                    "decision": report.decision,
                    "files_scanned": report.files_scanned,
                },
            }
        ],
    }


def build_markdown_summary(report: ScanReport, max_rows: int = 50) -> str:
    """Build a deterministic Markdown summary suitable for $GITHUB_STEP_SUMMARY and PR comments."""
    badge = "PASS" if report.decision == "PASS" else "FAIL"
    lines: list[str] = [
        f"## Liebreich Zero-Egress Security & EU Compliance Gate — `{badge}`",
        "",
        "| Metric | Value |",
        "| :--- | :--- |",
        f"| **Gate Decision** | `{report.decision}` (fail-on: `{report.fail_on}`) |",
        f"| **Execution Mode** | `100% Zero-Egress / Offline Stdlib` |",
        f"| **Files Scanned** | `{report.files_scanned}` (skipped: `{report.files_skipped}`) |",
        f"| **Findings** | `HIGH: {report.counts['HIGH']}` · `MEDIUM: {report.counts['MEDIUM']}` · `LOW: {report.counts['LOW']}` |",
        f"| **Manifest SHA-256** | `{report.file_manifest_sha256[:16]}...` |",
        "",
        "### EU Compliance Controls (DORA / NIS2 / EU AI Act / ISO 27001)",
        "",
        "| Control | Status | Details |",
        "| :--- | :--- | :--- |",
    ]

    sec = report.compliance_controls["security_policy"]
    sbom = report.compliance_controls["sbom_lockfiles"]
    wf = report.compliance_controls["workflow_supply_chain"]
    ai = report.compliance_controls["eu_ai_act"]

    lines.append(f"| Vulnerability Disclosure (`SECURITY.md`) | `{sec['status']}` | Path: `{sec['path'] or 'missing'}` |")
    lines.append(
        f"| Supply-Chain Lockfiles & SBOM | `{sbom['status']}` | Manifests: `{len(sbom['manifests_checked'])}`, SBOM: `{sbom['has_sbom']}` |"
    )
    lines.append(
        f"| GitHub Workflows SHA Pinning | `{wf['status']}` | Workflows: `{wf['workflow_files_scanned']}`, Unpinned: `{wf['unpinned_actions']}` |"
    )
    lines.append(
        f"| EU AI Act Art. 50/27 Provenance | `{ai['status']}` | AI detected: `{ai['ai_detected']}`, Markers: `{len(ai['provenance_markers'])}` |"
    )
    lines.append("")

    if not report.findings:
        lines.append("### Findings")
        lines.append("")
        lines.append("No security or compliance findings detected.")
    else:
        lines.append(f"### Findings ({len(report.findings)} total)")
        lines.append("")
        lines.append("| Severity | Rule | Location | Message |")
        lines.append("| :--- | :--- | :--- | :--- |")
        for f in report.findings[:max_rows]:
            safe_msg = f.message.replace("|", "\\|").replace("\n", " ")
            lines.append(f"| `{f.severity}` | `{f.rule_id}` | `{f.file}:{f.line}` | {safe_msg} |")
        if len(report.findings) > max_rows:
            lines.append("")
            lines.append(f"_Showing first {max_rows} of {len(report.findings)} findings; see SARIF output for full list._")

    lines.append("")
    if report.decision != "PASS":
        lines.append(f"> {FAIL_HINT_LINE}")
        lines.append("")
    lines.append(f"_Generated offline by {TOOL_NAME} v{GATE_VERSION}._")
    return "\n".join(lines) + "\n"


def canonical_json_bytes(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def build_evidence_receipt(
    report: ScanReport,
    *,
    sarif_bytes: bytes,
    summary_bytes: bytes,
    ed25519_seed: bytes | None = None,
) -> dict[str, Any]:
    """Generate a SHA-256 + optional Ed25519 tamper-evident audit receipt."""
    payload: dict[str, Any] = {
        "schema": "liebreich.audit.receipt.v1",
        "tool": {
            "name": TOOL_NAME,
            "version": GATE_VERSION,
            "zero_egress": True,
        },
        "generated_at_utc": report.scanned_at_utc,
        "repository": {
            "target_path": report.target_path,
            "git_commit": report.git_commit,
            "git_branch": report.git_branch,
            "files_scanned": report.files_scanned,
            "files_skipped": report.files_skipped,
            "file_manifest_sha256": report.file_manifest_sha256,
        },
        "policy": {
            "fail_on": report.fail_on,
            "decision": report.decision,
        },
        "summary": {
            "counts": report.counts,
            "compliance_controls": report.compliance_controls,
            "finding_digests": [
                {
                    "rule_id": f.rule_id,
                    "severity": f.severity,
                    "file": f.file,
                    "line": f.line,
                    "message_sha256": hashlib.sha256(f.message.encode("utf-8")).hexdigest(),
                }
                for f in report.findings
            ],
        },
        "artifact_hashes": {
            "sarif_sha256": hashlib.sha256(sarif_bytes).hexdigest(),
            "summary_sha256": hashlib.sha256(summary_bytes).hexdigest(),
        },
    }

    canonical_payload = canonical_json_bytes(payload)
    receipt_sha256 = hashlib.sha256(canonical_payload).hexdigest()

    attestation: dict[str, Any] = {
        "receipt_sha256": receipt_sha256,
        "tamper_evidence_mode": "sha256-canonical-receipt",
        "signature_algorithm": None,
        "public_key_hex": None,
        "signature_hex": None,
    }

    if ed25519_seed is not None:
        pub, sig = ed25519_sign(ed25519_seed, canonical_payload)
        attestation.update(
            {
                "tamper_evidence_mode": "ed25519+sha256-canonical-receipt",
                "signature_algorithm": "Ed25519",
                "public_key_hex": pub.hex(),
                "signature_hex": sig.hex(),
            }
        )

    return {
        "payload": payload,
        "attestation": attestation,
    }


def verify_evidence_receipt(receipt: dict[str, Any]) -> tuple[bool, str]:
    """Verify receipt_sha256 and, if present, the RFC 8032 Ed25519 signature."""
    if "payload" not in receipt or "attestation" not in receipt:
        return False, "Missing payload or attestation section."
    payload = receipt["payload"]
    att = receipt["attestation"]
    canonical_payload = canonical_json_bytes(payload)
    expected_sha = hashlib.sha256(canonical_payload).hexdigest()
    if att.get("receipt_sha256") != expected_sha:
        return False, f"SHA-256 mismatch: expected {expected_sha}, got {att.get('receipt_sha256')}"

    alg = att.get("signature_algorithm")
    if alg is None:
        return True, f"Valid SHA-256 receipt ({expected_sha})"
    if alg != "Ed25519":
        return False, f"Unsupported signature algorithm: {alg}"

    try:
        pub = bytes.fromhex(att["public_key_hex"])
        sig = bytes.fromhex(att["signature_hex"])
    except (KeyError, TypeError, ValueError) as exc:
        return False, f"Invalid Ed25519 key/signature hex: {exc}"

    if not ed25519_verify(pub, canonical_payload, sig):
        return False, "Ed25519 signature verification failed."
    return True, f"Valid Ed25519+SHA-256 receipt ({expected_sha})"


# ---------------------------------------------------------------------------
# CLI Entrypoint
# ---------------------------------------------------------------------------


def _parse_seed_from_env(env_var: str | None) -> bytes | None:
    if not env_var:
        return None
    raw = os.environ.get(env_var, "").strip()
    if not raw:
        return None
    seed = bytes.fromhex(raw)
    if len(seed) != 32:
        raise ValueError(f"Environment variable {env_var} must contain a 64-char hex Ed25519 seed (32 bytes).")
    return seed


def _write_github_output(report: ScanReport, sarif_out: Path, summary_out: Path, evidence_out: Path, receipt_sha256: str) -> None:
    gh_out = os.environ.get("GITHUB_OUTPUT")
    if not gh_out:
        return
    output_lines = [
        f"sarif-path={sarif_out}",
        f"summary-path={summary_out}",
        f"evidence-path={evidence_out}",
        f"findings-count={report.counts['TOTAL']}",
        f"high-count={report.counts['HIGH']}",
        f"medium-count={report.counts['MEDIUM']}",
        f"low-count={report.counts['LOW']}",
        f"gate-status={report.decision}",
        f"evidence-sha256={receipt_sha256}",
    ]
    with open(gh_out, "a", encoding="utf-8") as fh:
        fh.write("\n".join(output_lines) + "\n")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="liebreich-gate",
        description=f"{TOOL_NAME} v{GATE_VERSION} (100% Zero-Egress Offline Scanner)",
    )
    parser.add_argument("--path", default=".", help="Repository path to scan (default: .)")
    parser.add_argument("--sarif-out", default="liebreich-gate.sarif.json", help="Output path for SARIF 2.1.0 JSON")
    parser.add_argument("--summary-out", default="liebreich-gate-summary.md", help="Output path for Markdown summary")
    parser.add_argument("--evidence-out", default="liebreich-gate-evidence.json", help="Output path for audit receipt JSON")
    parser.add_argument(
        "--fail-on",
        choices=("high", "medium", "low", "none"),
        default="high",
        help="Minimum severity threshold that causes non-zero exit (default: high)",
    )
    parser.add_argument(
        "--include-fixtures",
        action="store_true",
        help="Include fixture directories (fixtures/, __fixtures__/, testdata/) in secret scanning",
    )
    parser.add_argument(
        "--signing-key-env",
        default=None,
        help="Optional env var name containing a 64-hex-char Ed25519 32-byte seed for receipt signing",
    )
    parser.add_argument(
        "--verify-evidence",
        default=None,
        help="Verify an existing evidence JSON receipt offline and exit",
    )

    args = parser.parse_args(argv)

    if args.verify_evidence:
        receipt_path = Path(args.verify_evidence)
        receipt = json.loads(receipt_path.read_text(encoding="utf-8"))
        ok, detail = verify_evidence_receipt(receipt)
        print(detail)
        return 0 if ok else 2

    target = Path(args.path)
    sarif_out = Path(args.sarif_out)
    summary_out = Path(args.summary_out)
    evidence_out = Path(args.evidence_out)

    seed = _parse_seed_from_env(args.signing_key_env)
    report = scan_repository(
        target,
        fail_on=args.fail_on,
        include_fixtures=args.include_fixtures,
        exclude_paths=(sarif_out, summary_out, evidence_out),
    )

    sarif_doc = build_sarif(report)
    sarif_bytes = (json.dumps(sarif_doc, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
    summary_md = build_markdown_summary(report)
    summary_bytes = summary_md.encode("utf-8")
    receipt = build_evidence_receipt(
        report,
        sarif_bytes=sarif_bytes,
        summary_bytes=summary_bytes,
        ed25519_seed=seed,
    )
    evidence_bytes = (json.dumps(receipt, indent=2, ensure_ascii=False) + "\n").encode("utf-8")

    for out_path, data in ((sarif_out, sarif_bytes), (summary_out, summary_bytes), (evidence_out, evidence_bytes)):
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_bytes(data)

    gh_summary = os.environ.get("GITHUB_STEP_SUMMARY")
    if gh_summary:
        with open(gh_summary, "a", encoding="utf-8") as fh:
            fh.write(summary_md)

    _write_github_output(
        report,
        sarif_out,
        summary_out,
        evidence_out,
        receipt["attestation"]["receipt_sha256"],
    )

    print(
        f"[liebreich-gate] decision={report.decision} files={report.files_scanned} "
        f"HIGH={report.counts['HIGH']} MEDIUM={report.counts['MEDIUM']} LOW={report.counts['LOW']} "
        f"receipt_sha256={receipt['attestation']['receipt_sha256']}"
    )
    if report.decision != "PASS":
        print(FAIL_HINT_LINE, file=sys.stderr)
    return 0 if report.decision == "PASS" else 1


if __name__ == "__main__":
    sys.exit(main())
