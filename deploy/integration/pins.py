"""Pure logic for the VANIAN integration upstream pins (no I/O).

`pins.lock` names every upstream repository, the full commit it is pinned
at, the file that carries its licence at that commit, the SHA-256 of that
file's bytes, and the SPDX identifier a human reviewer assigned. This
module validates that document and classifies licence text so a verifier
can fail closed when the recorded identifier and the text disagree.

The classifier is deliberately a short list of exact phrase rules, not a
fuzzy matcher: an unrecognised text yields ``None`` and the verifier treats
that as a mismatch unless the pin records a ``LicenseRef-`` identifier,
whose text is then held only by its SHA-256.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass
from typing import Any

SHA1_HEX = re.compile(r"^[0-9a-f]{40}$")
SHA256_HEX = re.compile(r"^[0-9a-f]{64}$")
REPO_NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*/[A-Za-z0-9_.-]+$")
SPDX_ID = re.compile(r"^(LicenseRef-[A-Za-z0-9.-]+|[A-Za-z0-9.+-]+)$")
# A licence path is relative, uses forward slashes and never climbs out.
REL_PATH = re.compile(r"^(?!/)(?!.*(?:^|/)\.\.(?:/|$))[A-Za-z0-9_./ -]+$")

USES = frozenset({"library", "service", "image", "reference", "subtree"})
# SPDX ids the integration rules allow without an owner decision.
ALLOWED_SPDX = frozenset({"Apache-2.0", "MIT", "BSD-2-Clause", "BSD-3-Clause", "ISC", "PSF-2.0"})
# Allowed only as a separate, unlinked service (licence rule 2, DFIR-IRIS).
SERVICE_ONLY_SPDX = frozenset({"LGPL-2.1-only", "LGPL-2.1-or-later", "LGPL-3.0-only",
                               "LGPL-3.0-or-later", "MPL-2.0"})


class PinError(ValueError):
    """Raised when pins.lock does not satisfy its schema."""


@dataclass(frozen=True)
class Pin:
    """One upstream at one commit, with the licence evidence a verifier checks."""

    repo: str
    commit: str
    spdx: str
    use: str
    licence_path: str | None
    licence_sha256: str | None
    statement_path: str | None
    statement: str | None
    notes: str

    @property
    def checkout_dir(self) -> str:
        """Directory name clone_upstreams.sh gives this repository."""
        return self.repo.replace("/", "__")


def _field(raw: dict[str, Any], key: str, pattern: re.Pattern[str] | None,
           where: str, optional: bool = False) -> str | None:
    value = raw.get(key)
    if value is None:
        if optional:
            return None
        raise PinError(f"{where}: missing {key}")
    if not isinstance(value, str) or (pattern is not None and not pattern.fullmatch(value)):
        raise PinError(f"{where}: invalid {key}: {value!r}")
    return value


def parse_pin(raw: object, index: int) -> Pin:
    """Validate one pins.lock entry.

    Exactly one licence carrier is required: a licence file (path and
    SHA-256) or, for a repository with no licence file, a statement that
    must appear verbatim in a named file at the commit.
    """
    where = f"pins[{index}]"
    if not isinstance(raw, dict):
        raise PinError(f"{where}: not an object")
    known = {"repo", "commit", "spdx", "use", "licence_path", "licence_sha256",
             "statement_path", "statement", "notes"}
    extra = set(raw) - known
    if extra:
        raise PinError(f"{where}: unknown fields {sorted(extra)}")
    repo = _field(raw, "repo", REPO_NAME, where)
    commit = _field(raw, "commit", SHA1_HEX, where)
    spdx = _field(raw, "spdx", SPDX_ID, where)
    use = _field(raw, "use", None, where)
    if use not in USES:
        raise PinError(f"{where}: use must be one of {sorted(USES)}")
    lpath = _field(raw, "licence_path", REL_PATH, where, optional=True)
    lsha = _field(raw, "licence_sha256", SHA256_HEX, where, optional=True)
    spath = _field(raw, "statement_path", REL_PATH, where, optional=True)
    stmt = _field(raw, "statement", None, where, optional=True)
    notes = _field(raw, "notes", None, where, optional=True) or ""
    has_file = lpath is not None and lsha is not None
    has_stmt = spath is not None and stmt is not None and stmt.strip() != ""
    if (lpath is None) != (lsha is None) or (spath is None) != (stmt is None):
        raise PinError(f"{where}: licence path/hash and statement path/text come in pairs")
    if has_file == has_stmt:
        raise PinError(f"{where}: exactly one of licence file or licence statement is required")
    assert repo is not None and commit is not None and spdx is not None
    return Pin(repo, commit, spdx, use, lpath, lsha, spath, stmt, notes)


def parse_lock(doc: object) -> list[Pin]:
    """Validate a decoded pins.lock document and return its pins in order.

    Repositories must be unique and listed in case-insensitive order, so a
    diff of the lock is a diff of decisions, not of ordering.
    """
    if not isinstance(doc, dict) or set(doc) != {"reviewed", "pins"}:
        raise PinError("top level must be an object with exactly 'reviewed' and 'pins'")
    if not isinstance(doc["reviewed"], str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}", doc["reviewed"]):
        raise PinError("reviewed must be a YYYY-MM-DD date")
    raw_pins = doc["pins"]
    if not isinstance(raw_pins, list) or not raw_pins:
        raise PinError("pins must be a non-empty list")
    pins = [parse_pin(p, i) for i, p in enumerate(raw_pins)]
    names = [p.repo.lower() for p in pins]
    if len(set(names)) != len(names):
        raise PinError("duplicate repository in pins")
    if names != sorted(names):
        raise PinError("pins must be sorted by repository, case-insensitive")
    return pins


def _normalise(text: str) -> str:
    return re.sub(r"\s+", " ", text).strip().lower()


def classify(text: str) -> str | None:
    """Map licence text to an SPDX id using exact phrase rules, else None.

    Copyleft and source-available families are tested before permissive
    ones, so a file that quotes a permissive licence inside a copyleft one
    is never classified as permissive. Rules are first-match and ordered.
    """
    t = _normalise(text)
    # The PSF licence discusses GPL compatibility at length (and says
    # "version 2"), so it must be recognised before the GNU rules.
    if "python software foundation license version 2" in t and "psf hereby grants" in t:
        return "PSF-2.0"
    if "gnu affero general public license" in t:
        return "AGPL-3.0-only" if "version 3" in t else None
    if "gnu lesser general public license" in t:
        if "version 3" in t:
            return "LGPL-3.0-only"
        return "LGPL-2.1-only" if "version 2.1" in t else None
    if "gnu general public license" in t:
        if "version 3" in t:
            return "GPL-3.0-only"
        return "GPL-2.0-only" if "version 2" in t else None
    if "server side public license" in t:
        return "SSPL-1.0"
    if "business source license" in t:
        return "BUSL-1.1"
    if "elastic license 2.0" in t:
        return "Elastic-2.0"
    if "mozilla public license version 2.0" in t or "mozilla public license, version 2.0" in t:
        return "MPL-2.0"
    if "apache license" in t and "version 2.0" in t and "terms and conditions for use" in t:
        return "Apache-2.0"
    # The short-form notice the Apache licence's own appendix prescribes,
    # used without the full text (for example NeMo Guardrails' LICENSE.md).
    if ('licensed under the apache license, version 2.0 (the "license")' in t
            and "http://www.apache.org/licenses/license-2.0" in t):
        return "Apache-2.0"
    if "permission is hereby granted, free of charge" in t:
        if "the above copyright notice and this permission notice shall be included" in t:
            return "MIT"
        return None
    if "redistribution and use in source and binary forms" in t:
        if "neither the name" in t or "nor the names of" in t:
            return "BSD-3-Clause"
        return "BSD-2-Clause"
    if "permission to use, copy, modify, and/or distribute this software for any purpose" in t:
        return "ISC"
    return None


def sha256_hex(data: bytes) -> str:
    """SHA-256 of raw file bytes, lowercase hex."""
    return hashlib.sha256(data).hexdigest()


def check_licence_file(pin: Pin, data: bytes) -> list[str]:
    """Compare a pin's recorded licence evidence with the file bytes at the commit.

    Returns human-readable mismatches; an empty list means the evidence holds.
    A ``LicenseRef-`` pin is held by hash alone; any other id must also be
    what `classify` derives from the text.
    """
    problems: list[str] = []
    actual = sha256_hex(data)
    if actual != pin.licence_sha256:
        problems.append(f"{pin.repo}: {pin.licence_path} sha256 {actual} != recorded {pin.licence_sha256}")
    if not pin.spdx.startswith("LicenseRef-"):
        derived = classify(data.decode("utf-8", errors="replace"))
        if derived != pin.spdx:
            problems.append(f"{pin.repo}: {pin.licence_path} classifies as {derived}, recorded {pin.spdx}")
    return problems


def check_statement(pin: Pin, data: bytes) -> list[str]:
    """Check that a no-licence-file pin's statement appears verbatim at the commit."""
    assert pin.statement is not None
    if _normalise(pin.statement) not in _normalise(data.decode("utf-8", errors="replace")):
        return [f"{pin.repo}: statement not found in {pin.statement_path}"]
    return []


def licence_class(spdx: str) -> str:
    """Policy class of an SPDX id: allowed, service-only or owner-decision."""
    if spdx in ALLOWED_SPDX:
        return "allowed"
    if spdx in SERVICE_ONLY_SPDX:
        return "service-only"
    return "owner-decision"
