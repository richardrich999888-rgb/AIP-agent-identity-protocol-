#!/usr/bin/env python3
"""Write a CycloneDX 1.6 inventory of the pinned integration upstreams.

The inventory is derived from deploy/integration/pins.lock alone, so it is
deterministic: the serial number is a UUIDv5 of the lock bytes and the
timestamp is the lock's review date. It lists each upstream as a source
component at its commit; it does not enumerate their own dependencies.
Per-image and per-library dependency inventories are produced when each
upstream is built into an image or a service (I1 onwards), as
deploy/gateway/sbom.py does for the gateway.

Usage: sbom.py <output.cdx.json> [--lock PATH]
"""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pins

DEFAULT_LOCK = Path(__file__).resolve().with_name("pins.lock")
# Fixed namespace so the same lock bytes always give the same serial number.
SERIAL_NAMESPACE = uuid.UUID("6f1c2d44-0b7e-5a51-9c3e-7a9e0d5b2c10")
COMPONENT_TYPE = {"library": "library", "subtree": "library", "service": "application",
                  "image": "container", "reference": "library"}


def purl(pin: pins.Pin) -> str:
    """Package URL for a GitHub repository at a commit (purl-spec `github` type)."""
    owner, name = pin.repo.split("/")
    return f"pkg:github/{owner.lower()}/{name.lower()}@{pin.commit}"


def licence_entry(spdx: str) -> dict[str, Any]:
    """CycloneDX licence choice: an SPDX id, or an expression for LicenseRef ids."""
    if spdx.startswith("LicenseRef-"):
        return {"expression": spdx}
    return {"license": {"id": spdx}}


def component(pin: pins.Pin) -> dict[str, Any]:
    """One CycloneDX component for one pin."""
    props = [{"name": "vanian:use", "value": pin.use},
             {"name": "vanian:licence-policy", "value": pins.licence_class(pin.spdx)}]
    evidence = pin.licence_path or pin.statement_path
    if evidence is not None:
        props.append({"name": "vanian:licence-evidence", "value": evidence})
    result: dict[str, Any] = {
        "type": COMPONENT_TYPE[pin.use],
        "bom-ref": purl(pin),
        "name": pin.repo,
        "version": pin.commit,
        "purl": purl(pin),
        "licenses": [licence_entry(pin.spdx)],
        "externalReferences": [{"type": "vcs", "url": f"https://github.com/{pin.repo}"}],
        "properties": props,
    }
    if pin.notices:
        result["components"] = [{
            "type": notice.component_type,
            "name": notice.name,
            "licenses": [licence_entry(notice.spdx)],
            "externalReferences": [{
                "type": "license",
                "url": f"https://github.com/{pin.repo}/blob/{pin.commit}/{notice.path}",
                "hashes": [{"alg": "SHA-256", "content": notice.sha256}],
            }],
        } for notice in pin.notices]
    return result


def build_bom(lock_bytes: bytes) -> dict[str, Any]:
    """Build the CycloneDX document for a pins.lock given as raw bytes."""
    doc = json.loads(lock_bytes)
    lock = pins.parse_lock(doc)
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid5(SERIAL_NAMESPACE, pins.sha256_hex(lock_bytes))}",
        "version": 1,
        "metadata": {
            "timestamp": f"{doc['reviewed']}T00:00:00Z",
            "component": {"type": "application", "bom-ref": "vanian-integration-upstreams",
                          "name": "vanian-integration-upstreams",
                          "version": pins.sha256_hex(lock_bytes)[:16]},
        },
        "components": [component(p) for p in lock],
    }


def main(argv: list[str] | None = None) -> int:
    """Command-line entry point; see the module docstring."""
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("output", type=Path)
    parser.add_argument("--lock", type=Path, default=DEFAULT_LOCK)
    args = parser.parse_args(argv)
    if args.output.resolve() == args.lock.resolve():
        print(f"refusing to overwrite the input lock {args.lock}", file=sys.stderr)
        return 2
    try:
        bom = build_bom(args.lock.read_bytes())
    except (OSError, json.JSONDecodeError, pins.PinError) as exc:
        print(f"invalid lock {args.lock}: {exc}", file=sys.stderr)
        return 2
    args.output.write_text(json.dumps(bom, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(f"{args.output}: {len(bom['components'])} components")
    return 0


if __name__ == "__main__":
    sys.exit(main())
