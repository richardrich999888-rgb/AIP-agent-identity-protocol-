"""Tests for pins.py, verify_pins.py and sbom.py (pytest; stdlib + git only)."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))
import pins
import sbom
import verify_pins

APACHE = ("Apache License\nVersion 2.0, January 2004\n"
          "TERMS AND CONDITIONS FOR USE, REPRODUCTION, AND DISTRIBUTION\n")
APACHE_SHORT = ('Licensed under the Apache License, Version 2.0 (the "License");\n'
                "You may obtain a copy of the License at\n"
                "http://www.apache.org/licenses/LICENSE-2.0\n")
MIT = ("MIT License\nPermission is hereby granted, free of charge, to any person\n"
       "The above copyright notice and this permission notice shall be included in all\n")
BSD3 = ("Redistribution and use in source and binary forms, with or without\n"
        "Neither the name of the copyright holder nor the names of its contributors\n")
BSD2 = "Redistribution and use in source and binary forms, with or without modification\n"
GPL3 = "GNU GENERAL PUBLIC LICENSE\nVersion 3, 29 June 2007\n"
AGPL3 = "GNU AFFERO GENERAL PUBLIC LICENSE\nVersion 3, 19 November 2007\n"
LGPL21 = "GNU LESSER GENERAL PUBLIC LICENSE\nVersion 2.1, February 1999\n"
PSF = ("PYTHON SOFTWARE FOUNDATION LICENSE VERSION 2\n"
       "PSF hereby grants Licensee a nonexclusive, royalty-free, world-wide license\n"
       "GPL-compatible ... released under the GNU General Public License (GPL), version 2\n")

COMMIT = "a" * 40


def entry(**over: Any) -> dict[str, Any]:
    """A valid licence-file pin entry, with overrides."""
    base: dict[str, Any] = {"repo": "acme/widget", "commit": COMMIT, "spdx": "MIT", "use": "library",
                            "licence_path": "LICENSE", "licence_sha256": pins.sha256_hex(MIT.encode()),
                            "notes": "I1"}
    base.update(over)
    return {k: v for k, v in base.items() if v is not None}


def lock(*entries: dict[str, Any]) -> dict[str, Any]:
    return {"reviewed": "2026-12-09", "pins": list(entries)}


# ---- parse_lock -------------------------------------------------------------

def test_parse_lock_accepts_a_valid_document() -> None:
    parsed = pins.parse_lock(lock(entry(), entry(repo="Beta/other")))
    assert [p.repo for p in parsed] == ["acme/widget", "Beta/other"]
    assert parsed[0].checkout_dir == "acme__widget"


@pytest.mark.parametrize("bad", [
    entry(commit="a" * 12),                       # short SHA is not a pin
    entry(commit="A" * 40),                       # uppercase hex rejected
    entry(licence_sha256="0" * 63),
    entry(use="vendored"),
    entry(repo="no-slash"),
    entry(licence_path="../LICENSE"),             # path traversal
    entry(licence_path="/etc/passwd"),
    entry(licence_sha256=None),                   # half a licence carrier
    entry(statement_path="README.md", statement="MIT"),   # both carriers
    entry(licence_path=None, licence_sha256=None),        # no carrier
    {**entry(), "extra": 1},                      # unknown field
])
def test_parse_lock_rejects_malformed_entries(bad: dict[str, Any]) -> None:
    with pytest.raises(pins.PinError):
        pins.parse_lock(lock(bad))


def test_parse_lock_rejects_duplicates_and_unsorted() -> None:
    with pytest.raises(pins.PinError, match="duplicate"):
        pins.parse_lock(lock(entry(), entry(repo="ACME/widget")))
    with pytest.raises(pins.PinError, match="sorted"):
        pins.parse_lock(lock(entry(repo="zeta/z"), entry()))


@pytest.mark.parametrize("doc", [[], {"pins": []}, {"reviewed": "9 Dec", "pins": [entry()]},
                                 {"reviewed": "2026-12-09", "pins": []},
                                 {"reviewed": "2026-12-09", "pins": [entry()], "x": 1}])
def test_parse_lock_rejects_bad_top_level(doc: object) -> None:
    with pytest.raises(pins.PinError):
        pins.parse_lock(doc)


# ---- classify ---------------------------------------------------------------

@pytest.mark.parametrize("text,expected", [
    (APACHE, "Apache-2.0"), (APACHE_SHORT, "Apache-2.0"), (MIT, "MIT"), (BSD3, "BSD-3-Clause"),
    (BSD2, "BSD-2-Clause"), (GPL3, "GPL-3.0-only"), (AGPL3, "AGPL-3.0-only"),
    (LGPL21, "LGPL-2.1-only"), (PSF, "PSF-2.0"),
    ("Business Source License 1.1", "BUSL-1.1"), ("Server Side Public License", "SSPL-1.0"),
    ("Elastic License 2.0", "Elastic-2.0"), ("Mozilla Public License Version 2.0", "MPL-2.0"),
])
def test_classify_known_texts(text: str, expected: str) -> None:
    assert pins.classify(text) == expected


def test_classify_is_whitespace_and_case_insensitive() -> None:
    assert pins.classify(MIT.upper().replace(" ", "\n  ")) == "MIT"


def test_classify_prefers_copyleft_over_quoted_permissive_text() -> None:
    assert pins.classify(GPL3 + MIT) == "GPL-3.0-only"


@pytest.mark.parametrize("text", ["", "All rights reserved.",
                                  "Permission is hereby granted, free of charge"])  # MIT minus its condition
def test_classify_unknown_or_partial_is_none(text: str) -> None:
    assert pins.classify(text) is None


# ---- evidence checks ----------------------------------------------------------

def test_check_licence_file_passes_and_reports_each_mismatch() -> None:
    pin = pins.parse_lock(lock(entry()))[0]
    assert pins.check_licence_file(pin, MIT.encode()) == []
    tampered = pins.check_licence_file(pin, (MIT + " ").encode())
    assert len(tampered) == 1 and "sha256" in tampered[0]
    wrong = pins.parse_lock(lock(entry(spdx="Apache-2.0")))[0]
    assert any("classifies as MIT" in p for p in pins.check_licence_file(wrong, MIT.encode()))


def test_licenseref_pin_is_held_by_hash_alone() -> None:
    text = b"LLAMA 3.2 COMMUNITY LICENSE AGREEMENT"
    pin = pins.parse_lock(lock(entry(spdx="LicenseRef-Llama-3.2-Community",
                                     licence_sha256=pins.sha256_hex(text))))[0]
    assert pins.check_licence_file(pin, text) == []
    assert pins.check_licence_file(pin, text + b"!") != []


def test_check_statement_tolerates_reflowing_but_not_rewording() -> None:
    pin = pins.parse_lock(lock(entry(licence_path=None, licence_sha256=None,
                                     statement_path="README.md",
                                     statement="The code is released under the MIT License.")))[0]
    assert pins.check_statement(pin, b"# Lic\nThe code is released\nunder the MIT License.\n") == []
    assert pins.check_statement(pin, b"The code is released under the Apache License.") != []


@pytest.mark.parametrize("spdx,cls", [("MIT", "allowed"), ("PSF-2.0", "allowed"),
                                      ("LGPL-3.0-only", "service-only"),
                                      ("AGPL-3.0-only", "owner-decision"),
                                      ("LicenseRef-Llama-3.2-Community", "owner-decision")])
def test_licence_class(spdx: str, cls: str) -> None:
    assert pins.licence_class(spdx) == cls


# ---- verify_pins against real git repositories --------------------------------

def make_repo(path: Path, files: dict[str, str]) -> str:
    """Create a one-commit git repository and return its full commit id."""
    path.mkdir(parents=True)

    def run(*a: str) -> str:
        return subprocess.run(["git", "-C", str(path), *a], check=True,
                              capture_output=True, text=True).stdout.strip()

    run("init", "-q")
    for name, text in files.items():
        (path / name).write_text(text, encoding="utf-8")
    run("add", ".")
    run("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "c")
    return run("rev-parse", "HEAD")


def write_lock(tmp: Path, *entries: dict[str, Any]) -> Path:
    p = tmp / "pins.lock"
    p.write_text(json.dumps(lock(*entries)), encoding="utf-8")
    return p


def test_verify_happy_path(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    commit = make_repo(tmp_path / "up" / "acme__widget", {"LICENSE": MIT})
    lk = write_lock(tmp_path, entry(commit=commit))
    assert verify_pins.main([str(tmp_path / "up"), "--lock", str(lk)]) == 0
    assert "problems=0" in capsys.readouterr().out


def test_verify_reads_the_commit_not_the_working_tree(tmp_path: Path) -> None:
    commit = make_repo(tmp_path / "up" / "acme__widget", {"LICENSE": MIT})
    (tmp_path / "up" / "acme__widget" / "LICENSE").write_text(GPL3, encoding="utf-8")
    lk = write_lock(tmp_path, entry(commit=commit))
    assert verify_pins.main([str(tmp_path / "up"), "--lock", str(lk)]) == 0


def test_verify_fails_on_wrong_head_missing_file_and_tampered_hash(tmp_path: Path) -> None:
    up = tmp_path / "up"
    c1 = make_repo(up / "acme__widget", {"LICENSE": MIT})
    c2 = make_repo(up / "beta__nolicence", {"README.md": "x"})
    c3 = make_repo(up / "gamma__tampered", {"LICENSE": MIT + "extra"})
    lk = write_lock(tmp_path, entry(commit="b" * 40), entry(repo="beta/nolicence", commit=c2),
                    entry(repo="gamma/tampered", commit=c3))
    assert c1 != "b" * 40
    problems = [p for pin in pins.parse_lock(json.loads(lk.read_text()))
                for p in verify_pins.verify_one(pin, up, tmp_path)]
    assert len(problems) == 3
    assert "HEAD" in problems[0] and "missing at commit" in problems[1] and "sha256" in problems[2]
    assert verify_pins.main([str(up), "--lock", str(lk)]) == 1


def test_scoped_notice_verifies_the_pinned_blob_and_has_its_own_sbom_licence(tmp_path: Path) -> None:
    cc = ("Creative Commons Attribution-ShareAlike 4.0 International (CC BY-SA 4.0) license\n"
          "https://creativecommons.org/licenses/by-sa/4.0/\n")
    root = tmp_path / "up"
    checkout = root / "acme__widget"
    commit = make_repo(checkout, {"LICENSE": MIT, "DATA-LICENSE.md": cc})
    notice = {"name": "Sample data", "type": "data", "spdx": "CC-BY-SA-4.0",
              "path": "DATA-LICENSE.md", "sha256": pins.sha256_hex(cc.encode())}
    row = entry(commit=commit, notices=[notice])
    (checkout / "DATA-LICENSE.md").write_text("local edit", encoding="utf-8")
    assert verify_pins.verify_one(pins.parse_pin(row, 0), root, tmp_path) == []
    source = sbom.build_bom(json.dumps(lock(row)).encode())["components"][0]
    assert source["licenses"] == [{"license": {"id": "MIT"}}]
    child, = source["components"]
    assert child["type"] == "data" and child["licenses"] == [{"license": {"id": "CC-BY-SA-4.0"}}]
    ref, = child["externalReferences"]
    assert ref["url"].endswith(f"/{commit}/DATA-LICENSE.md")
    assert ref["hashes"] == [{"alg": "SHA-256", "content": notice["sha256"]}]
    for change, message in [({"path": "missing"}, "missing at commit"),
                            ({"sha256": "0" * 64}, "sha256"),
                            ({"spdx": "MIT"}, "classifies as CC-BY-SA-4.0")]:
        bad = pins.parse_pin({**row, "notices": [{**notice, **change}]}, 0)
        problem, = verify_pins.verify_one(bad, root, tmp_path)
        assert message in problem
    with pytest.raises(pins.PinError, match="duplicate"):
        pins.parse_pin({**row, "notices": [notice, notice]}, 0)
    with pytest.raises(pins.PinError, match="path"):
        pins.parse_pin({**row, "notices": [{**notice, "path": "../LICENSE"}]}, 0)


def test_verify_missing_checkout_is_a_failure(tmp_path: Path) -> None:
    lk = write_lock(tmp_path, entry())
    assert verify_pins.main([str(tmp_path / "nothing"), "--lock", str(lk)]) == 1


def test_verify_statement_pin_requires_owner_copy(tmp_path: Path) -> None:
    stmt = "The code is released under the MIT License."
    commit = make_repo(tmp_path / "up" / "acme__widget", {"README.md": "## Licence\n" + stmt})
    pin_entry = entry(commit=commit, licence_path=None, licence_sha256=None,
                      statement_path="README.md", statement=stmt)
    pin = pins.parse_lock(lock(pin_entry))[0]
    owner = tmp_path / "licences"
    owner.mkdir()
    assert any("owner copy" in p for p in verify_pins.verify_one(pin, tmp_path / "up", owner))
    (owner / "widget.txt").write_text(f"commit {commit}\n{stmt}\n", encoding="utf-8")
    assert verify_pins.verify_one(pin, tmp_path / "up", owner) == []
    (owner / "widget.txt").write_text(f"{stmt}\n", encoding="utf-8")   # commit missing
    assert verify_pins.verify_one(pin, tmp_path / "up", owner) != []


def test_verify_malformed_lock_exits_2(tmp_path: Path) -> None:
    bad = tmp_path / "pins.lock"
    bad.write_text("{not json", encoding="utf-8")
    assert verify_pins.main([str(tmp_path), "--lock", str(bad)]) == 2


# ---- sbom ----------------------------------------------------------------------

def test_sbom_is_deterministic_and_complete() -> None:
    raw = json.dumps(lock(entry(), entry(repo="meta/llama", use="subtree",
                                         spdx="LicenseRef-Llama-3.2-Community"))).encode()
    first, second = sbom.build_bom(raw), sbom.build_bom(copy.copy(raw))
    assert first == second
    assert first["bomFormat"] == "CycloneDX" and first["specVersion"] == "1.6"
    assert first["metadata"]["timestamp"] == "2026-12-09T00:00:00Z"
    comps = first["components"]
    assert [c["purl"] for c in comps] == [f"pkg:github/acme/widget@{COMMIT}",
                                         f"pkg:github/meta/llama@{COMMIT}"]
    assert comps[0]["licenses"] == [{"license": {"id": "MIT"}}]
    assert comps[1]["licenses"] == [{"expression": "LicenseRef-Llama-3.2-Community"}]


def test_sbom_serial_changes_with_the_lock() -> None:
    a = sbom.build_bom(json.dumps(lock(entry())).encode())
    b = sbom.build_bom(json.dumps(lock(entry(notes="changed"))).encode())
    assert a["serialNumber"] != b["serialNumber"]


def test_sbom_rejects_an_invalid_lock(tmp_path: Path) -> None:
    bad = tmp_path / "pins.lock"
    bad.write_text(json.dumps(lock(entry(commit="short"))), encoding="utf-8")
    assert sbom.main([str(tmp_path / "out.json"), "--lock", str(bad)]) == 2
    assert not (tmp_path / "out.json").exists()


def test_sbom_refuses_to_overwrite_its_input_lock(tmp_path: Path) -> None:
    """Regression: passing the lock as the output path once replaced the lock with the SBOM."""
    good = tmp_path / "pins.lock"
    original = json.dumps(lock(entry())).encode()
    good.write_bytes(original)
    assert sbom.main([str(good), "--lock", str(good)]) == 2
    assert good.read_bytes() == original


def test_committed_lock_parses_and_every_pin_is_classified() -> None:
    """The committed pins.lock itself: valid, and every SPDX id has a policy class."""
    parsed = pins.parse_lock(json.loads((Path(__file__).with_name("pins.lock")).read_text()))
    assert len(parsed) == 70
    outside = {p.repo: p.spdx for p in parsed if pins.licence_class(p.spdx) != "allowed"}
    # The only non-permissive pin is DFIR-IRIS, permitted solely as a separate service.
    assert outside == {"dfir-iris/iris-web": "LGPL-3.0-only"}
    assert next(p for p in parsed if p.repo == "dfir-iris/iris-web").use == "service"


def test_probo_and_openmeter_source_inventory_records_bundled_licences() -> None:
    source = sbom.build_bom(Path(__file__).with_name("pins.lock").read_bytes())
    upstreams = {component["name"]: component for component in source["components"]}
    expected = [
        ("getprobo/probo", "apps/console/public/data/risks/LICENSE.md", "data", "CC-BY-SA-4.0"),
        ("getprobo/probo", "pkg/proboctl/seed/common-third-parties/data/LICENSE.md", "data", "CC-BY-SA-4.0"),
        ("openmeterio/openmeter", "collector/benthos/internal/LICENSE", "library", "MIT"),
    ]
    for repo, path, kind, spdx in expected:
        parent = upstreams[repo]
        url = f"https://github.com/{repo}/blob/{parent['version']}/{path}"
        children = {child["externalReferences"][0]["url"]: child for child in parent.get("components", [])}
        assert url in children
        assert children[url]["type"] == kind
        assert children[url]["licenses"] == [{"license": {"id": spdx}}]


def test_committed_sbom_matches_the_lock() -> None:
    """The retained CycloneDX inventory is exactly what sbom.py derives from pins.lock."""
    here = Path(__file__).resolve().parent
    committed = json.loads((here.parents[1] / "docs/integration/evidence/i0/upstreams.cdx.json").read_text())
    assert committed == sbom.build_bom((here / "pins.lock").read_bytes())


def test_every_pin_is_in_third_party_notices() -> None:
    """THIRD_PARTY_NOTICES.md names each pinned repository with its full commit and SPDX id."""
    here = Path(__file__).resolve().parent
    notices = (here.parents[1] / "THIRD_PARTY_NOTICES.md").read_text(encoding="utf-8")
    rows = {line.split(" | ")[1].strip("`"): line for line in notices.splitlines()
            if line.startswith("| [") and " | `" in line}
    for pin in pins.parse_lock(json.loads((here / "pins.lock").read_text())):
        assert pin.commit in rows, pin.repo
        assert f"[{pin.repo}]" in rows[pin.commit] and pin.spdx in rows[pin.commit], pin.repo
        for notice in pin.notices:
            assert f"/blob/{pin.commit}/{notice.path}" in rows[pin.commit], notice
            assert notice.spdx in rows[pin.commit], notice
