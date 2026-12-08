#!/usr/bin/env python3
"""Inventory the pinned gateway image and Cisco scanner source for G0."""
import argparse
import json
import os
from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="new directory for both CycloneDX reports")
    parser.add_argument("--platform", choices=["linux/amd64", "linux/arm64"], default="linux/amd64")
    args = parser.parse_args()
    output = args.output.resolve()
    if output.exists():
        parser.error(f"output already exists: {output}")

    compose = json.loads(Path(__file__).with_name("compose.json").read_text())
    pins = compose["x-vanian"]
    image = compose["services"]["agentgateway"]["image"]
    syft = json.loads(subprocess.check_output(["syft", "version", "-o", "json"]))
    if syft["version"] != pins["syft_version"]:
        parser.error(f"install Syft {pins['syft_version']} (found {syft['version']})")

    output.parent.mkdir(parents=True, exist_ok=True)
    with TemporaryDirectory(dir=output.parent) as temp:
        work = Path(temp)
        scanner = work / "scanner"
        revision = pins["scanner_revision"]
        subprocess.run(["git", "init", "-q", scanner], check=True)
        subprocess.run(["git", "-C", scanner, "fetch", "--depth=1",
                        pins["scanner_repository"], revision], check=True)
        subprocess.run(["git", "-C", scanner, "checkout", "-q", "--detach", "FETCH_HEAD"], check=True)
        actual = subprocess.check_output(["git", "-C", scanner, "rev-parse", "HEAD"], text=True).strip()
        if actual != revision:
            raise SystemExit(f"unexpected scanner revision: {actual}")

        reports = work / "reports"
        reports.mkdir()
        sources = [
            ("agentgateway", "registry:" + image, pins["agentgateway_revision"],
             ["--platform", args.platform]),
            ("mcp-scanner-source", f"dir:{scanner}", revision, ["--exclude", "**/.git/**"]),
        ]
        for name, source, version, options in sources:
            report = reports / f"{name}.cdx.json"
            subprocess.run(["syft", "scan", source, *options, "--source-name", name,
                            "--source-version", version, "-o", f"cyclonedx-json={report}"],
                           env={**os.environ, "SYFT_CHECK_FOR_APP_UPDATE": "false"}, check=True)
            bom = json.loads(report.read_text())
            if bom["bomFormat"] != "CycloneDX" or not bom.get("components"):
                raise SystemExit(f"missing CycloneDX component inventory for {name}")
            print(f"{name}: {len(bom['components'])} components", flush=True)
        reports.rename(output)


if __name__ == "__main__":
    main()
