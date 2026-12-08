# VANIAN Gateway build loop

Base: `origin/claude/sniffer-dog-submission-vvbzcu` at `3acd02552150e2c5f683baa17c8c7751328fbc43`. Work branch: `claude/vanian-gateway`.

| Task | Status | Acceptance |
| --- | --- | --- |
| G0 — Read and pin | TODO | Pin both upstreams and the gateway image. Document ExtMcp from source. Add notices and a CycloneDX SBOM step. |
| G1 — Data structures | TODO | Five canonical record types, golden vectors, reason codes and a decoder fuzz target. |
| G2 — Smallest end-to-end | TODO | One real agent and tool, a working ExtMcp service, signed receipts and a one-command demonstration. |
| G3 — AIP authorisation | TODO | Bind real AIP authority to verified identity. All six failure cases close. |
| G4 — Inventory and fingerprints | TODO | Collect tools/list, store fingerprints and block changed tools pending reapproval. |
| G5 — Scanner approval | TODO | YARA-only sidecar with verified egress isolation, signed approvals, clean and poisoned fixtures. |
| G6 — Policies | TODO | Sign, simulate, activate and roll back versioned policies. Record the decision in each receipt. |
| G7 — Evidence and reconciliation | TODO | Verify bundles offline and retain the direct-call and payload-mismatch evidence. Check D6 before sealing. |
| G8 — Performance | TODO | Measure p50, p99 and throughput with and without ExtMcp. Report the 100 calls/s loopback result. |
| G9 — Console read API | TODO | Contract-tested read endpoints and seven screens driven by real traffic on the separate console branch. |

## Pass history

## Defects
