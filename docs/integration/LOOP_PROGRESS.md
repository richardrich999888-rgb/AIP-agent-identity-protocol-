# VANIAN integration loop

Backend branch `claude/vanian-integration`, created from `origin/claude/vanian-gateway` at `fbad0603ca07`. Console branch `claude/console-integration-live`, created from `origin/claude/console-gateway-live` at `3ad67a78929b`. One task per pass: the first IN_PROGRESS task, else the first TODO. Statuses: TODO, IN_PROGRESS, DONE, BLOCKED.

Standing constraints inherited from the gateway loop: G0 is BLOCKED on G-D7 (four Trivy HIGH findings on the host-scoped Sniffer Dog probe render), an owner decision. The probe privileges and the Trivy gate are not changed here. Sniffer Dog S2, S4, S5 and S6 are out of scope.

## Tasks

| Task | Status | Evidence |
| --- | --- | --- |
| I0 Pin and notices | IN_PROGRESS | Artefacts in `a45e189`, `4eafecd`, `6d68e7c`. Licence check 70/70, pytest 57 passed, ruff and mypy --strict clean, SBOM schema-valid and reproducible. Rust gate is running; DONE only once it passes. |
| I1 vanian-guard skeleton | TODO | |
| I2 Data Protection | TODO | |
| I3 Indian-language path and Guardrails | TODO | |
| I4 Runtime Protection | TODO | |
| I5 Intent Classification | TODO | |
| I6 Detection content and alert rules | TODO | |
| I7 Investigations | TODO | |
| I8 Conversations and behaviour | TODO | |
| I9 AI FinOps | TODO | |
| I10 Model Protection | TODO | |
| I11 AI Red Teaming | TODO | |
| I12 Identity and administration | TODO | |
| I13 Compliance and AI Governance | TODO | |
| I14 Discovery | TODO | |
| I15 Approval, credentials, sandbox | TODO | |
| I16 Scanning, A2A, deception, memory | TODO | |
| I17 Computed and admin screens | TODO | |
| I18 Final qualification | TODO | |

## Screen ledger

A screen is LIVE only when an end-to-end Playwright test drives real traffic or real input through the backend to that screen, on the built Worker, with the reader's tenant checks on. The 14 LIVE rows are inherited from the console branch at `3ad67a7`; their evidence is the gateway loop's G9 record and is re-qualified in I18.

| Screen | Status | Backing module | Evidence |
| --- | --- | --- | --- |
| Home (`home`) | LIVE | archive reader | [G9 console qualification](../gateway/LOOP_PROGRESS.md) |
| Security Posture (`security-posture`) | LIVE | archive reader | [G9 console qualification](../gateway/LOOP_PROGRESS.md) |
| AI Applications (`ai-applications`) | DEMO | I14 | |
| App Catalog (`app-catalog`) | DEMO | I14 | |
| AI Agents (`ai-agents`) | LIVE | gateway reader `agents` | [G9 real console run](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48239758122) |
| Shadow AI (`shadow-ai`) | DEMO | I14 | |
| MCP Servers (`mcp-servers`) | LIVE | gateway reader `servers`, `tools` | [G9 real console run](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48239758122) |
| Behavioral Activity (`behavioral-activity`) | DEMO | I8 | |
| Data Protection, analytics view (`data-analytics`) | DEMO | I2 | |
| Risk Analysis (`risk-analysis`) | DEMO | I17 | |
| AI Adoption (`ai-adoption`) | DEMO | I17 | |
| ROI (`roi`) | DEMO | I17 | |
| Analytics (`analytics`) | DEMO | I17 | |
| Conversation Explorer (`conversations`) | DEMO | I8; intent column I5 | |
| Intent Classification (`intent-classification`) | DEMO | I5 | |
| Alerts (`alerts`) | LIVE (entries only) | gateway reader `alerts`; rules I6 | [G9 real console run](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48239758122) |
| Investigations (`investigations`) | DEMO | I7 | |
| Runtime Protection (`runtime-protection`) | DEMO | I4 | |
| Guardrails (`guardrails`) | DEMO | I3 | |
| Model Protection (`model-protection`) | DEMO | I10 | |
| Data Protection (`data-protection`) | DEMO | I2 | |
| AI Red Teaming (`ai-red-teaming`) | DEMO | I11 | |
| Policies (`policies`) | LIVE | gateway reader `policies` | [G9 real console run](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48239758122) |
| Users (`users-groups`) | DEMO | I12 | |
| Groups (`groups`) | DEMO | I12 | |
| Compliance (`compliance`) | DEMO | I13 | |
| AI Governance (`ai-governance`) | DEMO | I13 | |
| Sniffer Dog (`sniffer-dog`) | LIVE | archive reader | [G9 console qualification](../gateway/LOOP_PROGRESS.md) |
| AIP Identity (`identity-authorization`) | LIVE | gateway reader `decisions` | [G9 real console run](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48239758122) |
| Agent Lineage (`agent-lineage`) | LIVE | archive reader | [G9 console qualification](../gateway/LOOP_PROGRESS.md) |
| Ghost & Orphan AI (`ghost-orphan-agents`) | DEMO | I17 | |
| Attribution (`attribution`) | LIVE | archive reader | [G9 console qualification](../gateway/LOOP_PROGRESS.md) |
| Agent Inventory (`agent-inventory`) | LIVE | gateway reader `inventory` | [G9 real console run](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48239758122) |
| Runtime Activity (`runtime-activity`) | LIVE | archive reader | [G9 console qualification](../gateway/LOOP_PROGRESS.md) |
| Execution Evidence (`evidence-audit`) | LIVE | gateway reader `receipts` | [G9 real console run](https://github.com/richardrich999888-rgb/AIP-agent-identity-protocol-/actions/runs/48239758122) |
| Verification (`verification`) | LIVE | archive reader | [G9 console qualification](../gateway/LOOP_PROGRESS.md) |
| Audit Trails (`audit-trails`) | DEMO | I17 | |
| Spending (`ai-finops`) | DEMO | I9 | |
| Token Usage (`token-usage`) | DEMO | I9 | |
| Cost Optimization (`cost-optimization`) | DEMO | I9 | |
| Integrations (`integrations`) | DEMO | I17 | |
| Deployments (`deployments`) | DEMO | I17 | |
| SSO & SCIM (`sso`) | DEMO | I12 | |
| Roles & Permissions (`rbac`) | DEMO | I12 | |
| Billing (`billing`) | DEMO | I12 | |
| Settings (`settings`) | DEMO | I17 | |
| Detection Content | NEW | I6 | |
| Human Approval | NEW | I15 | |
| Credential Brokering | NEW | I15 | |
| Agent Sandboxing | NEW | I15 | |
| Config Scanning | NEW | I16 | |
| A2A Governance | NEW | I16 | |
| Deception | NEW | I16 | |
| Memory Protection | NEW | I16 | |

Totals: 54 screens. LIVE 14, DEMO 32, NEW 8, BLOCKED 0.
