# Gateway records v1

The signed payload is UTF-8 JSON with two fields, `body` and `type`. Each type has a distinct `vanian.gateway.*.v1` tag. The AIP MCP canonicalizer sorts object keys by UTF-8, preserves array order, and uses the locked serde_json number representation. Unix timestamps count milliseconds. Fixed-width byte arrays use unsigned JSON octets. The decoder compares re-encoded bytes and rejects noncanonical forms, duplicates, missing nullable fields and trailing bytes. The record limit is 256 KiB. Inputs to the hook have a 64 KiB params limit and a 1 MiB result limit.

The request commits to the entire canonical params object, and the response commits to the entire canonical MCP result. The per-call decision ID joins those two records. The authorization reference commits to the authorizing ExpectedExecution. Policy references commit to the whole tagged policy record. A denied request uses null for fields the gateway could not establish. An allow requires all identity, authority, target and params fields. The fingerprint hashes the canonical object containing `description` (null when absent) and `inputSchema`. The separate server and tool names scope approval. Approvals bind scanner revision, verdict and sorted unique rule names. Clean requires zero hits. Policies have a positive version and ordered exact-match rules.

| Reason code | Decision |
| --- | --- |
| AUTHORIZED | Verified authority covers the request. |
| MISSING_IDENTITY / UNKNOWN_IDENTITY | The verified identity is absent or has no agent mapping. |
| MISSING_AUTHORITY / INVALID_AUTHORITY | The authority is missing or its signature or binding failed. |
| EXPIRED_AUTHORITY / REVOKED_AUTHORITY | The authority is outside its valid window or revoked. |
| WRONG_TOOL / WRONG_SERVER / PARAMS_MISMATCH | The received call differs from the authorization. |
| MALFORMED_PARAMS / OVERSIZED_PARAMS / UNSUPPORTED_METHOD | The hook cannot validate the incoming request. |
| POLICY_DENIED | The active policy denies the call. |
| UNKNOWN_TOOL / FINGERPRINT_CHANGED / SCAN_REQUIRED | Inventory or approval requirements failed. |
| UNAVAILABLE | A required decision dependency failed. |

The five byte-for-byte vectors live under `aip-standalone/aip-gateway/tests/vectors/`. From the crate directory, run `cargo +nightly fuzz run receipt_decoder tests/vectors -- -seed=1 -runs=10000` for the seeded decoder campaign.
