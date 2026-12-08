# VANIAN Gateway upstream contract

## Revisions used for this review

| Input | Pin | Verification |
| --- | --- | --- |
| agentgateway deployment | Release `v1.8.1`, commit `b22a72a024a29699b559ea8df2deb32c7bcb4ccf` | The SHA-256 of the GHCR index bytes is `d6298255637ec9712b02287d7eb097dc419dd2093b0946567714b51838b9b695`. Both Linux amd64 and arm64 config labels name this revision and version. |
| agentgateway reference supplied in the brief | `dffe42ab7be6017813aa34d1e4c801f18e0835e2` | Reviewed separately. The proto is byte-identical at the release. The guardrails client has a comment change. Handler and session source differ, so line numbers below refer to the deployed release. |
| Cisco MCP Scanner | `d755830b5c1d707ab8cec01322f0f42819278a34` | Fetched the commit by object ID and inspected its router, model, YARA implementation and rules. |

The deployable reference and scanner source pin are in [compose.json](../../deploy/gateway/compose.json). To check the tag, index and source independently, run the following from the repository root with Git, crane 0.22.1 and jq. The first digest identifies the image index. The next two digest lines identify the platform manifests.

```sh
git ls-remote https://github.com/agentgateway/agentgateway.git 'refs/tags/v1.8.1' 'refs/tags/v1.8.1^{}'
image=$(jq -r .services.agentgateway.image deploy/gateway/compose.json)
crane digest "$image"
for arch in amd64 arm64; do
  crane digest --platform "linux/$arch" "$image"
  crane config --platform "linux/$arch" "$image" | jq -er '.config.Labels["org.opencontainers.image.revision"]'
done
```

## ExtMcp wire and execution contract

Paths in this section are relative to the [pinned source tree](https://github.com/agentgateway/agentgateway/tree/b22a72a024a29699b559ea8df2deb32c7bcb4ccf). `G/` denotes `crates/agentgateway/src/mcp/guardrails/`, and `M/` denotes `crates/agentgateway/src/mcp/`.

| Topic | Behavior and source |
| --- | --- |
| Service and phases | The unary RPCs are `agentgateway.dev.ext_mcp.ExtMcp/CheckRequest` and `CheckResponse`. Each processor has a method allowlist and a phase (`off`, `request`, `response`, `full`). An omitted or unmatched entry selects off. Exact names beat prefix patterns, then suffix patterns, then `*`. Within a kind the longer pattern wins, with an alphabetical tie-break. Invalid patterns and request phases on `resources/subscribe`, `resources/unsubscribe` and `completion/complete` generate load warnings. Those three support only the response hook. Use an explicit `tools/call: full` and a response phase on `tools/list` for the MVP. `crates/protos/proto/ext_mcp.proto:9–15`, `G/mod.rs:79–100,160–184`, `G/phase.rs:5–64`, `G/methods.rs:32–38`. |
| Request inputs | The message contains selected backend names, method, optional protobuf Struct, optional JSON bytes for params, and repeated filtered header key/raw-value pairs. A tool call resolves to one backend and the tool's native name before the check. The gateway serializes typed params and restores request `_meta` for the processors. Original client whitespace, field order and JSON-RPC envelope bytes are outside the contract. `crates/protos/proto/ext_mcp.proto:17–32`, `M/session.rs:661–699`, `M/handler.rs:820–857`, `G/mod.rs:286–295`, `G/client.rs:43–59,321–348`. |
| Identity and metadata | Each configured key is a CEL expression evaluated against the gateway's buffered request context. Values go through JSON to protobuf. Empty config omits the Struct. Each failed evaluation or conversion drops that field, so a configured map can arrive empty. An explicitly validated JWT can supply `jwt.sub`; the config must establish its issuer and audience. Source-IP discovery and CONNECT headers carry weaker provenance. Require the expected typed identity field. An incoming header alone establishes no AIP identity. `M/upstream/mod.rs:170–173`, `G/client.rs:286–314`, `crates/agentgateway/src/cel/types.rs:312–328`, `examples/mcp-authorization/config.yaml:14–27`. |
| Request decisions | Pass forwards, a mutation must decode to the request parameter type, and an explicit AuthorizationError rejects. The request hook runs before MCP RBAC on the selected resource. A mutation does not perform a second tool lookup or re-authorize a changed target. Processors execute in configured order, short-circuiting on rejection. `G/client.rs:86–123`, `M/session.rs:327–354,680–699`, `G/mod.rs:396–422`. |
| Response inputs and decisions | A successful JSON-RPC response provides selected service names, method, freshly evaluated request-context metadata, and serialized result bytes. There is no request ID, decision ID, request digest or header array in this message. The processor can pass, replace the result, or reject. The client deserializes replacements as the `ServerResult` enum. Transport failures and JSON-RPC error messages skip the hook. A tool-level error encoded as a JSON-RPC *result* can reach it. A request receipt with no matching response therefore leaves the outcome unproven. Correlation needs a per-call, gateway-controlled value proven across both phases, including concurrent calls. `crates/protos/proto/ext_mcp.proto:34–43,62–71`, `G/client.rs:216–245,260–283`, `M/handler.rs:749–767,2139–2158,2376–2400`. |
| Timeout and failure mode | The remote processor defaults to FailClosed. Each unary invocation inserts a 10-second backend-request timeout. The outbound HTTP client derives a deadline for the call and its response body. Backend policy, retries and connection setup matter when measuring total elapsed time. gRPC errors and invalid replies (missing oneof or undecodable replacement) return an internal error under FailClosed. FailOpen passes those failures. Explicit authorization errors reject in either mode. Serialization errors reject locally. `G/mod.rs:187–202,233–242`, `G/client.rs:27–48,62–84,216–230,244–266,373–410`, `crates/agentgateway/src/client/mod.rs:889–913,950–959`, `crates/agentgateway/src/proxy/httpproxy.rs:1625–1633`. |
| Client-visible errors | PermissionDenied maps to -32001, ResourceExhausted to -32003, Invalid to JSON-RPC Invalid Request and Unknown to Internal Error. Parsed optional `mcp_error` becomes error *data*; the mapped code and reason remain. On a request-phase tool denial with a non-internal code, the external client gets a tool error result with the reason text. Check the wire denial and the downstream result separately. `G/client.rs:350–370`, `M/mod.rs:66,237–251,318–333`. |
| Lists and inventory | On fanout the hook sees the selected native backend names. There is no rewritable request body. Returned request mutation bytes are discarded before decoding, while header and metadata changes still apply. For a matched response phase, the hook runs once on the merged result. Tools can already have been permission-filtered, deduplicated and renamed. A multi-target response by itself does not identify each tool's original server unambiguously. Inventory records must retain that uncertainty or use a single-target route. `M/handler.rs:860–905,1281–1312,1808–1818,1833–1849`, `G/client.rs:96–116`. |
| Headers and returned metadata | An empty header allowlist forwards incoming headers including pseudo-headers. Disallowed names win, with one entry per actual value. Successful request decisions apply header sets and then removals. Repeated sets replace a header with a list; invalid names or values are skipped. Returned metadata merges into request extensions with later keys winning. The CEL name is **mcpGuardrails**, although the proto comment says extMcp. The upstream integration test reads `mcpGuardrails.tenant`. `G/mod.rs:24–30,200–229`, `G/client.rs:129–185,188–213,321–348`, `crates/agentgateway/src/cel/types.rs:79–80`, `M/mcp_tests.rs:10015–10067`. |
| Stdio | No HTTP decision header reaches a child process. Its send method discards the request context and writes the MCP message only. Specified trace-context fields may be copied to MCP metadata separately. The proto describes an empty header list for stdio, yet the remote hook collects the incoming HTTP request headers without testing the selected upstream transport. Keep the policy server's HTTP input distinct from what the child receives. `crates/protos/proto/ext_mcp.proto:27–31,53–59`, `G/client.rs:50–58,321–348`, `M/upstream/stdio.rs:276–283`, `M/upstream/mod.rs:125–141`. |

## Scanner and bill of materials

The REST router resolves the requested analyzers before dispatch. Its request model defaults to API, YARA and LLM. Selecting YARA explicitly and leaving meta analysis disabled gives the intended engine selection. The REST `/scan-tool` route still contacts the supplied MCP server URL. For offline scans of captured tool definitions the upstream CLI provides a static input mode. The YARA analyzer loads the packaged rule files locally. Network isolation and signed approval are G5 acceptance tests. Sources at [the scanner revision](https://github.com/cisco-ai-defense/mcp-scanner/tree/d755830b5c1d707ab8cec01322f0f42819278a34) include `mcpscanner/api/router.py:395–411,430–437`, `mcpscanner/core/models.py:307–323,432–446`, `mcpscanner/core/analyzers/yara_analyzer.py:290–304,320–339` and `README.md:580–605`.

From the repository root, with Git, Python 3 and Syft 1.57.2 on PATH, run:

```sh
python3 deploy/gateway/sbom.py ./gateway-sbom --platform linux/amd64
```

The command fetches public build inputs and writes two CycloneDX files into a new directory. One report inventories the selected platform's image filesystem. The second inventories the pinned scanner source, including build and development dependencies visible to Syft. A scanner runtime image will need its own report when introduced. This connected build step establishes no runtime egress claim.
