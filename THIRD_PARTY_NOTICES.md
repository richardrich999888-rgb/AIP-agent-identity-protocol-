# VANIAN Gateway third-party notices

| Component | Revision and attribution | License |
| --- | --- | --- |
| agentgateway | Release v1.8.1, commit `b22a72a024a29699b559ea8df2deb32c7bcb4ccf`. The upstream license identifies Solo.io, Inc., copyright 2017. | [Apache License 2.0 at the pinned release](https://github.com/agentgateway/agentgateway/blob/b22a72a024a29699b559ea8df2deb32c7bcb4ccf/LICENSE) |
| Cisco MCP Scanner | Commit `d755830b5c1d707ab8cec01322f0f42819278a34`. Copyright 2025 Cisco Systems, Inc. and its affiliates, as identified in the API source. | [Apache License 2.0 at the pinned revision](https://github.com/cisco-ai-defense/mcp-scanner/blob/d755830b5c1d707ab8cec01322f0f42819278a34/LICENSE) |
| Anchore Syft | Build-time SBOM generator, v1.57.2. | [Apache License 2.0 at the pinned release](https://github.com/anchore/syft/blob/v1.57.2/LICENSE) |

The Compose manifest references the upstream gateway image. The SBOM command fetches the scanner source by commit. Preserve the accompanying license texts, copyright notices and any component-specific notices when redistributing those artifacts. The generated inventories identify additional components with their own licenses. See [the SBOM command and its scope](docs/gateway/UPSTREAM_NOTES.md#scanner-and-bill-of-materials) and the [existing AIP third-party license inventory](THIRD_PARTY_LICENSES.md).
