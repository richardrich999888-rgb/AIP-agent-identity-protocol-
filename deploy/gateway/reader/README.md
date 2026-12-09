# Gateway HTTPS reader

Run one loopback reader per tenant behind a tenant-specific authenticated HTTPS origin. Supply the gateway, approval and policy public keys independently. Use an environment-injected random token of at least 32 bytes and grant the reader account read access to the SQLite database and its WAL. Python requires cryptography and SQLite 3.54.0 or later. On older system SQLite versions install pysqlite3==0.6.2 in the reader environment. The reader checks the actual runtime version before opening a database. The decision point owns writes.

```sh
python3 deploy/gateway/reader/reader.py --database /srv/vanian/evidence.sqlite \
  --config /etc/vanian/reader.json --cert /etc/vanian/reader.pem \
  --key /run/secrets/reader.key --port 9443
```

Configuration fields are `tenant`, `group`, `members` (subject to Administrator, Analyst or Auditor), `gateway_id`, `gateway_key`, `approver_key` and `policy_key`. Keys are hex Ed25519 public keys. Set `VANIAN_READER_TOKEN` through the service environment. The console sends its enrolled bearer credential and subject, tenant and role headers. All four must match. Each response carries the tenant header. Responses exclude tool arguments, raw tool descriptions and returned content.

| GET under /v1/gateway/ | Returned data |
| --- | --- |
| decisions | Verified signed request verdicts and authority references |
| receipts | Independently authenticated request and reply digests |
| servers, tools | Most recent complete listing, fingerprints, signed scan verdict and rule hits |
| agents, inventory | Identities with an observed signed decision containing a verified authority reference |
| policies | Signed versions and current local activation |
| alerts | Blocked call entries |

List responses follow the console Bundle contract. They support search, window, scope, sorting, pagination and scoped detail. Each read uses one read-only SQLite transaction. Unreadable evidence, invalid signatures or more than 50,000 source rows in the requested projection return an error. For pre-reader databases, a fresh tools/list provides a server observation timestamp. The operator must scope and retain the underlying store accordingly. The reader authenticates the signed records it returns. For proof of completeness and independent observations, use the G7 offline verifier.

Run `deploy/gateway/demo.sh --check-reader` for the real HTTPS contract and corruption checks. Run `deploy/gateway/demo.sh --console-test /path/to/apps/vanian-console` against the built console for the Chromium test. Set `VANIAN_CHROMIUM` for a matching system Chromium installation.
