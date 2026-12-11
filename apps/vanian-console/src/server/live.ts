import { z } from "zod";
import { byApi, canRead, gatewayFilters } from "../navigation";
import { gatewayReports, validReport } from "./gateway-reports";
import { fail, HttpFault } from "./access";
import type { Role, Bundle } from "../types";
const cells = z.record(z.string(), z.union([z.string(), z.number().finite(), z.boolean()]));
const row = z.object({
  id: z.string(),
  name: z.string(),
  at: z.string().datetime(),
  source: z.string().min(1),
  state: z.string(),
  group: z.string(),
  fields: cells,
  version: z.number().optional(),
});
const point = z.object({
  label: z.string(),
  at: z.string().datetime(),
  interactions: z.number(),
  executions: z.number(),
  blocked: z.number(),
  human: z.number(),
  unknown: z.number(),
  spend: z.number(),
  risk: z.number(),
});
const metric = z.object({
  key: z.string(),
  label: z.string(),
  value: z.number().finite(),
  prior: z.number().finite(),
  series: z.array(z.number()),
  info: z.string(),
  href: z.string().regex(/^[a-z][a-z0-9-]*(\?[^#]*)?$/),
  source: z.string().min(1),
});
const node = z.object({
  id: z.string(),
  label: z.string(),
  kind: z.enum([
    "human",
    "agent",
    "workload",
    "process",
    "tool",
    "service",
    "action",
    "unknown",
  ]),
  status: z.string().optional(),
  owner: z.string().optional(),
  scope: z.string().optional(),
  at: z.string().datetime(),
  evidence: z.string(),
  confidence: z.number().min(0).max(100).optional(),
});
const edge = z.object({
  source: z.string(),
  target: z.string(),
  label: z.string(),
  relation: z.enum(["observed", "declared", "inferred"]),
  at: z.string().datetime(),
  evidence: z.string(),
});
const listing = z.object({
  graph: z.object({ nodes: z.array(node), edges: z.array(edge) }).optional(),
  meta: z.object({
    mode: z.literal("live"),
    source: z.string().min(1),
    asOf: z.string().datetime(),
    processedAt: z.string().datetime(),
    status: z.string().min(1),
    start: z.string().datetime(),
    end: z.string().datetime(),
    days: z.number(),
    group: z.string(),
    role: z.enum(["Administrator", "Analyst", "Auditor"]),
  }),
  rows: z.array(row),
  total: z.number().int().nonnegative(),
  page: z.number().int().positive(),
  pageSize: z.number().int().positive(),
  metrics: z.array(metric).optional(),
  trend: z.array(point).optional(),
  stats: z.record(z.string(), z.number().finite()).optional(),
  summaries: z
    .record(z.string(), z.array(z.object({ name: z.string(), value: z.number().finite() })))
    .optional(),
  selected: row.optional(),
  references: z.array(row).optional(),
  sensors: z.array(row).optional(),
  groups: z.array(z.string()).optional(),
  facets: z.record(z.string(), z.array(z.string())).optional(),
});
// Use the native reader's verifier-output budget for each complete browser projection.
const maxListingBytes = 8 * 1024 * 1024;

async function readListing(res: Response): Promise<unknown> {
  const tooLarge = () =>
    fail(503, "SOURCE_TOO_LARGE", "The telemetry response exceeds the console size limit.");
  const declared = res.headers.get("Content-Length");
  if (Number(declared) > maxListingBytes) {
    void res.body?.cancel().catch(() => {});
    return tooLarge();
  }
  if (!res.body)
    fail(503, "SOURCE_INTERRUPTED", "The telemetry service did not deliver a response body.");

  const reader = res.body.getReader();
  const decoder = new TextDecoder("utf-8", { fatal: true });
  let text = "", bytes = 0;
  try {
    while (true) {
      const { done, value } = await reader.read().catch(() =>
        fail(503, "SOURCE_INTERRUPTED", "The telemetry response was interrupted. Retry to read it again."),
      );
      if (done) break;
      bytes += value.byteLength;
      if (bytes > maxListingBytes) return tooLarge();
      text += decoder.decode(value, { stream: true });
    }
    // Fetch may expose decompressed bytes while retaining the wire length.
    const encoding = res.headers.get("Content-Encoding")?.toLowerCase();
    if (declared !== null && (!encoding || encoding === "identity") && bytes !== Number(declared))
      fail(503, "SOURCE_INTERRUPTED", "The telemetry service did not deliver the declared response.");
    return JSON.parse(text + decoder.decode()) as unknown;
  } catch (error) {
    void reader.cancel().catch(() => {});
    if (error instanceof HttpFault) throw error;
    fail(503, "SOURCE_INVALID_JSON", "The telemetry service returned unreadable JSON.");
  } finally {
    reader.releaseLock();
  }
}

function isPayloadField(key: string): boolean {
  const name = key.replace(/[^a-z0-9]/gi, "").toLowerCase();
  return /prompt|response|preview|original|secret|content|payload|parameter|argument/.test(name)
    || /(?:tool|function|call|request|raw)(?:input|output|result|args|params|body)/.test(name)
    || /^(?:input|output|args|params|body|messages?|result|request|toolcalls?)$/.test(name)
    || /(?:^|[._-])(?:args|params|body|input|output)(?:$|[._-])/i.test(key);
}

function isSafePayloadMetadata(key: string, value: string | number | boolean): boolean {
  if (/secret/i.test(key)) return false;
  if (/(?:sha256|digest|hash)$/i.test(key) && typeof value === "string")
    return /^(?:sha256:)?[a-f0-9]{64}$/i.test(value);
  return /(?:tokens?|bytes?|count|length)$/i.test(key) && typeof value === "number"
    && Number.isSafeInteger(value) && value >= 0;
}

export async function live(
  req: Request,
  api: string,
  params: URLSearchParams,
  env: Cloudflare.Env,
) {
  const gatewayResources: Record<string, string> = {
    ...gatewayReports,
    identity: "decisions",
    evidence: "receipts",
    "discovery/mcp": params.get("view") === "tools" ? "tools" : "servers",
    "discovery/agents": "agents",
    "discovery/inventory": "inventory",
    policies: "policies",
    alerts: "alerts",
  };
  const useGateway =
    Object.hasOwn(gatewayResources, api) &&
    Boolean(env.VANIAN_GATEWAY_ORIGIN || env.VANIAN_GATEWAY_TOKEN);
  const origin = useGateway ? env.VANIAN_GATEWAY_ORIGIN : env.VANIAN_API_ORIGIN;
  const token = useGateway ? env.VANIAN_GATEWAY_TOKEN : env.VANIAN_API_TOKEN;
  if (!origin || !token || !env.VANIAN_LIVE_MEMBERS)
    fail(
      503,
      "LIVE_UNCONFIGURED",
      "This workspace has no authenticated live telemetry connection.",
    );
  const uid = req.headers.get("oai-authenticated-user-id");
  if (!uid)
    fail(
      401,
      "SIGN_IN_REQUIRED",
      "Sign in with a provisioned workspace identity.",
    );
  let members: Record<string, { tenant: string; role: Role }>;
  try {
    members = JSON.parse(env.VANIAN_LIVE_MEMBERS);
  } catch {
    fail(
      503,
      "CONFIGURATION_ERROR",
      "Live workspace membership is unavailable.",
    );
  }
  if (!members || typeof members !== "object" || Array.isArray(members))
    fail(503, "CONFIGURATION_ERROR", "Live workspace membership is unavailable.");
  const m = Object.hasOwn(members, uid!) ? members[uid!] : undefined;
  if (
    !m ||
    !m.tenant ||
    !["Administrator", "Analyst", "Auditor"].includes(m.role)
  )
    fail(
      403,
      "ACCESS_DENIED",
      "This identity has no live workspace membership.",
    );
  const def = byApi[api];
  if (!def || !canRead(def, m.role))
    fail(403, "ACCESS_DENIED", "This resource is unavailable for your role.");
  if (req.method !== "GET")
    fail(
      409,
      "CAPABILITY_UNAVAILABLE",
      "Live mutations require a qualified enforcement connector.",
    );
  let base: URL;
  try {
    base = new URL(origin!);
  } catch {
    fail(503, "CONFIGURATION_ERROR", "The telemetry origin is invalid.");
  }
  if (base.protocol !== "https:" || base.username || base.password)
    fail(
      503,
      "CONFIGURATION_ERROR",
      "The telemetry origin must use an authenticated HTTPS endpoint.",
    );
  const upstream = new URL(
    useGateway ? "/v1/gateway/" + gatewayResources[api] : "/v1/" + api,
    base,
  );
  for (const [k, v] of params)
    if (
      [
        "days",
        "group",
        "q",
        "sort",
        "dir",
        "size",
        "page",
        "id",
        "tab",
        "view",
        "day",
        "recordKind",
        "agent",
        ...(useGateway ? [...gatewayFilters, ...def.filters] : def.filters),
      ].includes(k)
    )
      upstream.searchParams.set(k, v);
  if (useGateway && (upstream.pathname + upstream.search).length > 4096)
    fail(400, "INVALID_QUERY", "The gateway query exceeds its size limit.");
  let res: Response;
  try {
    res = await fetch(upstream, {
      // Keep the service credential on the configured origin. The Worker returns redirects for explicit rejection below.
      redirect: "manual",
      headers: {
        Authorization: "Bearer " + token,
        "X-Vanian-Tenant": m.tenant,
        "X-Vanian-Role": m.role,
        "X-Vanian-Subject": uid!,
      },
      signal: AbortSignal.timeout(8000),
    });
  } catch {
    fail(
      503,
      "SOURCE_OFFLINE",
      "The authorized telemetry service is unreachable.",
    );
  }
  if (res!.status >= 300 && res!.status < 400)
    fail(
      503,
      "SOURCE_REDIRECT",
      "The configured telemetry endpoint returned a redirect.",
    );
  if (res!.status === 501)
    fail(501, "LIVE_VIEW_UNSUPPORTED", "The connected reader does not implement this live view.");
  if (!res!.ok)
    fail(
      res!.status === 403 ? 403 : 503,
      "SOURCE_UNAVAILABLE",
      "The connected source cannot supply this view.",
    );
  if (res!.headers.get("X-Vanian-Tenant") !== m.tenant)
    fail(503, "TENANT_MISMATCH", "The source returned a mismatched tenant.");
  if (res!.status === 206 || res!.headers.has("Content-Range"))
    fail(503, "SOURCE_INTERRUPTED", "The telemetry service returned a partial response.");
  const parsed = listing.safeParse(await readListing(res!));
  if (
    !parsed.success ||
    parsed.data.meta.role !== m.role ||
    (Object.hasOwn(gatewayReports, api) &&
      (!useGateway || !validReport(gatewayResources[api], parsed.data, upstream.searchParams)))
  )
    fail(
      503,
      "INVALID_CONTRACT",
      "The source returned incomplete telemetry provenance.",
    );
  const data = parsed.data;
  for (const r of [
    ...data.rows,
    ...(data.references ?? []),
    ...(data.sensors ?? []),
    ...(data.selected ? [data.selected] : []),
  ]) {
    for (const [k, value] of Object.entries(r.fields))
      if (isPayloadField(k) && !isSafePayloadMetadata(k, value))
        r.fields[k] = "[Redacted by console policy]";
  }
  // Filter choices and chart group labels can echo values from the same columns.
  for (const groups of [data.facets, data.summaries])
    if (groups)
      for (const key of Object.keys(groups))
        if (isPayloadField(key)) delete groups[key];
  return data as Bundle;
}
