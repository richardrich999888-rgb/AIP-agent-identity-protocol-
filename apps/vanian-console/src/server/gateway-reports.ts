import { z } from "zod";
import { gatewayFilters } from "../navigation";
import type { Bundle, Entry } from "../types";

export const gatewayReports = {
  analytics: "analytics",
  "analytics/risk-analysis": "risk-analysis",
  "analytics/ai-adoption": "ai-adoption",
  audit: "audit-trails",
  integrations: "integrations",
  settings: "settings",
};

const count = z.number().int().nonnegative();
const digest = z.string().regex(/^[a-f0-9]{64}$/);
const optionalDigest = digest.or(z.literal(""));
const decision = z.strictObject({
  decisionId: z.string().regex(/^[a-f0-9]{32}$/),
  decision: z.enum(["allow", "block"]),
  reason: z.string().min(1),
  server: z.string(),
  tool: z.string(),
  agent: z.string(),
  authorization: optionalDigest,
  policy: optionalDigest,
});
const receipt = z.discriminatedUnion("phase", [
  decision.extend({
    phase: z.literal("request"),
    digest,
    paramsDigest: optionalDigest,
  }),
  decision.extend({
    phase: z.literal("reply"),
    digest,
    resultDigest: digest,
    decision: z.literal("allow"),
  }),
]);
const toolCounts = z
  .strictObject({ tools: count, clean: count, findings: count, pending: count })
  .refine((s) => s.tools === s.clean + s.findings + s.pending);
const integration = z.strictObject({
  server: z.string().min(1),
  ...toolCounts.shape,
});
const settings = z.strictObject({
  role: z.string(),
  group: z.string(),
  rules: count,
  version: z.number().int().positive(),
  approvedCleanOnly: z.boolean(),
  digest,
});

function validEntry(view: string, row: Entry, role: string) {
  const f = row.fields;
  switch (view) {
    case "integrations":
      return (
        row.state === "Observed" &&
        row.id === f.server &&
        integration.safeParse(f).success &&
        f.tools === Number(f.clean) + Number(f.findings) + Number(f.pending)
      );
    case "settings":
      return (
        row.state === "Active" &&
        row.id === String(f.version) &&
        f.group === row.group &&
        f.role === role &&
        settings.safeParse(f).success
      );
    case "audit-trails":
      return (
        row.state === "Verified" &&
        row.id === f.decisionId + "/" + f.phase &&
        receipt.safeParse(f).success
      );
    default:
      return (
        decision.safeParse(f).success &&
        row.id === f.decisionId &&
        row.state === f.decision &&
        (view !== "risk-analysis" || f.decision === "block") &&
        (view !== "ai-adoption" || Boolean(f.agent && f.authorization))
      );
  }
}

const chartFields: Record<string, [string, string]> = {
  analytics: ["byDay", "day"],
  "risk-analysis": ["byReason", "reason"],
  "ai-adoption": ["byAgent", "agent"],
  "audit-trails": ["byPhase", "phase"],
};

function validCounts(view: string, { stats, summaries, total, rows }: Bundle) {
  if (view === "settings") return total <= 1 && !stats && !summaries;
  if (
    !stats ||
    !Object.values(stats).every((n) => Number.isSafeInteger(n) && n >= 0)
  )
    return false;
  if (view === "integrations") {
    if (summaries || !toolCounts.safeParse(stats).success) return false;
    return Object.keys(stats).every((field) => {
      const visible = rows.reduce(
        (sum, row) => sum + Number(row.fields[field]),
        0,
      );
      return rows.length === total
        ? visible === stats[field]
        : visible <= stats[field];
    });
  }
  if (Object.keys(stats).length !== (view === "ai-adoption" ? 3 : 2))
    return false;
  const [summary, field] = chartFields[view];
  const series = summaries?.[summary];
  if (!summaries || !series || Object.keys(summaries).length !== 1)
    return false;
  if (
    series.some(
      ({ name, value }) => !name || !Number.isSafeInteger(value) || value <= 0,
    )
  )
    return false;
  if (new Set(series.map((item) => item.name)).size !== series.length)
    return false;
  const counted = series.reduce((sum, item) => sum + item.value, 0);
  const visible = new Map<string, number>();
  for (const row of rows) {
    const key =
      field === "day" ? row.at.slice(0, 10) : String(row.fields[field]);
    visible.set(key, (visible.get(key) ?? 0) + 1);
  }
  for (const item of series) {
    const shown = visible.get(item.name) ?? 0;
    if (shown > item.value || (rows.length === total && shown !== item.value))
      return false;
    visible.delete(item.name);
  }
  if (visible.size && counted === total) return false;
  // The reader truncates the reason and agent rankings to the first 20 groups.
  if (view === "analytics")
    return (
      counted === total &&
      stats.allowed + stats.blocked === total &&
      rows.filter((r) => r.state === "allow").length <= stats.allowed &&
      rows.filter((r) => r.state === "block").length <= stats.blocked &&
      series.every((item) => /^\d{4}-\d\d-\d\d$/.test(item.name))
    );
  if (view === "audit-trails")
    return (
      counted === total &&
      stats.requests + stats.replies === total &&
      series.every(
        ({ name, value }) =>
          (name === "request" || name === "reply") &&
          stats[name === "request" ? "requests" : "replies"] === value,
      )
    );
  if (
    counted > total ||
    series.length > 20 ||
    (series.length < 20 && counted !== total)
  )
    return false;
  if (view === "risk-analysis")
    return stats.agents <= total && stats.targets <= total;
  return (
    stats.agents <= total &&
    stats.servers <= total &&
    stats.tools <= total &&
    series.length === Math.min(stats.agents, 20)
  );
}

export function validReport(
  view: string,
  data: Bundle,
  query: URLSearchParams,
) {
  const { meta, rows, selected, groups, page, pageSize, total } = data;
  const start = Date.parse(meta.start),
    end = Date.parse(meta.end);
  if (
    meta.source !== "VANIAN Gateway" ||
    meta.group !== (query.get("group") ?? "All") ||
    meta.days !== Number(query.get("days") ?? 30) ||
    end - start !== meta.days * 86400000 ||
    Date.parse(meta.asOf) < start ||
    Date.parse(meta.asOf) > end ||
    meta.end !== meta.processedAt ||
    groups?.length !== 1 ||
    !groups[0] ||
    total > 50000 ||
    page !== Number(query.get("page") ?? 1) ||
    pageSize !== Number(query.get("size") ?? 25) ||
    rows.length !==
      Math.min(pageSize, Math.max(0, total - (page - 1) * pageSize)) ||
    new Set(rows.map((r) => r.id)).size !== rows.length ||
    (selected && (selected.id !== query.get("id") || !total)) ||
    Object.keys(data.facets ?? {}).some(
      (key) => !gatewayFilters.includes(key),
    ) ||
    data.graph ||
    data.references ||
    data.metrics ||
    data.sensors ||
    data.trend ||
    !validCounts(view, data)
  )
    return false;
  const scope = meta.group.toLowerCase();
  const filters = gatewayFilters.filter((key) => query.get(key));
  return (selected ? [...rows, selected] : rows).every((r) => {
    const at = Date.parse(r.at);
    return (
      r.source === meta.source &&
      r.group === groups[0] &&
      (["all", "all groups", ""].includes(scope) || r.group === meta.group) &&
      at >= start &&
      at <= Date.parse(meta.asOf) &&
      validEntry(view, r, meta.role) &&
      filters.every(
        (key) =>
          query.get(key) ===
          (key === "day" ? r.at.slice(0, 10) : r.fields[key]),
      )
    );
  });
}
