"use client";
import { useState, useEffect } from "react";
import { useDesk } from "./context";
import { RuntimeMasthead } from "./visual/RuntimeMasthead";
import { Topology } from "./visual/Topology";
import { Bars, TimeChart } from "./charts";
import { Card, Kpi } from "./Home";
import { MiniMetrics, SetupGuides } from "./Modules";
import { I, DataPairs, stamp, fmt } from "./primitives";
import { Table } from "./Table";
import type { Column } from "../types";
const decisionColumns: Column[] = [
  ["name", "Target"],
  ["agent", "Agent identity"],
  ["state", "Decision"],
  ["authorization", "Authorization reference"],
  ["reason", "Reason"],
  ["at", "Decision time"],
];
const serverColumns: Column[] = [
  ["name", "Server"],
  ["tools", "Tools"],
  ["clean", "Clean"],
  ["findings", "With findings"],
  ["pending", "Awaiting scan"],
  ["at", "Last listed"],
];
const policyColumns: Column[] = [
  ["name", "Signed policy"],
  ["state", "Activation"],
  ["rules", "Rules"],
  ["approvedCleanOnly", "Clean approval required"],
  ["digest", "Digest"],
  ["at", "Signed"],
];
const gatewayColumns: Record<string, Column[]> = {
  "identity-authorization": decisionColumns,
  analytics: decisionColumns,
  "ai-adoption": decisionColumns,
  "risk-analysis": [
    ["name", "Blocked target"],
    ["reason", "Block reason"],
    ["agent", "Agent identity"],
    ["decisionId", "Decision ID"],
    ["at", "Blocked"],
  ],
  "audit-trails": [
    ["at", "Issued"],
    ["name", "Target"],
    ["phase", "Phase"],
    ["decision", "Request decision"],
    ["decisionId", "Decision ID"],
    ["digest", "Signed digest"],
  ],
  "evidence-audit": [
    ["name", "Target"],
    ["phase", "Receipt"],
    ["decisionId", "Decision ID"],
    ["digest", "Signed digest"],
    ["state", "Signature"],
    ["at", "Issued"],
  ],
  "mcp-servers": serverColumns,
  integrations: serverColumns,
  tools: [
    ["name", "Tool"],
    ["server", "Server"],
    ["scan", "Scan verdict"],
    ["ruleHits", "Rule hits"],
    ["fingerprint", "Fingerprint"],
    ["at", "Last listed"],
  ],
  policies: policyColumns,
  settings: policyColumns,
  alerts: [
    ["name", "Block reason"],
    ["agent", "Agent identity"],
    ["server", "Server"],
    ["tool", "Tool"],
    ["decisionId", "Decision ID"],
    ["at", "Blocked"],
  ],
};
const gatewayAgents: Column[] = [
  ["name", "Agent identity"],
  ["state", "Authority"],
  ["calls", "Calls with verified authority"],
  ["allowed", "Allowed"],
  ["blocked", "Blocked"],
  ["at", "Last seen"],
];

const reportTables: Record<string, string> = {
  analytics: "Signed decisions",
  "risk-analysis": "Blocked decisions",
  "ai-adoption": "Requests with authority",
  "audit-trails": "Signed request and reply receipts",
  integrations: "Connected MCP servers",
  settings: "Active gateway policy",
};

const reports: Record<
  string,
  {
    title: string;
    sub: string;
    series: string;
    filter: string;
    metrics: [string, string][];
  }
> = {
  analytics: {
    title: "Decisions by day",
    sub: "Signed gateway requests by UTC date.",
    series: "byDay",
    filter: "day",
    metrics: [
      ["Allowed", "allowed"],
      ["Blocked", "blocked"],
    ],
  },
  "risk-analysis": {
    title: "Blocked requests by reason",
    sub: "Up to 20 most frequent reasons. Each target is a distinct server and tool pair.",
    series: "byReason",
    filter: "reason",
    metrics: [
      ["Targets", "targets"],
      ["Agents with authority", "agents"],
    ],
  },
  "ai-adoption": {
    title: "Requests by agent",
    sub: "Up to 20 most active agents with an authorization reference.",
    series: "byAgent",
    filter: "agent",
    metrics: [
      ["Agents", "agents"],
      ["Servers", "servers"],
      ["Tools", "tools"],
    ],
  },
  "audit-trails": {
    title: "Signed gateway receipts by phase",
    sub: "The decision ID links each reply to its request.",
    series: "byPhase",
    filter: "phase",
    metrics: [
      ["Requests", "requests"],
      ["Replies", "replies"],
    ],
  },
};

function GatewayOverview() {
  const d = useDesk();
  const { meta, rows, summaries, stats, groups } = d.data!;
  if (d.page.slug === "settings") {
    const active = rows[0];
    return (
      <Card title="Workspace preferences">
        <div className="setting-row">
          <div>
            <b>Live access</b>
            <p>
              {meta.role} · {groups?.join(", ")} · Read-only
            </p>
          </div>
          {active && (
            <button className="btn small" onClick={() => d.open(active)}>
              View active policy
            </button>
          )}
        </div>
        <div className="setting-row">
          <div>
            <b>Command view</b>
            <p>
              Use a dark layout for Sniffer Dog, Agent Lineage and AIP Identity
              in this browser.
            </p>
          </div>
          <button
            className="btn small"
            aria-label="Command view"
            aria-pressed={d.command}
            onClick={d.toggleCommand}
          >
            {d.command ? "On" : "Off"}
          </button>
        </div>
      </Card>
    );
  }
  if (!stats) return null;
  if (d.page.slug === "integrations") {
    return (
      <>
        <MiniMetrics
          items={[
            ["Tools", fmt(stats.tools)],
            ["Clean", fmt(stats.clean)],
            ["With findings", fmt(stats.findings)],
            ["Pending", fmt(stats.pending)],
          ]}
        />
        <Card
          title="MCP connections"
          sub="Tools from the most recent server listings in this selection."
        >
          <div className="setup-steps">
            <button onClick={() => d.go("mcp-servers?view=servers")}>
              Open MCP servers
            </button>
            <button onClick={() => d.go("mcp-servers?view=tools")}>
              View tools and scans
            </button>
            <SetupGuides />
          </div>
        </Card>
      </>
    );
  }
  const report = reports[d.page.slug];
  if (!report || !summaries) return null;
  const { title, sub, filter, series, metrics } = report;
  const counts = summaries[series];
  return (
    <>
      <MiniMetrics
        items={metrics.map(([label, key]) => [label, fmt(stats[key])])}
      />
      <Card title={title} sub={sub}>
        <div style={{ maxHeight: "18rem", overflowY: "auto" }}>
          <Bars
            items={counts}
            limit={counts.length}
            onClick={(value) =>
              d.set({
                [filter]: d.params.get(filter) === value ? null : value,
                page: null,
              })
            }
          />
        </div>
      </Card>
    </>
  );
}

export default function LiveRecords() {
  const d = useDesk(),
    b = d.data!,
    [auto, A] = useState(false),
    [streamStatus, setStreamStatus] = useState("");
  const followArchives = d.page.slug === "sniffer-dog";
  const filters = d.params.toString();
  useEffect(() => {
    if (!auto) return;
    if (followArchives) {
      const query = new URLSearchParams(filters);
      query.set("mode", "live");
      const url = "/api/snifferdog/stream?" + query.toString();
      let active = true;
      let feed: EventSource;
      const connect = () => {
        const connection = new EventSource(url);
        feed = connection;
        connection.onopen = () => {
          if (active && feed === connection)
            setStreamStatus("Following verified archive updates");
        };
        connection.addEventListener("snapshot", () => {
          if (active && feed === connection) d.refresh();
        });
        const disconnect = () => {
          if (!active || feed !== connection) return;
          active = false;
          feed.close();
          A(false);
          d.liveDisconnected(
            "Archive updates are unavailable. Retry to read the source again.",
          );
        };
        connection.addEventListener("unavailable", disconnect);
        connection.onerror = disconnect;
        connection.addEventListener("renew", () => {
          if (!active || feed !== connection) return;
          feed.close();
          connect();
        });
      };
      connect();
      return () => {
        active = false;
        feed.close();
      };
    }
    const t = setInterval(d.refresh, 5000);
    return () => clearInterval(t);
  }, [auto, d.refresh, d.liveDisconnected, followArchives, filters]);
  const observer =
      [
        "sniffer-dog",
        "runtime-activity",
        "attribution",
        "agent-lineage",
      ].includes(d.page.slug) || !!b.summaries?.archiveActivity,
    authority = d.page.slug === "identity-authorization",
    evidence = ["evidence-audit", "verification"].includes(d.page.slug);
  const gateway = b.meta.source === "VANIAN Gateway",
    gatewayTools =
      d.page.slug === "mcp-servers" && d.params.get("view") === "tools";
  const columns: Column[] = gateway
    ? (gatewayColumns[gatewayTools ? "tools" : d.page.slug] ?? gatewayAgents)
    : observer
      ? [
          ["name", "Observation"],
          ["workload", "Workload"],
          ["kind", "Actor type"],
          ["agent", "Agent binding"],
          ["verification", "Signature"],
          ["mechanism", "Mechanism"],
          ["at", "Collector attestation"],
        ]
      : authority
        ? [
            ["name", "Authority record"],
            ["authorization", "Authorization"],
            ["receipt", "Gateway receipt"],
            ["verdict", "Execution verdict"],
            ["reason", "Evidence limit"],
            ["at", "Assessment time"],
          ]
        : evidence
          ? [
              ["name", "Signed archive"],
              ["observer", "Observer"],
              ["items", "Signed items"],
              ["sensorHealth", "Health statement"],
              ["state", "Integrity"],
              ["at", "Attestation"],
            ]
          : d.page.columns;
  return (
    <div className="stack">
      {(d.page.slug === "sniffer-dog" ||
        (d.page.slug === "home" && b.summaries?.archiveActivity)) && (
        <RuntimeMasthead />
      )}
      {gateway && <GatewayOverview />}
      <Card
        title="Connected evidence source"
        action={
          <button
            className="btn small"
            aria-pressed={auto}
            onClick={() => {
              setStreamStatus("");
              A(!auto);
            }}
          >
            <I n={auto ? "pause" : "refresh"} size={13} />
            {followArchives
              ? auto
                ? "Pause archive updates"
                : "Follow archive updates"
              : auto
                ? "Pause polling"
                : "Poll every 5 seconds"}
          </button>
        }
      >
        {streamStatus && (
          <p className="muted" role="status">
            {streamStatus}
          </p>
        )}
        <DataPairs
          items={[
            ["Source", b.meta.source],
            ["Processing", b.meta.status],
            ["Observation time", stamp(b.meta.asOf, true)],
            ["Verified at", stamp(b.meta.processedAt, true)],
            ["Tenant group", b.meta.group],
          ]}
        />
      </Card>
      {!!b.metrics?.length && (
        <div className="kpi-grid">
          {b.metrics.map((m) => (
            <Kpi key={m.key} m={m} />
          ))}
        </div>
      )}
      {b.summaries?.archiveActivity && (
        <div className="double">
          <Card
            title="Archive observations by day"
            sub="Collector attestation time · select a day to inspect the records"
          >
            <Bars
              items={b.summaries.archiveActivity}
              limit={b.meta.days}
              onClick={(date) => d.go("runtime-activity?day=" + date)}
            />
          </Card>
          <Card
            title="Observation types"
            sub="Counts in the selected signed archive and date range"
          >
            <Bars
              items={b.summaries.recordKinds ?? []}
              onClick={(kind) =>
                d.go("runtime-activity?recordKind=" + encodeURIComponent(kind))
              }
            />
          </Card>
        </div>
      )}
      {!!b.trend?.length && (
        <Card title="AI activity over time" sub={b.meta.source}>
          <TimeChart
            points={b.trend}
            onDay={(at) => d.go("runtime-activity?day=" + at.slice(0, 10))}
          />
        </Card>
      )}
      {b.graph && (
        <Topology
          meta={b.meta}
          nodes={b.graph.nodes}
          edges={b.graph.edges}
          title={
            d.page.slug === "agent-lineage"
              ? "Recorded process lineage"
              : "Signed process observations"
          }
          mode={d.command ? "command" : "light"}
        />
      )}
      {gateway && d.page.slug === "mcp-servers" && (
        <div className="btn-group">
          <button
            className="btn small"
            aria-pressed={!gatewayTools}
            onClick={() => d.go("mcp-servers?view=servers")}
          >
            Servers
          </button>
          <button
            className="btn small"
            aria-pressed={gatewayTools}
            onClick={() => d.go("mcp-servers?view=tools")}
          >
            Tools and scans
          </button>
        </div>
      )}
      <Table
        title={
          gateway
            ? gatewayTools
              ? "Tools and scans"
              : (reportTables[d.page.slug] ?? d.page.title)
            : observer
              ? "Signed runtime observations"
              : authority
                ? "Signed authorizations"
                : evidence
                  ? "Verified archive records"
                  : d.page.title
        }
        columns={columns}
      />
    </div>
  );
}
