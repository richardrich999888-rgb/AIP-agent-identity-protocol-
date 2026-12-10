"use client";
import { useState, useEffect } from "react";
import { useDesk } from "./context";
import { RuntimeMasthead } from "./visual/RuntimeMasthead";
import { Topology } from "./visual/Topology";
import { Bars, TimeChart } from "./charts";
import { Card, Kpi } from "./Home";
import { I, DataPairs, stamp, Badge } from "./primitives";
import { Table } from "./Table";
import type { Column } from "../types";
const gatewayColumns: Record<string, Column[]> = {
  "identity-authorization": [
    ["name", "Target"],
    ["agent", "Agent identity"],
    ["state", "Decision"],
    ["authorization", "Authorization reference"],
    ["reason", "Reason"],
    ["at", "Decision time"],
  ],
  "evidence-audit": [
    ["name", "Target"],
    ["phase", "Receipt"],
    ["decisionId", "Decision ID"],
    ["digest", "Signed digest"],
    ["state", "Signature"],
    ["at", "Issued"],
  ],
  "mcp-servers": [
    ["name", "Server"],
    ["tools", "Tools"],
    ["clean", "Clean"],
    ["findings", "With findings"],
    ["pending", "Awaiting scan"],
    ["at", "Last listed"],
  ],
  tools: [
    ["name", "Tool"],
    ["server", "Server"],
    ["scan", "Scan verdict"],
    ["ruleHits", "Rule hits"],
    ["fingerprint", "Fingerprint"],
    ["at", "Last listed"],
  ],
  policies: [
    ["name", "Signed policy"],
    ["state", "Activation"],
    ["rules", "Rules"],
    ["approvedCleanOnly", "Clean approval required"],
    ["digest", "Digest"],
    ["at", "Signed"],
  ],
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
              : d.page.title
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
