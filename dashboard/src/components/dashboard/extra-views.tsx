// Panels added for the final milestone: engagement KPIs (FR-AD-10), country statistics
// (FR-DB-02) and the "data is stale" banner (NFR-R-04).
import { useQuery } from "@tanstack/react-query";
import { AlertTriangle } from "lucide-react";
import { api } from "@/lib/api";
import { Panel, QueryState, StatCard } from "./ui";

type Kpi = {
  hours: number;
  targets: { avg_duration_s: number; avg_unique_commands: number };
  by_protocol: {
    protocol: string;
    sessions: number;
    avg_duration_s: number;
    avg_unique_commands: number;
    pct_over_30s: number;
    pct_5_commands: number;
  }[];
  total: { sessions: number; avg_duration_s?: number; avg_unique_commands?: number };
};
type Country = {
  country: string;
  country_code: string;
  demo: boolean;
  ips: number;
  events: number;
};

export function KpiPanel() {
  const q = useQuery({
    queryKey: ["kpi"],
    queryFn: () => api<Kpi>("/kpi?hours=168"),
    refetchInterval: 60_000,
  });
  return (
    <Panel
      title="Engagement KPIs"
      subtitle="Shell sessions after a successful login, last 7 days (targets: ≥ 30 s, ≥ 5 commands)"
    >
      <QueryState q={q} isEmpty={(d) => !d.total.sessions} empty="No shell session yet.">
        {(d) => (
          <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
            <StatCard label="Shell sessions" value={d.total.sessions} />
            <StatCard
              label="Avg. duration"
              value={`${Number(d.total.avg_duration_s ?? 0).toFixed(0)} s`}
              tone={Number(d.total.avg_duration_s) >= d.targets.avg_duration_s ? "ok" : "default"}
              hint={`target ≥ ${d.targets.avg_duration_s} s`}
            />
            <StatCard
              label="Avg. unique commands"
              value={Number(d.total.avg_unique_commands ?? 0).toFixed(1)}
              tone={
                Number(d.total.avg_unique_commands) >= d.targets.avg_unique_commands
                  ? "ok"
                  : "default"
              }
              hint={`target ≥ ${d.targets.avg_unique_commands}`}
            />
            <StatCard
              compact
              label="By protocol"
              value={d.by_protocol
                .map(
                  (p) =>
                    `${p.protocol}: ${Number(p.avg_duration_s).toFixed(0)} s, ${Number(p.avg_unique_commands).toFixed(1)} cmd`,
                )
                .join(" · ")}
            />
          </div>
        )}
      </QueryState>
    </Panel>
  );
}

export function CountryTable() {
  const q = useQuery({
    queryKey: ["countries"],
    queryFn: () => api<Country[]>("/countries"),
    refetchInterval: 60_000,
  });
  return (
    <Panel title="Countries" subtitle="Attack sources by country (GeoIP)">
      <QueryState q={q} empty="No located attackers yet.">
        {(rows) => {
          const max = Math.max(1, ...rows.map((r) => Number(r.events)));
          return (
            <div className="space-y-1.5">
              {rows.slice(0, 10).map((r) => (
                <div key={r.country_code + r.country} className="text-xs">
                  <div className="flex justify-between gap-2">
                    <span>
                      {r.country} <span className="text-muted-foreground">({r.country_code})</span>
                      {r.demo && <span className="ml-1 text-[10px] text-sev-medium">DEMO</span>}
                    </span>
                    <span className="font-mono tabular-nums text-muted-foreground">
                      {r.ips} IP · {Number(r.events).toLocaleString()} events
                    </span>
                  </div>
                  <div className="mt-0.5 h-1 rounded bg-muted">
                    <div
                      className="h-full rounded bg-primary"
                      style={{ width: `${(100 * Number(r.events)) / max}%` }}
                    />
                  </div>
                </div>
              ))}
            </div>
          );
        }}
      </QueryState>
    </Panel>
  );
}

/** Shown when the API stopped answering: the page keeps the last data and says how old it is. */
export function StaleBanner({ isError, updatedAt }: { isError: boolean; updatedAt: number }) {
  if (!isError || !updatedAt) return null;
  const mins = Math.max(0, Math.round((Date.now() - updatedAt) / 60000));
  return (
    <div className="mb-4 flex items-center gap-2 rounded-md border border-sev-high/40 bg-sev-high/10 px-3 py-2 text-xs text-sev-high">
      <AlertTriangle className="size-3.5" />
      The backend is not answering – showing data from{" "}
      {mins === 0 ? "less than a minute" : `${mins} min`} ago.
    </div>
  );
}
