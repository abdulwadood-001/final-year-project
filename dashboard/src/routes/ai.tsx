import { createFileRoute } from "@tanstack/react-router";
import { useState } from "react";
import { Bar, BarChart, Cell, ResponsiveContainer, Tooltip, XAxis, YAxis } from "recharts";
import {
  DataTable,
  PageHeader,
  Panel,
  Pills,
  ProtocolTag,
  QueryState,
  StatCard,
  TH,
  timeAgo,
} from "@/components/dashboard/ui";
import { ClassBadge, NarrativeText, RiskMeter, SessionLink } from "@/components/dashboard/ai-views";
import {
  CLASS_LABEL,
  ML_CLASSES,
  pct,
  useAiSummary,
  useNarratives,
  type EvalBlock,
} from "@/lib/ai";
import { pageHead } from "@/lib/head";
import { cn } from "@/lib/utils";

export const Route = createFileRoute("/ai")({
  head: pageHead(
    "AI analysis",
    "Machine-learning classification, novelty detection, risk forecasts and threat narratives.",
  ),
  component: AiPage,
});

type Win = "24" | "168" | "720";
const DEVICE_NAME: Record<string, string> = {
  cctv: "CCTV camera",
  smartlock: "Smart lock",
  sensor: "Industrial sensor",
};

function Confusion({ m }: { m: EvalBlock }) {
  const max = Math.max(1, ...m.confusion.flat());
  return (
    <div className="overflow-x-auto">
      <table className="w-full border-collapse text-[11px]">
        <thead>
          <tr>
            <th className="p-1 text-left font-normal text-muted-foreground">
              true ↓ / predicted →
            </th>
            {ML_CLASSES.map((c) => (
              <th key={c} className="p-1 font-normal text-muted-foreground">
                {CLASS_LABEL[c]}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {m.confusion.map((row, i) => (
            <tr key={i}>
              <td className="p-1 text-muted-foreground">{CLASS_LABEL[ML_CLASSES[i] ?? ""]}</td>
              {row.map((v, j) => (
                <td
                  key={j}
                  className={cn("p-1 text-center font-mono tabular-nums", i === j && "font-bold")}
                  style={{
                    background: `color-mix(in oklab, var(--color-primary) ${Math.round((v / max) * 55)}%, transparent)`,
                  }}
                >
                  {v}
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function AiPage() {
  const [win, setWin] = useState<Win>("24");
  const q = useAiSummary(Number(win));
  const stories = useNarratives(8);
  return (
    <div className="bg-grid min-h-screen p-4 md:p-6">
      <PageHeader
        title="AI analysis"
        subtitle="Module 8: XGBoost attack classifier, Isolation Forest novelty detector, LSTM risk forecast and threat narrator"
        action={
          <Pills
            value={win}
            onChange={setWin}
            options={[
              { value: "24", label: "24 h" },
              { value: "168", label: "7 days" },
              { value: "720", label: "30 days" },
            ]}
          />
        }
      />
      <QueryState q={q} isEmpty={() => false}>
        {(d) => {
          const ev = d.model?.evaluation;
          const scored = d.classes.reduce((a, c) => a + c.sessions, 0);
          const anomalous = d.classes.reduce((a, c) => a + c.anomalous, 0);
          const disagree = d.classes.reduce((a, c) => a + c.disagree_with_rules, 0);
          return (
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
                <StatCard label="Sessions classified" value={scored} hint={`last ${win} h`} />
                <StatCard
                  label="Novel (anomalous)"
                  value={anomalous}
                  tone={anomalous ? "critical" : "default"}
                />
                <StatCard
                  label="Model ≠ rules"
                  value={disagree}
                  hint="sessions where the two disagree"
                />
                <StatCard
                  label="Model accuracy"
                  value={ev ? pct(ev.xgboost.accuracy, 1) : "not trained"}
                  hint={
                    ev
                      ? `macro F1 ${ev.xgboost.macro_f1.toFixed(3)} · ${ev.folds}-fold CV`
                      : "run the ml-train job"
                  }
                  tone={ev ? "ok" : "default"}
                />
              </div>

              <div className="grid gap-4 lg:grid-cols-3">
                {["cctv", "smartlock", "sensor"].map((dev) => (
                  <Panel
                    key={dev}
                    title={DEVICE_NAME[dev] ?? dev}
                    subtitle="predicted risk for the next 6 hours"
                  >
                    <RiskMeter r={d.risk.find((r) => r.device === dev)} />
                  </Panel>
                ))}
              </div>

              <div className="grid gap-4 lg:grid-cols-2">
                <Panel title="Daily threat briefing" subtitle="AI threat summary (FR-DB-05)">
                  <NarrativeText n={d.briefing} />
                </Panel>
                <Panel title="Sessions by predicted class" subtitle={`last ${win} h`}>
                  {d.classes.length === 0 ? (
                    <p className="text-xs text-muted-foreground">No session scored yet.</p>
                  ) : (
                    <div className="h-56">
                      <ResponsiveContainer width="100%" height="100%">
                        <BarChart data={d.classes} layout="vertical" margin={{ left: 30 }}>
                          <XAxis type="number" tick={{ fontSize: 11 }} allowDecimals={false} />
                          <YAxis
                            type="category"
                            dataKey="label"
                            width={110}
                            tick={{ fontSize: 11 }}
                            tickFormatter={(v: string) => CLASS_LABEL[v] ?? v}
                          />
                          <Tooltip
                            cursor={{ fill: "transparent" }}
                            contentStyle={{ fontSize: 12 }}
                          />
                          <Bar dataKey="sessions" radius={[0, 4, 4, 0]}>
                            {d.classes.map((c) => (
                              <Cell
                                key={c.label}
                                fill={
                                  c.label === "normal"
                                    ? "var(--color-muted-foreground)"
                                    : "var(--color-primary)"
                                }
                              />
                            ))}
                          </Bar>
                        </BarChart>
                      </ResponsiveContainer>
                    </div>
                  )}
                </Panel>
              </div>

              <Panel
                title="Most unusual sessions"
                subtitle="Isolation Forest novelty score – candidates for manual review"
              >
                {d.top_anomalies.length === 0 ? (
                  <p className="text-xs text-muted-foreground">Nothing scored yet.</p>
                ) : (
                  <DataTable
                    head={
                      <>
                        <TH>Session</TH>
                        <TH>When</TH>
                        <TH>Source</TH>
                        <TH>Protocol</TH>
                        <TH>Classifier</TH>
                        <TH>Novelty</TH>
                      </>
                    }
                  >
                    {d.top_anomalies.map((r) => (
                      <tr key={r.session_id} className="border-t">
                        <td className="px-3 py-2">
                          <SessionLink id={r.session_id} />
                        </td>
                        <td className="px-3 py-2 text-xs text-muted-foreground">{timeAgo(r.ts)}</td>
                        <td className="px-3 py-2 font-mono text-xs">{r.ip}</td>
                        <td className="px-3 py-2">
                          <ProtocolTag protocol={r.protocol} />
                        </td>
                        <td className="px-3 py-2">
                          <ClassBadge r={r} />
                        </td>
                        <td className="px-3 py-2 font-mono text-xs tabular-nums">
                          {r.anomaly.toFixed(2)}
                        </td>
                      </tr>
                    ))}
                  </DataTable>
                )}
              </Panel>

              <Panel
                title="Latest incident reports"
                subtitle="Generated for HIGH and CRITICAL sessions"
              >
                <QueryState q={stories} empty="No incident report yet.">
                  {(list) => (
                    <div className="space-y-5">
                      {list.map((n) => (
                        <div key={n.id} className="border-b pb-4 last:border-0 last:pb-0">
                          <p className="mb-1 text-xs">
                            Session {n.ref ? <SessionLink id={n.ref} /> : "—"}
                          </p>
                          <NarrativeText n={n} />
                        </div>
                      ))}
                    </div>
                  )}
                </QueryState>
              </Panel>

              {ev && (
                <Panel
                  title="Model evaluation"
                  subtitle={`version ${ev.version} · ${ev.sessions_labelled} labelled sessions · ${ev.cv}`}
                >
                  <div className="grid gap-4 lg:grid-cols-3">
                    {(
                      [
                        ["XGBoost", ev.xgboost],
                        ["XGBoost without rule features", ev.xgboost_without_rule_features],
                        ["Rule engine (baseline)", ev.rule_baseline],
                      ] as const
                    ).map(([name, m]) => (
                      <StatCard
                        key={name}
                        label={name}
                        value={pct(m.accuracy, 1)}
                        hint={`macro F1 ${m.macro_f1.toFixed(3)}`}
                      />
                    ))}
                  </div>
                  <div className="mt-5 grid gap-6 lg:grid-cols-2">
                    <Confusion m={ev.xgboost} />
                    <div className="text-xs leading-relaxed text-muted-foreground">
                      <p>
                        Inference {ev.inference_latency_ms} ms per session (target &lt; 100 ms).
                        Novelty alert threshold {d.model?.anomaly_threshold}. LSTM forecast error{" "}
                        {ev.forecaster["mae_events_per_hour"]} events/h vs{" "}
                        {ev.forecaster["naive_last_hour_mae"]} for “same as last hour”.
                      </p>
                      <p className="mt-2">
                        Most useful features:{" "}
                        {ev.top_features
                          .slice(0, 8)
                          .map((f) => f[0])
                          .join(", ")}
                        .
                      </p>
                      <p className="mt-2">
                        Labels come from simulator ground truth
                        {ev.hand_labelled ? " and hand labelling" : ""}, not from the rules; folds
                        never share a source IP.
                      </p>
                    </div>
                  </div>
                </Panel>
              )}
            </div>
          );
        }}
      </QueryState>
    </div>
  );
}
