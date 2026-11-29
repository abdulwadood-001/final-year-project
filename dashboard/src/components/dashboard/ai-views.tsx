import { Link } from "@tanstack/react-router";
import { Bot, Sparkles } from "lucide-react";
import { cn } from "@/lib/utils";
import { CLASS_LABEL, pct, type MlResult, type Narrative, type Risk } from "@/lib/ai";
import { SeverityBadge, timeAgo } from "./ui";

export function ClassBadge({
  r,
}: {
  r: Pick<MlResult, "label" | "confidence" | "anomaly"> | null | undefined;
}) {
  if (!r) return <span className="text-xs text-muted-foreground">not scored yet</span>;
  return (
    <span className="inline-flex flex-wrap items-center gap-1.5">
      <span
        className={cn(
          "rounded border px-1.5 py-0.5 text-[11px] font-medium",
          r.label === "normal"
            ? "border-border text-muted-foreground"
            : "border-primary/40 bg-primary/10 text-primary",
        )}
      >
        {CLASS_LABEL[r.label] ?? r.label} · {pct(r.confidence)}
      </span>
      {r.anomaly >= 0.8 && (
        <span className="rounded border border-sev-high/40 bg-sev-high/10 px-1.5 py-0.5 text-[11px] text-sev-high">
          novel {r.anomaly.toFixed(2)}
        </span>
      )}
    </span>
  );
}

export function NarrativeText({ n }: { n: Narrative | null | undefined }) {
  if (!n) return <p className="text-xs text-muted-foreground">No report yet.</p>;
  const llm = n.source.startsWith("llm:");
  return (
    <div>
      <div className="mb-2 flex items-center gap-2 text-[11px] text-muted-foreground">
        {llm ? <Sparkles className="size-3.5 text-primary" /> : <Bot className="size-3.5" />}
        {llm ? `written by ${n.source.slice(4)}` : "template report (no language model reachable)"}
        <span>· {timeAgo(n.ts)}</span>
        {n.severity && <SeverityBadge level={n.severity} />}
      </div>
      {n.text.split(/\n\s*\n/).map((p, i) => (
        <p key={i} className="mb-2 text-sm leading-relaxed text-foreground/90">
          {p}
        </p>
      ))}
    </div>
  );
}

const LEVEL: Record<string, string> = {
  CRITICAL: "text-sev-critical",
  HIGH: "text-sev-high",
  MEDIUM: "text-sev-medium",
  LOW: "text-primary",
};

export function RiskMeter({ r, compact = false }: { r: Risk | undefined; compact?: boolean }) {
  if (!r) return <p className="text-xs text-muted-foreground">risk score not computed yet</p>;
  return (
    <div>
      <div className="flex items-baseline gap-2">
        <span className={cn("font-mono text-2xl font-bold tabular-nums", LEVEL[r.level])}>
          {r.score}
        </span>
        <span className="text-xs text-muted-foreground">/ 100 risk · {r.level}</span>
      </div>
      <div className="mt-1.5 h-1.5 overflow-hidden rounded bg-muted">
        <div
          className={cn(
            "h-full rounded",
            r.level === "CRITICAL"
              ? "bg-sev-critical"
              : r.level === "HIGH"
                ? "bg-sev-high"
                : r.level === "MEDIUM"
                  ? "bg-sev-medium"
                  : "bg-primary",
          )}
          style={{ width: `${Math.max(2, r.score)}%` }}
        />
      </div>
      <ul
        className={cn(
          "mt-2 space-y-0.5 text-[11px] text-muted-foreground",
          compact && "line-clamp-2",
        )}
      >
        {r.factors.map((f) => (
          <li key={f}>· {f}</li>
        ))}
      </ul>
      {!compact && (
        <p className="mt-1 text-[10px] text-muted-foreground/70">
          {r.model === "lstm" ? "LSTM forecast" : "trend only (no forecaster)"} · updated{" "}
          {timeAgo(r.ts)}
        </p>
      )}
    </div>
  );
}

export function SessionLink({ id }: { id: string }) {
  return (
    <Link
      to="/sessions/$sessionId"
      params={{ sessionId: id }}
      className="font-mono text-xs text-primary hover:underline"
    >
      {id.slice(0, 8)}
    </Link>
  );
}
