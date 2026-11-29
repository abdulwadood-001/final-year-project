// Module 8 (AI) data: classifier results, novelty scores, narratives, device risk.
import { useQuery } from "@tanstack/react-query";
import { api } from "./api";

export const ML_CLASSES = [
  "malware_delivery",
  "botnet_c2",
  "protocol_exploit",
  "brute_force",
  "port_scan",
  "normal",
] as const;

export const CLASS_LABEL: Record<string, string> = {
  malware_delivery: "Malware delivery",
  botnet_c2: "Botnet C2",
  protocol_exploit: "Protocol exploit",
  brute_force: "Brute force",
  port_scan: "Port scan",
  normal: "Normal",
};

export type ClassMetrics = { precision: number; recall: number; f1: number; support: number };
export type EvalBlock = {
  n: number;
  accuracy: number;
  macro_f1: number;
  per_class: Record<string, ClassMetrics>;
  confusion: number[][];
};
export type Evaluation = {
  version: string;
  trained_at: string;
  sessions_total: number;
  sessions_labelled: number;
  hand_labelled: number;
  class_counts: Record<string, number>;
  folds: number;
  cv: string;
  xgboost: EvalBlock;
  xgboost_without_rule_features: EvalBlock;
  rule_baseline: EvalBlock;
  isolation_forest: { threshold: number; unseen_class_auc: Record<string, number> };
  forecaster: Record<string, number>;
  inference_latency_ms: number;
  top_features: [string, number][];
};
export type ModelInfo = {
  version: string;
  classes: string[];
  anomaly_threshold: number;
  evaluation: Evaluation;
} | null;

export type MlResult = {
  session_id: string;
  ts: string;
  ip: string;
  device: string;
  protocol: string;
  label: string;
  confidence: number;
  probs?: Record<string, number>;
  anomaly: number;
  is_anomaly?: boolean;
  rule_label?: string | null;
  model_version?: string;
};
export type Narrative = {
  id?: number;
  ts: string;
  scope?: string;
  ref?: string;
  severity?: string;
  text: string;
  source: string;
};
export type Risk = {
  device: string;
  ts: string;
  score: number;
  level: string;
  forecast: number[] | null;
  factors: string[];
  parts: Record<string, number>;
  model: string;
};
export type AiSummary = {
  hours: number;
  classes: {
    label: string;
    sessions: number;
    avg_confidence: number;
    anomalous: number;
    disagree_with_rules: number;
  }[];
  model: ModelInfo;
  risk: Risk[];
  briefing: Narrative | null;
  top_anomalies: MlResult[];
};

export const useAiSummary = (hours = 24) =>
  useQuery({
    queryKey: ["ai", hours],
    queryFn: () => api<AiSummary>(`/ai/summary?hours=${hours}`),
    refetchInterval: 30_000,
  });
export const useNarratives = (limit = 10) =>
  useQuery({
    queryKey: ["narratives", limit],
    queryFn: () => api<Narrative[]>(`/ai/narratives?scope=session&limit=${limit}`),
    refetchInterval: 30_000,
  });
export const useMlResults = (params: string) =>
  useQuery({
    queryKey: ["mlresults", params],
    queryFn: () => api<MlResult[]>(`/ml/results?${params}`),
    refetchInterval: 30_000,
  });
export const useRisk = () =>
  useQuery({
    queryKey: ["risk"],
    queryFn: () => api<Risk[]>("/risk"),
    refetchInterval: 60_000,
  });

export const pct = (v: number | null | undefined, digits = 0) =>
  v == null ? "—" : `${(v * 100).toFixed(digits)}%`;
