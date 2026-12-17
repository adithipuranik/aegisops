
const API_BASE_URL =
  import.meta.env.VITE_API_BASE_URL || "http://127.0.0.1:8000";

export interface NetworkFlow {
  id: number;
  source_ip: string;
  destination_ip: string;
  source_port: number | null;
  destination_port: number | null;
  protocol: string;
  flow_duration: number;
  total_forward_packets: number;
  total_backward_packets: number;
  total_forward_bytes: number;
  total_backward_bytes: number;
  timestamp: string;
}

export interface NetworkFlowStats {
  total_flows: number;
  unique_source_ips: number;
  unique_destination_ips: number;
  total_bytes: number;
  average_flow_duration: number;
  protocol_counts: Record<string, number>;
}

export interface NetworkFlowFilters {
  protocol?: string;
  source_ip?: string;
  destination_ip?: string;
  skip?: number;
  limit?: number;
}

export type ThreatSeverity =
  | "LOW"
  | "MEDIUM"
  | "HIGH"
  | "CRITICAL";

export interface ThreatHistoryRecord {
  id: number;
  flow_id: number;
  rule_id: string;
  threat_type: string;
  severity: ThreatSeverity;
  risk_score: number;
  description: string;
  detected_at: string;
}

export interface ThreatHistoryResponse {
  total_records: number;
  returned_records: number;
  threat_history: ThreatHistoryRecord[];
}

export interface ThreatSeverityAnalytics {
  total_threats: number;
  severity_counts: Record<ThreatSeverity, number>;
  average_risk_score: number;
  maximum_risk_score: number;
}

export interface ThreatRuleAnalyticsRecord {
  rule_id: string;
  threat_type: string;
  total_detections: number;
  average_risk_score: number;
  maximum_risk_score: number;
}

export interface ThreatRuleAnalyticsResponse {
  total_rules_triggered: number;
  rule_statistics: ThreatRuleAnalyticsRecord[];
}

export interface ThreatTrendAnalyticsRecord {
  date: string;
  LOW: number;
  MEDIUM: number;
  HIGH: number;
  CRITICAL: number;
  total_threats: number;
}

export interface ThreatTrendAnalyticsResponse {
  total_days_with_threats: number;
  daily_trends: ThreatTrendAnalyticsRecord[];
}

export interface AnomalyModelStatus {
  model_available: boolean;
  model?: string;
  training_samples?: number;
  contamination?: number;
  trained_at?: string;
  message?: string;
}

export interface AnomalyTrainingResponse {
  message: string;
  model: string;
  training_samples: number;
  contamination: number;
  model_path: string;
  trained_at: string;
}

export interface AnomalyResult {
  flow_id: number;
  source_ip: string;
  destination_ip: string;
  protocol: string;
  prediction: "ANOMALY" | "NORMAL";
  anomaly_score: number;
}

export interface AnomalyAnalysisResponse {
  model: string;
  total_flows_analyzed: number;
  total_anomalies_detected: number;
  total_normal_flows: number;
  contamination: number;
  model_trained_at: string;
  results: AnomalyResult[];
}

async function fetchFromAPI<T>(
  endpoint: string,
  options?: RequestInit
): Promise<T> {
  const response = await fetch(
    `${API_BASE_URL}${endpoint}`,
    options
  );

  if (!response.ok) {
    const errorText = await response.text();
    throw new Error(`API Error ${response.status}: ${errorText}`);
  }

  return response.json() as Promise<T>;
}

export async function getNetworkFlows(
  filters: NetworkFlowFilters = {}
): Promise<NetworkFlow[]> {
  const params = new URLSearchParams();

  if (filters.protocol) params.append("protocol", filters.protocol);
  if (filters.source_ip) params.append("source_ip", filters.source_ip);
  if (filters.destination_ip) {
    params.append("destination_ip", filters.destination_ip);
  }

  params.append("skip", String(filters.skip ?? 0));
  params.append("limit", String(filters.limit ?? 100));

  return fetchFromAPI<NetworkFlow[]>(
    `/api/v1/network-flows/?${params.toString()}`
  );
}

export async function getNetworkFlowStats(): Promise<NetworkFlowStats> {
  return fetchFromAPI<NetworkFlowStats>(
    "/api/v1/network-flows/stats"
  );
}

export async function getThreatHistory(
  severity?: ThreatSeverity
): Promise<ThreatHistoryResponse> {
  const params = new URLSearchParams();

  if (severity) params.append("severity", severity);

  const queryString = params.toString();

  return fetchFromAPI<ThreatHistoryResponse>(
    `/api/v1/threat-detection/history${queryString ? `?${queryString}` : ""}`
  );
}

export async function getThreatSeverityAnalytics(): Promise<ThreatSeverityAnalytics> {
  return fetchFromAPI<ThreatSeverityAnalytics>(
    "/api/v1/threat-detection/analytics/severity"
  );
}

export async function getThreatRuleAnalytics(): Promise<ThreatRuleAnalyticsResponse> {
  return fetchFromAPI<ThreatRuleAnalyticsResponse>(
    "/api/v1/threat-detection/analytics/rules"
  );
}

export async function getThreatTrendAnalytics(): Promise<ThreatTrendAnalyticsResponse> {
  return fetchFromAPI<ThreatTrendAnalyticsResponse>(
    "/api/v1/threat-detection/analytics/trends"
  );
}

export async function downloadThreatHistoryCSV(): Promise<void> {
  const response = await fetch(
    `${API_BASE_URL}/api/v1/threat-detection/export/csv`
  );

  if (!response.ok) {
    const errorText = await response.text();
    throw new Error(`CSV Export Error ${response.status}: ${errorText}`);
  }

  const blob = await response.blob();
  const objectUrl = URL.createObjectURL(blob);
  const link = document.createElement("a");

  link.href = objectUrl;
  link.download = "aegisops_threat_history.csv";

  document.body.appendChild(link);
  link.click();
  link.remove();

  URL.revokeObjectURL(objectUrl);
}

// ML ANOMALY DETECTION API

export async function getAnomalyModelStatus(): Promise<AnomalyModelStatus> {
  return fetchFromAPI<AnomalyModelStatus>(
    "/api/v1/anomaly-detection/status"
  );
}

export async function trainAnomalyModel(
  contamination = 0.05
): Promise<AnomalyTrainingResponse> {
  return fetchFromAPI<AnomalyTrainingResponse>(
    `/api/v1/anomaly-detection/train?contamination=${contamination}`,
    { method: "POST" }
  );
}

export async function analyzeNetworkAnomalies(): Promise<AnomalyAnalysisResponse> {
  return fetchFromAPI<AnomalyAnalysisResponse>(
    "/api/v1/anomaly-detection/analyze"
  );
}