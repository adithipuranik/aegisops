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
  description: string;
  detected_at: string;
}

export interface ThreatHistoryResponse {
  total_records: number;
  returned_records: number;
  threat_history: ThreatHistoryRecord[];
}

async function fetchFromAPI<T>(
  endpoint: string
): Promise<T> {
  const response = await fetch(`${API_BASE_URL}${endpoint}`);

  if (!response.ok) {
    const errorText = await response.text();

    throw new Error(
      `API Error ${response.status}: ${errorText}`
    );
  }

  return response.json() as Promise<T>;
}

export async function getNetworkFlows(
  filters: NetworkFlowFilters = {}
): Promise<NetworkFlow[]> {
  const params = new URLSearchParams();

  if (filters.protocol) {
    params.append("protocol", filters.protocol);
  }

  if (filters.source_ip) {
    params.append("source_ip", filters.source_ip);
  }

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

  if (severity) {
    params.append("severity", severity);
  }

  const queryString = params.toString();

  return fetchFromAPI<ThreatHistoryResponse>(
    `/api/v1/threat-detection/history${
      queryString ? `?${queryString}` : ""
    }`
  );
}