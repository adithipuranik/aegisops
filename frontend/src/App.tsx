import MLAnomalyPanel from "./components/MLAnomalyPanel";
import { useCallback, useEffect, useState } from "react";
import {
  Activity,
  AlertCircle,
  ArrowDownToLine,
  BarChart3,
  ArrowLeft,
  ArrowRight,
  Bell,
  CircleDot,
  Database,
  Filter,
  Globe,
  LayoutDashboard,
  LoaderCircle,
  Network,
  RefreshCw,
  Search,
  Shield,
  ShieldAlert,
  ShieldCheck,
  Clock3,
  Wifi,
} from "lucide-react";

import {
  getNetworkFlows,
  getNetworkFlowStats,
  getThreatHistory,
  getThreatSeverityAnalytics,
  getThreatRuleAnalytics,
  getThreatTrendAnalytics,
  downloadThreatHistoryCSV,
  type ThreatSeverityAnalytics,
  type ThreatRuleAnalyticsResponse,
  type ThreatTrendAnalyticsResponse,
  type NetworkFlow,
  type NetworkFlowStats,
  type ThreatHistoryRecord,
  type ThreatSeverity,
} from "./services/api";

const initialStats: NetworkFlowStats = {
  total_flows: 0,
  unique_source_ips: 0,
  unique_destination_ips: 0,
  total_bytes: 0,
  average_flow_duration: 0,
  protocol_counts: {},
};

function formatNumber(value: number): string {
  return new Intl.NumberFormat("en-US").format(value);
}

function formatBytes(bytes: number): string {
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) {
    return `${(bytes / 1024).toFixed(2)} KB`;
  }
  if (bytes < 1024 * 1024 * 1024) {
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  }
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function formatTimestamp(timestamp: string): string {
  const date = new Date(timestamp);

  if (Number.isNaN(date.getTime())) {
    return timestamp;
  }

  return date.toLocaleString();
}

function getProtocolColor(protocol: string): string {
  switch (protocol.toUpperCase()) {
    case "TCP":
      return "border-blue-500/30 bg-blue-500/10 text-blue-400";
    case "UDP":
      return "border-purple-500/30 bg-purple-500/10 text-purple-400";
    case "ICMP":
      return "border-amber-500/30 bg-amber-500/10 text-amber-400";
    default:
      return "border-slate-500/30 bg-slate-500/10 text-slate-400";
  }
}

function getSeverityColor(severity: ThreatSeverity): string {
  switch (severity) {
    case "CRITICAL":
      return "border-red-500/30 bg-red-500/10 text-red-400";
    case "HIGH":
      return "border-orange-500/30 bg-orange-500/10 text-orange-400";
    case "MEDIUM":
      return "border-amber-500/30 bg-amber-500/10 text-amber-400";
    case "LOW":
      return "border-blue-500/30 bg-blue-500/10 text-blue-400";
    default:
      return "border-slate-500/30 bg-slate-500/10 text-slate-400";
  }
}

function MetricCard({
  title,
  value,
  description,
  icon: Icon,
}: {
  title: string;
  value: string;
  description: string;
  icon: typeof Activity;
}) {
  return (
    <div className="rounded-xl border border-slate-800 bg-slate-900/70 p-5">
      <div className="flex items-center justify-between">
        <p className="text-sm text-slate-400">{title}</p>
        <div className="rounded-lg bg-cyan-500/10 p-2">
          <Icon size={18} className="text-cyan-400" />
        </div>
      </div>

      <p className="mt-4 text-2xl font-semibold tracking-tight text-white">
        {value}
      </p>

      <p className="mt-2 text-xs text-slate-500">
        {description}
      </p>
    </div>
  );
}

export default function App() {
  const [stats, setStats] =
    useState<NetworkFlowStats>(initialStats);

  const [flows, setFlows] = useState<NetworkFlow[]>([]);

  const [protocol, setProtocol] = useState("");
  const [sourceIP, setSourceIP] = useState("");
  const [destinationIP, setDestinationIP] = useState("");

  const [appliedProtocol, setAppliedProtocol] = useState("");
  const [appliedSourceIP, setAppliedSourceIP] = useState("");
  const [appliedDestinationIP, setAppliedDestinationIP] =
    useState("");

  const [loading, setLoading] = useState(true);
  const [refreshing, setRefreshing] = useState(false);
  const [error, setError] = useState("");

  const [skip, setSkip] = useState(0);
  const limit = 10;

  const [threats, setThreats] = useState<ThreatHistoryRecord[]>([]);
  const [threatLoading, setThreatLoading] = useState(true);
  const [threatRefreshing, setThreatRefreshing] = useState(false);
  const [threatError, setThreatError] = useState("");
  const [severityFilter, setSeverityFilter] =
    useState<ThreatSeverity | "ALL">("ALL");

  const [severityAnalytics, setSeverityAnalytics] =
    useState<ThreatSeverityAnalytics | null>(null);
  const [ruleAnalytics, setRuleAnalytics] =
    useState<ThreatRuleAnalyticsResponse | null>(null);
  const [trendAnalytics, setTrendAnalytics] =
    useState<ThreatTrendAnalyticsResponse | null>(null);
  const [analyticsLoading, setAnalyticsLoading] = useState(true);
  const [analyticsError, setAnalyticsError] = useState("");
  const [csvDownloading, setCsvDownloading] = useState(false);
  const [csvError, setCsvError] = useState("");

  const loadDashboard = useCallback(
    async (isRefresh = false) => {
      if (isRefresh) {
        setRefreshing(true);
      } else {
        setLoading(true);
      }

      setError("");

      try {
        const [statsData, flowsData] = await Promise.all([
          getNetworkFlowStats(),
          getNetworkFlows({
            protocol: appliedProtocol || undefined,
            source_ip: appliedSourceIP || undefined,
            destination_ip:
              appliedDestinationIP || undefined,
            skip,
            limit,
          }),
        ]);

        setStats(statsData);
        setFlows(flowsData);
      } catch (err) {
        setError(
          err instanceof Error
            ? err.message
            : "Unable to connect to the AegisOps backend."
        );
      } finally {
        setLoading(false);
        setRefreshing(false);
      }
    },
    [
      appliedProtocol,
      appliedSourceIP,
      appliedDestinationIP,
      skip,
    ]
  );

  useEffect(() => {
    void loadDashboard();
  }, [loadDashboard]);

  const loadThreatHistory = useCallback(
    async (isRefresh = false) => {
      if (isRefresh) {
        setThreatRefreshing(true);
      } else {
        setThreatLoading(true);
      }

      setThreatError("");

      try {
        const response = await getThreatHistory();
        setThreats(response.threat_history);
      } catch (err) {
        setThreatError(
          err instanceof Error
            ? err.message
            : "Unable to load threat history."
        );
      } finally {
        setThreatLoading(false);
        setThreatRefreshing(false);
      }
    },
    []
  );

  useEffect(() => {
    void loadThreatHistory();
  }, [loadThreatHistory]);

  const loadThreatAnalytics = useCallback(async () => {
    setAnalyticsLoading(true);
    setAnalyticsError("");

    try {
      const [severityData, ruleData, trendData] = await Promise.all([
        getThreatSeverityAnalytics(),
        getThreatRuleAnalytics(),
        getThreatTrendAnalytics(),
      ]);

      setSeverityAnalytics(severityData);
      setRuleAnalytics(ruleData);
      setTrendAnalytics(trendData);
    } catch (err) {
      setAnalyticsError(
        err instanceof Error
          ? err.message
          : "Unable to load threat analytics."
      );
    } finally {
      setAnalyticsLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadThreatAnalytics();
  }, [loadThreatAnalytics]);

  async function handleCSVExport() {
    setCsvDownloading(true);
    setCsvError("");

    try {
      await downloadThreatHistoryCSV();
    } catch (err) {
      setCsvError(
        err instanceof Error
          ? err.message
          : "Unable to export threat history."
      );
    } finally {
      setCsvDownloading(false);
    }
  }

  function applyFilters(event: React.FormEvent<HTMLFormElement>) {
    event.preventDefault();

    setSkip(0);
    setAppliedProtocol(protocol.trim().toUpperCase());
    setAppliedSourceIP(sourceIP.trim());
    setAppliedDestinationIP(destinationIP.trim());
  }

  function clearFilters() {
    setProtocol("");
    setSourceIP("");
    setDestinationIP("");

    setAppliedProtocol("");
    setAppliedSourceIP("");
    setAppliedDestinationIP("");

    setSkip(0);
  }

  function goToPreviousPage() {
    setSkip((current) => Math.max(0, current - limit));
  }

  function goToNextPage() {
    if (flows.length === limit) {
      setSkip((current) => current + limit);
    }
  }

  const hasFilters =
    appliedProtocol ||
    appliedSourceIP ||
    appliedDestinationIP;

  const criticalThreats = threats.filter(
    (threat) => threat.severity === "CRITICAL"
  ).length;

  const highThreats = threats.filter(
    (threat) => threat.severity === "HIGH"
  ).length;

  const mediumThreats = threats.filter(
    (threat) => threat.severity === "MEDIUM"
  ).length;

  const lowThreats = threats.filter(
    (threat) => threat.severity === "LOW"
  ).length;

  const filteredThreats =
    severityFilter === "ALL"
      ? threats
      : threats.filter(
          (threat) => threat.severity === severityFilter
        );

  return (
    <div className="min-h-screen bg-[#070b14] text-slate-200">
      <div className="flex min-h-screen">
        {/* SIDEBAR */}

        <aside className="hidden w-64 shrink-0 border-r border-slate-800 bg-[#0b111d] p-5 lg:flex lg:flex-col">
          <div className="flex items-center gap-3">
            <div className="rounded-xl bg-cyan-500/10 p-2.5">
              <Shield className="text-cyan-400" size={25} />
            </div>

            <div>
              <h1 className="text-lg font-bold tracking-wide text-white">
                AegisOps
              </h1>
              <p className="text-xs text-slate-500">
                Network Security Platform
              </p>
            </div>
          </div>

          <div className="mt-10">
            <p className="mb-3 px-3 text-xs font-semibold uppercase tracking-widest text-slate-600">
              Workspace
            </p>

            <nav className="space-y-2">
              <div className="flex items-center gap-3 rounded-lg border border-cyan-500/20 bg-cyan-500/10 px-3 py-3 text-cyan-400">
                <LayoutDashboard size={18} />
                <span className="text-sm font-medium">
                  Security Overview
                </span>
              </div>

              <div className="flex items-center gap-3 rounded-lg px-3 py-3 text-slate-500">
                <Network size={18} />
                <span className="text-sm">Network Traffic</span>
              </div>

              <div className="flex items-center gap-3 rounded-lg px-3 py-3 text-slate-500">
                <ShieldCheck size={18} />
                <span className="text-sm">Threat Detection</span>
              </div>

              <div className="flex items-center gap-3 rounded-lg px-3 py-3 text-slate-500">
                <Database size={18} />
                <span className="text-sm">Data Sources</span>
              </div>
            </nav>
          </div>

          <div className="mt-auto rounded-xl border border-slate-800 bg-slate-900/60 p-4">
            <div className="flex items-center gap-2">
              <CircleDot size={10} className="fill-emerald-400 text-emerald-400" />
              <span className="text-xs font-medium text-emerald-400">
                Backend Connection
              </span>
            </div>

            <p className="mt-2 text-xs text-slate-500">
              FastAPI · SQLite
            </p>

            <p className="mt-1 text-xs text-slate-600">
              Local development environment
            </p>
          </div>
        </aside>

        {/* MAIN CONTENT */}

        <main className="min-w-0 flex-1 p-5 sm:p-8">
          {/* HEADER */}

          <header className="mb-8 flex flex-wrap items-center justify-between gap-4">
            <div>
              <div className="flex items-center gap-2 text-xs text-slate-500">
                <Globe size={14} />
                <span>Security / Overview</span>
              </div>

              <h2 className="mt-2 text-2xl font-bold text-white sm:text-3xl">
                Security Overview
              </h2>

              <p className="mt-2 text-sm text-slate-500">
                Real-time network flow monitoring and traffic
                intelligence.
              </p>
            </div>

            <div className="flex items-center gap-3">
              <div className="hidden items-center gap-2 rounded-lg border border-slate-800 bg-slate-900 px-3 py-2 sm:flex">
                <Wifi size={15} className="text-emerald-400" />
                <span className="text-xs text-slate-400">
                  Local API
                </span>
              </div>

              <button
                onClick={() => void loadDashboard(true)}
                disabled={refreshing}
                className="flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-4 py-2.5 text-sm text-slate-300 transition hover:border-cyan-500/40 hover:text-cyan-400 disabled:opacity-50"
              >
                <RefreshCw
                  size={15}
                  className={refreshing ? "animate-spin" : ""}
                />
                Refresh
              </button>

              <button
                aria-label="Notifications"
                className="rounded-lg border border-slate-800 bg-slate-900 p-2.5 text-slate-400"
              >
                <Bell size={17} />
              </button>
            </div>
          </header>

          {/* ERROR STATE */}

          {error && (
            <div className="mb-6 flex items-start gap-3 rounded-xl border border-red-500/20 bg-red-500/5 p-4">
              <AlertCircle
                size={20}
                className="mt-0.5 shrink-0 text-red-400"
              />

              <div>
                <p className="text-sm font-medium text-red-400">
                  Backend connection failed
                </p>

                <p className="mt-1 break-words text-xs text-slate-400">
                  {error}
                </p>

                <p className="mt-2 text-xs text-slate-500">
                  Make sure FastAPI is running on
                  http://127.0.0.1:8000
                </p>
              </div>
            </div>
          )}

          {/* METRICS */}

          <section className="grid grid-cols-1 gap-4 sm:grid-cols-2 xl:grid-cols-4">
            <MetricCard
              title="Total Network Flows"
              value={formatNumber(stats.total_flows)}
              description="All recorded network connections"
              icon={Activity}
            />

            <MetricCard
              title="Unique Source IPs"
              value={formatNumber(stats.unique_source_ips)}
              description="Distinct traffic origins"
              icon={Globe}
            />

            <MetricCard
              title="Unique Destination IPs"
              value={formatNumber(stats.unique_destination_ips)}
              description="Distinct traffic destinations"
              icon={Network}
            />

            <MetricCard
              title="Total Traffic"
              value={formatBytes(stats.total_bytes)}
              description="Combined forward and backward bytes"
              icon={Database}
            />
          </section>

          {/* PROTOCOL SUMMARY */}

          <section className="mt-6 rounded-xl border border-slate-800 bg-slate-900/70 p-5">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="font-semibold text-white">
                  Protocol Distribution
                </h3>

                <p className="mt-1 text-xs text-slate-500">
                  Network flows grouped by protocol
                </p>
              </div>

              <div className="flex flex-wrap gap-2">
                {Object.entries(stats.protocol_counts).map(
                  ([name, count]) => (
                    <div
                      key={name}
                      className={`rounded-lg border px-3 py-2 ${getProtocolColor(name)}`}
                    >
                      <span className="text-xs font-semibold">
                        {name}
                      </span>

                      <span className="ml-2 text-sm font-bold">
                        {count}
                      </span>
                    </div>
                  )
                )}

                {Object.keys(stats.protocol_counts).length ===
                  0 && (
                  <span className="text-xs text-slate-500">
                    No protocol data available
                  </span>
                )}
              </div>
            </div>
          </section>
          <MLAnomalyPanel />

          {/* NETWORK FLOWS TABLE */}

          <section className="mt-6 overflow-hidden rounded-xl border border-slate-800 bg-slate-900/70">
            <div className="border-b border-slate-800 p-5">
              <div className="flex flex-wrap items-center justify-between gap-3">
                <div>
                  <h3 className="font-semibold text-white">
                    Network Flow Records
                  </h3>

                  <p className="mt-1 text-xs text-slate-500">
                    Retrieved from the AegisOps backend
                  </p>
                </div>

                <div className="flex items-center gap-2 text-xs text-slate-500">
                  <Activity size={14} className="text-cyan-400" />
                  {flows.length} records on this page
                </div>
              </div>

              {/* FILTER FORM */}

              <form
                onSubmit={applyFilters}
                className="mt-5 grid grid-cols-1 gap-3 md:grid-cols-2 xl:grid-cols-4"
              >
                <div>
                  <label
                    htmlFor="protocol"
                    className="mb-2 block text-xs text-slate-400"
                  >
                    Protocol
                  </label>

                  <select
                    id="protocol"
                    value={protocol}
                    onChange={(event) =>
                      setProtocol(event.target.value)
                    }
                    className="w-full rounded-lg border border-slate-700 bg-[#0b111d] px-3 py-2.5 text-sm text-slate-300 outline-none focus:border-cyan-500"
                  >
                    <option value="">All Protocols</option>
                    <option value="TCP">TCP</option>
                    <option value="UDP">UDP</option>
                    <option value="ICMP">ICMP</option>
                  </select>
                </div>

                <div>
                  <label
                    htmlFor="sourceIP"
                    className="mb-2 block text-xs text-slate-400"
                  >
                    Source IP
                  </label>

                  <input
                    id="sourceIP"
                    value={sourceIP}
                    onChange={(event) =>
                      setSourceIP(event.target.value)
                    }
                    placeholder="192.168.1.10"
                    className="w-full rounded-lg border border-slate-700 bg-[#0b111d] px-3 py-2.5 text-sm text-slate-300 outline-none placeholder:text-slate-600 focus:border-cyan-500"
                  />
                </div>

                <div>
                  <label
                    htmlFor="destinationIP"
                    className="mb-2 block text-xs text-slate-400"
                  >
                    Destination IP
                  </label>

                  <input
                    id="destinationIP"
                    value={destinationIP}
                    onChange={(event) =>
                      setDestinationIP(event.target.value)
                    }
                    placeholder="8.8.8.8"
                    className="w-full rounded-lg border border-slate-700 bg-[#0b111d] px-3 py-2.5 text-sm text-slate-300 outline-none placeholder:text-slate-600 focus:border-cyan-500"
                  />
                </div>

                <div className="flex items-end gap-2">
                  <button
                    type="submit"
                    className="flex flex-1 items-center justify-center gap-2 rounded-lg bg-cyan-500 px-4 py-2.5 text-sm font-semibold text-[#07111c] transition hover:bg-cyan-400"
                  >
                    <Search size={15} />
                    Apply Filters
                  </button>

                  <button
                    type="button"
                    onClick={clearFilters}
                    className="rounded-lg border border-slate-700 px-3 py-2.5 text-sm text-slate-400 transition hover:text-white"
                    title="Clear filters"
                  >
                    <Filter size={15} />
                  </button>
                </div>
              </form>

              {hasFilters && (
                <div className="mt-3 flex flex-wrap items-center gap-2 text-xs text-slate-500">
                  <span>Active filters:</span>

                  {appliedProtocol && (
                    <span className="rounded bg-slate-800 px-2 py-1">
                      Protocol: {appliedProtocol}
                    </span>
                  )}

                  {appliedSourceIP && (
                    <span className="rounded bg-slate-800 px-2 py-1">
                      Source: {appliedSourceIP}
                    </span>
                  )}

                  {appliedDestinationIP && (
                    <span className="rounded bg-slate-800 px-2 py-1">
                      Destination: {appliedDestinationIP}
                    </span>
                  )}
                </div>
              )}
            </div>

            {/* TABLE */}

            <div className="overflow-x-auto">
              <table className="w-full min-w-[900px] text-left">
                <thead className="bg-[#0b111d]">
                  <tr className="text-xs uppercase tracking-wider text-slate-500">
                    <th className="px-5 py-4 font-medium">
                      Flow ID
                    </th>

                    <th className="px-5 py-4 font-medium">
                      Source IP
                    </th>

                    <th className="px-5 py-4 font-medium">
                      Destination IP
                    </th>

                    <th className="px-5 py-4 font-medium">
                      Protocol
                    </th>

                    <th className="px-5 py-4 font-medium">
                      Duration
                    </th>

                    <th className="px-5 py-4 font-medium">
                      Total Bytes
                    </th>

                    <th className="px-5 py-4 font-medium">
                      Timestamp
                    </th>
                  </tr>
                </thead>

                <tbody className="divide-y divide-slate-800/70">
                  {loading ? (
                    <tr>
                      <td
                        colSpan={7}
                        className="px-5 py-12 text-center"
                      >
                        <LoaderCircle
                          className="mx-auto animate-spin text-cyan-400"
                          size={24}
                        />

                        <p className="mt-3 text-sm text-slate-500">
                          Loading network flow data...
                        </p>
                      </td>
                    </tr>
                  ) : flows.length === 0 ? (
                    <tr>
                      <td
                        colSpan={7}
                        className="px-5 py-12 text-center"
                      >
                        <Search
                          className="mx-auto text-slate-600"
                          size={24}
                        />

                        <p className="mt-3 text-sm text-slate-400">
                          No network flows found
                        </p>

                        <p className="mt-1 text-xs text-slate-600">
                          Try changing or clearing your filters.
                        </p>
                      </td>
                    </tr>
                  ) : (
                    flows.map((flow) => {
                      const totalBytes =
                        flow.total_forward_bytes +
                        flow.total_backward_bytes;

                      return (
                        <tr
                          key={flow.id}
                          className="transition hover:bg-slate-800/30"
                        >
                          <td className="px-5 py-4 text-sm font-medium text-cyan-400">
                            #{flow.id}
                          </td>

                          <td className="px-5 py-4 font-mono text-xs text-slate-300">
                            {flow.source_ip}
                            {flow.source_port !== null && (
                              <span className="text-slate-600">
                                :{flow.source_port}
                              </span>
                            )}
                          </td>

                          <td className="px-5 py-4 font-mono text-xs text-slate-300">
                            {flow.destination_ip}
                            {flow.destination_port !== null && (
                              <span className="text-slate-600">
                                :{flow.destination_port}
                              </span>
                            )}
                          </td>

                          <td className="px-5 py-4">
                            <span
                              className={`rounded-md border px-2 py-1 text-xs font-semibold ${getProtocolColor(flow.protocol)}`}
                            >
                              {flow.protocol}
                            </span>
                          </td>

                          <td className="px-5 py-4 text-sm text-slate-400">
                            {flow.flow_duration.toFixed(2)} s
                          </td>

                          <td className="px-5 py-4 text-sm text-slate-400">
                            {formatBytes(totalBytes)}
                          </td>

                          <td className="px-5 py-4 text-xs text-slate-500">
                            {formatTimestamp(flow.timestamp)}
                          </td>
                        </tr>
                      );
                    })
                  )}
                </tbody>
              </table>
            </div>

            {/* PAGINATION */}

            <div className="flex flex-wrap items-center justify-between gap-3 border-t border-slate-800 p-4">
              <p className="text-xs text-slate-500">
                Showing {flows.length} records · Offset {skip}
              </p>

              <div className="flex items-center gap-2">
                <button
                  onClick={goToPreviousPage}
                  disabled={skip === 0 || loading}
                  className="flex items-center gap-2 rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-400 transition hover:text-white disabled:cursor-not-allowed disabled:opacity-30"
                >
                  <ArrowLeft size={14} />
                  Previous
                </button>

                <button
                  onClick={goToNextPage}
                  disabled={flows.length < limit || loading}
                  className="flex items-center gap-2 rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-400 transition hover:text-white disabled:cursor-not-allowed disabled:opacity-30"
                >
                  Next
                  <ArrowRight size={14} />
                </button>
              </div>
            </div>
          </section>

          {/* THREAT MONITORING */}

          <section className="mt-6 overflow-hidden rounded-xl border border-slate-800 bg-slate-900/70">
            {/* SECTION HEADER */}

            <div className="border-b border-slate-800 p-5">
              <div className="flex flex-wrap items-center justify-between gap-4">
                <div>
                  <div className="flex items-center gap-2">
                    <ShieldAlert
                      size={20}
                      className="text-orange-400"
                    />

                    <h3 className="font-semibold text-white">
                      Threat Monitoring
                    </h3>
                  </div>

                  <p className="mt-2 text-xs text-slate-500">
                    Persistently detected security threats from the
                    AegisOps threat detection engine.
                  </p>
                </div>

                <button
                  onClick={() => void loadThreatHistory(true)}
                  disabled={threatRefreshing}
                  className="flex items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-4 py-2.5 text-sm text-slate-300 transition hover:border-orange-500/40 hover:text-orange-400 disabled:opacity-50"
                >
                  <RefreshCw
                    size={15}
                    className={
                      threatRefreshing ? "animate-spin" : ""
                    }
                  />

                  Refresh Threats
                </button>
              </div>
            </div>

            {/* THREAT METRICS */}

            <div className="grid grid-cols-1 gap-3 p-5 sm:grid-cols-2 xl:grid-cols-4">
              <div className="rounded-xl border border-slate-800 bg-[#0b111d] p-4">
                <p className="text-xs text-slate-500">
                  Total Threats
                </p>

                <p className="mt-3 text-2xl font-bold text-white">
                  {formatNumber(threats.length)}
                </p>

                <p className="mt-1 text-xs text-slate-600">
                  Saved threat records
                </p>
              </div>

              <div className="rounded-xl border border-red-500/20 bg-red-500/5 p-4">
                <p className="text-xs text-red-400">
                  Critical Threats
                </p>

                <p className="mt-3 text-2xl font-bold text-red-400">
                  {formatNumber(criticalThreats)}
                </p>

                <p className="mt-1 text-xs text-slate-600">
                  Critical severity
                </p>
              </div>

              <div className="rounded-xl border border-orange-500/20 bg-orange-500/5 p-4">
                <p className="text-xs text-orange-400">
                  High Threats
                </p>

                <p className="mt-3 text-2xl font-bold text-orange-400">
                  {formatNumber(highThreats)}
                </p>

                <p className="mt-1 text-xs text-slate-600">
                  High severity
                </p>
              </div>

              <div className="rounded-xl border border-amber-500/20 bg-amber-500/5 p-4">
                <p className="text-xs text-amber-400">
                  Medium / Low
                </p>

                <p className="mt-3 text-2xl font-bold text-amber-400">
                  {formatNumber(mediumThreats + lowThreats)}
                </p>

                <p className="mt-1 text-xs text-slate-600">
                  Combined severity
                </p>
              </div>
            </div>

            {/* THREAT ANALYTICS AND CSV EXPORT */}

            <section className="border-b border-slate-800 p-5">
              <div className="mb-5 flex flex-wrap items-center justify-between gap-3">
                <div>
                  <div className="flex items-center gap-2">
                    <BarChart3 size={19} className="text-cyan-400" />
                    <h3 className="font-semibold text-white">Threat Analytics</h3>
                  </div>
                  <p className="mt-1 text-xs text-slate-500">
                    Aggregated severity, detection-rule, and daily trend statistics.
                  </p>
                </div>

                <button
                  onClick={() => void handleCSVExport()}
                  disabled={csvDownloading}
                  className="flex items-center gap-2 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-4 py-2.5 text-sm text-cyan-300 transition hover:bg-cyan-500/20 disabled:opacity-50"
                >
                  <ArrowDownToLine size={15} />
                  {csvDownloading ? "Preparing CSV..." : "Export Threat History CSV"}
                </button>
              </div>

              {analyticsError && (
                <div className="mb-4 rounded-lg border border-red-500/20 bg-red-500/5 p-3 text-xs text-red-300">
                  Analytics loading failed: {analyticsError}
                </div>
              )}

              {csvError && (
                <div className="mb-4 rounded-lg border border-red-500/20 bg-red-500/5 p-3 text-xs text-red-300">
                  CSV export failed: {csvError}
                </div>
              )}

              {analyticsLoading ? (
                <div className="flex items-center justify-center rounded-lg border border-slate-800 bg-[#0b111d] p-8">
                  <LoaderCircle size={20} className="animate-spin text-cyan-400" />
                  <span className="ml-3 text-sm text-slate-500">Loading analytics...</span>
                </div>
              ) : (
                <div className="grid grid-cols-1 gap-4 xl:grid-cols-3">
                  <div className="rounded-xl border border-slate-800 bg-[#0b111d] p-4">
                    <h4 className="text-sm font-medium text-white">Severity Distribution</h4>
                    <div className="mt-4 space-y-3">
                      {(["CRITICAL", "HIGH", "MEDIUM", "LOW"] as ThreatSeverity[]).map((level) => {
                        const count = severityAnalytics?.severity_counts?.[level] ?? 0;
                        const total = Object.values(severityAnalytics?.severity_counts ?? {}).reduce((sum, value) => sum + value, 0);
                        const percentage = total > 0 ? (count / total) * 100 : 0;
                        return (
                          <div key={level}>
                            <div className="mb-1 flex items-center justify-between text-xs">
                              <span className={level === "CRITICAL" ? "text-red-400" : level === "HIGH" ? "text-orange-400" : level === "MEDIUM" ? "text-amber-400" : "text-blue-400"}>{level}</span>
                              <span className="text-slate-400">{formatNumber(count)} · {percentage.toFixed(1)}%</span>
                            </div>
                            <div className="h-2 overflow-hidden rounded-full bg-slate-800">
                              <div className={`h-full rounded-full ${level === "CRITICAL" ? "bg-red-500" : level === "HIGH" ? "bg-orange-500" : level === "MEDIUM" ? "bg-amber-500" : "bg-blue-500"}`} style={{ width: `${percentage}%` }} />
                            </div>
                          </div>
                        );
                      })}
                    </div>
                    <div className="mt-5 grid grid-cols-2 gap-3 border-t border-slate-800 pt-4">
                      <div>
                        <p className="text-xs text-slate-500">Average Risk Score</p>
                        <p className="mt-1 text-xl font-semibold text-cyan-300">{(severityAnalytics?.average_risk_score ?? 0).toFixed(1)}</p>
                      </div>
                      <div>
                        <p className="text-xs text-slate-500">Maximum Risk Score</p>
                        <p className="mt-1 text-xl font-semibold text-orange-300">{formatNumber(severityAnalytics?.maximum_risk_score ?? 0)}</p>
                      </div>
                    </div>
                  </div>

                  <div className="rounded-xl border border-slate-800 bg-[#0b111d] p-4">
                    <h4 className="text-sm font-medium text-white">Detection Rule Statistics</h4>
                    <div className="mt-4 overflow-x-auto">
                      <table className="w-full min-w-[280px] text-left">
                        <thead>
                          <tr className="text-[11px] uppercase tracking-wider text-slate-500">
                            <th className="pb-3 pr-3 font-medium">Rule</th>
                            <th className="pb-3 pr-3 font-medium">Count</th>
                            <th className="pb-3 font-medium">Avg Risk</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/70">
                          {(ruleAnalytics?.rule_statistics ?? []).map((rule) => (
                            <tr key={rule.rule_id}>
                              <td className="py-3 pr-3 font-mono text-xs text-cyan-300">{rule.rule_id}</td>
                              <td className="py-3 pr-3 text-sm text-slate-300">{formatNumber(rule.total_detections)}</td>
                              <td className="py-3 text-sm text-slate-300">{rule.average_risk_score.toFixed(1)}</td>
                            </tr>
                          ))}
                          {(ruleAnalytics?.rule_statistics ?? []).length === 0 && (
                            <tr><td colSpan={3} className="py-6 text-center text-xs text-slate-500">No rule statistics available.</td></tr>
                          )}
                        </tbody>
                      </table>
                    </div>
                  </div>

                  <div className="rounded-xl border border-slate-800 bg-[#0b111d] p-4">
                    <h4 className="text-sm font-medium text-white">Daily Threat Trends</h4>
                    <div className="mt-4 overflow-x-auto">
                      <table className="w-full min-w-[280px] text-left">
                        <thead>
                          <tr className="text-[11px] uppercase tracking-wider text-slate-500">
                            <th className="pb-3 pr-3 font-medium">Date</th>
                            <th className="pb-3 pr-3 font-medium">Threats</th>
                            <th className="pb-3 font-medium">High/Critical</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-800/70">
                          {(trendAnalytics?.daily_trends ?? []).slice(-7).map((trend) => (
                            <tr key={trend.date}>
                              <td className="py-3 pr-3 text-xs text-slate-400">{trend.date}</td>
                              <td className="py-3 pr-3 text-sm text-white">{formatNumber(trend.total_threats)}</td>
                              <td className="py-3 text-sm text-orange-300">{formatNumber(trend.HIGH + trend.CRITICAL)}</td>
                            </tr>
                          ))}
                          {(trendAnalytics?.daily_trends ?? []).length === 0 && (
                            <tr><td colSpan={3} className="py-6 text-center text-xs text-slate-500">No trend data available.</td></tr>
                          )}
                        </tbody>
                      </table>
                    </div>
                  </div>
                </div>
              )}
            </section>

            {/* SEVERITY FILTER */}

            <div className="flex flex-wrap items-center justify-between gap-3 border-y border-slate-800 px-5 py-4">
              <div>
                <p className="text-sm font-medium text-white">
                  Threat History
                </p>

                <p className="mt-1 text-xs text-slate-500">
                  {filteredThreats.length} records displayed
                </p>
              </div>

              <div className="flex items-center gap-3">
                <label
                  htmlFor="severityFilter"
                  className="text-xs text-slate-400"
                >
                  Severity
                </label>

                <select
                  id="severityFilter"
                  value={severityFilter}
                  onChange={(event) =>
                    setSeverityFilter(
                      event.target.value as ThreatSeverity | "ALL"
                    )
                  }
                  className="rounded-lg border border-slate-700 bg-[#0b111d] px-3 py-2 text-sm text-slate-300 outline-none focus:border-orange-500"
                >
                  <option value="ALL">All Severities</option>
                  <option value="CRITICAL">Critical</option>
                  <option value="HIGH">High</option>
                  <option value="MEDIUM">Medium</option>
                  <option value="LOW">Low</option>
                </select>
              </div>
            </div>

            {/* THREAT ERROR */}

            {threatError && (
              <div className="m-5 rounded-xl border border-red-500/20 bg-red-500/5 p-4">
                <p className="text-sm font-medium text-red-400">
                  Threat history loading failed
                </p>

                <p className="mt-2 break-words text-xs text-slate-400">
                  {threatError}
                </p>
              </div>
            )}

            {/* THREAT TABLE */}

            <div className="overflow-x-auto">
              <table className="w-full min-w-[900px] text-left">
                <thead className="bg-[#0b111d]">
                  <tr className="text-xs uppercase tracking-wider text-slate-500">
                    <th className="px-5 py-4 font-medium">
                      Threat ID
                    </th>

                    <th className="px-5 py-4 font-medium">
                      Flow ID
                    </th>

                    <th className="px-5 py-4 font-medium">
                      Rule ID
                    </th>

                    <th className="px-5 py-4 font-medium">
                      Threat Type
                    </th>

                    <th className="px-5 py-4 font-medium">
                      Severity
                    </th>

                    <th className="px-5 py-4 font-medium">
                      Risk Score
                    </th>

                    <th className="px-5 py-4 font-medium">
                      Description
                    </th>

                    <th className="px-5 py-4 font-medium">
                      Detected At
                    </th>
                  </tr>
                </thead>

                <tbody className="divide-y divide-slate-800/70">
                  {threatLoading ? (
                    <tr>
                      <td
                        colSpan={8}
                        className="px-5 py-12 text-center"
                      >
                        <LoaderCircle
                          className="mx-auto animate-spin text-orange-400"
                          size={24}
                        />

                        <p className="mt-3 text-sm text-slate-500">
                          Loading threat history...
                        </p>
                      </td>
                    </tr>
                  ) : filteredThreats.length === 0 ? (
                    <tr>
                      <td
                        colSpan={8}
                        className="px-5 py-12 text-center"
                      >
                        <ShieldCheck
                          className="mx-auto text-slate-600"
                          size={26}
                        />

                        <p className="mt-3 text-sm text-slate-400">
                          No threats found
                        </p>

                        <p className="mt-1 text-xs text-slate-600">
                          Try another severity filter or refresh.
                        </p>
                      </td>
                    </tr>
                  ) : (
                    filteredThreats.map((threat) => (
                      <tr
                        key={threat.id}
                        className="transition hover:bg-slate-800/30"
                      >
                        <td className="px-5 py-4 text-sm font-medium text-orange-400">
                          #{threat.id}
                        </td>

                        <td className="px-5 py-4 text-sm text-cyan-400">
                          #{threat.flow_id}
                        </td>

                        <td className="px-5 py-4 font-mono text-xs text-slate-300">
                          {threat.rule_id}
                        </td>

                        <td className="px-5 py-4 text-sm text-slate-300">
                          {threat.threat_type}
                        </td>

                        <td className="px-5 py-4">
                          <span
                            className={`rounded-md border px-2 py-1 text-xs font-semibold ${getSeverityColor(
                              threat.severity
                            )}`}
                          >
                            {threat.severity}
                          </span>
                        </td>

                        <td className="px-5 py-4">
                          <span className={`rounded-md border px-2 py-1 text-xs font-semibold ${(threat.risk_score ?? 0) >= 80 ? "border-red-500/30 bg-red-500/10 text-red-400" : (threat.risk_score ?? 0) >= 55 ? "border-amber-500/30 bg-amber-500/10 text-amber-400" : "border-blue-500/30 bg-blue-500/10 text-blue-400"}`}>
                            {threat.risk_score ?? 0}/100
                          </span>
                        </td>

                        <td className="max-w-xs px-5 py-4 text-xs text-slate-400">
                          {threat.description}
                        </td>

                        <td className="px-5 py-4 text-xs text-slate-500">
                          <div className="flex items-center gap-2">
                            <Clock3 size={13} />

                            {formatTimestamp(threat.detected_at)}
                          </div>
                        </td>
                      </tr>
                    ))
                  )}
                </tbody>
              </table>
            </div>
          </section>

          {/* FOOTER */}

          <footer className="mt-8 flex flex-wrap items-center justify-between gap-3 text-xs text-slate-600">
            <p>AegisOps · AI-Powered Network Threat Detection</p>

            <div className="flex items-center gap-2">
              <ShieldCheck size={14} />
              <span>Network monitoring dashboard</span>
            </div>
          </footer>
        </main>
      </div>
    </div>
  );
}
