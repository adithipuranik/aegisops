
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from "recharts";
import type {
  ThreatSeverityAnalytics,
  ThreatRuleAnalyticsResponse,
  ThreatTrendAnalyticsResponse,
  ThreatSeverity,
} from "../services/api";

interface Props {
  severityAnalytics: ThreatSeverityAnalytics | null;
  ruleAnalytics: ThreatRuleAnalyticsResponse | null;
  trendAnalytics: ThreatTrendAnalyticsResponse | null;
}

const severityStyles: Record<
  ThreatSeverity,
  { color: string; label: string }
> = {
  CRITICAL: { color: "#A94738", label: "Critical" },
  HIGH: { color: "#C66B45", label: "High" },
  MEDIUM: { color: "#BD9651", label: "Medium" },
  LOW: { color: "#718879", label: "Low" },
};

function formatNumber(value: number): string {
  return new Intl.NumberFormat("en-US").format(value);
}

export default function ThreatAnalytics({
  severityAnalytics,
  ruleAnalytics,
  trendAnalytics,
}: Props) {
  const severityCounts = severityAnalytics?.severity_counts ?? {};

  const totalThreats = Object.values(severityCounts).reduce(
    (sum, value) => sum + value,
    0
  );

  const severityData = (
    ["CRITICAL", "HIGH", "MEDIUM", "LOW"] as ThreatSeverity[]
  ).map((level) => ({
    level,
    count: severityCounts[level] ?? 0,
    percentage:
      totalThreats > 0
        ? ((severityCounts[level] ?? 0) / totalThreats) * 100
        : 0,
    color: severityStyles[level].color,
  }));

  const ruleData = ruleAnalytics?.rule_statistics ?? [];

  const trendData = (trendAnalytics?.daily_trends ?? [])
    .slice(-7)
    .map((trend) => ({
      date: trend.date,
      total: trend.total_threats,
      highCritical: trend.HIGH + trend.CRITICAL,
    }));

  return (
    <div className="grid grid-cols-1 gap-5 xl:grid-cols-3">
      {/* SEVERITY DISTRIBUTION */}
      <section className="rounded-2xl border border-[#ded8ca] bg-[#fffdf8] p-5">
        <div>
          <p className="text-xs font-semibold uppercase tracking-[0.16em] text-[#8a897d]">
            Threat breakdown
          </p>
          <h4 className="mt-2 text-base font-semibold text-[#303a32]">
            Severity Distribution
          </h4>
          <p className="mt-1 text-xs text-[#8a897d]">
            Distribution across detected severity levels
          </p>
        </div>

        <div className="mt-6 space-y-5">
          {severityData.map((item) => (
            <div key={item.level}>
              <div className="mb-2 flex items-center justify-between gap-3">
                <div className="flex items-center gap-2">
                  <span
                    className="h-2.5 w-2.5 rounded-full"
                    style={{ backgroundColor: item.color }}
                  />
                  <span className="text-xs font-medium text-[#4c574e]">
                    {severityStyles[item.level].label}
                  </span>
                </div>

                <span className="text-xs tabular-nums text-[#626b61]">
                  {formatNumber(item.count)}{" "}
                  <span className="text-[#a09c8e]">
                    ({item.percentage.toFixed(1)}%)
                  </span>
                </span>
              </div>

              <div className="h-2 overflow-hidden rounded-full bg-[#eeeae0]">
                <div
                  className="h-full rounded-full transition-all duration-500"
                  style={{
                    width: `${item.percentage}%`,
                    backgroundColor: item.color,
                  }}
                />
              </div>
            </div>
          ))}
        </div>

        <div className="mt-7 grid grid-cols-2 gap-3 border-t border-[#e9e4d8] pt-5">
          <div>
            <p className="text-xs text-[#8a897d]">Average Risk Score</p>
            <p className="mt-2 text-2xl font-semibold text-[#294638]">
              {(severityAnalytics?.average_risk_score ?? 0).toFixed(1)}
            </p>
          </div>

          <div>
            <p className="text-xs text-[#8a897d]">Maximum Risk Score</p>
            <p className="mt-2 text-2xl font-semibold text-[#b85f43]">
              {formatNumber(severityAnalytics?.maximum_risk_score ?? 0)}
            </p>
          </div>
        </div>
      </section>

      {/* DETECTION RULE STATISTICS */}
      <section className="rounded-2xl border border-[#ded8ca] bg-[#fffdf8] p-5">
        <p className="text-xs font-semibold uppercase tracking-[0.16em] text-[#8a897d]">
          Detection engine
        </p>
        <h4 className="mt-2 text-base font-semibold text-[#303a32]">
          Detection Rule Statistics
        </h4>
        <p className="mt-1 text-xs text-[#8a897d]">
          Threats identified by individual detection rules
        </p>

        <div className="mt-5 overflow-x-auto">
          <table className="w-full text-left">
            <thead>
              <tr className="border-b border-[#e9e4d8] text-[10px] uppercase tracking-wider text-[#929083]">
                <th className="pb-3 pr-2 font-semibold">Rule</th>
                <th className="pb-3 pr-2 text-right font-semibold">
                  Detections
                </th>
                <th className="pb-3 text-right font-semibold">Avg Risk</th>
              </tr>
            </thead>

            <tbody>
              {ruleData.map((rule) => (
                <tr
                  key={rule.rule_id}
                  className="border-b border-[#eeeae1] last:border-0"
                >
                  <td className="py-4 pr-2">
                    <span className="rounded-md bg-[#edf1eb] px-2 py-1 font-mono text-xs font-semibold text-[#294638]">
                      {rule.rule_id}
                    </span>
                  </td>

                  <td className="py-4 pr-2 text-right text-sm font-medium tabular-nums text-[#414b42]">
                    {formatNumber(rule.total_detections)}
                  </td>

                  <td className="py-4 text-right text-sm tabular-nums text-[#626b61]">
                    {rule.average_risk_score.toFixed(1)}
                  </td>
                </tr>
              ))}

              {ruleData.length === 0 && (
                <tr>
                  <td
                    colSpan={3}
                    className="py-8 text-center text-xs text-[#929083]"
                  >
                    No rule statistics available.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </section>

      {/* DAILY THREAT TRENDS */}
      <section className="rounded-2xl border border-[#ded8ca] bg-[#fffdf8] p-5">
        <p className="text-xs font-semibold uppercase tracking-[0.16em] text-[#8a897d]">
          Activity over time
        </p>
        <h4 className="mt-2 text-base font-semibold text-[#303a32]">
          Daily Threat Trends
        </h4>
        <p className="mt-1 text-xs text-[#8a897d]">
          Daily detections over the latest seven available days
        </p>

        {trendData.length === 0 ? (
          <div className="flex h-64 items-center justify-center text-xs text-[#929083]">
            No trend data available.
          </div>
        ) : (
          <>
            <div className="mt-5 h-56 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <BarChart
                  data={trendData}
                  margin={{ top: 8, right: 4, left: -24, bottom: 4 }}
                >
                  <CartesianGrid
                    stroke="#e9e4d8"
                    strokeDasharray="3 3"
                    vertical={false}
                  />

                  <XAxis
                    dataKey="date"
                    tick={{ fill: "#858477", fontSize: 10 }}
                    axisLine={{ stroke: "#ded8ca" }}
                    tickLine={false}
                    tickFormatter={(value: string) =>
                      value.length >= 10 ? value.slice(5) : value
                    }
                  />

                  <YAxis
                    allowDecimals={false}
                    tick={{ fill: "#858477", fontSize: 10 }}
                    axisLine={false}
                    tickLine={false}
                  />

                  <Tooltip
                    contentStyle={{
                      backgroundColor: "#fffdf8",
                      border: "1px solid #ded8ca",
                      borderRadius: "10px",
                      fontSize: "12px",
                    }}
                    labelStyle={{ color: "#303a32", fontWeight: 600 }}
                  />

                  <Bar
                    dataKey="total"
                    name="Total threats"
                    fill="#294638"
                    radius={[5, 5, 0, 0]}
                    maxBarSize={30}
                  >
                    {trendData.map((entry, index) => (
                      <Cell
                        key={`bar-${index}`}
                        fill="#294638"
                      />
                    ))}
                  </Bar>
                </BarChart>
              </ResponsiveContainer>
            </div>

            <div className="mt-3 flex flex-wrap items-center gap-4 border-t border-[#e9e4d8] pt-4 text-xs text-[#73786e]">
              <span className="flex items-center gap-2">
                <span className="h-2.5 w-2.5 rounded-sm bg-[#294638]" />
                Total threats
              </span>
              <span>
                High/Critical total:{" "}
                <strong className="text-[#b85f43]">
                  {formatNumber(
                    trendData.reduce(
                      (sum, item) => sum + item.highCritical,
                      0
                    )
                  )}
                </strong>
              </span>
            </div>
          </>
        )}
      </section>
    </div>
  );
}