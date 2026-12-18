
import {
  Cell,
  Pie,
  PieChart,
  ResponsiveContainer,
  Tooltip,
} from "recharts";
import { Activity, Network } from "lucide-react";

const PROTOCOL_COLORS: Record<string, string> = {
  TCP: "#294638",
  UDP: "#bd9651",
  ICMP: "#b85f43",
};

const DEFAULT_COLORS = ["#758477", "#a9a18e", "#8c7867"];

interface ProtocolDistributionProps {
  protocolCounts: Record<string, number>;
}

export default function ProtocolDistribution({
  protocolCounts,
}: ProtocolDistributionProps) {
  const data = Object.entries(protocolCounts)
    .map(([protocol, count]) => ({
      name: protocol.toUpperCase(),
      value: count,
    }))
    .filter((item) => item.value > 0);

  const total = data.reduce((sum, item) => sum + item.value, 0);

  const chartData = data.map((item, index) => ({
    ...item,
    color:
      PROTOCOL_COLORS[item.name] ??
      DEFAULT_COLORS[index % DEFAULT_COLORS.length],
  }));

  return (
    <section className="mt-6 overflow-hidden rounded-2xl border border-[#e3dfd5] bg-[#fffdf8] shadow-[0_2px_12px_rgba(48,58,50,0.035)]">
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-[#e3dfd5] px-5 py-5 sm:px-6">
        <div className="flex items-center gap-3">
          <div className="rounded-xl bg-[#e9eee6] p-2.5 text-[#294638]">
            <Network size={20} />
          </div>

          <div>
            <h3 className="font-semibold text-[#303a32]">
              Protocol Distribution
            </h3>

            <p className="mt-1 text-xs text-[#85877e]">
              Breakdown of recorded network traffic by protocol.
            </p>
          </div>
        </div>

        <span className="rounded-full border border-[#e3dfd5] bg-[#f4f1e9] px-3 py-1.5 text-xs font-medium text-[#77796f]">
          {total.toLocaleString()} total flows
        </span>
      </div>

      {chartData.length === 0 ? (
        <div className="flex min-h-[230px] flex-col items-center justify-center px-5 text-center">
          <Activity size={26} className="text-[#a9a18e]" />

          <p className="mt-3 text-sm font-medium text-[#58645a]">
            No protocol data available
          </p>

          <p className="mt-1 text-xs text-[#85877e]">
            Network protocol statistics will appear here when flows are recorded.
          </p>
        </div>
      ) : (
        <div className="grid grid-cols-1 items-center gap-5 p-5 sm:p-6 lg:grid-cols-[1fr_1fr]">
          <div className="relative h-[245px] min-w-0">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={chartData}
                  dataKey="value"
                  nameKey="name"
                  cx="50%"
                  cy="50%"
                  innerRadius={66}
                  outerRadius={96}
                  paddingAngle={4}
                  stroke="none"
                >
                  {chartData.map((item) => (
                    <Cell
                      key={item.name}
                      fill={item.color}
                    />
                  ))}
                </Pie>

                <Tooltip
                  formatter={(value, name) => [
                    `${Number(value).toLocaleString()} flows`,
                    String(name),
                  ]}
                  contentStyle={{
                    background: "#fffdf8",
                    border: "1px solid #e3dfd5",
                    borderRadius: "12px",
                    color: "#303a32",
                    fontSize: "12px",
                  }}
                />
              </PieChart>
            </ResponsiveContainer>

            <div className="pointer-events-none absolute inset-0 flex flex-col items-center justify-center">
              <span className="text-3xl font-semibold tracking-tight text-[#303a32]">
                {total.toLocaleString()}
              </span>

              <span className="mt-1 text-[10px] font-semibold uppercase tracking-widest text-[#85877e]">
                Total Flows
              </span>
            </div>
          </div>

          <div className="space-y-4">
            <div>
              <p className="text-xs font-semibold uppercase tracking-wider text-[#85877e]">
                Protocol breakdown
              </p>

              <p className="mt-1 text-xs text-[#a09d93]">
                Distribution of observed network connections.
              </p>
            </div>

            {chartData.map((item) => {
              const percentage =
                total > 0 ? (item.value / total) * 100 : 0;

              return (
                <div key={item.name}>
                  <div className="mb-2 flex items-center justify-between gap-3">
                    <div className="flex items-center gap-2">
                      <span
                        className="h-2.5 w-2.5 rounded-full"
                        style={{ backgroundColor: item.color }}
                      />

                      <span className="text-sm font-medium text-[#58645a]">
                        {item.name}
                      </span>
                    </div>

                    <div className="text-right">
                      <span className="text-sm font-semibold text-[#303a32]">
                        {item.value.toLocaleString()}
                      </span>

                      <span className="ml-2 text-xs text-[#85877e]">
                        {percentage.toFixed(1)}%
                      </span>
                    </div>
                  </div>

                  <div className="h-2 overflow-hidden rounded-full bg-[#eeeae1]">
                    <div
                      className="h-full rounded-full transition-all duration-500"
                      style={{
                        width: `${percentage}%`,
                        backgroundColor: item.color,
                      }}
                    />
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </section>
  );
}
