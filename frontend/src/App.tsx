
import { useEffect, useState } from "react";
import {
  Shield,
  LayoutDashboard,
  Activity,
  Network,
  BrainCircuit,
  FileText,
  Settings,
  Bell,
  Search,
  ArrowUpRight,
  ArrowDownRight,
  ShieldAlert,
  ShieldCheck,
  Server,
} from "lucide-react";

const navigation = [
  { name: "Overview", icon: LayoutDashboard },
  { name: "Live Monitoring", icon: Activity },
  { name: "Network Analysis", icon: Network },
  { name: "Threat Intelligence", icon: BrainCircuit },
  { name: "Reports", icon: FileText },
];

const metrics = [
  {
    title: "Total Network Traffic",
    value: "24.8K",
    change: "+12.4%",
    positive: true,
    icon: Activity,
  },
  {
    title: "Threats Detected",
    value: "128",
    change: "+8.2%",
    positive: false,
    icon: ShieldAlert,
  },
  {
    title: "Protected Devices",
    value: "1,284",
    change: "+4.6%",
    positive: true,
    icon: Server,
  },
  {
    title: "System Health",
    value: "99.8%",
    change: "+0.3%",
    positive: true,
    icon: ShieldCheck,
  },
];

function App() {
  const [backendStatus, setBackendStatus] = useState<
    "checking" | "healthy" | "offline"
  >("checking");

  useEffect(() => {
    const checkBackend = async () => {
      try {
        const response = await fetch(
          "http://127.0.0.1:8000/api/v1/health"
        );

        if (response.ok) {
          setBackendStatus("healthy");
        } else {
          setBackendStatus("offline");
        }
      } catch {
        setBackendStatus("offline");
      }
    };

    checkBackend();
  }, []);

  return (
    <div className="min-h-screen bg-[#080d18] text-slate-200">
      <div className="flex min-h-screen">
        {/* Sidebar */}
        <aside className="hidden w-64 flex-col border-r border-slate-800 bg-[#0b1220] md:flex">
          <div className="flex items-center gap-3 border-b border-slate-800 px-6 py-6">
            <div className="rounded-xl bg-cyan-500/10 p-2">
              <Shield className="h-7 w-7 text-cyan-400" />
            </div>
            <div>
              <h1 className="text-xl font-bold tracking-wide text-white">
                AegisOps
              </h1>
              <p className="text-xs text-slate-500">
                Security Intelligence
              </p>
            </div>
          </div>

          <div className="px-4 py-6">
            <p className="mb-3 px-3 text-xs font-semibold uppercase tracking-widest text-slate-500">
              Platform
            </p>

            <nav className="space-y-1">
              {navigation.map((item, index) => {
                const Icon = item.icon;

                return (
                  <button
                    key={item.name}
                    className={`flex w-full items-center gap-3 rounded-lg px-3 py-3 text-sm transition ${
                      index === 0
                        ? "bg-cyan-500/10 text-cyan-400"
                        : "text-slate-400 hover:bg-slate-800 hover:text-white"
                    }`}
                  >
                    <Icon className="h-5 w-5" />
                    {item.name}
                  </button>
                );
              })}
            </nav>
          </div>

          <div className="mt-auto border-t border-slate-800 p-4">
            <button className="flex w-full items-center gap-3 rounded-lg px-3 py-3 text-sm text-slate-400 hover:bg-slate-800">
              <Settings className="h-5 w-5" />
              Settings
            </button>
          </div>
        </aside>

        {/* Main Content */}
        <main className="min-w-0 flex-1">
          {/* Topbar */}
          <header className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 bg-[#0b1220] px-6 py-5">
            <div>
              <h2 className="text-xl font-semibold text-white">
                Security Overview
              </h2>
              <p className="mt-1 text-sm text-slate-500">
                Network threat monitoring dashboard
              </p>
            </div>

            <div className="flex items-center gap-4">
              <div className="hidden items-center gap-2 rounded-lg border border-slate-700 bg-slate-900 px-3 py-2 sm:flex">
                <Search className="h-4 w-4 text-slate-500" />
                <input
                  placeholder="Search..."
                  className="w-32 bg-transparent text-sm outline-none placeholder:text-slate-500"
                />
              </div>

              <button className="relative rounded-lg border border-slate-700 p-2 hover:bg-slate-800">
                <Bell className="h-5 w-5 text-slate-400" />
                <span className="absolute right-1 top-1 h-2 w-2 rounded-full bg-red-500" />
              </button>

              <div className="flex h-9 w-9 items-center justify-center rounded-full bg-cyan-500/20 font-semibold text-cyan-400">
                A
              </div>
            </div>
          </header>

          {/* Dashboard */}
          <div className="space-y-6 p-6">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div>
                <h3 className="text-lg font-semibold text-white">
                  Dashboard Overview
                </h3>
                <p className="mt-1 text-sm text-slate-500">
                  Monitor your network's security posture.
                </p>
              </div>

              {/* Real Backend Status */}
              <div
                className={`flex items-center gap-2 rounded-full border px-3 py-1.5 text-xs ${
                  backendStatus === "healthy"
                    ? "border-emerald-500/20 bg-emerald-500/10 text-emerald-400"
                    : backendStatus === "checking"
                    ? "border-amber-500/20 bg-amber-500/10 text-amber-400"
                    : "border-red-500/20 bg-red-500/10 text-red-400"
                }`}
              >
                <span
                  className={`h-2 w-2 rounded-full ${
                    backendStatus === "healthy"
                      ? "bg-emerald-400"
                      : backendStatus === "checking"
                      ? "bg-amber-400"
                      : "bg-red-400"
                  }`}
                />

                {backendStatus === "healthy"
                  ? "Backend Connected"
                  : backendStatus === "checking"
                  ? "Checking Backend..."
                  : "Backend Offline"}
              </div>
            </div>

            {/* Metric Cards */}
            <div className="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
              {metrics.map((metric) => {
                const Icon = metric.icon;
                const ChangeIcon = metric.positive
                  ? ArrowUpRight
                  : ArrowDownRight;

                return (
                  <div
                    key={metric.title}
                    className="rounded-xl border border-slate-800 bg-[#0b1220] p-5 transition hover:border-slate-700"
                  >
                    <div className="flex items-center justify-between">
                      <p className="text-sm text-slate-400">
                        {metric.title}
                      </p>
                      <Icon className="h-5 w-5 text-cyan-400" />
                    </div>

                    <div className="mt-4 flex items-end justify-between">
                      <h4 className="text-3xl font-bold text-white">
                        {metric.value}
                      </h4>

                      <span
                        className={`flex items-center text-xs ${
                          metric.positive
                            ? "text-emerald-400"
                            : "text-red-400"
                        }`}
                      >
                        <ChangeIcon className="h-4 w-4" />
                        {metric.change}
                      </span>
                    </div>

                    <p className="mt-3 text-xs text-slate-500">
                      Compared to previous period
                    </p>
                  </div>
                );
              })}
            </div>

            {/* Main Dashboard Panels */}
            <div className="grid gap-6 xl:grid-cols-3">
              <div className="rounded-xl border border-slate-800 bg-[#0b1220] p-6 xl:col-span-2">
                <div className="flex items-center justify-between">
                  <div>
                    <h3 className="font-semibold text-white">
                      Network Traffic
                    </h3>
                    <p className="mt-1 text-sm text-slate-500">
                      Traffic analytics will appear here
                    </p>
                  </div>

                  <span className="rounded-lg border border-slate-700 px-3 py-1.5 text-xs text-slate-400">
                    Last 24 hours
                  </span>
                </div>

                <div className="mt-6 flex h-64 flex-col items-center justify-center rounded-lg border border-dashed border-slate-800">
                  <Activity className="h-10 w-10 text-slate-600" />
                  <p className="mt-3 text-sm text-slate-500">
                    Traffic visualization coming soon
                  </p>
                </div>
              </div>

              <div className="rounded-xl border border-slate-800 bg-[#0b1220] p-6">
                <h3 className="font-semibold text-white">
                  Threat Distribution
                </h3>
                <p className="mt-1 text-sm text-slate-500">
                  Detected threat categories
                </p>

                <div className="mt-6 flex h-64 flex-col items-center justify-center rounded-lg border border-dashed border-slate-800">
                  <ShieldAlert className="h-10 w-10 text-slate-600" />
                  <p className="mt-3 text-sm text-slate-500">
                    Threat analytics coming soon
                  </p>
                </div>
              </div>
            </div>

            {/* Recent Activity */}
            <div className="rounded-xl border border-slate-800 bg-[#0b1220] p-6">
              <div className="flex items-center justify-between">
                <div>
                  <h3 className="font-semibold text-white">
                    Recent Security Events
                  </h3>
                  <p className="mt-1 text-sm text-slate-500">
                    Latest activity detected across the network
                  </p>
                </div>

                <button className="text-sm text-cyan-400 hover:text-cyan-300">
                  View all
                </button>
              </div>

              <div className="mt-6 flex h-32 items-center justify-center rounded-lg border border-dashed border-slate-800">
                <p className="text-sm text-slate-500">
                  Security event feed will be connected to the backend.
                </p>
              </div>
            </div>

            <p className="pb-4 text-center text-xs text-slate-600">
              AegisOps · AI-Powered Network Threat Detection Platform
            </p>
          </div>
        </main>
      </div>
    </div>
  );
}

export default App;
