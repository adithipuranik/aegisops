
import { useCallback, useEffect, useState } from "react";
import {
  BrainCircuit,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  LoaderCircle,
  Activity,
  ArrowUpRight,
  CircleDot,
} from "lucide-react";

import {
  getAnomalyModelStatus,
  trainAnomalyModel,
  analyzeNetworkAnomalies,
  type AnomalyModelStatus,
  type AnomalyAnalysisResponse,
} from "../services/api";

function MetricCard({
  label,
  value,
  description,
  variant,
  icon: Icon,
}: {
  label: string;
  value: number;
  description: string;
  variant: "neutral" | "danger" | "success";
  icon: typeof Activity;
}) {
  const styles = {
    neutral: {
      card: "border-[#e3dfd5] bg-[#fffdf8]",
      label: "text-[#85877e]",
      value: "text-[#303a32]",
      icon: "bg-[#e9eee6] text-[#294638]",
    },
    danger: {
      card: "border-[#e8cfc4] bg-[#f7e9e4]",
      label: "text-[#a75c46]",
      value: "text-[#ad5843]",
      icon: "bg-[#f0d8ce] text-[#ad5843]",
    },
    success: {
      card: "border-[#d5dfcf] bg-[#eaf0e5]",
      label: "text-[#63785e]",
      value: "text-[#587653]",
      icon: "bg-[#dce8d5] text-[#587653]",
    },
  };

  const style = styles[variant];

  return (
    <div
      className={`rounded-2xl border p-5 transition duration-200 hover:-translate-y-0.5 hover:shadow-sm ${style.card}`}
    >
      <div className="flex items-center justify-between gap-3">
        <p className={`text-sm font-medium ${style.label}`}>
          {label}
        </p>

        <div className={`rounded-xl p-2 ${style.icon}`}>
          <Icon size={18} />
        </div>
      </div>

      <p className={`mt-4 text-3xl font-semibold tracking-tight ${style.value}`}>
        {value.toLocaleString()}
      </p>

      <p className="mt-2 text-xs text-[#85877e]">
        {description}
      </p>
    </div>
  );
}

export default function MLAnomalyPanel() {
  const [status, setStatus] =
    useState<AnomalyModelStatus | null>(null);

  const [analysis, setAnalysis] =
    useState<AnomalyAnalysisResponse | null>(null);

  const [loading, setLoading] = useState(false);
  const [training, setTraining] = useState(false);
  const [statusLoading, setStatusLoading] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const loadStatus = useCallback(async () => {
    setStatusLoading(true);
    setError("");

    try {
      const result = await getAnomalyModelStatus();
      setStatus(result);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to retrieve model status."
      );
    } finally {
      setStatusLoading(false);
    }
  }, []);

  const runAnalysis = useCallback(async () => {
    setLoading(true);
    setError("");
    setMessage("");

    try {
      const result = await analyzeNetworkAnomalies();
      setAnalysis(result);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to analyze network anomalies."
      );
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadStatus();
  }, [loadStatus]);

  async function handleTraining() {
    setTraining(true);
    setError("");
    setMessage("");
    setAnalysis(null);

    try {
      const result = await trainAnomalyModel();

      setMessage(
        `Model trained successfully using ${result.training_samples} flows.`
      );

      await loadStatus();
      await runAnalysis();
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Model training failed."
      );
    } finally {
      setTraining(false);
    }
  }

  return (
    <section className="mt-6 overflow-hidden rounded-2xl border border-[#e3dfd5] bg-[#fffdf8] shadow-[0_2px_12px_rgba(48,58,50,0.035)]">

      {/* PANEL HEADER */}

      <div className="flex flex-col justify-between gap-5 border-b border-[#e3dfd5] p-5 sm:p-6 xl:flex-row xl:items-center">

        <div>
          <div className="flex items-center gap-3">
            <div className="rounded-xl bg-[#f2e5dc] p-2.5 text-[#b85f43]">
              <BrainCircuit size={22} />
            </div>

            <div>
              <div className="flex flex-wrap items-center gap-2">
                <h3 className="text-lg font-semibold tracking-tight text-[#303a32]">
                  ML Anomaly Detection
                </h3>

                <span className="rounded-full border border-[#e3dfd5] bg-[#f4f1e9] px-2.5 py-1 text-[10px] font-semibold uppercase tracking-wider text-[#77796f]">
                  Machine Learning
                </span>
              </div>

              <p className="mt-1 text-sm text-[#85877e]">
                Isolation Forest-based network traffic anomaly analysis.
              </p>
            </div>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">

          <button
            onClick={() => void loadStatus()}
            disabled={statusLoading}
            className="flex items-center gap-2 rounded-xl border border-[#dedacf] bg-[#fffdf8] px-3.5 py-2.5 text-sm font-medium text-[#58645a] transition hover:border-[#294638] hover:bg-[#f4f1e9] disabled:opacity-50"
          >
            <RefreshCw
              size={15}
              className={statusLoading ? "animate-spin" : ""}
            />
            Model Status
          </button>

          <button
            onClick={() => void handleTraining()}
            disabled={training || loading}
            className="flex items-center gap-2 rounded-xl bg-[#b85f43] px-4 py-2.5 text-sm font-semibold text-white shadow-sm transition hover:bg-[#a95339] disabled:cursor-not-allowed disabled:opacity-50"
          >
            {training ? (
              <LoaderCircle size={15} className="animate-spin" />
            ) : (
              <BrainCircuit size={15} />
            )}

            {training ? "Training..." : "Train Model"}
          </button>

          <button
            onClick={() => void runAnalysis()}
            disabled={loading || training || !status?.model_available}
            className="flex items-center gap-2 rounded-xl border border-[#cbd7c8] bg-[#e9eee6] px-4 py-2.5 text-sm font-semibold text-[#294638] transition hover:bg-[#dfe8da] disabled:cursor-not-allowed disabled:opacity-40"
          >
            {loading ? (
              <LoaderCircle size={15} className="animate-spin" />
            ) : (
              <RefreshCw size={15} />
            )}

            {loading ? "Analyzing..." : "Run Analysis"}
          </button>

        </div>
      </div>

      <div className="space-y-5 p-5 sm:p-6">

        {/* MODEL STATUS */}

        {status?.model_available ? (
          <div className="flex flex-col gap-3 rounded-xl border border-[#d5dfcf] bg-[#edf2e8] p-4 sm:flex-row sm:items-center sm:justify-between">

            <div className="flex items-center gap-3">
              <div className="rounded-lg bg-[#dce8d5] p-2 text-[#587653]">
                <ShieldCheck size={19} />
              </div>

              <div>
                <p className="text-sm font-semibold text-[#587653]">
                  Trained model available
                </p>

                <p className="mt-1 text-xs text-[#7b8675]">
                  {status.model} · {status.training_samples} training flows
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-2">
              <span className="rounded-lg border border-[#d5dfcf] bg-[#f8faf5] px-3 py-2 text-xs text-[#63785e]">
                Contamination:{" "}
                <strong>
                  {((status.contamination ?? 0) * 100).toFixed(1)}%
                </strong>
              </span>

              <span className="flex items-center gap-1.5 rounded-lg bg-[#dce8d5] px-3 py-2 text-xs font-semibold text-[#587653]">
                <CircleDot size={10} className="fill-current" />
                Ready
              </span>
            </div>

          </div>
        ) : (
          <div className="flex items-center gap-3 rounded-xl border border-[#e7d8b7] bg-[#f5efdf] p-4">
            <div className="rounded-lg bg-[#eee3c8] p-2 text-[#997536]">
              <ShieldAlert size={19} />
            </div>

            <div>
              <p className="text-sm font-semibold text-[#997536]">
                No trained model available
              </p>

              <p className="mt-1 text-xs text-[#8e805f]">
                Train the Isolation Forest model to begin anomaly analysis.
              </p>
            </div>
          </div>
        )}

        {/* SUCCESS MESSAGE */}

        {message && (
          <div className="rounded-xl border border-[#d5dfcf] bg-[#edf2e8] p-4 text-sm text-[#587653]">
            <div className="flex items-center gap-2 font-semibold">
              <ShieldCheck size={17} />
              Training completed
            </div>

            <p className="mt-1 text-xs">{message}</p>
          </div>
        )}

        {/* ERROR MESSAGE */}

        {error && (
          <div className="rounded-xl border border-[#e8cfc4] bg-[#f7e9e4] p-4">
            <div className="flex items-center gap-2 text-sm font-semibold text-[#ad5843]">
              <ShieldAlert size={17} />
              Anomaly detection error
            </div>

            <p className="mt-2 break-words text-xs text-[#a75c46]">
              {error}
            </p>
          </div>
        )}

        {/* ANALYSIS RESULTS */}

        {analysis && (
          <>
            <div className="flex flex-wrap items-end justify-between gap-3">
              <div>
                <div className="flex items-center gap-2">
                  <Activity size={18} className="text-[#294638]" />

                  <h4 className="font-semibold text-[#303a32]">
                    Analysis Summary
                  </h4>
                </div>

                <p className="mt-1 text-xs text-[#85877e]">
                  Results returned by the anomaly detection model.
                </p>
              </div>

              <span className="text-xs text-[#85877e]">
                {analysis.total_flows_analyzed.toLocaleString()} flows analysed
              </span>
            </div>

            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">

              <MetricCard
                label="Flows Analyzed"
                value={analysis.total_flows_analyzed}
                description="Network flows processed"
                variant="neutral"
                icon={Activity}
              />

              <MetricCard
                label="Anomalies"
                value={analysis.total_anomalies_detected}
                description="Flagged by the ML model"
                variant="danger"
                icon={ShieldAlert}
              />

              <MetricCard
                label="Normal Flows"
                value={analysis.total_normal_flows}
                description="Classified as normal"
                variant="success"
                icon={ShieldCheck}
              />

            </div>

            {/* ANALYSIS TABLE */}

            <div className="overflow-hidden rounded-xl border border-[#e3dfd5]">

              <div className="flex flex-wrap items-center justify-between gap-2 border-b border-[#e3dfd5] bg-[#f8f6f0] px-4 py-4">
                <div>
                  <h4 className="text-sm font-semibold text-[#303a32]">
                    Anomaly Detection Results
                  </h4>

                  <p className="mt-1 text-xs text-[#85877e]">
                    Flow-level predictions and model decision values.
                  </p>
                </div>

                <span className="rounded-lg border border-[#e3dfd5] bg-[#fffdf8] px-3 py-1.5 text-xs text-[#77796f]">
                  {analysis.results.length} records
                </span>
              </div>

              <div className="overflow-x-auto">
                <table className="w-full min-w-[720px] text-left">

                  <thead className="bg-[#f4f1e9]">
                    <tr className="text-[11px] font-semibold uppercase tracking-wider text-[#85877e]">
                      <th className="px-4 py-3.5">Flow ID</th>
                      <th className="px-4 py-3.5">Source IP</th>
                      <th className="px-4 py-3.5">Destination IP</th>
                      <th className="px-4 py-3.5">Protocol</th>
                      <th className="px-4 py-3.5">Prediction</th>
                      <th className="px-4 py-3.5">Anomaly Score</th>
                    </tr>
                  </thead>

                  <tbody className="divide-y divide-[#e9e5dc]">

                    {analysis.results.map((result) => (
                      <tr
                        key={result.flow_id}
                        className="transition hover:bg-[#f8f6f0]"
                      >
                        <td className="px-4 py-4 text-sm font-semibold text-[#294638]">
                          #{result.flow_id}
                        </td>

                        <td className="px-4 py-4 font-mono text-xs text-[#58645a]">
                          {result.source_ip}
                        </td>

                        <td className="px-4 py-4 font-mono text-xs text-[#58645a]">
                          {result.destination_ip}
                        </td>

                        <td className="px-4 py-4 text-xs font-medium text-[#77796f]">
                          {result.protocol}
                        </td>

                        <td className="px-4 py-4">
                          <span
                            className={`inline-flex items-center gap-1.5 rounded-lg border px-2.5 py-1.5 text-[11px] font-semibold ${
                              result.prediction === "ANOMALY"
                                ? "border-[#e8cfc4] bg-[#f7e9e4] text-[#ad5843]"
                                : "border-[#d5dfcf] bg-[#edf2e8] text-[#587653]"
                            }`}
                          >
                            {result.prediction === "ANOMALY" ? (
                              <ShieldAlert size={12} />
                            ) : (
                              <ShieldCheck size={12} />
                            )}

                            {result.prediction}
                          </span>
                        </td>

                        <td className="px-4 py-4 font-mono text-xs text-[#58645a]">
                          {result.anomaly_score.toFixed(6)}
                        </td>
                      </tr>
                    ))}

                    {analysis.results.length === 0 && (
                      <tr>
                        <td
                          colSpan={6}
                          className="px-4 py-10 text-center text-sm text-[#85877e]"
                        >
                          No analysis results available.
                        </td>
                      </tr>
                    )}

                  </tbody>
                </table>
              </div>
            </div>

            {/* MODEL SCORE EXPLANATION */}

            <div className="flex items-start gap-3 rounded-xl border border-[#e5dcc6] bg-[#f7f2e7] p-4">
              <div className="rounded-lg bg-[#eee5d1] p-2 text-[#997536]">
                <ArrowUpRight size={17} />
              </div>

              <div>
                <p className="text-xs font-semibold text-[#806b42]">
                  Understanding anomaly scores
                </p>

                <p className="mt-1 text-xs leading-5 text-[#8e805f]">
                  Anomaly scores are model decision values, not probabilities
                  or confirmed attack classifications. A flagged flow should
                  be investigated using additional network evidence.
                </p>
              </div>
            </div>
          </>
        )}

        {/* EMPTY STATE */}

        {!analysis && !error && (
          <div className="flex flex-col items-center justify-center rounded-xl border border-dashed border-[#dedacf] bg-[#f8f6f0] px-5 py-12 text-center">

            <div className="rounded-2xl bg-[#e9eee6] p-4 text-[#294638]">
              {loading ? (
                <LoaderCircle size={25} className="animate-spin" />
              ) : (
                <BrainCircuit size={25} />
              )}
            </div>

            <h4 className="mt-4 text-sm font-semibold text-[#303a32]">
              {loading
                ? "Analysing network traffic..."
                : "No analysis results yet"}
            </h4>

            <p className="mt-2 max-w-sm text-xs leading-5 text-[#85877e]">
              {loading
                ? "The Isolation Forest model is processing the available network flows."
                : "Train the model or run an analysis to view network anomaly predictions here."}
            </p>

          </div>
        )}

      </div>
    </section>
  );
}
