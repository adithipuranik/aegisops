
import { useCallback, useEffect, useState } from "react";
import {
  BrainCircuit,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  LoaderCircle,
} from "lucide-react";

import {
  getAnomalyModelStatus,
  trainAnomalyModel,
  analyzeNetworkAnomalies,
  type AnomalyModelStatus,
  type AnomalyAnalysisResponse,
} from "../services/api";

export default function MLAnomalyPanel() {
  const [status, setStatus] =
    useState<AnomalyModelStatus | null>(null);

  const [analysis, setAnalysis] =
    useState<AnomalyAnalysisResponse | null>(null);

  const [loading, setLoading] = useState(false);
  const [training, setTraining] = useState(false);
  const [error, setError] = useState("");
  const [message, setMessage] = useState("");

  const loadStatus = useCallback(async () => {
    try {
      const result = await getAnomalyModelStatus();
      setStatus(result);
    } catch (err) {
      setError(
        err instanceof Error
          ? err.message
          : "Unable to retrieve model status."
      );
    }
  }, []);

  const runAnalysis = useCallback(async () => {
    setLoading(true);
    setError("");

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
    <section className="mt-6 overflow-hidden rounded-xl border border-slate-800 bg-slate-900/70">
      <div className="flex flex-wrap items-center justify-between gap-4 border-b border-slate-800 p-5">
        <div>
          <div className="flex items-center gap-2">
            <BrainCircuit size={21} className="text-purple-400" />
            <h3 className="font-semibold text-white">
              ML Anomaly Detection
            </h3>
          </div>

          <p className="mt-2 text-xs text-slate-500">
            Isolation Forest-based network traffic anomaly analysis.
          </p>
        </div>

        <div className="flex flex-wrap gap-2">
          <button
            onClick={() => void loadStatus()}
            className="flex items-center gap-2 rounded-lg border border-slate-700 px-3 py-2 text-xs text-slate-300 hover:text-white"
          >
            <RefreshCw size={14} />
            Model Status
          </button>

          <button
            onClick={() => void handleTraining()}
            disabled={training || loading}
            className="flex items-center gap-2 rounded-lg bg-purple-500 px-4 py-2 text-xs font-semibold text-white hover:bg-purple-400 disabled:opacity-50"
          >
            {training ? (
              <LoaderCircle size={14} className="animate-spin" />
            ) : (
              <BrainCircuit size={14} />
            )}
            {training ? "Training..." : "Train Model"}
          </button>

          <button
            onClick={() => void runAnalysis()}
            disabled={loading || training || !status?.model_available}
            className="flex items-center gap-2 rounded-lg border border-cyan-500/30 bg-cyan-500/10 px-3 py-2 text-xs text-cyan-300 hover:bg-cyan-500/20 disabled:opacity-40"
          >
            <RefreshCw size={14} />
            {loading ? "Analyzing..." : "Run Analysis"}
          </button>
        </div>
      </div>

      <div className="p-5">
        {status?.model_available ? (
          <div className="mb-5 flex items-center gap-2 rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-3">
            <ShieldCheck size={17} className="text-emerald-400" />
            <div>
              <p className="text-xs font-semibold text-emerald-400">
                Trained model available
              </p>
              <p className="mt-1 text-xs text-slate-500">
                {status.model} · {status.training_samples} training flows ·
                {" "}Contamination: {((status.contamination ?? 0) * 100).toFixed(1)}%
              </p>
            </div>
          </div>
        ) : (
          <div className="mb-5 flex items-center gap-2 rounded-lg border border-amber-500/20 bg-amber-500/5 p-3">
            <ShieldAlert size={17} className="text-amber-400" />
            <p className="text-xs text-amber-400">
              No trained model available. Train the model to begin analysis.
            </p>
          </div>
        )}

        {message && (
          <p className="mb-4 rounded-lg border border-emerald-500/20 bg-emerald-500/5 p-3 text-xs text-emerald-400">
            {message}
          </p>
        )}

        {error && (
          <p className="mb-4 rounded-lg border border-red-500/20 bg-red-500/5 p-3 text-xs text-red-400">
            {error}
          </p>
        )}

        {analysis && (
          <>
            <div className="grid grid-cols-1 gap-3 sm:grid-cols-3">
              <div className="rounded-xl border border-slate-800 bg-[#0b111d] p-4">
                <p className="text-xs text-slate-500">Flows Analyzed</p>
                <p className="mt-3 text-2xl font-bold text-white">
                  {analysis.total_flows_analyzed}
                </p>
              </div>

              <div className="rounded-xl border border-red-500/20 bg-red-500/5 p-4">
                <p className="text-xs text-red-400">Anomalies</p>
                <p className="mt-3 text-2xl font-bold text-red-400">
                  {analysis.total_anomalies_detected}
                </p>
              </div>

              <div className="rounded-xl border border-emerald-500/20 bg-emerald-500/5 p-4">
                <p className="text-xs text-emerald-400">Normal Flows</p>
                <p className="mt-3 text-2xl font-bold text-emerald-400">
                  {analysis.total_normal_flows}
                </p>
              </div>
            </div>

            <div className="mt-5 overflow-x-auto">
              <h4 className="mb-3 text-sm font-semibold text-white">
                Anomaly Detection Results
              </h4>

              <table className="w-full min-w-[650px] text-left">
                <thead className="bg-[#0b111d]">
                  <tr className="text-xs uppercase text-slate-500">
                    <th className="px-4 py-3">Flow ID</th>
                    <th className="px-4 py-3">Source IP</th>
                    <th className="px-4 py-3">Destination IP</th>
                    <th className="px-4 py-3">Protocol</th>
                    <th className="px-4 py-3">Prediction</th>
                    <th className="px-4 py-3">Anomaly Score</th>
                  </tr>
                </thead>

                <tbody className="divide-y divide-slate-800">
                  {analysis.results.map((result) => (
                    <tr key={result.flow_id}>
                      <td className="px-4 py-3 text-sm text-cyan-400">
                        #{result.flow_id}
                      </td>

                      <td className="px-4 py-3 font-mono text-xs text-slate-300">
                        {result.source_ip}
                      </td>

                      <td className="px-4 py-3 font-mono text-xs text-slate-300">
                        {result.destination_ip}
                      </td>

                      <td className="px-4 py-3 text-xs text-slate-400">
                        {result.protocol}
                      </td>

                      <td className="px-4 py-3">
                        <span
                          className={`rounded-md border px-2 py-1 text-xs font-semibold ${
                            result.prediction === "ANOMALY"
                              ? "border-red-500/30 bg-red-500/10 text-red-400"
                              : "border-emerald-500/30 bg-emerald-500/10 text-emerald-400"
                          }`}
                        >
                          {result.prediction}
                        </span>
                      </td>

                      <td className="px-4 py-3 font-mono text-xs text-slate-300">
                        {result.anomaly_score.toFixed(6)}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <p className="mt-4 text-xs text-slate-500">
              Anomaly scores are model decision values, not probabilities
              or confirmed attack classifications.
            </p>
          </>
        )}

        {!analysis && !error && (
          <p className="py-8 text-center text-sm text-slate-500">
            {loading
              ? "Analyzing network traffic..."
              : "Train the model or run analysis to view ML results."}
          </p>
        )}
      </div>
    </section>
  );
}