import { useEffect, useState } from 'react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Legend,
  Line,
  LineChart,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { api } from '../api';
import type { BenchmarksResponse } from '../types';

const TOOLTIP_STYLE = {
  backgroundColor: '#18181b',
  border: '1px solid #27272a',
  borderRadius: '6px',
  fontSize: '12px',
  color: '#fafafa',
};

export function BenchmarksView() {
  const [data, setData] = useState<BenchmarksResponse | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    api
      .getBenchmarks()
      .then((res) => {
        if (active) setData(res);
      })
      .catch((err) => {
        if (active) setError(err instanceof Error ? err.message : 'Unable to load benchmarks.');
      });
    return () => {
      active = false;
    };
  }, []);

  if (error) {
    return (
      <div className="p-8 text-center text-sm text-critical">
        {error}
      </div>
    );
  }

  if (!data) {
    return (
      <div className="grid gap-4 p-4 md:grid-cols-2">
        {Array.from({ length: 4 }).map((_, i) => (
          <div key={i} className="h-64 animate-pulse rounded-lg border border-line bg-surface" />
        ))}
      </div>
    );
  }

  const maxCm = Math.max(1, ...data.confusion_matrix.matrix.flat());

  return (
    <div className="h-full overflow-y-auto p-4">
      {/* Top Empirical Summary Strip */}
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-6">
        {[
          { label: 'Compression ratio', value: `${data.compression_ratio_pct.toFixed(1)}%`, sub: `${data.compression_factor}× fewer items` },
          { label: 'Precision@5', value: `${data.precision_at_5.toFixed(1)}%`, sub: 'Top 5 ranked stories' },
          { label: 'Precision@10', value: `${data.precision_at_10.toFixed(1)}%`, sub: 'Top 10 ranked stories' },
          { label: 'Avg story purity', value: `${data.avg_story_purity.toFixed(1)}%`, sub: 'Same true campaign' },
          { label: 'Recall @ top 20%', value: `${data.material_recall_top_20_pct.toFixed(1)}%`, sub: `vs ${data.industry_baseline_recall_pct}% baseline` },
          { label: 'LightGBM macro-F1', value: `${data.model_macro_f1.toFixed(1)}%`, sub: `${data.false_positive_alerts} test FPs` },
        ].map((kpi) => (
          <div key={kpi.label} className="rounded-lg border border-line bg-surface px-3.5 py-3">
            <div className="text-[11px] text-muted">{kpi.label}</div>
            <div className="mt-1 font-mono text-lg font-semibold text-ink tabular-nums">
              {kpi.value}
            </div>
            <div className="mt-0.5 text-[11px] text-muted">{kpi.sub}</div>
          </div>
        ))}
      </div>

      {/* Primary Evaluation Charts */}
      <div className="mt-4 grid gap-4 lg:grid-cols-2">
        {/* Material Attack Recall Curve */}
        <section className="rounded-lg border border-line bg-surface p-4">
          <h3 className="text-sm font-semibold text-ink">Material attack recall vs. FIFO baseline</h3>
          <p className="mt-0.5 text-xs text-muted">
            Share of true material campaigns surfaced as analysts investigate top-ranked queue slices.
          </p>
          <div className="mt-4 h-64">
            <ResponsiveContainer width="100%" height="100%">
              <LineChart data={data.recall_curve}>
                <CartesianGrid strokeDasharray="3 3" stroke="#27272a" />
                <XAxis
                  dataKey="investigated_pct"
                  stroke="#a1a1aa"
                  fontSize={11}
                  tickFormatter={(v) => `${v}%`}
                />
                <YAxis stroke="#a1a1aa" fontSize={11} domain={[0, 100]} tickFormatter={(v) => `${v}%`} />
                <Tooltip contentStyle={TOOLTIP_STYLE} formatter={(v: number) => `${v}%`} />
                <Legend wrapperStyle={{ fontSize: '12px' }} />
                <Line
                  type="monotone"
                  dataKey="engine_recall"
                  name="C2 Correlation Engine"
                  stroke="#10b981"
                  strokeWidth={2.2}
                  dot={{ r: 3 }}
                  isAnimationActive={false}
                />
                <Line
                  type="monotone"
                  dataKey="industry_baseline"
                  name="Industry FIFO baseline"
                  stroke="#a1a1aa"
                  strokeWidth={1.6}
                  strokeDasharray="5 4"
                  dot={false}
                  isAnimationActive={false}
                />
              </LineChart>
            </ResponsiveContainer>
          </div>
        </section>

        {/* Precision@K */}
        <section className="rounded-lg border border-line bg-surface p-4">
          <h3 className="text-sm font-semibold text-ink">Precision@K against unranked baseline</h3>
          <p className="mt-0.5 text-xs text-muted">
            Fraction of top K stories representing validated multi-stage or high-impact threats.
          </p>
          <div className="mt-4 h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.precision_at_k} barGap={6}>
                <CartesianGrid strokeDasharray="3 3" stroke="#27272a" />
                <XAxis dataKey="k" stroke="#a1a1aa" fontSize={11} />
                <YAxis stroke="#a1a1aa" fontSize={11} domain={[0, 100]} tickFormatter={(v) => `${v}%`} />
                <Tooltip contentStyle={TOOLTIP_STYLE} formatter={(v: number) => `${v}%`} />
                <Legend wrapperStyle={{ fontSize: '12px' }} />
                <Bar dataKey="precision" name="C2 Engine" fill="#ef4444" radius={[4, 4, 0, 0]} isAnimationActive={false} />
                <Bar dataKey="baseline" name="Unranked queue" fill="#3f3f46" radius={[4, 4, 0, 0]} isAnimationActive={false} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>

        {/* Story Purity */}
        <section className="rounded-lg border border-line bg-surface p-4">
          <h3 className="text-sm font-semibold text-ink">Story purity by ranked cluster</h3>
          <p className="mt-0.5 text-xs text-muted">
            Percentage of alerts inside each correlated story belonging to the same true campaign.
          </p>
          <div className="mt-4 h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={data.story_purities.slice(0, 10)}>
                <CartesianGrid strokeDasharray="3 3" stroke="#27272a" />
                <XAxis dataKey="story_id" stroke="#a1a1aa" fontSize={10} />
                <YAxis stroke="#a1a1aa" fontSize={11} domain={[0, 100]} tickFormatter={(v) => `${v}%`} />
                <Tooltip contentStyle={TOOLTIP_STYLE} formatter={(v: number) => `${v}%`} />
                <Bar dataKey="purity" name="Campaign purity %" fill="#f59e0b" radius={[4, 4, 0, 0]} isAnimationActive={false} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>

        {/* Global LightGBM Feature Importance */}
        <section className="rounded-lg border border-line bg-surface p-4">
          <h3 className="text-sm font-semibold text-ink">Top LightGBM split-gain features</h3>
          <p className="mt-0.5 text-xs text-muted">
            Numerical flow features only: zero IP, Flow ID, or timestamp leakage.
          </p>
          <div className="mt-4 h-64">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart
                data={data.feature_importances.slice(0, 8)}
                layout="vertical"
                margin={{ left: 20 }}
              >
                <CartesianGrid strokeDasharray="3 3" stroke="#27272a" />
                <XAxis type="number" stroke="#a1a1aa" fontSize={11} tickFormatter={(v) => `${v}%`} />
                <YAxis type="category" dataKey="feature" stroke="#a1a1aa" fontSize={10} width={145} />
                <Tooltip contentStyle={TOOLTIP_STYLE} formatter={(v: number) => `${v}%`} />
                <Bar dataKey="importance" name="Gain share %" fill="#fafafa" radius={[0, 4, 4, 0]} isAnimationActive={false} />
              </BarChart>
            </ResponsiveContainer>
          </div>
        </section>
      </div>

      {/* Confusion Matrix Table */}
      <section className="mt-4 rounded-lg border border-line bg-surface p-4">
        <div className="flex flex-wrap items-baseline justify-between gap-2">
          <div>
            <h3 className="text-sm font-semibold text-ink">Held-out test confusion matrix</h3>
            <p className="mt-0.5 text-xs text-muted">
              Rows are true labels; columns are LightGBM predictions across {data.test_flows.toLocaleString()} held-out flows ({data.model_accuracy.toFixed(1)}% accuracy).
            </p>
          </div>
          <span className="font-mono text-xs text-muted">{data.data_source}</span>
        </div>

        <div className="mt-3 overflow-x-auto">
          <table className="w-full border-collapse text-xs">
            <thead>
              <tr>
                <th className="border border-line bg-elevated px-2.5 py-2 text-left font-medium text-muted">
                  True / Pred
                </th>
                {data.confusion_matrix.labels.map((lbl) => (
                  <th
                    key={lbl}
                    className="whitespace-nowrap border border-line bg-elevated px-2.5 py-2 text-right font-medium text-muted"
                  >
                    {lbl}
                  </th>
                ))}
              </tr>
            </thead>
            <tbody>
              {data.confusion_matrix.matrix.map((row, rIdx) => (
                <tr key={data.confusion_matrix.labels[rIdx]}>
                  <td className="whitespace-nowrap border border-line bg-elevated/60 px-2.5 py-1.5 font-medium text-ink">
                    {data.confusion_matrix.labels[rIdx]}
                  </td>
                  {row.map((val, cIdx) => {
                    const isDiag = rIdx === cIdx;
                    const intensity = val > 0 ? Math.min(0.75, 0.12 + (val / maxCm) * 0.65) : 0;
                    const bg =
                      val === 0
                        ? 'transparent'
                        : isDiag
                          ? `rgba(16, 185, 129, ${intensity})`
                          : `rgba(239, 68, 68, ${intensity})`;
                    return (
                      <td
                        key={cIdx}
                        className="border border-line px-2.5 py-1.5 text-right font-mono tabular-nums"
                        style={{
                          backgroundColor: bg,
                          color: val > 0 ? 'var(--text-primary)' : 'var(--border-strong)',
                        }}
                      >
                        {val}
                      </td>
                    );
                  })}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      </section>
    </div>
  );
}
