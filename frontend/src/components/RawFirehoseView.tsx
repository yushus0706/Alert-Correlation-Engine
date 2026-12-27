import { useEffect, useState } from 'react';
import {
  AlertTriangle,
  ChevronLeft,
  ChevronRight,
  Layers,
  Search,
  Sparkles,
} from 'lucide-react';
import { api } from '../api';
import type { RawAlertsResponse, SeverityLevel } from '../types';

interface RawFirehoseViewProps {
  onCorrelateClick: () => void;
}

const ALERT_TYPE_OPTIONS = [
  'all',
  'PortScan',
  'SSH-Patator',
  'FTP-Patator',
  'Web Attack',
  'DoS/DDoS',
  'Bot',
  'Infiltration',
];

function severityBadgeStyle(sev: SeverityLevel): { color: string; backgroundColor: string; borderColor: string } {
  if (sev === 'critical') {
    return {
      color: 'var(--risk-critical)',
      backgroundColor: 'var(--risk-critical-soft)',
      borderColor: 'var(--risk-critical-border)',
    };
  }
  if (sev === 'high' || sev === 'medium') {
    return {
      color: 'var(--risk-amber)',
      backgroundColor: 'var(--risk-amber-soft)',
      borderColor: 'var(--risk-amber-border)',
    };
  }
  return {
    color: 'var(--risk-emerald)',
    backgroundColor: 'var(--risk-emerald-soft)',
    borderColor: 'var(--risk-emerald-border)',
  };
}

export function RawFirehoseView({ onCorrelateClick }: RawFirehoseViewProps) {
  const [data, setData] = useState<RawAlertsResponse | null>(null);
  const [page, setPage] = useState(1);
  const [search, setSearch] = useState('');
  const [alertType, setAlertType] = useState('all');
  const [severity, setSeverity] = useState('all');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    let active = true;
    const timer = window.setTimeout(async () => {
      setLoading(true);
      setError(null);
      try {
        const res = await api.getRawAlerts({
          page,
          pageSize: 40,
          search,
          alertType,
          severity,
        });
        if (active) setData(res);
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : 'Failed to load raw alert stream.');
      } finally {
        if (active) setLoading(false);
      }
    }, 150);
    return () => {
      active = false;
      window.clearTimeout(timer);
    };
  }, [page, search, alertType, severity]);

  return (
    <div className="flex h-full min-h-0 flex-col gap-3 p-4">
      {/* Subtle Problem-Statement Banner */}
      <div
        className="flex flex-wrap items-center justify-between gap-3 rounded-lg border px-4 py-3"
        style={{
          backgroundColor: 'var(--risk-amber-soft)',
          borderColor: 'var(--risk-amber-border)',
        }}
      >
        <div className="flex items-center gap-3">
          <AlertTriangle className="h-4 w-4 shrink-0 text-amber" />
          <p className="text-sm text-ink">
            <span className="font-semibold text-amber">22% of alerts like these go uninvestigated.</span>{' '}
            <span className="text-ink-secondary">
              {data ? `${data.total.toLocaleString()} ungrouped detections` : 'Ungrouped detections'} sit in a flat chronological queue where noisy DoS bursts bury multi-stage intrusions.
            </span>
          </p>
        </div>
        <button
          type="button"
          onClick={onCorrelateClick}
          className="inline-flex h-9 items-center gap-2 rounded-md bg-ink px-4 text-sm font-medium text-canvas transition-opacity hover:opacity-90"
        >
          <Layers className="h-4 w-4" />
          Correlate &amp; rank
        </button>
      </div>

      {/* Filter Toolbar */}
      <div className="flex flex-wrap items-center gap-2.5">
        <div className="relative min-w-[240px] flex-1 max-w-sm">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" />
          <input
            type="search"
            value={search}
            onChange={(e) => {
              setPage(1);
              setSearch(e.target.value);
            }}
            placeholder="Filter by IP, alert ID, or class"
            className="h-9 w-full rounded-md border border-line bg-surface pl-9 pr-3 text-sm text-ink placeholder:text-muted focus:border-line-strong focus:outline-none"
          />
        </div>

        <select
          aria-label="Filter by alert class"
          value={alertType}
          onChange={(e) => {
            setPage(1);
            setAlertType(e.target.value);
          }}
          className="h-9 rounded-md border border-line bg-surface px-3 text-xs text-ink focus:border-line-strong focus:outline-none"
        >
          {ALERT_TYPE_OPTIONS.map((t) => (
            <option key={t} value={t}>
              {t === 'all' ? 'All classes' : t}
            </option>
          ))}
        </select>

        <select
          aria-label="Filter by severity"
          value={severity}
          onChange={(e) => {
            setPage(1);
            setSeverity(e.target.value);
          }}
          className="h-9 rounded-md border border-line bg-surface px-3 text-xs text-ink focus:border-line-strong focus:outline-none"
        >
          <option value="all">All severities</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>

        <div className="ml-auto flex items-center gap-2 text-xs text-muted tabular-nums">
          <span>
            {data ? `Page ${data.page} of ${data.total_pages}` : 'Loading...'}
          </span>
          <button
            type="button"
            disabled={!data || page <= 1}
            onClick={() => setPage((p) => Math.max(1, p - 1))}
            aria-label="Previous page"
            className="flex h-8 w-8 items-center justify-center rounded-md border border-line bg-surface text-ink hover:bg-elevated disabled:opacity-40"
          >
            <ChevronLeft className="h-4 w-4" />
          </button>
          <button
            type="button"
            disabled={!data || page >= data.total_pages}
            onClick={() => setPage((p) => p + 1)}
            aria-label="Next page"
            className="flex h-8 w-8 items-center justify-center rounded-md border border-line bg-surface text-ink hover:bg-elevated disabled:opacity-40"
          >
            <ChevronRight className="h-4 w-4" />
          </button>
        </div>
      </div>

      {/* High-density Table */}
      <div className="min-h-0 flex-1 overflow-auto rounded-lg border border-line bg-surface">
        {error ? (
          <div className="flex h-48 flex-col items-center justify-center gap-2 p-6 text-center">
            <p className="text-sm font-medium text-critical">{error}</p>
            <p className="text-xs text-muted">Verify the backend server is reachable and refresh.</p>
          </div>
        ) : (
          <table className="w-full border-collapse text-left text-xs">
            <thead className="sticky top-0 z-10 border-b border-line bg-elevated text-muted">
              <tr>
                <th className="px-3 py-2.5 font-medium">Alert ID</th>
                <th className="px-3 py-2.5 font-medium">Timestamp</th>
                <th className="px-3 py-2.5 font-medium">Source IP</th>
                <th className="px-3 py-2.5 font-medium">Destination</th>
                <th className="px-3 py-2.5 font-medium">Detection class</th>
                <th className="px-3 py-2.5 font-medium">MITRE tactic</th>
                <th className="px-3 py-2.5 font-medium text-right">Confidence</th>
                <th className="px-3 py-2.5 font-medium">Severity</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {loading && !data ? (
                Array.from({ length: 12 }).map((_, i) => (
                  <tr key={i}>
                    <td colSpan={8} className="px-3 py-2.5">
                      <div className="h-4 w-full animate-pulse rounded bg-elevated" />
                    </td>
                  </tr>
                ))
              ) : data && data.items.length === 0 ? (
                <tr>
                  <td colSpan={8} className="px-3 py-12 text-center text-sm text-muted">
                    No raw alerts match those filters. Clear the search query to inspect the full firehose.
                  </td>
                </tr>
              ) : (
                data?.items.map((row) => (
                  <tr key={row.alert_id} className="transition-colors hover:bg-elevated/60">
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-muted tabular-nums">
                      {row.alert_id}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-ink-secondary tabular-nums">
                      {row.timestamp}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-ink tabular-nums">
                      {row.source_ip}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-ink-secondary tabular-nums">
                      {row.destination_ip}:{row.destination_port}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-medium text-ink">
                      {row.alert_type}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 text-muted">{row.mitre_tactic}</td>
                    <td className="whitespace-nowrap px-3 py-2 text-right font-mono text-ink-secondary tabular-nums">
                      {(row.confidence * 100).toFixed(1)}%
                    </td>
                    <td className="whitespace-nowrap px-3 py-2">
                      <span
                        className="inline-flex items-center rounded border px-1.5 py-0.5 text-[11px] font-medium capitalize"
                        style={severityBadgeStyle(row.severity)}
                      >
                        {row.severity}
                      </span>
                    </td>
                  </tr>
                ))
              )}
            </tbody>
          </table>
        )}
      </div>

      <div className="flex items-center justify-between text-xs text-muted">
        <div className="flex items-center gap-1.5">
          <Sparkles className="h-3.5 w-3.5" />
          <span>Ungrouped LightGBM detections from the held-out test split (real TPs and FPs included).</span>
        </div>
        <span className="font-mono tabular-nums">
          {data ? `Showing ${data.items.length} of ${data.total.toLocaleString()}` : ''}
        </span>
      </div>
    </div>
  );
}
