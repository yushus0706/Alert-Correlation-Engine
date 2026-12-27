import { useCallback, useEffect, useMemo, useState } from 'react';
import { Lock, RefreshCw, Search, ShieldCheck } from 'lucide-react';
import { api, ApiError } from '../api';
import type { AuditLogEntry } from '../types';

const ACTION_FILTERS = [
  { value: 'all', label: 'All actions' },
  { value: 'auth.', label: 'Authentication' },
  { value: 'story.', label: 'Triage & STIX' },
  { value: 'stories.', label: 'Re-scoring' },
  { value: 'ingestion.', label: 'CSV ingestion' },
] as const;

function actionBadgeStyle(action: string): {
  color: string;
  backgroundColor: string;
  borderColor: string;
} {
  if (action === 'story.escalate') {
    return {
      color: 'var(--risk-critical)',
      backgroundColor: 'var(--risk-critical-soft)',
      borderColor: 'var(--risk-critical-border)',
    };
  }
  if (action === 'story.suppress' || action === 'story.reopen' || action === 'story.export_stix') {
    return {
      color: 'var(--risk-emerald)',
      backgroundColor: 'var(--risk-emerald-soft)',
      borderColor: 'var(--risk-emerald-border)',
    };
  }
  if (action.startsWith('stories.') || action.startsWith('ingestion.')) {
    return {
      color: 'var(--risk-amber)',
      backgroundColor: 'var(--risk-amber-soft)',
      borderColor: 'var(--risk-amber-border)',
    };
  }
  return {
    color: 'var(--text-secondary)',
    backgroundColor: 'var(--bg-elevated)',
    borderColor: 'var(--border-subtle)',
  };
}

function formatTimestamp(iso: string): string {
  return iso.replace('T', ' ').replace('Z', '');
}

export function AuditLogView() {
  const [entries, setEntries] = useState<AuditLogEntry[] | null>(null);
  const [search, setSearch] = useState('');
  const [category, setCategory] = useState<string>('all');
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<{ status: number; message: string } | null>(null);

  const fetchLogs = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.getAuditLogs();
      setEntries(data);
    } catch (err) {
      if (err instanceof ApiError) {
        setError({ status: err.status, message: err.message });
      } else {
        setError({ status: 0, message: 'Unable to reach the audit log endpoint.' });
      }
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    fetchLogs();
  }, [fetchLogs]);

  const filtered = useMemo(() => {
    if (!entries) return [];
    const q = search.trim().toLowerCase();
    return entries.filter((row) => {
      if (category !== 'all' && !row.action.startsWith(category)) return false;
      if (!q) return true;
      return (
        row.actor.toLowerCase().includes(q) ||
        row.action.toLowerCase().includes(q) ||
        row.target_id.toLowerCase().includes(q) ||
        row.detail.toLowerCase().includes(q)
      );
    });
  }, [entries, search, category]);

  if (error?.status === 403) {
    return (
      <div className="flex h-full flex-col items-center justify-center gap-3 p-8 text-center">
        <div className="flex h-10 w-10 items-center justify-center rounded-lg border border-line bg-surface text-muted">
          <Lock className="h-4 w-4" />
        </div>
        <h2 className="text-sm font-semibold text-ink">Admin access required</h2>
        <p className="max-w-sm text-xs text-muted">
          Switch to the SOC Lead / Admin role to inspect authentication events, triage history, weight changes, and CSV uploads.
        </p>
      </div>
    );
  }

  return (
    <div className="flex h-full min-h-0 flex-col gap-3 p-4">
      {/* Header & Controls */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="text-sm font-semibold text-ink">Security audit log</h2>
          <p className="text-xs text-muted">
            Latest 50 operator actions recorded in SQLite via parameterized ORM inserts.
          </p>
        </div>

        <button
          type="button"
          onClick={fetchLogs}
          disabled={loading}
          className="inline-flex h-8 items-center gap-1.5 rounded-md border border-line-strong bg-elevated px-3 text-xs font-medium text-ink hover:bg-hover disabled:opacity-50"
        >
          <RefreshCw className={`h-3.5 w-3.5 ${loading ? 'animate-spin' : ''}`} />
          Refresh
        </button>
      </div>

      {/* Filter Bar */}
      <div className="flex flex-wrap items-center gap-2.5">
        <div className="relative min-w-[240px] max-w-sm flex-1">
          <Search className="pointer-events-none absolute left-3 top-1/2 h-3.5 w-3.5 -translate-y-1/2 text-muted" />
          <input
            type="search"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            placeholder="Filter by actor, target, or detail"
            className="h-9 w-full rounded-md border border-line bg-surface pl-9 pr-3 text-sm text-ink placeholder:text-muted focus:border-line-strong focus:outline-none"
          />
        </div>

        <select
          aria-label="Filter audit actions"
          value={category}
          onChange={(e) => setCategory(e.target.value)}
          className="h-9 rounded-md border border-line bg-surface px-3 text-xs text-ink focus:border-line-strong focus:outline-none"
        >
          {ACTION_FILTERS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>

        <span className="ml-auto text-xs text-muted tabular-nums">
          <span className="font-mono">{filtered.length}</span> of{' '}
          <span className="font-mono">{entries?.length ?? 0}</span> events
        </span>
      </div>

      {/* High-Density Audit Table */}
      <div className="min-h-0 flex-1 overflow-auto rounded-lg border border-line bg-surface">
        {error ? (
          <div className="flex h-48 flex-col items-center justify-center gap-2 p-6 text-center">
            <p className="text-sm font-medium text-critical">{error.message}</p>
            <button
              type="button"
              onClick={fetchLogs}
              className="mt-1 h-8 rounded-md border border-line-strong bg-elevated px-3 text-xs font-medium text-ink hover:bg-hover"
            >
              Retry
            </button>
          </div>
        ) : (
          <table className="w-full border-collapse text-left text-xs">
            <thead className="sticky top-0 z-10 border-b border-line bg-elevated text-muted">
              <tr>
                <th className="px-3 py-2.5 font-medium">ID</th>
                <th className="px-3 py-2.5 font-medium">Timestamp (UTC)</th>
                <th className="px-3 py-2.5 font-medium">Actor</th>
                <th className="px-3 py-2.5 font-medium">Role</th>
                <th className="px-3 py-2.5 font-medium">Action</th>
                <th className="px-3 py-2.5 font-medium">Target</th>
                <th className="px-3 py-2.5 font-medium">Detail</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-line">
              {loading && !entries ? (
                Array.from({ length: 8 }).map((_, i) => (
                  <tr key={i}>
                    <td colSpan={7} className="px-3 py-2.5">
                      <div className="h-4 w-full animate-pulse rounded bg-elevated" />
                    </td>
                  </tr>
                ))
              ) : filtered.length === 0 ? (
                <tr>
                  <td colSpan={7} className="px-3 py-12 text-center text-sm text-muted">
                    No audit entries match the current filter. Perform a triage, rescore, or upload action to record events.
                  </td>
                </tr>
              ) : (
                filtered.map((row) => (
                  <tr key={row.id} className="transition-colors hover:bg-elevated/60">
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-muted tabular-nums">
                      #{row.id}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-ink-secondary tabular-nums">
                      {formatTimestamp(row.created_at)}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-medium text-ink">
                      {row.actor}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 text-muted capitalize">
                      {row.role}
                    </td>
                    <td className="whitespace-nowrap px-3 py-2">
                      <span
                        className="inline-flex items-center rounded border px-1.5 py-0.5 text-[11px] font-medium"
                        style={actionBadgeStyle(row.action)}
                      >
                        {row.action}
                      </span>
                    </td>
                    <td className="whitespace-nowrap px-3 py-2 font-mono text-ink-secondary tabular-nums">
                      {row.target_id || 'global'}
                    </td>
                    <td className="max-w-md truncate px-3 py-2 text-muted" title={row.detail}>
                      {row.detail}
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
          <ShieldCheck className="h-3.5 w-3.5" />
          <span>Protected by HttpOnly JWT session and Admin RBAC dependency.</span>
        </div>
        <span>Showing newest first</span>
      </div>
    </div>
  );
}
