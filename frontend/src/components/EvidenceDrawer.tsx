import { useState } from 'react';
import {
  CheckCircle2,
  Download,
  Lock,
  RotateCcw,
  ShieldAlert,
  TrendingDown,
  TrendingUp,
  XCircle,
} from 'lucide-react';
import { api, ApiError } from '../api';
import type {
  AttackStoryDetail,
  StoryGraphEdge,
  TriageAction,
  TriageResponse,
  UserProfile,
} from '../types';

interface EvidenceDrawerProps {
  story: AttackStoryDetail;
  selectedEdge: StoryGraphEdge | null;
  user: UserProfile;
  onTriaged: (resp: TriageResponse) => void;
}

export function EvidenceDrawer({ story, selectedEdge, user, onTriaged }: EvidenceDrawerProps) {
  const [note, setNote] = useState(story.triage_note || '');
  const [busy, setBusy] = useState<TriageAction | null>(null);
  const [feedback, setFeedback] = useState<{ kind: 'ok' | 'err'; text: string } | null>(null);

  const isAdmin = user.role === 'admin';
  const rb = story.risk_breakdown;
  const denom = Math.max(1, rb.total_score);

  const segments = [
    { key: 'Severity', pts: rb.base_severity_points, color: 'var(--series-severity)' },
    { key: 'Kill-chain', pts: rb.stage_progression_points, color: 'var(--series-progression)' },
    { key: 'Blast radius', pts: rb.blast_radius_points, color: 'var(--series-blast)' },
    { key: 'Volume (log)', pts: rb.volume_points, color: 'var(--series-volume)' },
  ];

  async function runAction(action: TriageAction) {
    setBusy(action);
    setFeedback(null);
    try {
      const resp = await api.triageStory(story.story_id, action, note);
      onTriaged(resp);

      if (action === 'export_stix' && resp.stix_bundle) {
        const blob = new Blob([JSON.stringify(resp.stix_bundle, null, 2)], {
          type: 'application/json',
        });
        const url = URL.createObjectURL(blob);
        const link = document.createElement('a');
        link.href = url;
        link.download = `${story.story_id.toLowerCase()}-stix21.json`;
        document.body.appendChild(link);
        link.click();
        link.remove();
        URL.revokeObjectURL(url);
        setFeedback({ kind: 'ok', text: `Exported STIX 2.1 bundle for ${story.story_id}.` });
      } else {
        setFeedback({ kind: 'ok', text: `Story status updated to ${resp.status}.` });
      }
    } catch (err) {
      setFeedback({
        kind: 'err',
        text: err instanceof ApiError ? err.message : 'Triage request failed.',
      });
    } finally {
      setBusy(null);
    }
  }

  return (
    <aside className="flex h-full min-h-0 flex-col overflow-y-auto border-l border-line bg-surface">
      {/* Header & Score */}
      <div className="border-b border-line p-4">
        <div className="flex items-start justify-between gap-2">
          <div>
            <p className="text-xs text-muted">Explainable risk score</p>
            <div className="mt-0.5 flex items-baseline gap-2">
              <span
                className="font-mono text-2xl font-semibold tabular-nums"
                style={{
                  color:
                    story.risk_score >= 80
                      ? 'var(--risk-critical)'
                      : story.risk_score >= 60
                        ? 'var(--risk-amber)'
                        : 'var(--risk-emerald)',
                }}
              >
                {story.risk_score.toFixed(1)}
              </span>
              <span className="font-mono text-xs text-muted">/ 100</span>
            </div>
          </div>

          <span
            className="rounded border px-2 py-0.5 text-xs font-medium capitalize"
            style={
              story.triage_status === 'escalated'
                ? {
                    color: 'var(--risk-critical)',
                    backgroundColor: 'var(--risk-critical-soft)',
                    borderColor: 'var(--risk-critical-border)',
                  }
                : story.triage_status === 'suppressed'
                  ? {
                      color: 'var(--risk-emerald)',
                      backgroundColor: 'var(--risk-emerald-soft)',
                      borderColor: 'var(--risk-emerald-border)',
                    }
                  : {
                      color: 'var(--text-secondary)',
                      backgroundColor: 'var(--bg-elevated)',
                      borderColor: 'var(--border-subtle)',
                    }
            }
          >
            {story.triage_status}
          </span>
        </div>

        {/* Stacked Decomposition Bar */}
        <div className="mt-3 flex h-2.5 w-full overflow-hidden rounded-full bg-elevated">
          {segments.map((seg) => (
            <div
              key={seg.key}
              title={`${seg.key}: +${seg.pts.toFixed(1)} pts`}
              style={{
                width: `${(seg.pts / Math.max(100, denom)) * 100}%`,
                backgroundColor: seg.color,
              }}
            />
          ))}
        </div>

        <dl className="mt-3 space-y-1.5 text-xs">
          {segments.map((seg) => (
            <div key={seg.key} className="flex items-center justify-between">
              <dt className="flex items-center gap-2 text-muted">
                <span className="h-2 w-2 rounded-sm" style={{ backgroundColor: seg.color }} />
                {seg.key}
              </dt>
              <dd className="font-medium text-ink tabular-nums">
                <span className="font-mono">+{seg.pts.toFixed(1)}</span> pts
              </dd>
            </div>
          ))}
        </dl>
      </div>

      {/* Selected Graph Edge Details (when user clicks an edge) */}
      {selectedEdge && (
        <div className="border-b border-line bg-elevated/60 p-4">
          <p className="text-xs font-medium text-ink">Selected attack edge</p>
          <p className="mt-1 break-all text-[11px] text-ink-secondary tabular-nums">
            <span className="font-mono">{selectedEdge.source}</span> to <span className="font-mono">{selectedEdge.target}</span>
          </p>
          <div className="mt-2 grid grid-cols-2 gap-2 text-xs">
            <div>
              <span className="text-muted">Tactic</span>
              <div className="font-medium text-ink">{selectedEdge.tactic}</div>
            </div>
            <div>
              <span className="text-muted">Flows</span>
              <div className="font-mono text-ink tabular-nums">{selectedEdge.alert_count}</div>
            </div>
            <div>
              <span className="text-muted">Class</span>
              <div className="font-medium text-ink">{selectedEdge.alert_type}</div>
            </div>
            <div>
              <span className="text-muted">Avg conf.</span>
              <div className="font-mono text-ink tabular-nums">
                {(selectedEdge.avg_confidence * 100).toFixed(1)}%
              </div>
            </div>
          </div>
          {selectedEdge.ports.length > 0 && (
            <div className="mt-2 text-xs">
              <span className="text-muted">Ports targeted: </span>
              <span className="font-mono text-ink-secondary tabular-nums">
                {selectedEdge.ports.join(', ')}
              </span>
            </div>
          )}
        </div>
      )}

      {/* Top-3 SHAP / TreeSHAP ML Feature Evidence */}
      <div className="border-b border-line p-4">
        <div className="flex items-center justify-between">
          <h3 className="text-xs font-semibold text-ink">ML feature evidence (TreeSHAP)</h3>
          <span className="text-[11px] text-muted tabular-nums">
            <span className="font-mono">{(story.avg_confidence * 100).toFixed(1)}%</span> avg
          </span>
        </div>
        <p className="mt-1 text-[11px] text-muted">
          Exact LightGBM feature contributions driving the detections in this story.
        </p>

        <div className="mt-3 space-y-2">
          {story.top_features.length === 0 ? (
            <p className="text-xs text-muted">No SHAP contributions emitted for this cluster.</p>
          ) : (
            story.top_features.map((feat) => {
              const up = feat.direction === 'risk_up';
              return (
                <div
                  key={feat.feature}
                  className="rounded-md border border-line bg-canvas px-3 py-2"
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="truncate text-xs font-medium text-ink">{feat.feature}</span>
                    <span
                      className="inline-flex shrink-0 items-center gap-1 font-mono text-[11px] font-medium tabular-nums"
                      style={{ color: up ? 'var(--risk-critical)' : 'var(--risk-emerald)' }}
                    >
                      {up ? <TrendingUp className="h-3 w-3" /> : <TrendingDown className="h-3 w-3" />}
                      {feat.contribution >= 0 ? '+' : ''}
                      {feat.contribution.toFixed(3)}
                    </span>
                  </div>
                  <div className="mt-1 text-[11px] text-muted tabular-nums">
                    Mean value: <span className="font-mono">{feat.value.toLocaleString(undefined, { maximumFractionDigits: 2 })}</span>
                  </div>
                </div>
              );
            })
          )}
        </div>
      </div>

      {/* Role-Gated Triage Actions */}
      <div className="mt-auto p-4">
        <div className="flex items-center justify-between">
          <h3 className="text-xs font-semibold text-ink">Incident triage</h3>
          {!isAdmin && (
            <span className="inline-flex items-center gap-1 text-[11px] text-muted">
              <Lock className="h-3 w-3" />
              Admin role required
            </span>
          )}
        </div>

        <label htmlFor="triage-note" className="mt-2 block text-[11px] text-muted">
          Analyst note
        </label>
        <textarea
          id="triage-note"
          rows={2}
          maxLength={500}
          disabled={!isAdmin}
          value={note}
          onChange={(e) => setNote(e.target.value)}
          placeholder={isAdmin ? 'Add triage rationale or containment ID...' : 'Switch to SOC Lead / Admin to record triage notes.'}
          className="mt-1 w-full resize-none rounded-md border border-line bg-canvas px-2.5 py-2 text-xs text-ink placeholder:text-muted/60 focus:border-line-strong focus:outline-none disabled:opacity-50"
        />

        {feedback && (
          <div
            role="status"
            className="mt-2 flex items-center gap-1.5 rounded-md border px-2.5 py-1.5 text-[11px]"
            style={
              feedback.kind === 'ok'
                ? {
                    color: 'var(--risk-emerald)',
                    backgroundColor: 'var(--risk-emerald-soft)',
                    borderColor: 'var(--risk-emerald-border)',
                  }
                : {
                    color: 'var(--risk-critical)',
                    backgroundColor: 'var(--risk-critical-soft)',
                    borderColor: 'var(--risk-critical-border)',
                  }
            }
          >
            <CheckCircle2 className="h-3.5 w-3.5 shrink-0" />
            <span>{feedback.text}</span>
          </div>
        )}

        <div className="mt-3 space-y-2">
          <button
            type="button"
            disabled={!isAdmin || busy !== null}
            onClick={() => runAction('escalate')}
            className="flex h-9 w-full items-center justify-center gap-2 rounded-md border text-xs font-medium transition-opacity hover:opacity-90 disabled:cursor-not-allowed disabled:opacity-40"
            style={{
              backgroundColor: 'var(--risk-critical)',
              borderColor: 'var(--risk-critical)',
              color: 'var(--text-primary)',
            }}
          >
            <ShieldAlert className="h-3.5 w-3.5" />
            {busy === 'escalate' ? 'Escalating...' : 'Escalate incident'}
          </button>

          <div className="grid grid-cols-2 gap-2">
            <button
              type="button"
              disabled={!isAdmin || busy !== null}
              onClick={() => runAction(story.triage_status === 'suppressed' ? 'reopen' : 'suppress')}
              className="flex h-8 items-center justify-center gap-1.5 rounded-md border border-line-strong bg-elevated text-xs font-medium text-ink hover:bg-hover disabled:cursor-not-allowed disabled:opacity-40"
            >
              {story.triage_status === 'suppressed' ? (
                <>
                  <RotateCcw className="h-3.5 w-3.5" />
                  Reopen
                </>
              ) : (
                <>
                  <XCircle className="h-3.5 w-3.5" />
                  Suppress
                </>
              )}
            </button>

            <button
              type="button"
              disabled={!isAdmin || busy !== null}
              onClick={() => runAction('export_stix')}
              className="flex h-8 items-center justify-center gap-1.5 rounded-md border border-line-strong bg-elevated text-xs font-medium text-ink hover:bg-hover disabled:cursor-not-allowed disabled:opacity-40"
            >
              <Download className="h-3.5 w-3.5" />
              Export STIX
            </button>
          </div>
        </div>
      </div>
    </aside>
  );
}
