import { useState } from 'react';
import { Lock, RotateCcw, SlidersHorizontal } from 'lucide-react';
import type { AttackStorySummary, ScoreWeights, UserProfile } from '../types';

interface StoryQueuePaneProps {
  stories: AttackStorySummary[];
  selectedStoryId: string | null;
  onSelectStory: (storyId: string) => void;
  weights: ScoreWeights;
  onApplyWeights: (weights: ScoreWeights) => Promise<void>;
  user: UserProfile;
  rescoring: boolean;
}

const DEFAULT_WEIGHTS: ScoreWeights = {
  severity: 0.30,
  stage_progression: 0.35,
  blast_radius: 0.20,
  volume: 0.15,
};

const PRESETS: { label: string; weights: ScoreWeights }[] = [
  { label: 'Balanced', weights: DEFAULT_WEIGHTS },
  {
    label: 'Kill-chain first',
    weights: { severity: 0.25, stage_progression: 0.55, blast_radius: 0.15, volume: 0.05 },
  },
  {
    label: 'Volume raw',
    weights: { severity: 0.1, stage_progression: 0.05, blast_radius: 0.05, volume: 0.8 },
  },
];

function scoreAccent(score: number): string {
  if (score >= 80) return 'var(--risk-critical)';
  if (score >= 60) return 'var(--risk-amber)';
  return 'var(--risk-emerald)';
}

export function StoryQueuePane({
  stories,
  selectedStoryId,
  onSelectStory,
  weights,
  onApplyWeights,
  user,
  rescoring,
}: StoryQueuePaneProps) {
  const [sliderOpen, setSliderOpen] = useState(false);
  const [draft, setDraft] = useState<ScoreWeights>(weights);
  const isAdmin = user.role === 'admin';

  function openToggle() {
    setDraft(weights);
    setSliderOpen((open) => !open);
  }

  async function apply(next: ScoreWeights) {
    setDraft(next);
    const sum = next.severity + next.stage_progression + next.blast_radius + next.volume;
    if (sum <= 0) return;
    await onApplyWeights(next);
  }

  return (
    <aside className="flex h-full min-h-0 flex-col border-r border-line bg-surface">
      {/* Pane Header */}
      <div className="flex items-center justify-between gap-2 border-b border-line px-3.5 py-2.5">
        <div>
          <h2 className="text-xs font-semibold text-ink">Ranked attack stories</h2>
          <p className="text-[11px] text-muted tabular-nums">
            <span className="font-mono">{stories.length}</span> correlated clusters
          </p>
        </div>

        <button
          type="button"
          onClick={openToggle}
          aria-expanded={sliderOpen}
          className="inline-flex h-8 items-center gap-1.5 rounded-md border border-line-strong bg-elevated px-2.5 text-xs font-medium text-ink hover:bg-hover"
        >
          <SlidersHorizontal className="h-3.5 w-3.5" />
          Weights
        </button>
      </div>

      {/* Live Weight Slider Popover Panel */}
      {sliderOpen && (
        <div className="border-b border-line bg-elevated p-3.5">
          <div className="flex items-center justify-between">
            <span className="text-xs font-medium text-ink">Risk formula weights</span>
            {!isAdmin ? (
              <span className="inline-flex items-center gap-1 text-[11px] text-muted">
                <Lock className="h-3 w-3" />
                Admin only
              </span>
            ) : (
              <button
                type="button"
                onClick={() => apply(DEFAULT_WEIGHTS)}
                className="inline-flex items-center gap-1 text-[11px] text-muted hover:text-ink"
              >
                <RotateCcw className="h-3 w-3" />
                Reset
              </button>
            )}
          </div>

          <div className="mt-2 flex flex-wrap gap-1.5">
            {PRESETS.map((p) => (
              <button
                key={p.label}
                type="button"
                disabled={!isAdmin || rescoring}
                onClick={() => apply(p.weights)}
                className="rounded border border-line-strong bg-surface px-2 py-1 text-[11px] text-ink-secondary hover:bg-canvas hover:text-ink disabled:opacity-40"
              >
                {p.label}
              </button>
            ))}
          </div>

          <div className="mt-3 space-y-2.5">
            {(
              [
                ['severity', 'Alert severity × ML conf.'],
                ['stage_progression', 'Kill-chain progression'],
                ['blast_radius', 'Blast radius & ports'],
                ['volume', 'Alert volume (log10)'],
              ] as const
            ).map(([key, label]) => (
              <div key={key}>
                <div className="mb-1 flex items-center justify-between text-[11px]">
                  <span className="text-muted">{label}</span>
                  <span className="font-mono text-ink tabular-nums">{draft[key].toFixed(2)}</span>
                </div>
                <input
                  type="range"
                  min={0}
                  max={1}
                  step={0.05}
                  disabled={!isAdmin}
                  value={draft[key]}
                  onChange={(e) =>
                    setDraft((prev) => ({ ...prev, [key]: Number.parseFloat(e.target.value) }))
                  }
                  className="soc-slider disabled:opacity-40"
                />
              </div>
            ))}
          </div>

          <button
            type="button"
            disabled={!isAdmin || rescoring}
            onClick={() => apply(draft)}
            className="mt-3 flex h-8 w-full items-center justify-center rounded-md bg-ink text-xs font-medium text-canvas hover:opacity-90 disabled:opacity-40"
          >
            {rescoring ? 'Re-ranking stories...' : 'Apply & re-score queue'}
          </button>
        </div>
      )}

      {/* Ranked Queue List */}
      <div className="min-h-0 flex-1 overflow-y-auto">
        {stories.map((story) => {
          const active = story.story_id === selectedStoryId;
          const accent = scoreAccent(story.risk_score);
          return (
            <button
              key={story.story_id}
              type="button"
              onClick={() => onSelectStory(story.story_id)}
              className="relative flex w-full flex-col gap-1.5 border-b border-line px-3.5 py-3 text-left transition-colors hover:bg-elevated/70"
              style={{
                backgroundColor: active ? 'var(--bg-elevated)' : undefined,
              }}
            >
              {/* Crisp severity indicator bar on active/high-risk stories */}
              <span
                aria-hidden="true"
                className="absolute inset-y-0 left-0 w-[3px]"
                style={{ backgroundColor: active ? accent : 'transparent' }}
              />
              {!active && (
                <span
                  aria-hidden="true"
                  className="absolute inset-y-0 left-0 w-[2px] opacity-60"
                  style={{ backgroundColor: accent }}
                />
              )}

              <div className="flex items-start justify-between gap-2">
                <div className="min-w-0">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-[11px] text-muted tabular-nums">
                      #{story.rank}
                    </span>
                    <span className="font-mono text-[11px] text-muted tabular-nums">
                      {story.story_id}
                    </span>
                    {story.triage_status !== 'open' && (
                      <span
                        className="rounded px-1.5 py-0.5 text-[10px] font-medium capitalize"
                        style={
                          story.triage_status === 'escalated'
                            ? {
                                color: 'var(--risk-critical)',
                                backgroundColor: 'var(--risk-critical-soft)',
                              }
                            : {
                                color: 'var(--risk-emerald)',
                                backgroundColor: 'var(--risk-emerald-soft)',
                              }
                        }
                      >
                        {story.triage_status}
                      </span>
                    )}
                  </div>
                  <div className="mt-0.5 line-clamp-1 text-xs font-medium text-ink">
                    {story.title}
                  </div>
                </div>

                <span
                  className="shrink-0 font-mono text-sm font-semibold tabular-nums"
                  style={{ color: accent }}
                >
                  {story.risk_score.toFixed(1)}
                </span>
              </div>

              <div className="flex items-center justify-between text-[11px] text-muted">
                <span className="rounded border border-line bg-canvas px-1.5 py-0.5 tabular-nums">
                  <span className="font-mono">{story.alert_count.toLocaleString()}</span> alerts → 1 story
                </span>
                <span className="tabular-nums"><span className="font-mono">{story.duration_minutes}</span>m</span>
              </div>

              <div className="mt-0.5 flex flex-wrap gap-1">
                {story.mitre_tactics.slice(0, 4).map((tactic) => (
                  <span
                    key={tactic}
                    className="rounded bg-canvas px-1.5 py-0.5 text-[10px] text-ink-secondary"
                  >
                    {tactic}
                  </span>
                ))}
              </div>
            </button>
          );
        })}
      </div>
    </aside>
  );
}
