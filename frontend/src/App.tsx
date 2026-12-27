import { useCallback, useEffect, useState } from 'react';
import {
  Activity,
  BarChart3,
  ClipboardList,
  Layers,
  LogOut,
  Shield,
  ShieldCheck,
  Upload,
  UserCircle2,
} from 'lucide-react';
import { api, ApiError } from './api';
import { AttackGraphPanel } from './components/AttackGraphPanel';
import { AuditLogView } from './components/AuditLogView';
import { AuthModal } from './components/AuthModal';
import { BenchmarksView } from './components/BenchmarksView';
import { CsvUploadModal } from './components/CsvUploadModal';
import { EvidenceDrawer } from './components/EvidenceDrawer';
import { RawFirehoseView } from './components/RawFirehoseView';
import { StoryQueuePane } from './components/StoryQueuePane';
import type {
  AttackStoryDetail,
  ScoreWeights,
  StoriesResponse,
  StoryGraphEdge,
  TriageResponse,
  UploadCsvResponse,
  UserProfile,
} from './types';

type ActiveTab = 'firehose' | 'command' | 'benchmarks' | 'audit';

export default function App() {
  const [user, setUser] = useState<UserProfile | null>(null);
  const [authChecked, setAuthChecked] = useState(false);
  const [switchModalOpen, setSwitchModalOpen] = useState(false);
  const [uploadModalOpen, setUploadModalOpen] = useState(false);

  const [activeTab, setActiveTab] = useState<ActiveTab>('firehose');
  const [storiesData, setStoriesData] = useState<StoriesResponse | null>(null);
  const [selectedStoryId, setSelectedStoryId] = useState<string | null>(null);
  const [storyDetail, setStoryDetail] = useState<AttackStoryDetail | null>(null);
  const [selectedEdge, setSelectedEdge] = useState<StoryGraphEdge | null>(null);
  const [rescoring, setRescoring] = useState(false);
  const [appError, setAppError] = useState<string | null>(null);

  const loadStories = useCallback(async (preferredStoryId?: string | null) => {
    try {
      setAppError(null);
      const data = await api.getStories();
      setStoriesData(data);
      if (data.stories.length > 0) {
        const nextId =
          preferredStoryId && data.stories.some((s) => s.story_id === preferredStoryId)
            ? preferredStoryId
            : data.stories[0].story_id;
        setSelectedStoryId(nextId);
      } else {
        setSelectedStoryId(null);
        setStoryDetail(null);
      }
    } catch (err) {
      if (err instanceof ApiError && err.status === 401) {
        setUser(null);
      } else {
        setAppError(err instanceof Error ? err.message : 'Unable to load correlated stories.');
      }
    }
  }, []);

  // Check existing HttpOnly session on boot
  useEffect(() => {
    api
      .me()
      .then((profile) => setUser(profile))
      .catch(() => setUser(null))
      .finally(() => setAuthChecked(true));
  }, []);

  // Load stories once authenticated
  useEffect(() => {
    if (user) {
      loadStories();
    }
  }, [user, loadStories]);

  // Fetch full detail whenever selected story changes
  useEffect(() => {
    if (!user || !selectedStoryId) return;
    let active = true;
    setSelectedEdge(null);
    api
      .getStoryDetail(selectedStoryId)
      .then((detail) => {
        if (active) setStoryDetail(detail);
      })
      .catch((err) => {
        if (active) setAppError(err instanceof Error ? err.message : 'Unable to load story detail.');
      });
    return () => {
      active = false;
    };
  }, [user, selectedStoryId]);

  async function handleApplyWeights(nextWeights: ScoreWeights) {
    setRescoring(true);
    setAppError(null);
    try {
      const updated = await api.rescore(nextWeights);
      setStoriesData(updated);
      const focusId = selectedStoryId ?? updated.stories[0]?.story_id ?? null;
      if (focusId) {
        const detail = await api.getStoryDetail(focusId);
        setStoryDetail(detail);
      }
    } catch (err) {
      setAppError(err instanceof ApiError ? err.message : 'Unable to re-score stories.');
    } finally {
      setRescoring(false);
    }
  }

  function handleTriaged(resp: TriageResponse) {
    setStoriesData((prev) => {
      if (!prev) return prev;
      return {
        ...prev,
        stories: prev.stories.map((s) =>
          s.story_id === resp.story_id
            ? { ...s, triage_status: resp.status, triage_note: resp.note, updated_by: resp.updated_by }
            : s,
        ),
      };
    });
    setStoryDetail((prev) =>
      prev && prev.story_id === resp.story_id
        ? { ...prev, triage_status: resp.status, triage_note: resp.note, updated_by: resp.updated_by }
        : prev,
    );
  }

  async function handleCsvUploaded(_res: UploadCsvResponse) {
    await loadStories(null);
    setActiveTab('command');
  }

  async function handleLogout() {
    await api.logout().catch(() => undefined);
    setUser(null);
    setStoriesData(null);
    setStoryDetail(null);
    setSelectedStoryId(null);
    setSwitchModalOpen(false);
  }

  if (!authChecked) {
    return (
      <div className="flex h-screen items-center justify-center bg-canvas text-sm text-muted">
        Initializing session…
      </div>
    );
  }

  if (!user) {
    return <AuthModal onAuthenticated={(profile) => setUser(profile)} />;
  }

  const totalAlerts = storiesData?.total_raw_alerts ?? 0;
  const totalStories = storiesData?.stories.length ?? 0;
  const compressionPct = storiesData?.compression_ratio_pct ?? 0;
  const criticalCount = storiesData?.critical_stories ?? 0;
  const recallPct = storiesData?.material_attack_recall_top20 ?? 0;

  return (
    <div className="flex h-screen min-h-[640px] flex-col overflow-hidden bg-canvas text-ink">
      {/* Top Navigation Chrome */}
      <header className="flex flex-wrap items-center justify-between gap-3 border-b border-line bg-surface px-4 py-2.5">
        <div className="flex items-center gap-4">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-md border border-line-strong bg-elevated text-ink">
              <Shield className="h-4 w-4" strokeWidth={1.9} />
            </div>
            <div>
              <div className="text-sm font-semibold leading-none tracking-tight text-ink">
                C2 Correlation Engine
              </div>
              <div className="mt-1 font-mono text-[11px] leading-none text-muted">
                {storiesData?.data_source ?? 'Loading stream...'}
              </div>
            </div>
          </div>

          <nav aria-label="Workspace views" className="flex items-center gap-1 rounded-md border border-line bg-canvas p-0.5">
            {(
              [
                ['firehose', 'Raw firehose', Activity],
                ['command', 'Command center', Layers],
                ['benchmarks', 'Benchmarks', BarChart3],
                ...(user.role === 'admin'
                  ? ([['audit', 'Audit log', ClipboardList]] as const)
                  : ([] as const)),
              ] as const
            ).map(([id, label, Icon]) => {
              const active = activeTab === id;
              return (
                <button
                  key={id}
                  type="button"
                  onClick={() => setActiveTab(id)}
                  className="inline-flex h-7 items-center gap-1.5 rounded px-2.5 text-xs font-medium transition-colors"
                  style={{
                    backgroundColor: active ? 'var(--bg-elevated)' : 'transparent',
                    color: active ? 'var(--text-primary)' : 'var(--text-muted)',
                  }}
                >
                  <Icon className="h-3.5 w-3.5" />
                  {label}
                </button>
              );
            })}
          </nav>
        </div>

        <div className="flex items-center gap-2">
          {user.role === 'admin' && (
            <button
              type="button"
              onClick={() => setUploadModalOpen(true)}
              className="inline-flex h-8 items-center gap-1.5 rounded-md border border-line-strong bg-elevated px-2.5 text-xs font-medium text-ink hover:bg-hover"
            >
              <Upload className="h-3.5 w-3.5" />
              Upload CSV
            </button>
          )}

          <button
            type="button"
            onClick={() => setSwitchModalOpen(true)}
            className="inline-flex h-8 items-center gap-1.5 rounded-md border border-line bg-canvas px-2.5 text-xs text-ink-secondary hover:border-line-strong hover:text-ink"
          >
            {user.role === 'admin' ? (
              <ShieldCheck className="h-3.5 w-3.5 text-critical" />
            ) : (
              <UserCircle2 className="h-3.5 w-3.5 text-emerald" />
            )}
            <span>{user.role === 'admin' ? 'Lead / Admin' : 'Analyst'}</span>
          </button>

          <button
            type="button"
            onClick={handleLogout}
            aria-label="Sign out"
            className="flex h-8 w-8 items-center justify-center rounded-md border border-line bg-canvas text-muted hover:border-line-strong hover:text-ink"
          >
            <LogOut className="h-3.5 w-3.5" />
          </button>
        </div>
      </header>

      {/* Top KPI Strip */}
      <div className="grid grid-cols-2 border-b border-line bg-surface sm:grid-cols-4">
        <div className="border-r border-line px-4 py-2.5">
          <div className="text-[11px] text-muted">Raw alerts ingested</div>
          <div className="mt-0.5 flex items-baseline gap-2">
            <span className="font-mono text-lg font-semibold text-ink tabular-nums">
              {totalAlerts.toLocaleString()}
            </span>
            <span className="text-[11px] text-muted tabular-nums">
              from <span className="font-mono">{(storiesData?.total_flows_analyzed ?? 0).toLocaleString()}</span> flows
            </span>
          </div>
        </div>

        <div className="border-r border-line px-4 py-2.5">
          <div className="text-[11px] text-muted">Compressed attack stories</div>
          <div className="mt-0.5 flex items-baseline gap-2">
            <span className="font-mono text-lg font-semibold text-ink tabular-nums">
              {totalStories}
            </span>
            <span className="text-[11px] font-medium text-emerald tabular-nums">
              <span className="font-mono">{compressionPct.toFixed(1)}%</span> reduction
            </span>
          </div>
        </div>

        <div className="border-r border-line px-4 py-2.5">
          <div className="text-[11px] text-muted">Critical stories (&gt;80 risk)</div>
          <div className="mt-0.5 flex items-baseline gap-2">
            <span
              className="font-mono text-lg font-semibold tabular-nums"
              style={{ color: criticalCount > 0 ? 'var(--risk-critical)' : 'var(--text-primary)' }}
            >
              {criticalCount}
            </span>
            <span className="text-[11px] text-muted">require immediate triage</span>
          </div>
        </div>

        <div className="px-4 py-2.5">
          <div className="text-[11px] text-muted">Material attack recall (top 20%)</div>
          <div className="mt-0.5 flex items-baseline gap-2">
            <span className="font-mono text-lg font-semibold text-emerald tabular-nums">
              {recallPct.toFixed(1)}%
            </span>
            <span className="text-[11px] text-muted">vs 15.6% unranked baseline</span>
          </div>
        </div>
      </div>

      {appError && (
        <div
          role="alert"
          className="border-b px-4 py-2 text-xs text-critical"
          style={{
            backgroundColor: 'var(--risk-critical-soft)',
            borderColor: 'var(--risk-critical-border)',
          }}
        >
          {appError}
        </div>
      )}

      {/* Main Content Region */}
      <main className="min-h-0 flex-1 overflow-hidden">
        {activeTab === 'firehose' && (
          <RawFirehoseView onCorrelateClick={() => setActiveTab('command')} />
        )}

        {activeTab === 'command' && (
          <div className="grid h-full min-h-0 grid-cols-1 lg:grid-cols-[30%_45%_25%]">
            <StoryQueuePane
              stories={storiesData?.stories ?? []}
              selectedStoryId={selectedStoryId}
              onSelectStory={(id) => setSelectedStoryId(id)}
              weights={
                storiesData?.weights_used ?? {
                  severity: 0.3,
                  stage_progression: 0.35,
                  blast_radius: 0.2,
                  volume: 0.15,
                }
              }
              onApplyWeights={handleApplyWeights}
              user={user}
              rescoring={rescoring}
            />

            <div className="min-h-0 min-w-0 overflow-hidden">
              {storyDetail ? (
                <AttackGraphPanel
                  story={storyDetail}
                  selectedEdgeId={selectedEdge?.id ?? null}
                  onSelectEdge={(edge) => setSelectedEdge(edge)}
                />
              ) : (
                <div className="flex h-full items-center justify-center text-sm text-muted">
                  Select an attack story from the queue to inspect its graph.
                </div>
              )}
            </div>

            <div className="min-h-0 min-w-0 overflow-hidden">
              {storyDetail ? (
                <EvidenceDrawer
                  key={storyDetail.story_id}
                  story={storyDetail}
                  selectedEdge={selectedEdge}
                  user={user}
                  onTriaged={handleTriaged}
                />
              ) : (
                <div className="flex h-full items-center justify-center border-l border-line bg-surface p-4 text-xs text-muted">
                  Evidence drawer populates when a story is selected.
                </div>
              )}
            </div>
          </div>
        )}

        {activeTab === 'benchmarks' && <BenchmarksView />}

        {activeTab === 'audit' && <AuditLogView />}
      </main>

      {switchModalOpen && (
        <AuthModal
          isSwitchMode
          onClose={() => setSwitchModalOpen(false)}
          onAuthenticated={(profile) => {
            setUser(profile);
            if (profile.role !== 'admin' && activeTab === 'audit') {
              setActiveTab('command');
            }
            setSwitchModalOpen(false);
          }}
        />
      )}

      {uploadModalOpen && (
        <CsvUploadModal
          onClose={() => setUploadModalOpen(false)}
          onUploaded={handleCsvUploaded}
        />
      )}
    </div>
  );
}
