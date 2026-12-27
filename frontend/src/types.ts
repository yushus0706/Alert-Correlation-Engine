export type UserRole = 'analyst' | 'admin';
export type TriageAction = 'escalate' | 'suppress' | 'reopen' | 'export_stix';
export type TriageStatus = 'open' | 'escalated' | 'suppressed';
export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low';

export interface UserProfile {
  username: string;
  display_name: string;
  role: UserRole;
  permissions: string[];
  csrf_token: string | null;
}

export interface DemoAccountInfo {
  username: string;
  display_name: string;
  role: UserRole;
  description: string;
}

export interface ShapContribution {
  feature: string;
  value: number;
  contribution: number;
  direction: 'risk_up' | 'risk_down';
}

export interface RawAlert {
  alert_id: string;
  flow_id: string;
  timestamp: string;
  source_ip: string;
  source_port: number;
  destination_ip: string;
  destination_port: number;
  protocol: string;
  alert_type: string;
  mitre_tactic: string;
  confidence: number;
  severity: SeverityLevel;
  is_true_positive: boolean | null;
  top_features: ShapContribution[];
}

export interface RawAlertsResponse {
  items: RawAlert[];
  total: number;
  page: number;
  page_size: number;
  total_pages: number;
  uninvestigated_rate: number;
}

export interface ScoreWeights {
  severity: number;
  stage_progression: number;
  blast_radius: number;
  volume: number;
}

export interface RiskBreakdown {
  base_severity_points: number;
  stage_progression_points: number;
  blast_radius_points: number;
  volume_points: number;
  total_score: number;
  severity_norm: number;
  progression_norm: number;
  blast_radius_norm: number;
  volume_norm: number;
  weights_used: ScoreWeights;
}

export interface StoryGraphNode {
  id: string;
  ip: string;
  label: string;
  node_type: 'attacker' | 'internal_host' | 'critical_asset';
  alert_count: number;
  tactics: string[];
}

export interface StoryGraphEdge {
  id: string;
  source: string;
  target: string;
  tactic: string;
  alert_type: string;
  alert_count: number;
  avg_confidence: number;
  ports: number[];
  severity: SeverityLevel;
  sample_alert_ids: string[];
}

export interface TimelineEvent {
  event_id: string;
  timestamp: string;
  tactic: string;
  alert_type: string;
  source_ip: string;
  destination_ip: string;
  destination_port: number;
  alert_count: number;
  max_confidence: number;
  severity: SeverityLevel;
}

export interface AttackStorySummary {
  story_id: string;
  title: string;
  rank: number;
  risk_score: number;
  severity: SeverityLevel;
  alert_count: number;
  unique_sources: number;
  unique_targets: number;
  critical_ports_hit: number[];
  mitre_tactics: string[];
  dominant_alert_type: string;
  avg_confidence: number;
  start_time: string;
  end_time: string;
  duration_minutes: number;
  triage_status: TriageStatus;
  triage_note: string;
  updated_by: string | null;
  risk_breakdown: RiskBreakdown;
  is_material_ground_truth: boolean | null;
  purity_score: number | null;
}

export interface AttackStoryDetail extends AttackStorySummary {
  graph_nodes: StoryGraphNode[];
  graph_edges: StoryGraphEdge[];
  timeline: TimelineEvent[];
  top_features: ShapContribution[];
  sample_alerts: RawAlert[];
}

export interface StoriesResponse {
  stories: AttackStorySummary[];
  total_raw_alerts: number;
  total_flows_analyzed: number;
  compression_ratio_pct: number;
  critical_stories: number;
  material_attack_recall_top20: number;
  weights_used: ScoreWeights;
  data_source: string;
  model_metrics_summary: {
    accuracy: number;
    macro_f1: number;
    false_positives: number;
  };
}

export interface TriageResponse {
  story_id: string;
  action: TriageAction;
  status: TriageStatus;
  note: string;
  updated_by: string;
  updated_at: string;
  stix_bundle: Record<string, unknown> | null;
}

export interface BenchmarksResponse {
  data_source: string;
  total_flows: number;
  train_flows: number;
  test_flows: number;
  total_alerts_emitted: number;
  false_positive_alerts: number;
  total_stories: number;
  compression_ratio_pct: number;
  compression_factor: number;
  precision_at_5: number;
  precision_at_10: number;
  avg_story_purity: number;
  material_recall_top_20_pct: number;
  industry_baseline_recall_pct: number;
  model_macro_f1: number;
  model_accuracy: number;
  precision_at_k: { k: string; precision: number; baseline: number }[];
  recall_curve: { investigated_pct: number; engine_recall: number; industry_baseline: number }[];
  story_purities: {
    story_id: string;
    title: string;
    purity: number;
    alert_count: number;
    dominant_campaign: string;
  }[];
  confusion_matrix: { labels: string[]; matrix: number[][] };
  feature_importances: { feature: string; importance: number }[];
}

export interface UploadCsvResponse {
  filename: string;
  rows_ingested: number;
  alerts_emitted: number;
  stories_created: number;
  compression_ratio_pct: number;
  message: string;
}

export interface AuditLogEntry {
  id: number;
  actor: string;
  role: UserRole;
  action: string;
  target_id: string;
  detail: string;
  created_at: string;
}
