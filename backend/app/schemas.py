from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

UserRole = Literal["analyst", "admin"]
TriageAction = Literal["escalate", "suppress", "reopen", "export_stix"]
TriageStatus = Literal["open", "escalated", "suppressed"]
SeverityLevel = Literal["critical", "high", "medium", "low"]


class StrictModel(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


class LoginRequest(StrictModel):
    username: str = Field(min_length=1, max_length=64)
    password: str = Field(min_length=1, max_length=128)


class UserProfile(BaseModel):
    username: str
    display_name: str
    role: UserRole
    permissions: list[str]
    csrf_token: str | None = None


class DemoAccountInfo(BaseModel):
    username: str
    display_name: str
    role: UserRole
    description: str


class ShapContribution(BaseModel):
    feature: str
    value: float
    contribution: float
    direction: Literal["risk_up", "risk_down"]


class RawAlert(BaseModel):
    alert_id: str
    flow_id: str
    timestamp: str
    source_ip: str
    source_port: int
    destination_ip: str
    destination_port: int
    protocol: str
    alert_type: str
    mitre_tactic: str
    confidence: float
    severity: SeverityLevel
    is_true_positive: bool | None = None
    top_features: list[ShapContribution] = Field(default_factory=list)


class RawAlertsResponse(BaseModel):
    items: list[RawAlert]
    total: int
    page: int
    page_size: int
    total_pages: int
    uninvestigated_rate: float


class ScoreWeights(StrictModel):
    severity: float = Field(default=0.30, ge=0.0, le=1.0)
    stage_progression: float = Field(default=0.35, ge=0.0, le=1.0)
    blast_radius: float = Field(default=0.20, ge=0.0, le=1.0)
    volume: float = Field(default=0.15, ge=0.0, le=1.0)

    @model_validator(mode="after")
    def require_nonzero_sum(self) -> ScoreWeights:
        total = self.severity + self.stage_progression + self.blast_radius + self.volume
        if total <= 0.0:
            raise ValueError("At least one weight must be greater than 0.0.")
        return self


class RiskBreakdown(BaseModel):
    base_severity_points: float
    stage_progression_points: float
    blast_radius_points: float
    volume_points: float
    total_score: float
    severity_norm: float
    progression_norm: float
    blast_radius_norm: float
    volume_norm: float
    weights_used: ScoreWeights


class StoryGraphNode(BaseModel):
    id: str
    ip: str
    label: str
    node_type: Literal["attacker", "internal_host", "critical_asset"]
    alert_count: int
    tactics: list[str]


class StoryGraphEdge(BaseModel):
    id: str
    source: str
    target: str
    tactic: str
    alert_type: str
    alert_count: int
    avg_confidence: float
    ports: list[int]
    severity: SeverityLevel
    sample_alert_ids: list[str]


class TimelineEvent(BaseModel):
    event_id: str
    timestamp: str
    tactic: str
    alert_type: str
    source_ip: str
    destination_ip: str
    destination_port: int
    alert_count: int
    max_confidence: float
    severity: SeverityLevel


class AttackStorySummary(BaseModel):
    story_id: str
    title: str
    rank: int
    risk_score: float
    severity: SeverityLevel
    alert_count: int
    unique_sources: int
    unique_targets: int
    critical_ports_hit: list[int]
    mitre_tactics: list[str]
    dominant_alert_type: str
    avg_confidence: float
    start_time: str
    end_time: str
    duration_minutes: float
    triage_status: TriageStatus
    triage_note: str
    updated_by: str | None = None
    risk_breakdown: RiskBreakdown
    is_material_ground_truth: bool | None = None
    purity_score: float | None = None


class AttackStoryDetail(AttackStorySummary):
    graph_nodes: list[StoryGraphNode]
    graph_edges: list[StoryGraphEdge]
    timeline: list[TimelineEvent]
    top_features: list[ShapContribution]
    sample_alerts: list[RawAlert]


class StoriesResponse(BaseModel):
    stories: list[AttackStorySummary]
    total_raw_alerts: int
    total_flows_analyzed: int
    compression_ratio_pct: float
    critical_stories: int
    material_attack_recall_top20: float
    weights_used: ScoreWeights
    data_source: str
    model_metrics_summary: dict[str, float]


class TriageRequest(StrictModel):
    action: TriageAction
    note: str = Field(default="", max_length=500)


class TriageResponse(BaseModel):
    story_id: str
    action: TriageAction
    status: TriageStatus
    note: str
    updated_by: str
    updated_at: str
    stix_bundle: dict[str, object] | None = None


class ConfusionMatrixData(BaseModel):
    labels: list[str]
    matrix: list[list[int]]


class StoryPurityEntry(BaseModel):
    story_id: str
    title: str
    purity: float
    alert_count: int
    dominant_campaign: str


class PrecisionKPoint(BaseModel):
    k: str
    precision: float
    baseline: float


class RecallCurvePoint(BaseModel):
    investigated_pct: int
    engine_recall: float
    industry_baseline: float


class BenchmarksResponse(BaseModel):
    data_source: str
    total_flows: int
    train_flows: int
    test_flows: int
    total_alerts_emitted: int
    false_positive_alerts: int
    total_stories: int
    compression_ratio_pct: float
    compression_factor: float
    precision_at_5: float
    precision_at_10: float
    avg_story_purity: float
    material_recall_top_20_pct: float
    industry_baseline_recall_pct: float
    model_macro_f1: float
    model_accuracy: float
    precision_at_k: list[PrecisionKPoint]
    recall_curve: list[RecallCurvePoint]
    story_purities: list[StoryPurityEntry]
    confusion_matrix: ConfusionMatrixData
    feature_importances: list[dict[str, float | str]]


class UploadCsvResponse(BaseModel):
    filename: str
    rows_ingested: int
    alerts_emitted: int
    stories_created: int
    compression_ratio_pct: float
    message: str


class AuditLogEntry(BaseModel):
    id: int
    actor: str
    role: str
    action: str
    target_id: str
    detail: str
    created_at: str


class HealthResponse(BaseModel):
    status: str
    environment: str
    data_source: str
    stories_loaded: int
    alerts_loaded: int
