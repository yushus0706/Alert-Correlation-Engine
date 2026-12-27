from __future__ import annotations

import threading
from pathlib import Path
from typing import Any

import pandas as pd
from sqlalchemy import select

from app.config import BACKEND_DIR
from app.correlator import correlate_alerts, rescore_stories
from app.database import StoryTriage, get_session_direct
from app.evaluator import compute_benchmarks
from app.schemas import ScoreWeights
from app.train_detector import DetectorOutput, load_raw_dataset_or_sample, train_and_detect


class EngineState:
    """Thread-safe holder for active detector output, correlated stories, and benchmarks."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self.detector: DetectorOutput | None = None
        self.stories: list[dict[str, Any]] = []
        self.weights: ScoreWeights = ScoreWeights()
        self.benchmarks: dict[str, Any] = {}

    def initialize(self) -> None:
        raw_dir = BACKEND_DIR / "data" / "raw"
        model_path = BACKEND_DIR / "models" / "lgbm_detector.joblib"
        raw_df, data_source, cmap = load_raw_dataset_or_sample(raw_dir)
        detector = train_and_detect(raw_df, data_source, cmap, model_path=model_path)
        self.load_detector_output(detector)

    def load_dataframe(self, df: pd.DataFrame, data_source: str) -> tuple[int, int]:
        model_path = BACKEND_DIR / "models" / "lgbm_detector.joblib"
        detector = train_and_detect(df, data_source, campaign_map={}, model_path=model_path)
        self.load_detector_output(detector)
        return len(detector.alerts), len(self.stories)

    def load_detector_output(self, detector: DetectorOutput) -> None:
        stories = correlate_alerts(detector.alerts, self.weights)
        self._hydrate_triage_from_db(stories)
        benchmarks = compute_benchmarks(detector, stories)
        with self._lock:
            self.detector = detector
            self.stories = stories
            self.benchmarks = benchmarks

    def _hydrate_triage_from_db(self, stories: list[dict[str, Any]]) -> None:
        try:
            session = get_session_direct()
            try:
                rows = session.execute(select(StoryTriage)).scalars().all()
                by_id = {row.story_id: row for row in rows}
                for st in stories:
                    rec = by_id.get(st["story_id"])
                    if rec:
                        st["triage_status"] = rec.status
                        st["triage_note"] = rec.note
                        st["updated_by"] = rec.updated_by
            finally:
                session.close()
        except Exception:
            # DB may not be initialized in isolated unit tests
            pass

    def rescore(self, weights: ScoreWeights) -> list[dict[str, Any]]:
        with self._lock:
            self.weights = weights
            self.stories = rescore_stories(self.stories, weights)
            if self.detector is not None:
                self.benchmarks = compute_benchmarks(self.detector, self.stories)
            return list(self.stories)

    def get_story(self, story_id: str) -> dict[str, Any] | None:
        with self._lock:
            for st in self.stories:
                if st["story_id"] == story_id:
                    return st
        return None

    def update_story_triage(self, story_id: str, status: str, note: str, updated_by: str) -> dict[str, Any] | None:
        with self._lock:
            for st in self.stories:
                if st["story_id"] == story_id:
                    st["triage_status"] = status
                    st["triage_note"] = note
                    st["updated_by"] = updated_by
                    return st
        return None


engine_state = EngineState()
