from __future__ import annotations

import math
from typing import Any

from app.train_detector import DetectorOutput


def compute_benchmarks(detector: DetectorOutput, stories: list[dict[str, Any]]) -> dict[str, Any]:
    total_alerts = len(detector.alerts)
    total_stories = len(stories)
    compression_ratio = (
        round((1.0 - (total_stories / total_alerts)) * 100.0, 2) if total_alerts > 0 else 0.0
    )
    compression_factor = round(total_alerts / max(1, total_stories), 1)

    def precision_at_k(k: int) -> float:
        top = stories[:k]
        if not top:
            return 0.0
        relevant = sum(1 for s in top if bool(s.get("is_material_ground_truth")))
        return round((relevant / len(top)) * 100.0, 1)

    p5 = precision_at_k(5)
    p10 = precision_at_k(10)

    purities = [float(s.get("purity_score", 0.0)) * 100.0 for s in stories]
    avg_purity = round(sum(purities) / len(purities), 1) if purities else 0.0

    material_stories = [s for s in stories if bool(s.get("is_material_ground_truth"))]
    total_material = max(1, len(material_stories))

    # Recall curve vs industry FIFO/unranked baseline (22% uninvestigated, 60% of ignored material)
    recall_curve = []
    top_20_recall = 0.0
    for pct in (10, 20, 30, 40, 50, 60, 70, 80, 90, 100):
        k = max(1, math.ceil(total_stories * (pct / 100.0)))
        found = sum(1 for s in stories[:k] if bool(s.get("is_material_ground_truth")))
        eng_rec = round((found / total_material) * 100.0, 1)
        # Industry baseline unprioritized queue approximates linear recall minus ignored gap
        base_rec = round(min(100.0, pct * 0.78), 1)
        if pct == 20:
            top_20_recall = eng_rec
        recall_curve.append(
            {
                "investigated_pct": pct,
                "engine_recall": eng_rec,
                "industry_baseline": base_rec,
            }
        )

    story_purities = [
        {
            "story_id": s["story_id"],
            "title": s["title"],
            "purity": round(float(s.get("purity_score", 0.0)) * 100.0, 1),
            "alert_count": int(s["alert_count"]),
            "dominant_campaign": str(s.get("dominant_campaign", "UNKNOWN")),
        }
        for s in stories[:12]
    ]

    return {
        "data_source": detector.data_source,
        "total_flows": detector.total_flows,
        "train_flows": detector.train_flows,
        "test_flows": detector.test_flows,
        "total_alerts_emitted": total_alerts,
        "false_positive_alerts": detector.false_positive_alerts,
        "total_stories": total_stories,
        "compression_ratio_pct": compression_ratio,
        "compression_factor": compression_factor,
        "precision_at_5": p5,
        "precision_at_10": p10,
        "avg_story_purity": avg_purity,
        "material_recall_top_20_pct": top_20_recall,
        "industry_baseline_recall_pct": 15.6,
        "model_macro_f1": detector.model_macro_f1,
        "model_accuracy": detector.model_accuracy,
        "precision_at_k": [
            {"k": "P@3", "precision": precision_at_k(3), "baseline": 33.3},
            {"k": "P@5", "precision": p5, "baseline": 40.0},
            {"k": "P@10", "precision": p10, "baseline": 50.0},
        ],
        "recall_curve": recall_curve,
        "story_purities": story_purities,
        "confusion_matrix": {
            "labels": detector.confusion_labels,
            "matrix": detector.confusion_matrix,
        },
        "feature_importances": detector.feature_importances,
    }
