from __future__ import annotations

import ipaddress
import math
from collections import Counter, defaultdict
from datetime import datetime, timezone
from typing import Any

import networkx as nx

from app.schemas import ScoreWeights, SeverityLevel

CRITICAL_PORTS = {
    21, 22, 23, 25, 53, 80, 135, 139, 389, 443, 445, 1433, 3306, 3389, 5432, 6379, 8080, 8443
}

CLASS_SEVERITY_WEIGHT: dict[str, float] = {
    "Infiltration": 1.00,
    "Bot": 0.92,
    "Web Attack": 0.85,
    "SSH-Patator": 0.74,
    "FTP-Patator": 0.70,
    "DoS/DDoS": 0.60,
    "PortScan": 0.35,
    "BENIGN": 0.08,
}

TACTIC_ORDER = [
    "Reconnaissance",
    "Initial Access",
    "Credential Access",
    "Command & Control",
    "Exfiltration",
    "Impact",
    "Discovery",
    "Benign",
]

BUCKET_MINUTES = 30


_RFC1918_NETWORKS = (
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
)


def _is_internal_ip(ip_str: str) -> bool:
    """Treat strictly RFC 1918 LAN addresses as internal (RFC 5737 TEST-NET IPs are external actors)."""
    try:
        addr = ipaddress.ip_address(ip_str)
        return any(addr in net for net in _RFC1918_NETWORKS)
    except ValueError:
        return False


def _parse_ts(ts_str: str) -> datetime:
    for fmt in ("%Y-%m-%d %H:%M:%S", "%d/%m/%Y %H:%M", "%d/%m/%Y %H:%M:%S", "%m/%d/%Y %H:%M"):
        try:
            return datetime.strptime(ts_str.strip(), fmt).replace(tzinfo=timezone.utc)
        except ValueError:
            continue
    return datetime(2026, 12, 26, 0, 0, 0, tzinfo=timezone.utc)


def _severity_from_score(score: float) -> SeverityLevel:
    if score >= 80.0:
        return "critical"
    if score >= 60.0:
        return "high"
    if score >= 40.0:
        return "medium"
    return "low"


def _compute_risk_breakdown(
    alerts: list[dict[str, Any]],
    tactics: list[str],
    internal_targets: set[str],
    critical_ports_hit: list[int],
    weights: ScoreWeights,
) -> dict[str, Any]:
    count = len(alerts)
    max_sev = max((CLASS_SEVERITY_WEIGHT.get(str(a["alert_type"]), 0.35) for a in alerts), default=0.2)
    avg_conf = sum(float(a["confidence"]) for a in alerts) / max(1, count)
    base_sev_norm = min(1.0, max(0.0, max_sev * avg_conf))

    tactic_count = len([t for t in tactics if t != "Benign"])
    if tactic_count >= 4:
        prog_norm = 1.0
    elif tactic_count == 3:
        prog_norm = 0.80
    elif tactic_count == 2:
        prog_norm = 0.56
    elif tactic_count == 1:
        prog_norm = 0.14
    else:
        prog_norm = 0.0

    # Extra kill-chain credit when early recon transitions to C2 or Exfiltration
    if "Reconnaissance" in tactics and ("Command & Control" in tactics or "Exfiltration" in tactics):
        prog_norm = min(1.0, prog_norm + 0.08)

    blast_norm = min(1.0, len(internal_targets) * 0.22 + len(critical_ports_hit) * 0.14)
    volume_norm = min(1.0, math.log10(count + 1) / 3.5)

    w_sum = weights.severity + weights.stage_progression + weights.blast_radius + weights.volume
    w_sev = weights.severity / w_sum
    w_prog = weights.stage_progression / w_sum
    w_blast = weights.blast_radius / w_sum
    w_vol = weights.volume / w_sum

    base_pts = round(w_sev * base_sev_norm * 100.0, 1)
    prog_pts = round(w_prog * prog_norm * 100.0, 1)
    blast_pts = round(w_blast * blast_norm * 100.0, 1)
    vol_pts = round(w_vol * volume_norm * 100.0, 1)
    total = min(100.0, round(base_pts + prog_pts + blast_pts + vol_pts, 1))

    return {
        "base_severity_points": base_pts,
        "stage_progression_points": prog_pts,
        "blast_radius_points": blast_pts,
        "volume_points": vol_pts,
        "total_score": total,
        "severity_norm": round(base_sev_norm, 3),
        "progression_norm": round(prog_norm, 3),
        "blast_radius_norm": round(blast_norm, 3),
        "volume_norm": round(volume_norm, 3),
        "weights_used": weights.model_dump(),
    }


def _story_title(tactics: list[str], dominant_type: str, targets: list[str]) -> str:
    target_hint = targets[0] if targets else "internal subnet"
    if len(tactics) >= 4:
        return f"Multi-stage intrusion targeting {target_hint}"
    if "Exfiltration" in tactics and "Command & Control" in tactics:
        return f"C2 pivot and exfiltration via {target_hint}"
    if "Exfiltration" in tactics:
        return f"Suspected infiltration on {target_hint}"
    if "Command & Control" in tactics and "Credential Access" in tactics:
        return f"Credential compromise to C2 on {target_hint}"
    if dominant_type == "DoS/DDoS":
        return f"High-volume DoS/DDoS flood against {target_hint}"
    if dominant_type == "PortScan":
        return f"Isolated port reconnaissance on {target_hint}"
    if dominant_type in ("SSH-Patator", "FTP-Patator"):
        return f"{dominant_type.split('-')[0]} brute-force burst on {target_hint}"
    if dominant_type == "Web Attack":
        return f"Web application exploit attempt on {target_hint}"
    if dominant_type == "Bot":
        return f"Periodic botnet beaconing via {target_hint}"
    return f"{dominant_type} activity cluster on {target_hint}"


def correlate_alerts(
    alerts: list[dict[str, Any]],
    weights: ScoreWeights | None = None,
) -> list[dict[str, Any]]:
    """
    Group raw alerts into unified Attack Stories using:
    1) Sliding 30-minute time buckets
    2) NetworkX Host-Interaction Graph connected components (Source IP <-> Destination IP)
    """
    if not alerts:
        return []

    active_weights = weights or ScoreWeights()
    enriched = []
    for a in alerts:
        ts = _parse_ts(str(a["timestamp"]))
        enriched.append((ts, a))
    enriched.sort(key=lambda item: item[0])

    # Assign sliding 30-minute windows: a gap > 30 min between alerts starts a new window
    windows: list[list[tuple[datetime, dict[str, Any]]]] = []
    current_window: list[tuple[datetime, dict[str, Any]]] = []
    for ts, alert in enriched:
        if not current_window:
            current_window.append((ts, alert))
        elif (ts - current_window[-1][0]).total_seconds() <= BUCKET_MINUTES * 60:
            current_window.append((ts, alert))
        else:
            windows.append(current_window)
            current_window = [(ts, alert)]
    if current_window:
        windows.append(current_window)

    stories: list[dict[str, Any]] = []
    story_counter = 0

    for window in windows:
        graph = nx.Graph()
        ip_alerts: dict[str, list[tuple[datetime, dict[str, Any]]]] = defaultdict(list)

        for ts, alert in window:
            src = str(alert["source_ip"])
            dst = str(alert["destination_ip"])
            graph.add_edge(src, dst)
            ip_alerts[src].append((ts, alert))
            ip_alerts[dst].append((ts, alert))

        for component in nx.connected_components(graph):
            comp_nodes = set(component)
            comp_items = [
                (ts, a)
                for ts, a in window
                if str(a["source_ip"]) in comp_nodes and str(a["destination_ip"]) in comp_nodes
            ]
            if not comp_items:
                continue

            comp_items.sort(key=lambda item: item[0])
            comp_alerts = [a for _, a in comp_items]
            story_counter += 1
            story_id = f"STRY-{story_counter:03d}"

            tactic_set = {str(a["mitre_tactic"]) for a in comp_alerts}
            tactics = sorted(tactic_set, key=lambda t: TACTIC_ORDER.index(t) if t in TACTIC_ORDER else 99)

            type_counts = Counter(str(a["alert_type"]) for a in comp_alerts)
            dominant_type = type_counts.most_common(1)[0][0]

            sources = {str(a["source_ip"]) for a in comp_alerts}
            targets = {str(a["destination_ip"]) for a in comp_alerts}
            internal_targets = sorted(ip for ip in targets if _is_internal_ip(ip))
            if not internal_targets:
                internal_targets = sorted(targets)

            ports_hit = sorted({int(a["destination_port"]) for a in comp_alerts if int(a["destination_port"]) in CRITICAL_PORTS})
            avg_conf = round(sum(float(a["confidence"]) for a in comp_alerts) / len(comp_alerts), 4)

            start_dt = comp_items[0][0]
            end_dt = comp_items[-1][0]
            duration_min = round(max(0.5, (end_dt - start_dt).total_seconds() / 60.0), 1)

            breakdown = _compute_risk_breakdown(
                comp_alerts,
                tactics,
                set(internal_targets),
                ports_hit,
                active_weights,
            )
            score = float(breakdown["total_score"])

            # Campaign purity & ground-truth materiality (for Benchmarks tab only)
            campaign_counts = Counter(str(a.get("campaign_id", "UNKNOWN")) for a in comp_alerts)
            dominant_campaign, dom_count = campaign_counts.most_common(1)[0]
            purity = round(dom_count / len(comp_alerts), 4)
            tp_count = sum(1 for a in comp_alerts if a.get("is_true_positive") is True)
            is_material = bool(
                tp_count > 0 and (len(tactics) >= 2 or dominant_type in ("Infiltration", "Bot", "Web Attack", "SSH-Patator", "FTP-Patator"))
            )

            # Build React Flow graph nodes & edges
            node_tactics: dict[str, set[str]] = defaultdict(set)
            node_counts: Counter[str] = Counter()
            for a in comp_alerts:
                s, d, tac = str(a["source_ip"]), str(a["destination_ip"]), str(a["mitre_tactic"])
                node_tactics[s].add(tac)
                node_tactics[d].add(tac)
                node_counts[s] += 1
                node_counts[d] += 1

            graph_nodes = []
            for ip in sorted(comp_nodes):
                is_internal = _is_internal_ip(ip)
                is_critical_asset = is_internal and any(
                    str(a["destination_ip"]) == ip and int(a["destination_port"]) in {5432, 3306, 1433, 445, 3389, 22}
                    for a in comp_alerts
                )
                if not is_internal:
                    ntype = "attacker"
                elif is_critical_asset:
                    ntype = "critical_asset"
                else:
                    ntype = "internal_host"
                graph_nodes.append(
                    {
                        "id": ip,
                        "ip": ip,
                        "label": ip,
                        "node_type": ntype,
                        "alert_count": int(node_counts[ip]),
                        "tactics": sorted(node_tactics[ip]),
                    }
                )

            edge_groups: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
            for a in comp_alerts:
                edge_groups[(str(a["source_ip"]), str(a["destination_ip"]), str(a["mitre_tactic"]))].append(a)

            graph_edges = []
            for eidx, ((src, dst, tac), items) in enumerate(edge_groups.items(), start=1):
                dom_e_type = Counter(str(x["alert_type"]) for x in items).most_common(1)[0][0]
                e_conf = round(sum(float(x["confidence"]) for x in items) / len(items), 4)
                e_ports = sorted({int(x["destination_port"]) for x in items})[:6]
                e_sev = _severity_from_score(CLASS_SEVERITY_WEIGHT.get(dom_e_type, 0.35) * e_conf * 100.0)
                graph_edges.append(
                    {
                        "id": f"e-{story_counter}-{eidx}",
                        "source": src,
                        "target": dst,
                        "tactic": tac,
                        "alert_type": dom_e_type,
                        "alert_count": len(items),
                        "avg_confidence": e_conf,
                        "ports": e_ports,
                        "severity": e_sev,
                        "sample_alert_ids": [str(x["alert_id"]) for x in items[:8]],
                    }
                )

            # Build chronological Kill-Chain Timeline grouped by (tactic, src, dst)
            timeline_groups: list[dict[str, Any]] = []
            for ts, a in comp_items:
                tac = str(a["mitre_tactic"])
                src = str(a["source_ip"])
                dst = str(a["destination_ip"])
                if (
                    timeline_groups
                    and timeline_groups[-1]["tactic"] == tac
                    and timeline_groups[-1]["source_ip"] == src
                    and timeline_groups[-1]["destination_ip"] == dst
                ):
                    cur = timeline_groups[-1]
                    cur["alert_count"] += 1
                    cur["max_confidence"] = round(max(cur["max_confidence"], float(a["confidence"])), 4)
                else:
                    timeline_groups.append(
                        {
                            "event_id": f"tl-{story_counter}-{len(timeline_groups) + 1}",
                            "timestamp": ts.strftime("%Y-%m-%d %H:%M:%S"),
                            "tactic": tac,
                            "alert_type": str(a["alert_type"]),
                            "source_ip": src,
                            "destination_ip": dst,
                            "destination_port": int(a["destination_port"]),
                            "alert_count": 1,
                            "max_confidence": round(float(a["confidence"]), 4),
                            "severity": a["severity"],
                        }
                    )

            # Aggregate top-3 ML SHAP features across story alerts
            feat_totals: dict[str, list[tuple[float, float]]] = defaultdict(list)
            for a in comp_alerts:
                for f in a.get("top_features", []):
                    feat_totals[str(f["feature"])].append((float(f["value"]), float(f["contribution"])))
            top_story_features = sorted(
                [
                    {
                        "feature": name,
                        "value": round(sum(v for v, _ in vals) / len(vals), 2),
                        "contribution": round(sum(c for _, c in vals) / len(vals), 4),
                        "direction": "risk_up" if (sum(c for _, c in vals) / len(vals)) >= 0 else "risk_down",
                    }
                    for name, vals in feat_totals.items()
                ],
                key=lambda x: abs(float(x["contribution"])),
                reverse=True,
            )[:3]

            # Representative sample alerts covering each tactic for evidence inspection
            sample_alerts = []
            seen_tactics: set[str] = set()
            for a in comp_alerts:
                if a["mitre_tactic"] not in seen_tactics:
                    sample_alerts.append(a)
                    seen_tactics.add(str(a["mitre_tactic"]))
            for a in comp_alerts:
                if len(sample_alerts) >= 20:
                    break
                if a not in sample_alerts:
                    sample_alerts.append(a)

            stories.append(
                {
                    "story_id": story_id,
                    "title": _story_title(tactics, dominant_type, internal_targets),
                    "rank": 0,  # filled after sorting
                    "risk_score": score,
                    "severity": _severity_from_score(score),
                    "alert_count": len(comp_alerts),
                    "unique_sources": len(sources),
                    "unique_targets": len(targets),
                    "critical_ports_hit": ports_hit,
                    "mitre_tactics": tactics,
                    "dominant_alert_type": dominant_type,
                    "avg_confidence": avg_conf,
                    "start_time": start_dt.strftime("%Y-%m-%d %H:%M:%S"),
                    "end_time": end_dt.strftime("%Y-%m-%d %H:%M:%S"),
                    "duration_minutes": duration_min,
                    "triage_status": "open",
                    "triage_note": "",
                    "updated_by": None,
                    "risk_breakdown": breakdown,
                    "is_material_ground_truth": is_material,
                    "purity_score": purity,
                    "dominant_campaign": dominant_campaign,
                    "graph_nodes": graph_nodes,
                    "graph_edges": graph_edges,
                    "timeline": timeline_groups[:12],
                    "top_features": top_story_features,
                    "sample_alerts": sample_alerts,
                    "_raw_alerts_ref": comp_alerts,
                }
            )

    return rescore_stories(stories, active_weights)


def rescore_stories(stories: list[dict[str, Any]], weights: ScoreWeights) -> list[dict[str, Any]]:
    """Recompute exact Risk Score breakdowns and ranks cleanly in-place on story copies."""
    updated: list[dict[str, Any]] = []
    for st in stories:
        copy = dict(st)
        raw_ref = copy.get("_raw_alerts_ref", copy.get("sample_alerts", []))
        internal_targets = {n["ip"] for n in copy["graph_nodes"] if n["node_type"] != "attacker"}
        if not internal_targets:
            internal_targets = {n["ip"] for n in copy["graph_nodes"]}
        breakdown = _compute_risk_breakdown(
            raw_ref,
            copy["mitre_tactics"],
            internal_targets,
            copy["critical_ports_hit"],
            weights,
        )
        copy["risk_breakdown"] = breakdown
        copy["risk_score"] = float(breakdown["total_score"])
        copy["severity"] = _severity_from_score(copy["risk_score"])
        updated.append(copy)

    updated.sort(key=lambda s: (float(s["risk_score"]), len(s["mitre_tactics"]), int(s["alert_count"])), reverse=True)
    for idx, st in enumerate(updated, start=1):
        st["rank"] = idx
    return updated


def build_stix_bundle(story: dict[str, Any]) -> dict[str, Any]:
    """Build a STIX 2.1 JSON bundle for a correlated Attack Story."""
    created = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    indicator_id = f"indicator--{story['story_id'].lower()}"
    incident_id = f"intrusion-set--{story['story_id'].lower()}"
    attacker_ips = [n["ip"] for n in story["graph_nodes"] if n["node_type"] == "attacker"]
    pattern = " OR ".join(f"[ipv4-addr:value = '{ip}']" for ip in attacker_ips[:10]) or "[ipv4-addr:value = '0.0.0.0']"

    return {
        "type": "bundle",
        "id": f"bundle--{story['story_id'].lower()}",
        "spec_version": "2.1",
        "objects": [
            {
                "type": "intrusion-set",
                "id": incident_id,
                "created": created,
                "modified": created,
                "name": f"{story['story_id']}: {story['title']}",
                "description": (
                    f"Correlated {story['alert_count']} alerts across {len(story['mitre_tactics'])} "
                    f"MITRE ATT&CK tactics. Risk score: {story['risk_score']}/100."
                ),
                "labels": story["mitre_tactics"],
            },
            {
                "type": "indicator",
                "id": indicator_id,
                "created": created,
                "modified": created,
                "name": f"Attacker IOCs for {story['story_id']}",
                "pattern_type": "stix",
                "pattern": pattern,
                "valid_from": created,
                "confidence": int(round(float(story["avg_confidence"]) * 100)),
            },
        ],
    }
