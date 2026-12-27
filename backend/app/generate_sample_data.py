from __future__ import annotations

from datetime import datetime, timedelta, timezone
from pathlib import Path

import numpy as np
import pandas as pd

# Exact CIC-IDS2017 TrafficLabelling column subset (with leading whitespace like the real CSVs)
NUMERIC_FEATURES: list[str] = [
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Mean",
    "Bwd Packet Length Mean",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Fwd IAT Total",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Variance",
    "SYN Flag Count",
    "RST Flag Count",
    "ACK Flag Count",
    "PSH Flag Count",
    "Average Packet Size",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "Active Mean",
    "Idle Mean",
]

REQUIRED_CIC_COLUMNS: list[str] = [
    "Flow ID",
    "Source IP",
    "Source Port",
    "Destination IP",
    "Destination Port",
    "Protocol",
    "Timestamp",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Label",
]

RAW_LABEL_CLASSES = [
    "BENIGN",
    "PortScan",
    "FTP-Patator",
    "SSH-Patator",
    "Web Attack",
    "DoS/DDoS",
    "Bot",
    "Infiltration",
]


def _make_feature_row(rng: np.random.Generator, label: str, dst_port: int) -> dict[str, float]:
    """Generate realistic CIC-IDS2017-like numerical flow statistics for a given class."""
    if label == "BENIGN":
        dur = float(rng.lognormal(mean=10.5, sigma=1.6))
        fwd_pkts = float(max(1, rng.poisson(6)))
        bwd_pkts = float(max(1, rng.poisson(5)))
        fwd_len = float(rng.uniform(40, 260) * fwd_pkts)
        bwd_len = float(rng.uniform(60, 420) * bwd_pkts)
        syn = float(rng.choice([0, 1], p=[0.65, 0.35]))
        rst = float(rng.choice([0, 1], p=[0.95, 0.05]))
        ack = float(rng.choice([0, 1], p=[0.2, 0.8]))
        psh = float(rng.choice([0, 1], p=[0.5, 0.5]))
        init_win_f = float(rng.choice([8192, 29200, 64240]))
        init_win_b = float(rng.choice([8192, 29200, 65535]))
        active = float(rng.uniform(0, 5000))
        idle = float(rng.uniform(0, 100000))
    elif label == "PortScan":
        dur = float(rng.uniform(25, 420))
        fwd_pkts = float(rng.choice([1, 2], p=[0.75, 0.25]))
        bwd_pkts = float(rng.choice([0, 1], p=[0.55, 0.45]))
        fwd_len = float(rng.uniform(0, 12) * fwd_pkts)
        bwd_len = float(rng.uniform(0, 6) * bwd_pkts)
        syn = 1.0
        rst = float(rng.choice([0, 1], p=[0.3, 0.7]))
        ack = 0.0
        psh = 0.0
        init_win_f = float(rng.choice([1024, 2048, 4096]))
        init_win_b = 0.0
        active = 0.0
        idle = 0.0
    elif label in ("FTP-Patator", "SSH-Patator"):
        is_ssh = label == "SSH-Patator"
        dur = float(rng.uniform(180_000, 1_400_000) if is_ssh else rng.uniform(90_000, 750_000))
        fwd_pkts = float(rng.integers(8, 22) if is_ssh else rng.integers(5, 14))
        bwd_pkts = float(rng.integers(7, 20) if is_ssh else rng.integers(5, 12))
        fwd_len = float(rng.uniform(95, 190) * fwd_pkts if is_ssh else rng.uniform(18, 55) * fwd_pkts)
        bwd_len = float(rng.uniform(110, 240) * bwd_pkts if is_ssh else rng.uniform(28, 75) * bwd_pkts)
        syn = 1.0
        rst = float(rng.choice([0, 1], p=[0.6, 0.4]))
        ack = 1.0
        psh = 1.0
        init_win_f = float(rng.choice([29200, 64240]))
        init_win_b = float(rng.choice([28960, 29200]))
        active = float(rng.uniform(1000, 30000))
        idle = float(rng.uniform(0, 20000))
    elif label == "Web Attack":
        dur = float(rng.uniform(50_000, 6_000_000))
        fwd_pkts = float(rng.integers(6, 26))
        bwd_pkts = float(rng.integers(4, 18))
        fwd_len = float(rng.uniform(160, 520) * fwd_pkts)
        bwd_len = float(rng.uniform(220, 900) * bwd_pkts)
        syn = 1.0
        rst = float(rng.choice([0, 1], p=[0.85, 0.15]))
        ack = 1.0
        psh = 1.0
        init_win_f = 29200.0
        init_win_b = 28960.0
        active = float(rng.uniform(15000, 250000))
        idle = float(rng.uniform(5000, 120000))
    elif label == "DoS/DDoS":
        dur = float(rng.uniform(5_000, 95_000_000))
        fwd_pkts = float(rng.integers(4, 15))
        bwd_pkts = float(rng.integers(0, 7))
        fwd_len = float(rng.uniform(12, 95) * fwd_pkts)
        bwd_len = float(rng.uniform(400, 2200) * max(1, bwd_pkts)) if bwd_pkts > 0 else 0.0
        syn = float(rng.choice([0, 1], p=[0.15, 0.85]))
        rst = float(rng.choice([0, 1], p=[0.7, 0.3]))
        ack = float(rng.choice([0, 1], p=[0.3, 0.7]))
        psh = 0.0
        init_win_f = float(rng.choice([256, 512, 29200]))
        init_win_b = float(rng.choice([0, 28960]))
        active = float(rng.uniform(50_000, 2_000_000))
        idle = float(rng.uniform(5_000_000, 50_000_000))
    elif label == "Bot":
        dur = float(rng.uniform(8_000, 160_000))
        fwd_pkts = float(rng.integers(3, 8))
        bwd_pkts = float(rng.integers(2, 6))
        fwd_len = float(rng.uniform(42, 110) * fwd_pkts)
        bwd_len = float(rng.uniform(35, 95) * bwd_pkts)
        syn = 1.0
        rst = 0.0
        ack = 1.0
        psh = 1.0
        init_win_f = 8192.0
        init_win_b = float(rng.choice([237, 251, 8192]))
        active = float(rng.uniform(500, 12000))
        idle = float(rng.uniform(500_000, 4_000_000))
    else:  # Infiltration
        dur = float(rng.uniform(4_000_000, 115_000_000))
        fwd_pkts = float(rng.integers(40, 180))
        bwd_pkts = float(rng.integers(30, 140))
        fwd_len = float(rng.uniform(450, 1250) * fwd_pkts)
        bwd_len = float(rng.uniform(120, 480) * bwd_pkts)
        syn = 1.0
        rst = 0.0
        ack = 1.0
        psh = 1.0
        init_win_f = 65535.0
        init_win_b = 29200.0
        active = float(rng.uniform(400_000, 6_000_000))
        idle = float(rng.uniform(8_000_000, 45_000_000))

    # Add realistic noise so classifier isn't unrealistically 100.0% perfect
    dur = max(1.0, dur * float(rng.uniform(0.88, 1.15)))
    total_pkts = max(1.0, fwd_pkts + bwd_pkts)
    total_len = fwd_len + bwd_len
    sec = max(dur / 1_000_000.0, 1e-6)
    pkt_mean = total_len / total_pkts
    fwd_mean = fwd_len / max(1.0, fwd_pkts)
    bwd_mean = bwd_len / max(1.0, bwd_pkts) if bwd_pkts > 0 else 0.0
    iat_mean = dur / max(1.0, total_pkts - 1.0)
    pkt_max = max(fwd_mean * float(rng.uniform(1.1, 2.3)), bwd_mean * float(rng.uniform(1.0, 2.1)), 1.0)
    pkt_min = max(0.0, min(fwd_mean, bwd_mean if bwd_mean > 0 else fwd_mean) * float(rng.uniform(0.15, 0.7)))

    return {
        "Destination Port": float(dst_port),
        "Flow Duration": round(dur, 2),
        "Total Fwd Packets": fwd_pkts,
        "Total Backward Packets": bwd_pkts,
        "Total Length of Fwd Packets": round(fwd_len, 2),
        "Total Length of Bwd Packets": round(bwd_len, 2),
        "Fwd Packet Length Max": round(fwd_mean * float(rng.uniform(1.2, 2.4)), 2),
        "Fwd Packet Length Mean": round(fwd_mean, 2),
        "Bwd Packet Length Mean": round(bwd_mean, 2),
        "Flow Bytes/s": round(total_len / sec, 2),
        "Flow Packets/s": round(total_pkts / sec, 2),
        "Flow IAT Mean": round(iat_mean, 2),
        "Flow IAT Std": round(iat_mean * float(rng.uniform(0.15, 1.4)), 2),
        "Fwd IAT Total": round(dur * float(rng.uniform(0.7, 1.0)), 2),
        "Fwd Packets/s": round(fwd_pkts / sec, 2),
        "Bwd Packets/s": round(bwd_pkts / sec, 2),
        "Min Packet Length": round(pkt_min, 2),
        "Max Packet Length": round(pkt_max, 2),
        "Packet Length Mean": round(pkt_mean, 2),
        "Packet Length Variance": round(((pkt_max - pkt_min) ** 2) / 12.0, 2),
        "SYN Flag Count": syn,
        "RST Flag Count": rst,
        "ACK Flag Count": ack,
        "PSH Flag Count": psh,
        "Average Packet Size": round(pkt_mean * float(rng.uniform(1.0, 1.15)), 2),
        "Init_Win_bytes_forward": init_win_f,
        "Init_Win_bytes_backward": init_win_b,
        "Active Mean": round(active, 2),
        "Idle Mean": round(idle, 2),
    }


def _borderline_benign_row(rng: np.random.Generator, dst_port: int) -> dict[str, float]:
    """Generate borderline benign traffic (backups, CI scanners, load tests) that triggers realistic FPs."""
    template = rng.choice(["PortScan", "DoS/DDoS", "SSH-Patator", "Web Attack"], p=[0.35, 0.35, 0.15, 0.15])
    row = _make_feature_row(rng, str(template), dst_port)
    # Blend slightly toward benign profile so some get correctly classified and some become FPs
    row["Flow Duration"] = round(row["Flow Duration"] * float(rng.uniform(0.8, 1.4)), 2)
    row["ACK Flag Count"] = 1.0
    row["Init_Win_bytes_forward"] = float(rng.choice([8192, 29200, 64240]))
    return row


def generate_synthetic_dataset(output_path: Path | None = None, seed: int = 42) -> tuple[pd.DataFrame, dict[str, str]]:
    """
    Build a deterministic CIC-IDS2017 TrafficLabelling-schema DataFrame.
    Returns (df_with_raw_headers, flow_id_to_campaign_map).
    Note: campaign IDs are kept strictly out of the CSV and model features.
    """
    rng = np.random.default_rng(seed)
    base_time = datetime(2026, 12, 26, 9, 0, 0, tzinfo=timezone.utc)
    rows: list[dict[str, object]] = []
    campaign_map: dict[str, str] = {}
    flow_idx = 0

    def add_flow(
        src_ip: str,
        dst_ip: str,
        dst_port: int,
        protocol: int,
        ts: datetime,
        label: str,
        campaign: str,
        borderline: bool = False,
    ) -> None:
        nonlocal flow_idx
        flow_idx += 1
        src_port = int(rng.integers(32768, 65000))
        flow_id = f"{src_ip}-{dst_ip}-{src_port}-{dst_port}-{protocol}-{flow_idx}"
        feats = _borderline_benign_row(rng, dst_port) if borderline else _make_feature_row(rng, label, dst_port)
        record: dict[str, object] = {
            "Flow ID": flow_id,
            " Source IP": src_ip,
            " Source Port": src_port,
            " Destination IP": dst_ip,
            " Destination Port": dst_port,
            " Protocol": protocol,
            " Timestamp": ts.strftime("%Y-%m-%d %H:%M:%S"),
        }
        for k, v in feats.items():
            if k == "Destination Port":
                continue
            record[f" {k}"] = v
        record[" Label"] = label
        rows.append(record)
        campaign_map[flow_id] = campaign

    # 1. APT-01: Full 5-stage Kill Chain (Recon -> Cred Access -> Initial Access -> C2 -> Exfil/Infiltration)
    apt1_src = "185.220.101.42"
    apt1_c2 = "198.51.100.77"
    t0 = base_time + timedelta(minutes=8)
    for i in range(42):
        add_flow(apt1_src, "192.168.10.12", int(rng.choice([21, 22, 80, 443, 445, 3306, 5432, 8080])), 6, t0 + timedelta(seconds=i * 7), "PortScan", "CAMP-APT-01")
    for i in range(36):
        add_flow(apt1_src, "192.168.10.12", 22, 6, t0 + timedelta(minutes=6, seconds=i * 8), "SSH-Patator", "CAMP-APT-01")
    for i in range(28):
        add_flow(apt1_src, "192.168.10.20", int(rng.choice([80, 443])), 6, t0 + timedelta(minutes=11, seconds=i * 9), "Web Attack", "CAMP-APT-01")
    for i in range(24):
        add_flow("192.168.10.12", apt1_c2, 443, 6, t0 + timedelta(minutes=16, seconds=i * 12), "Bot", "CAMP-APT-01")
    for i in range(26):
        add_flow("192.168.10.12", "192.168.10.50", 5432, 6, t0 + timedelta(minutes=21, seconds=i * 14), "Infiltration", "CAMP-APT-01")
    for i in range(18):
        add_flow("192.168.10.20", "192.168.10.50", 445, 6, t0 + timedelta(minutes=24, seconds=i * 10), "Infiltration", "CAMP-APT-01")

    # 2. APT-02: Credential Access -> Botnet Pivot -> Lateral Recon (4 stages across 4 hosts)
    apt2_src = "45.155.205.93"
    t1 = base_time + timedelta(hours=1, minutes=5)
    for i in range(44):
        add_flow(apt2_src, "192.168.10.14", 21, 6, t1 + timedelta(seconds=i * 6), "FTP-Patator", "CAMP-APT-02")
    for i in range(38):
        add_flow(apt2_src, "192.168.10.14", 22, 6, t1 + timedelta(minutes=5, seconds=i * 6), "SSH-Patator", "CAMP-APT-02")
    for i in range(30):
        add_flow("192.168.10.14", "198.51.100.124", 8443, 6, t1 + timedelta(minutes=12, seconds=i * 11), "Bot", "CAMP-APT-02")
    for i in range(36):
        dst = str(rng.choice(["192.168.10.15", "192.168.10.16", "192.168.10.17"]))
        add_flow("192.168.10.14", dst, int(rng.choice([139, 445, 3389, 5432])), 6, t1 + timedelta(minutes=18, seconds=i * 8), "PortScan", "CAMP-APT-02")

    # 3. APT-03: Web Exploit -> Database Infiltration (2 tactics, high impact)
    apt3_src = "91.240.118.172"
    t2 = base_time + timedelta(hours=2, minutes=12)
    for i in range(48):
        add_flow(apt3_src, "192.168.10.22", int(rng.choice([80, 443, 8080])), 6, t2 + timedelta(seconds=i * 7), "Web Attack", "CAMP-APT-03")
    for i in range(34):
        add_flow("192.168.10.22", "192.168.10.51", 3306, 6, t2 + timedelta(minutes=10, seconds=i * 12), "Infiltration", "CAMP-APT-03")
    for i in range(20):
        add_flow("192.168.10.51", "203.0.113.204", 443, 6, t2 + timedelta(minutes=17, seconds=i * 15), "Infiltration", "CAMP-APT-03")

    # 4. APT-04: Stealthy RDP/SMB Lateral Movement + C2 (low alert count, high risk!)
    apt4_src = "194.26.135.88"
    t3 = base_time + timedelta(hours=3, minutes=20)
    for i in range(18):
        add_flow(apt4_src, "192.168.10.31", 22, 6, t3 + timedelta(seconds=i * 15), "SSH-Patator", "CAMP-APT-04")
    for i in range(16):
        add_flow("192.168.10.31", "198.51.100.201", 443, 6, t3 + timedelta(minutes=7, seconds=i * 20), "Bot", "CAMP-APT-04")
    for i in range(14):
        add_flow("192.168.10.31", "192.168.10.52", 1433, 6, t3 + timedelta(minutes=15, seconds=i * 22), "Infiltration", "CAMP-APT-04")

    # 5. APT-05: Web Shell -> Botnet Staging
    apt5_src = "185.191.171.15"
    t4 = base_time + timedelta(hours=4, minutes=10)
    for i in range(30):
        add_flow(apt5_src, "192.168.10.25", 8080, 6, t4 + timedelta(seconds=i * 10), "Web Attack", "CAMP-APT-05")
    for i in range(24):
        add_flow("192.168.10.25", "203.0.113.88", 80, 6, t4 + timedelta(minutes=9, seconds=i * 12), "Bot", "CAMP-APT-05")

    # 6. VOL-01: Massive single-tactic DDoS noise burst (2,400 flows -> shouldn't drown out APTs!)
    t_ddos1 = base_time + timedelta(hours=5, minutes=0)
    ddos_sources = ["203.0.113.19", "203.0.113.20", "203.0.113.21"]
    for i in range(2400):
        add_flow(str(rng.choice(ddos_sources)), "192.168.10.80", 80, 6, t_ddos1 + timedelta(seconds=int(i * 0.6)), "DoS/DDoS", "CAMP-VOL-01")

    # 7. VOL-02: Secondary DoS flood (1,400 flows, single host, single tactic)
    t_ddos2 = base_time + timedelta(hours=6, minutes=15)
    for i in range(1400):
        add_flow("198.51.100.14", "192.168.10.81", 443, 6, t_ddos2 + timedelta(seconds=int(i * 0.9)), "DoS/DDoS", "CAMP-VOL-02")

    # 8. Isolated single-tactic noise incidents (low/medium severity)
    noise_specs = [
        ("104.244.72.10", "192.168.10.90", 22, "PortScan", 110, 7, 10, "CAMP-NOISE-01"),
        ("109.70.100.5", "192.168.10.91", 80, "PortScan", 85, 8, 5, "CAMP-NOISE-02"),
        ("176.10.99.200", "192.168.10.92", 21, "FTP-Patator", 62, 9, 10, "CAMP-NOISE-03"),
        ("89.248.165.41", "192.168.10.93", 22, "SSH-Patator", 58, 10, 0, "CAMP-NOISE-04"),
        ("185.220.102.8", "192.168.10.94", 8080, "Web Attack", 48, 11, 5, "CAMP-NOISE-05"),
        ("198.51.100.99", "192.168.10.95", 443, "Bot", 36, 12, 0, "CAMP-NOISE-06"),
        ("203.0.113.155", "192.168.10.96", 80, "PortScan", 130, 13, 15, "CAMP-NOISE-07"),
    ]
    for src, dst, port, lbl, count, hr, mn, camp in noise_specs:
        ts_start = base_time + timedelta(hours=hr, minutes=mn)
        for i in range(count):
            add_flow(src, dst, port if lbl != "PortScan" else int(rng.choice([22, 80, 443, 8080])), 6, ts_start + timedelta(seconds=i * 5), lbl, camp)

    # 9. Clean Benign background traffic (5,200 flows) + Borderline Benign (360 flows -> produces realistic FPs)
    benign_internal = [f"192.168.10.{i}" for i in range(100, 145)]
    benign_external = ["10.0.1.5", "10.0.1.9", "172.16.4.12", "172.16.4.25", "151.101.1.69", "142.250.190.78", "52.94.236.248"]
    for i in range(5200):
        ts = base_time + timedelta(seconds=int(rng.integers(0, 14 * 3600)))
        add_flow(
            str(rng.choice(benign_internal)),
            str(rng.choice(benign_external)),
            int(rng.choice([53, 80, 443, 8080, 123, 25])),
            int(rng.choice([6, 17], p=[0.85, 0.15])),
            ts,
            "BENIGN",
            "BENIGN",
        )

    # Borderline benign scanners/backups causing real false positive alerts in ML test set
    fp_sources = ["10.0.2.15", "10.0.2.28", "172.16.8.40"]
    for idx, src in enumerate(fp_sources):
        ts_start = base_time + timedelta(hours=14 + idx, minutes=10)
        for i in range(120):
            add_flow(src, f"192.168.10.{150 + idx}", int(rng.choice([22, 80, 443, 8080])), 6, ts_start + timedelta(seconds=i * 4), "BENIGN", "BENIGN_FP_NOISE", borderline=True)

    df = pd.DataFrame(rows)

    # Inject a few Infinity/NaN values into Flow Bytes/s and Flow Packets/s to mirror raw CIC-IDS2017 CSVs
    if len(df) > 20:
        df.loc[5, " Flow Bytes/s"] = np.inf
        df.loc[11, " Flow Packets/s"] = np.nan
        df.loc[17, " Flow Bytes/s"] = -np.inf

    if output_path is not None:
        output_path.parent.mkdir(parents=True, exist_ok=True)
        df.to_csv(output_path, index=False)

    return df, campaign_map


SCENARIO_FILENAMES: dict[str, str] = {
    "full": "cic_ids2017_demo_full.csv",
    "apt": "cic_ids2017_apt_campaign.csv",
    "ddos": "cic_ids2017_ddos_flood.csv",
    "fp_stress": "cic_ids2017_fp_stress.csv",
}


def generate_scenario_csv(scenario: str = "full", seed: int = 101) -> tuple[pd.DataFrame, str]:
    """
    Generate a smaller, ready-to-upload CIC-IDS2017-schema CSV for testing /api/upload/csv.
    Returns (DataFrame, safe_filename).
    """
    if scenario not in SCENARIO_FILENAMES:
        raise ValueError(f"Unsupported scenario: {scenario}")

    if scenario == "full":
        df, _ = generate_synthetic_dataset(output_path=None, seed=42)
        return df, SCENARIO_FILENAMES["full"]

    rng = np.random.default_rng(seed)
    base_time = datetime(2026, 12, 27, 8, 0, 0, tzinfo=timezone.utc)
    rows: list[dict[str, object]] = []
    flow_idx = 0

    def add_row(
        src_ip: str,
        dst_ip: str,
        dst_port: int,
        ts: datetime,
        label: str,
        borderline: bool = False,
    ) -> None:
        nonlocal flow_idx
        flow_idx += 1
        src_port = int(rng.integers(32768, 65000))
        feats = _borderline_benign_row(rng, dst_port) if borderline else _make_feature_row(rng, label, dst_port)
        rec: dict[str, object] = {
            "Flow ID": f"{src_ip}-{dst_ip}-{src_port}-{dst_port}-6-{flow_idx}",
            " Source IP": src_ip,
            " Source Port": src_port,
            " Destination IP": dst_ip,
            " Destination Port": dst_port,
            " Protocol": 6,
            " Timestamp": ts.strftime("%Y-%m-%d %H:%M:%S"),
        }
        for k, v in feats.items():
            if k == "Destination Port":
                continue
            rec[f" {k}"] = v
        rec[" Label"] = label
        rows.append(rec)

    if scenario == "apt":
        # Two stealthy multi-stage campaigns + clean benign baseline
        for i in range(40):
            add_row("185.220.101.55", "192.168.10.18", int(rng.choice([22, 80, 443, 445, 5432])), base_time + timedelta(seconds=i * 8), "PortScan")
        for i in range(36):
            add_row("185.220.101.55", "192.168.10.18", 22, base_time + timedelta(minutes=6, seconds=i * 9), "SSH-Patator")
        for i in range(28):
            add_row("192.168.10.18", "198.51.100.42", 443, base_time + timedelta(minutes=12, seconds=i * 12), "Bot")
        for i in range(30):
            add_row("192.168.10.18", "192.168.10.60", 5432, base_time + timedelta(minutes=18, seconds=i * 14), "Infiltration")
        for i in range(32):
            add_row("91.240.118.90", "192.168.10.24", int(rng.choice([80, 443, 8080])), base_time + timedelta(hours=1, seconds=i * 10), "Web Attack")
        for i in range(24):
            add_row("192.168.10.24", "192.168.10.61", 3306, base_time + timedelta(hours=1, minutes=8, seconds=i * 12), "Infiltration")
        for i in range(320):
            add_row(f"192.168.10.{int(rng.integers(100, 130))}", "151.101.1.69", int(rng.choice([80, 443])), base_time + timedelta(seconds=int(rng.integers(0, 7200))), "BENIGN")
    elif scenario == "ddos":
        # Massive single-tactic DoS flood vs 1 stealthy multi-stage intrusion
        for i in range(600):
            add_row(str(rng.choice(["203.0.113.10", "203.0.113.11", "203.0.113.12"])), "192.168.10.80", 80, base_time + timedelta(seconds=i), "DoS/DDoS")
        for i in range(18):
            add_row("194.26.135.70", "192.168.10.30", 22, base_time + timedelta(hours=1, seconds=i * 12), "SSH-Patator")
        for i in range(16):
            add_row("192.168.10.30", "198.51.100.88", 443, base_time + timedelta(hours=1, minutes=6, seconds=i * 15), "Bot")
        for i in range(16):
            add_row("192.168.10.30", "192.168.10.55", 1433, base_time + timedelta(hours=1, minutes=12, seconds=i * 18), "Infiltration")
        for i in range(360):
            add_row(f"192.168.10.{int(rng.integers(100, 130))}", "142.250.190.78", 443, base_time + timedelta(seconds=int(rng.integers(0, 7200))), "BENIGN")
    else:  # fp_stress
        # Heavy borderline benign scanners/backups + 1 real infiltration
        for i in range(260):
            add_row(str(rng.choice(["10.0.5.10", "10.0.5.11"])), f"192.168.10.{int(rng.integers(140, 145))}", int(rng.choice([22, 80, 443, 8080])), base_time + timedelta(seconds=i * 5), "BENIGN", borderline=True)
        for i in range(26):
            add_row("185.191.171.44", "192.168.10.20", 443, base_time + timedelta(hours=1, seconds=i * 10), "Web Attack")
        for i in range(24):
            add_row("192.168.10.20", "192.168.10.50", 5432, base_time + timedelta(hours=1, minutes=8, seconds=i * 12), "Infiltration")
        for i in range(300):
            add_row(f"192.168.10.{int(rng.integers(100, 130))}", "52.94.236.248", 443, base_time + timedelta(seconds=int(rng.integers(0, 7200))), "BENIGN")

    return pd.DataFrame(rows), SCENARIO_FILENAMES[scenario]


if __name__ == "__main__":
    target = Path(__file__).resolve().parent.parent / "data" / "raw" / "sample_cic_ids2017.csv"
    frame, _ = generate_synthetic_dataset(target)
    print(f"Generated {len(frame)} flows -> {target}")
