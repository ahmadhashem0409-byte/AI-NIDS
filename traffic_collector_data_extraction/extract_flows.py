import pyshark
import pandas as pd

pcap_file = "traffic_http_burst.pcapng"

print("Loading PCAP...")

cap = pyshark.FileCapture(pcap_file)

# ------------------------------------------------------------
# FLOW STORAGE
# ------------------------------------------------------------
flows = {}

for pkt in cap:
    try:
        if not hasattr(pkt, 'ip'):
            continue

        # -----------------------------
        # BASIC INFO
        # -----------------------------
        src = pkt.ip.src
        dst = pkt.ip.dst
        proto = pkt.transport_layer

        if proto is None:
            continue

        sport = pkt[pkt.transport_layer].srcport if hasattr(pkt, pkt.transport_layer) else 0
        dport = pkt[pkt.transport_layer].dstport if hasattr(pkt, pkt.transport_layer) else 0

        # -----------------------------
        # FLOW KEY
        # -----------------------------
        flow_key = tuple(sorted([
            (src, sport),
            (dst, dport)
        ])) + (proto,)

        # -----------------------------
        # TIMESTAMP + SIZE
        # -----------------------------
        timestamp = float(pkt.sniff_timestamp)
        length = int(pkt.length)

        # -----------------------------
        # INIT FLOW
        # -----------------------------
        if flow_key not in flows:
            flows[flow_key] = {
                "start_time": timestamp,
                "end_time": timestamp,

                # Level 3
                "fwd_packets": 0,
                "bwd_packets": 0,
                "fwd_bytes": 0,
                "bwd_bytes": 0,

                "packet_sizes": [],
                "fwd_sizes": [],
                "bwd_sizes": [],

                "timestamps": [],
                "idle_times": [],

                # Level 4 (flags)
                "syn": 0,
                "rst": 0,
                "ack": 0
            }

        # -----------------------------
        # DIRECTION
        # -----------------------------
        direction = "fwd" if src < dst else "bwd"

        # -----------------------------
        # STORE BASIC INFO
        # -----------------------------
        flows[flow_key]["timestamps"].append(timestamp)
        flows[flow_key]["packet_sizes"].append(length)

        # -----------------------------
        # UPDATE DIRECTION STATS
        # -----------------------------
        if direction == "fwd":
            flows[flow_key]["fwd_packets"] += 1
            flows[flow_key]["fwd_bytes"] += length
            flows[flow_key]["fwd_sizes"].append(length)
        else:
            flows[flow_key]["bwd_packets"] += 1
            flows[flow_key]["bwd_bytes"] += length
            flows[flow_key]["bwd_sizes"].append(length)

        # -----------------------------
        # TCP FLAGS (LEVEL 4)
        # -----------------------------
        if proto == "TCP":
            try:
                layer = pkt.tcp
                flags = layer.flags

                if "0x02" in flags:
                    flows[flow_key]["syn"] += 1
                if "0x04" in flags:
                    flows[flow_key]["rst"] += 1
                if "0x10" in flags:
                    flows[flow_key]["ack"] += 1
            except:
                pass

        # -----------------------------
        # UPDATE TIME
        # -----------------------------
        if len(flows[flow_key]["timestamps"]) > 1:
            gap = timestamp - flows[flow_key]["timestamps"][-2]
            if gap > 1:
                flows[flow_key]["idle_times"].append(gap)

        flows[flow_key]["end_time"] = timestamp

    except:
        continue

print("Building dataset...")

# ------------------------------------------------------------
# FEATURE ENGINEERING
# ------------------------------------------------------------
data = []

for k, v in flows.items():
    (src, sport), (dst, dport), proto = k

    # -----------------------------
    # FLOW DURATION
    # -----------------------------
    duration = v["end_time"] - v["start_time"]
    if duration == 0:
        duration = 0.000001

    # -----------------------------
    # LEVEL 1
    # -----------------------------
    packet_count = v["fwd_packets"] + v["bwd_packets"]
    byte_count = v["fwd_bytes"] + v["bwd_bytes"]

    flow_packets_per_sec = packet_count / duration
    flow_bytes_per_sec = byte_count / duration

    # -----------------------------
    # LEVEL 2 (IAT)
    # -----------------------------
    times = sorted(v["timestamps"])

    if len(times) > 1:
        iats = [times[i] - times[i - 1] for i in range(1, len(times))]
        flow_iat_mean = sum(iats) / len(iats)
        flow_iat_std = (sum((x - flow_iat_mean) ** 2 for x in iats) / len(iats)) ** 0.5
        flow_iat_max = max(iats)
        flow_iat_min = min(iats)
    else:
        flow_iat_mean = flow_iat_std = flow_iat_max = flow_iat_min = 0

    # -----------------------------
    # LEVEL 3
    # -----------------------------
    total_fwd_packets = v["fwd_packets"]
    total_bwd_packets = v["bwd_packets"]

    total_fwd_bytes = v["fwd_bytes"]
    total_bwd_bytes = v["bwd_bytes"]

    fwd_mean = sum(v["fwd_sizes"]) / len(v["fwd_sizes"]) if v["fwd_sizes"] else 0
    bwd_mean = sum(v["bwd_sizes"]) / len(v["bwd_sizes"]) if v["bwd_sizes"] else 0
    packet_mean = sum(v["packet_sizes"]) / len(v["packet_sizes"]) if v["packet_sizes"] else 0

    packet_variance = (
        sum((x - packet_mean) ** 2 for x in v["packet_sizes"]) / len(v["packet_sizes"])
        if v["packet_sizes"] else 0
    )

    # -----------------------------
    # LEVEL 4 (ACTIVE / IDLE)
    # -----------------------------
    idle_mean = sum(v["idle_times"]) / len(v["idle_times"]) if v["idle_times"] else 0
    active_mean = duration - idle_mean

    # -----------------------------
    # FINAL ROW
    # -----------------------------
    data.append([
        src,
        dst,
        sport,
        dport,
        proto,

        packet_count,
        byte_count,
        duration,
        flow_packets_per_sec,
        flow_bytes_per_sec,

        flow_iat_mean,
        flow_iat_std,
        flow_iat_max,
        flow_iat_min,

        total_fwd_packets,
        total_bwd_packets,
        total_fwd_bytes,
        total_bwd_bytes,
        fwd_mean,
        bwd_mean,
        packet_mean,
        packet_variance,

        v["syn"],
        v["rst"],
        v["ack"],
        active_mean,
        idle_mean
    ])

# ------------------------------------------------------------
# DATAFRAME
# ------------------------------------------------------------
df = pd.DataFrame(data, columns=[
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",

    "packet_count",
    "byte_count",
    "flow_duration",
    "flow_packets_per_sec",
    "flow_bytes_per_sec",

    "flow_iat_mean",
    "flow_iat_std",
    "flow_iat_max",
    "flow_iat_min",

    "total_fwd_packets",
    "total_bwd_packets",
    "total_fwd_bytes",
    "total_bwd_bytes",
    "fwd_packet_mean",
    "bwd_packet_mean",
    "packet_mean",
    "packet_variance",

    "syn_flag_count",
    "rst_flag_count",
    "ack_flag_count",
    "active_mean",
    "idle_mean"
])

# ------------------------------------------------------------
# SAVE OUTPUT
# ------------------------------------------------------------
df.to_csv("http_burst_attack_21_features_final.csv", index=False)

print("DONE → cicids_21_features_final.csv created")
print("Flows:", len(df))