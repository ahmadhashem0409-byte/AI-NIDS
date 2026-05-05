import pyshark
import pandas as pd
import time
import joblib

# ------------------------------------------------------------
# LOAD MODEL + SCALER + ENCODER
# ------------------------------------------------------------
model = joblib.load("../ai_model/results/random_forest_model.pkl")
scaler = joblib.load("../ai_model/results/scaler.pkl")
label_encoder = joblib.load("../ai_model/results/label_encoder.pkl")

print("Model, scaler, and encoder loaded successfully")

# ------------------------------------------------------------
# FEATURES (must match training exactly)
# ------------------------------------------------------------
selected_features = [
    'Destination Port', 'Flow Duration', 'Flow Bytes/s',
    'Flow Packets/s', 'Flow IAT Mean', 'Flow IAT Std',
    'Flow IAT Max', 'Flow IAT Min', 'Total Fwd Packets',
    'Total Backward Packets', 'Total Length of Fwd Packets',
    'Total Length of Bwd Packets', 'Fwd Packet Length Mean',
    'Bwd Packet Length Mean', 'Packet Length Mean',
    'Packet Length Variance', 'SYN Flag Count', 'RST Flag Count',
    'ACK Flag Count', 'Active Mean', 'Idle Mean'
]

# ------------------------------------------------------------
# LIVE CAPTURE (REAL-TIME)
# ------------------------------------------------------------
cap = pyshark.LiveCapture(interface="Wi-Fi")  # change if needed

print("Starting live capture...")

# ------------------------------------------------------------
# FLOW STORAGE
# ------------------------------------------------------------
flows = {}
last_flush = time.time()
WINDOW = 10  # seconds

# ------------------------------------------------------------
# MAIN LOOP
# ------------------------------------------------------------
for pkt in cap.sniff_continuously():

    try:
        if not hasattr(pkt, 'ip'):
            continue

        src = pkt.ip.src
        dst = pkt.ip.dst
        proto = pkt.transport_layer

        if proto is None:
            continue

        sport = pkt[pkt.transport_layer].srcport if hasattr(pkt, pkt.transport_layer) else 0
        dport = pkt[pkt.transport_layer].dstport if hasattr(pkt, pkt.transport_layer) else 0

        flow_key = (src, dst, sport, dport, proto)

        timestamp = float(pkt.sniff_timestamp)
        length = int(pkt.length)

        # --------------------------------------------------------
        # INIT FLOW
        # --------------------------------------------------------
        if flow_key not in flows:
            flows[flow_key] = {
                "start": timestamp,
                "end": timestamp,
                "packets": 0,
                "bytes": 0,
                "timestamps": [],
                "sizes": [],
                "syn": 0,
                "rst": 0,
                "ack": 0
            }

        flow = flows[flow_key]

        flow["packets"] += 1
        flow["bytes"] += length
        flow["timestamps"].append(timestamp)
        flow["sizes"].append(length)
        flow["end"] = timestamp

        # --------------------------------------------------------
        # FLAGS (TCP ONLY)
        # --------------------------------------------------------
        if proto == "TCP":
            try:
                flags = pkt.tcp.flags
                if "0x02" in flags:
                    flow["syn"] += 1
                if "0x04" in flags:
                    flow["rst"] += 1
                if "0x10" in flags:
                    flow["ack"] += 1
            except:
                pass

        # --------------------------------------------------------
        # PERIODIC FLUSH (REAL-TIME ANALYSIS)
        # --------------------------------------------------------
        if time.time() - last_flush > WINDOW:

            data = []

            for k, v in flows.items():

                duration = v["end"] - v["start"]
                if duration == 0:
                    duration = 0.000001

                packet_count = v["packets"]
                byte_count = v["bytes"]

                flow_packets_per_sec = packet_count / duration
                flow_bytes_per_sec = byte_count / duration

                # IAT
                times = sorted(v["timestamps"])
                if len(times) > 1:
                    iats = [times[i] - times[i - 1] for i in range(1, len(times))]
                    flow_iat_mean = sum(iats) / len(iats)
                    flow_iat_std = (sum((x - flow_iat_mean) ** 2 for x in iats) / len(iats)) ** 0.5
                    flow_iat_max = max(iats)
                    flow_iat_min = min(iats)
                else:
                    flow_iat_mean = flow_iat_std = flow_iat_max = flow_iat_min = 0

                # packet stats
                total_fwd = packet_count
                total_bwd = 0

                total_fwd_bytes = byte_count
                total_bwd_bytes = 0

                packet_mean = sum(v["sizes"]) / len(v["sizes"])
                packet_variance = sum((x - packet_mean) ** 2 for x in v["sizes"]) / len(v["sizes"])

                active_mean = duration
                idle_mean = 0

                data.append([
                    dport,
                    duration,
                    flow_bytes_per_sec,
                    flow_packets_per_sec,
                    flow_iat_mean,
                    flow_iat_std,
                    flow_iat_max,
                    flow_iat_min,
                    total_fwd,
                    total_bwd,
                    total_fwd_bytes,
                    total_bwd_bytes,
                    packet_mean,
                    packet_mean,
                    packet_mean,
                    packet_variance,
                    v["syn"],
                    v["rst"],
                    v["ack"],
                    active_mean,
                    idle_mean
                ])

            # ----------------------------------------------------
            # CREATE DATAFRAME
            # ----------------------------------------------------
            df = pd.DataFrame(data, columns=selected_features)

            # fix NaNs
            df = df.fillna(0)

            # ----------------------------------------------------
            # PREDICT
            # ----------------------------------------------------
            X = scaler.transform(df)
            preds = model.predict(X)
            labels = label_encoder.inverse_transform(preds)

            print("\n=== LIVE IDS OUTPUT ===")
            print(labels)
            print(labels[:10])
            print(model.predict_proba(X)[:5])
            print("\nAttack count:",
                  sum(1 for x in labels if x != "BENIGN"))
            

            # reset
            flows.clear()
            last_flush = time.time()

    except:
        continue