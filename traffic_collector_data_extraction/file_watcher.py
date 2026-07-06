# ============================================================
# FILE WATCHER — IDS Pipeline
# Watches CICFlowMeter's output CSV for new rows,
# runs the model on each new flow, and writes results
# to our own predictions database CSV.
#
# Run this script while CICFlowMeter is running.
# Keep both running simultaneously — no conflicts because
# we only READ from CICFlowMeter's file, never write to it.
# ============================================================

import pandas as pd
import numpy as np
import joblib
import time
import os
from datetime import datetime

# ------------------------------------------------------------
# CONFIGURATION — adjust paths if needed
# ------------------------------------------------------------
BASE_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
# Where CICFlowMeter saves its daily CSV files
CICFLOW_DATA_DIR = os.path.join(BASE_DIR, 'CICFlowMeter', 'target', 'data', 'daily')

# Where we save our predictions database
DATABASE_DIR = os.path.join(BASE_DIR, 'database')

# Where the model files are
MODEL_PATH = os.path.join(BASE_DIR, 'ai_model', 'random_forest_model.pkl')
SCALER_PATH = os.path.join(BASE_DIR, 'ai_model', 'scaler.pkl')
ENCODER_PATH = os.path.join(BASE_DIR, 'ai_model', 'label_encoder.pkl')

# How often to check for new rows (seconds)
POLL_INTERVAL = 3

# ------------------------------------------------------------
# COLUMN MAPPING
# CICFlowMeter uses slightly different column names than our training
# data. We rename in memory only — never touch CICFlowMeter's
# file. This mapping is applied to every batch of new rows.
# ------------------------------------------------------------

COLUMN_RENAME_MAP = {
    'Dst Port':                    'Destination Port',
    'Total Fwd Packet':            'Total Fwd Packets',
    'Total Bwd packets':           'Total Backward Packets',
    'Total Length of Fwd Packet':  'Total Length of Fwd Packets',
    'Total Length of Bwd Packet':  'Total Length of Bwd Packets',
}

# The 21 features the model was trained on (must match exactly)
SELECTED_FEATURES = [
    'Destination Port',
    'Flow Duration',
    'Flow Bytes/s',
    'Flow Packets/s',
    'Flow IAT Mean',
    'Flow IAT Std',
    'Flow IAT Max',
    'Flow IAT Min',
    'Total Fwd Packets',
    'Total Backward Packets',
    'Total Length of Fwd Packets',
    'Total Length of Bwd Packets',
    'Fwd Packet Length Mean',
    'Bwd Packet Length Mean',
    'Packet Length Mean',
    'Packet Length Variance',
    'SYN Flag Count',
    'RST Flag Count',
    'ACK Flag Count',
    'Active Mean',
    'Idle Mean'
]

# Columns we keep in our predictions database for logging/display
# These are the "context" columns — not fed to model but shown
# in the dashboard (source IP, destination IP, etc.)
LOG_COLUMNS = [
    'Timestamp',
    'Src IP',
    'Src Port',
    'Dst IP',
    'Destination Port',   # renamed from Dst Port
    'Protocol',
    'Flow Duration',
    'Flow Bytes/s',
]

# ------------------------------------------------------------
# LOAD MODEL, SCALER, ENCODER
# ------------------------------------------------------------

print("Loading model, scaler, and encoder...")

model   = joblib.load(MODEL_PATH)
scaler  = joblib.load(SCALER_PATH)
encoder = joblib.load(ENCODER_PATH)

print("✅ Model loaded successfully.")
print(f"   Classes: {list(encoder.classes_)}")

# ------------------------------------------------------------
# HELPER — get today's CICFlowMeter CSV path
# ------------------------------------------------------------

def get_cicflow_path():
    # CICFlowMeter names files like: 2026-05-14_Flow.csv
    today = datetime.now().strftime('%Y-%m-%d')
    return os.path.join(CICFLOW_DATA_DIR, f'{today}_Flow.csv')

# ------------------------------------------------------------
# HELPER — get today's predictions database path
# ------------------------------------------------------------

def get_predictions_path():
    today = datetime.now().strftime('%Y-%m-%d')
    os.makedirs(DATABASE_DIR, exist_ok=True)
    return os.path.join(DATABASE_DIR, f'{today}_predictions.csv')

# ------------------------------------------------------------
# HELPER — process a batch of new rows
# ------------------------------------------------------------

def process_rows(new_rows):
    # Step 1: rename columns in memory (never touches original file)
    new_rows = new_rows.rename(columns=COLUMN_RENAME_MAP)

    # Step 2: extract the 21 features for the model
    # Check all features are present — if CICFlowMeter version
    # is missing any column, we catch it here cleanly
    missing = [f for f in SELECTED_FEATURES if f not in new_rows.columns]
    if missing:
        print(f"  ⚠️  Missing features: {missing} — skipping batch")
        return

    X = new_rows[SELECTED_FEATURES].copy()

    # Step 3: handle NaN and Infinity values
    # These appear when Flow Duration = 0 (single-packet flows)
    # causing division by zero in Bytes/s and Packets/s features.
    # We replace with 0 — same as our preprocessing pipeline.
    X.replace([np.inf, -np.inf], np.nan, inplace=True)
    X.fillna(0, inplace=True)

    # Step 4: scale features using the saved scaler
    # MUST use the same scaler from training — never refit
    X_scaled = scaler.transform(X)

    # Step 5: predict with the model
    # model.predict() returns numeric class indices
    # model.predict_proba() returns probability for each class
    predictions_numeric = model.predict(X_scaled)
    probabilities       = model.predict_proba(X_scaled)

    # Step 6: decode numeric predictions back to class names
    # e.g. 3 → 'DoS', 0 → 'BENIGN', 5 → 'PortScan'
    predictions_named = encoder.inverse_transform(predictions_numeric)

    # Step 7: get confidence score for each prediction
    # probabilities is shape (n_rows, n_classes)
    # .max(axis=1) gets the highest probability per row
    # which is the model's confidence in its predicted class
    confidence_scores = probabilities.max(axis=1)

    # Step 8: build the output dataframe for our database
    # We include context columns (IPs, ports, timestamp) +
    # the prediction results — this is what the backend serves
    # to the frontend for the logs and alerts dashboard

    # Extract context columns that exist in the renamed dataframe
    output = pd.DataFrame()
    output['Timestamp']   = new_rows['Timestamp'].values
    output['Src IP']      = new_rows['Src IP'].values
    output['Src Port']    = new_rows['Src Port'].values
    output['Dst IP']      = new_rows['Dst IP'].values
    output['Dst Port']    = new_rows['Destination Port'].values
    output['Protocol']    = new_rows['Protocol'].values
    output['Flow Duration']  = new_rows['Flow Duration'].values
    output['Flow Bytes/s']   = new_rows['Flow Bytes/s'].values
    output['Prediction']  = predictions_named
    # Binary classification — simplify prediction to BENIGN or Attack
    output['Prediction'] = output['Prediction'].apply(
    lambda x: 'BENIGN' if x == 'BENIGN' else 'Attack'
    )
    output['Confidence']  = confidence_scores.round(4)
    output['Is_Attack'] = output['Prediction'] == 'Attack'

    # Step 9: append to today's predictions CSV
    # mode='a' = append (don't overwrite existing rows)
    # header = only write column names if file doesn't exist yet
    predictions_path = get_predictions_path()
    file_exists = os.path.exists(predictions_path)

    output.to_csv(
        predictions_path,
        mode='a',                    # append new rows
        header=not file_exists,      # write header only once
        index=False
    )

    # Step 10: print summary to console
    attack_rows = output[output['Is_Attack']]
    print(f"  Processed {len(output)} flows — "
          f"{len(attack_rows)} attacks detected")

    # Print each attack with details
    for _, row in attack_rows.iterrows():
        print(f"  🚨 ATTACK: {row['Prediction']:15s} | "
              f"confidence={row['Confidence']:.2%} | "
              f"{row['Src IP']} → {row['Dst IP']}:{row['Dst Port']}")

# ------------------------------------------------------------
# MAIN LOOP — file watcher
# ------------------------------------------------------------

print(f"\nWatching for new flows every {POLL_INTERVAL} seconds...")
print(f"CICFlowMeter source: {CICFLOW_DATA_DIR}")
print(f"Predictions database: {DATABASE_DIR}")
print("Press Ctrl+C to stop.\n")

rows_processed = 0      # total rows we've already processed today
current_date   = datetime.now().strftime('%Y-%m-%d')

while True:
    try:
        # Check if the date changed (midnight rollover)
        # If so, reset row counter for the new day's file
        today = datetime.now().strftime('%Y-%m-%d')
        if today != current_date:
            print(f"\n📅 New day detected — resetting for {today}")
            rows_processed = 0
            current_date   = today

        cicflow_path = get_cicflow_path()

        # Skip if CICFlowMeter hasn't created today's file yet
        if not os.path.exists(cicflow_path):
            time.sleep(POLL_INTERVAL)
            continue

        # Read the full current CSV
        # We read it fresh each time rather than keeping a file
        # handle open — safer when CICFlowMeter is also writing
        df = pd.read_csv(cicflow_path, low_memory=False)

        # Only process NEW rows since last check
        if len(df) > rows_processed:
            new_rows = df.iloc[rows_processed:].copy()
            print(f"[{datetime.now().strftime('%H:%M:%S')}] "
                  f"{len(new_rows)} new row(s) detected:")
            process_rows(new_rows)
            rows_processed = len(df)

    except KeyboardInterrupt:
        print("\n\nStopped by user. Goodbye.")
        break

    except Exception as e:
        # Don't crash on temporary errors (file being written,
        # empty CSV header only, etc.) — just wait and retry
        print(f"  ⚠️  Error: {e} — retrying in {POLL_INTERVAL}s")

    time.sleep(POLL_INTERVAL)