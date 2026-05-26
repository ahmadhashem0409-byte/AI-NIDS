# app.py — Flask backend for the AI-based IDS
# Provides two API endpoints:
#   GET /logs?date=YYYY-MM-DD   → returns all flow records for a given date
#   GET /alerts?date=YYYY-MM-DD → returns only attack records for a given date
# Default date for both endpoints is today if no date parameter is provided.

import os                          # for building file paths that work on any machine
from datetime import date          # for getting today's date dynamically
from flask import Flask, jsonify, request   # Flask core: app, JSON responses, request parsing
from flask_cors import CORS        # allows Next.js frontend (different port) to call this API
import pandas as pd                # for reading and filtering the predictions CSV


# ── App setup ────────────────────────────────────────────────────────────────

app = Flask(__name__)
# Flask(__name__) creates the app. __name__ is just the current file's name,
# Flask uses it internally to locate resources.

CORS(app)
# Enables Cross-Origin Resource Sharing for all routes.
# Without this, the browser blocks Next.js (localhost:3000) from calling
# this backend (localhost:5000) because they're on different ports.


# ── Path configuration ────────────────────────────────────────────────────────

# Get the absolute path of this file (app.py), no matter where it's run from.
# Example: C:\Users\Lenovo\Desktop\Project\AI-based-IDS\backend\app.py
BASE_DIR = os.path.dirname(os.path.abspath(__file__))

# Go one level up from backend/ to reach the project root, then into database/
# Result: C:\Users\Lenovo\Desktop\Project\AI-based-IDS\database
DATABASE_DIR = os.path.join(BASE_DIR, '..', 'database')


# ── Helper function ───────────────────────────────────────────────────────────

def get_predictions_file(date_str):
    """
    Builds the full path to the predictions CSV for a given date string.
    Example: date_str = '2026-05-16'
    Returns: C:\...\database\2026-05-16_predictions.csv
    """
    filename = f"{date_str}_predictions.csv"
    return os.path.join(DATABASE_DIR, filename)


def load_predictions(date_str):
    """
    Loads the predictions CSV for the given date into a DataFrame.
    - Replaces NaN values with empty string so JSON serialization doesn't break.
    - Returns None if the file doesn't exist for that date.
    """
    filepath = get_predictions_file(date_str)

    # Check if the file exists before trying to read it
    if not os.path.exists(filepath):
        return None

    df = pd.read_csv(filepath)

    # NaN values can't be serialized to JSON, replace them with empty string
    df = df.fillna("")

    return df


# ── Routes ────────────────────────────────────────────────────────────────────

@app.route("/logs")
def get_logs():
    """
    Returns all flow records (both BENIGN and attacks) for a given date.

    Query parameter:
        date (optional): format YYYY-MM-DD, defaults to today

    Example calls:
        GET /logs                      → today's logs
        GET /logs?date=2026-05-16      → logs for May 16
    """
    # Get the 'date' query parameter from the URL
    # If not provided, default to today's date formatted as YYYY-MM-DD
    date_str = request.args.get('date', date.today().strftime('%Y-%m-%d'))
    # 'date' is the parameter name it looks for in the URL query string,
    # and date.today().strftime('%Y-%m-%d') is the default value returned 
    # if that parameter isn't in the URL (this is the default case where
    # the user/frontend doesnt specify a date)
    df = load_predictions(date_str)

    # If file doesn't exist for that date, return a clear error
    if df is None:
        return jsonify([])

    # Convert DataFrame rows to a list of dicts and return as JSON
    # orient="records" means each row becomes one dict: {col: value, col: value, ...}
    return jsonify(df.to_dict(orient="records"))


@app.route("/alerts")
def get_alerts():
    """
    Returns only attack records (Is_Attack == True) for a given date.
    Used by the frontend to show the alerts dashboard.

    Query parameter:
        date (optional): format YYYY-MM-DD, defaults to today

    Example calls:
        GET /alerts                    → today's alerts
        GET /alerts?date=2026-05-16    → alerts for May 16
    """
    date_str = request.args.get('date', date.today().strftime('%Y-%m-%d'))

    df = load_predictions(date_str)

    if df is None:
        return jsonify([])

    # Filter to only rows where Is_Attack is True
    # The CSV stores True/False as booleans or strings depending on how it was written
    # We handle both cases here
    if df['Is_Attack'].dtype == object:
        # stored as string "True"/"False"
        alerts_df = df[df['Is_Attack'].str.strip() == 'True']
    else:
        # stored as actual boolean
        alerts_df = df[df['Is_Attack'] == True]

    return jsonify(alerts_df.to_dict(orient="records"))


# ── Entry point ───────────────────────────────────────────────────────────────

if __name__ == "__main__":
    # debug=True: auto-restarts on code changes, shows detailed error pages
    # Set to False before any real deployment
    # port=5000: frontend should call http://localhost:5000/logs and /alerts
    app.run(debug=True, port=5000)