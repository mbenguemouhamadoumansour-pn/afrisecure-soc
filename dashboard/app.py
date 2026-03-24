from flask import Flask, render_template, jsonify
import pandas as pd
import json
import os

app = Flask(__name__)

DATASET  = "data/processed/dataset_clean.csv"
LOG_FILE = "logs/incidents.log"

def get_stats():
    """Récupère les statistiques globales"""
    stats = {
        "total_traffic": 0,
        "total_attacks": 0,
        "total_benign": 0,
        "blocked_ips": 0
    }
    try:
        df = pd.read_csv(DATASET)
        stats["total_traffic"] = len(df)
        stats["total_attacks"] = int(df[df["Label"] == 1].shape[0])
        stats["total_benign"]  = int(df[df["Label"] == 0].shape[0])
    except:
        pass

    try:
        with open(LOG_FILE) as f:
            stats["blocked_ips"] = sum(1 for line in f if "BLOQUÉ" in line)
    except:
        pass

    return stats

def get_incidents():
    """Récupère les derniers incidents"""
    incidents = []
    try:
        with open(LOG_FILE) as f:
            lines = f.readlines()[-20:]
            for line in reversed(lines):
                line = line.strip()
                if line:
                    incidents.append(line)
    except:
        pass
    return incidents

@app.route("/")
def index():
    return render_template("index.html")

@app.route("/api/stats")
def api_stats():
    return jsonify(get_stats())

@app.route("/api/incidents")
def api_incidents():
    return jsonify(get_incidents())

if __name__ == "__main__":
    app.run(host="0.0.0.0", port=5000, debug=True)
