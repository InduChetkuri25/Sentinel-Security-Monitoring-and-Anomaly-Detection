import json
import pickle

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest

from sentinel.database import timestamp
from sentinel.risk_engine import assess

FEATURES = ["requests", "auth_failures", "errors", "mean_duration_ms", "access_violations"]
MIN_WINDOWS = 20


def build_features(logs):
    frame = pd.DataFrame([dict(log) for log in logs])
    frame["window"] = pd.to_datetime(frame["timestamp"], utc=True, format="ISO8601").dt.floor("5min")
    frame["auth_failure"] = frame["category"].eq("Authentication failure")
    frame["error"] = frame["status"].ge(500)
    frame["access_violation"] = frame["category"].eq("Access violation")
    grouped = frame.groupby(["client", "window"], sort=True)
    features = grouped.agg(
        requests=("id", "size"),
        auth_failures=("auth_failure", "sum"),
        errors=("error", "sum"),
        mean_duration_ms=("duration_ms", "mean"),
        access_violations=("access_violation", "sum"),
    )
    return frame, features


def analyze(db, threshold=None):
    logs = db.execute("SELECT * FROM security_logs ORDER BY id").fetchall()
    if not logs:
        return {"windows": 0, "trained": False, "threshold": None}
    frame, features = build_features(logs)
    scores = np.full(len(features), np.nan)
    if len(features) >= MIN_WINDOWS:
        model = IsolationForest(n_estimators=100, random_state=42, n_jobs=1)
        values = features[FEATURES].to_numpy(dtype=float)
        model.fit(values)
        scores = -model.score_samples(values)
        if threshold is None:
            previous = db.execute("SELECT threshold FROM detector_state WHERE id = 1").fetchone()
            threshold = previous["threshold"] if previous else float(np.quantile(scores, .94))
        db.execute(
            """INSERT INTO detector_state(id, model, threshold, windows, trained_at) VALUES (1, ?, ?, ?, ?)
               ON CONFLICT(id) DO UPDATE SET model=excluded.model, threshold=excluded.threshold,
               windows=excluded.windows, trained_at=excluded.trained_at""",
            (pickle.dumps(model), threshold, len(features), timestamp()),
        )
    elif threshold is not None:
        raise ValueError(f"At least {MIN_WINDOWS} distinct client and time windows are required to train.")
    outcomes, risks = [], []
    mapping = {}
    for key, values, score in zip(features.index, features.itertuples(index=False, name=None), scores):
        inputs = dict(zip(FEATURES, values))
        anomaly_score = None if np.isnan(score) else float(score)
        flagged = anomaly_score is not None and anomaly_score > threshold
        mapping[key] = (inputs, anomaly_score, flagged)
    for entry in frame.itertuples(index=False):
        inputs, score, flagged = mapping[(entry.client, entry.window)]
        if score is not None:
            outcomes.append((entry.id, score, int(flagged), json.dumps(inputs)))
        risk, severity, rules, reasons = assess(entry.category, inputs, score, flagged)
        risks.append((entry.id, risk, severity, json.dumps(rules), json.dumps(reasons),
                      int(bool(rules) or flagged or severity in {"High", "Critical"})))
    db.executemany(
        """INSERT INTO anomaly_results(log_id, score, is_anomaly, features) VALUES (?, ?, ?, ?)
           ON CONFLICT(log_id) DO UPDATE SET score=excluded.score, is_anomaly=excluded.is_anomaly,
           features=excluded.features""", outcomes,
    )
    db.executemany(
        """INSERT INTO security_alerts(log_id, score, severity, rules, reasons, active) VALUES (?, ?, ?, ?, ?, ?)
           ON CONFLICT(log_id) DO UPDATE SET score=excluded.score, severity=excluded.severity,
           rules=excluded.rules, reasons=excluded.reasons, active=excluded.active""", risks,
    )
    return {"windows": len(features), "trained": bool(outcomes), "threshold": threshold}
