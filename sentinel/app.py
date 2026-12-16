import csv
import io
import json
import os
from collections import Counter
from datetime import date
from pathlib import Path

import click
from flask import Flask, Response, jsonify, render_template, request, send_from_directory
from werkzeug.exceptions import HTTPException

from sentinel.anomaly_detector import analyze
from sentinel.database import audit, close_db, get_db, init_db, timestamp, write_transaction
from sentinel.log_processor import ImportError as LogImportError
from sentinel.log_processor import parse_logs
from sentinel.risk_engine import SEVERITIES

BASE = Path(__file__).resolve().parent
STATUSES = ("Open", "Investigating", "Resolved")
MAX_STORED_EVENTS = 30000
EVENT_JOIN = """FROM security_logs l JOIN security_alerts s ON s.log_id = l.id
                LEFT JOIN anomaly_results a ON a.log_id = l.id"""
EVENT_COLUMNS = """l.*, s.id AS alert_id, s.score AS risk, s.severity, s.active,
                   s.rules, s.reasons, a.score AS anomaly_score, a.is_anomaly, a.features"""


def fail(message, code=400):
    return jsonify(error=message), code


def event_data(row):
    event = dict(row)
    for field in ("rules", "reasons", "features"):
        event[field] = json.loads(event[field]) if event[field] is not None else None
    del event["fingerprint"]
    return event


def filters():
    clauses, params = [], []
    severity = request.args.get("severity", "")
    if severity:
        if severity not in SEVERITIES:
            raise ValueError("Unknown severity.")
        clauses.append("s.severity = ?")
        params.append(severity)
    for field, operator in (("from", ">="), ("to", "<=")):
        if request.args.get(field):
            day = date.fromisoformat(request.args[field]).isoformat()
            clauses.append(f"substr(l.timestamp, 1, 10) {operator} ?")
            params.append(day)
    search = request.args.get("q", "").strip()[:120].lower()
    if search:
        clauses.append("instr(lower(l.path || ' ' || l.client || ' ' || l.method || ' ' || l.status || ' ' || l.category), ?) > 0")
        params.append(search)
    if request.args.get("suspicious") == "1":
        clauses.append("s.active = 1")
    return (" WHERE " + " AND ".join(clauses) if clauses else ""), params


def import_batch(filename, payload, *, demo=False):
    records = parse_logs(filename, payload)
    db = get_db()
    with write_transaction(db):
        before = db.total_changes
        db.executemany(
            """INSERT INTO security_logs(fingerprint, timestamp, client, method, path, status, duration_ms, category)
               VALUES (?, ?, ?, ?, ?, ?, ?, ?) ON CONFLICT(fingerprint) DO NOTHING""", records,
        )
        inserted = db.total_changes - before
        if db.execute("SELECT COUNT(*) FROM security_logs").fetchone()[0] > MAX_STORED_EVENTS:
            raise LogImportError(f"Workspace cannot store more than {MAX_STORED_EVENTS:,} events.")
        detector = analyze(db) if inserted else None
        audit(db, "Demo data loaded" if demo else "Logs imported",
              f"{inserted} new events, {len(records) - inserted} duplicates")
    return {"inserted": inserted, "duplicates": len(records) - inserted, "detector": detector}


def csv_download(filename, columns, rows):
    stream = io.StringIO(newline="")
    writer = csv.writer(stream)
    writer.writerow(columns)
    for row in rows:
        writer.writerow([
            "'" + value if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@"))
            else value for value in row
        ])
    return Response(stream.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": f'attachment; filename="{filename}"'})


def incident_history(db, incident_id, entry_type, body, now):
    db.execute("INSERT INTO incident_notes(incident_id, entry_type, body, created_at) VALUES (?, ?, ?, ?)",
               (incident_id, entry_type, body, now))


def create_app(config=None):
    app = Flask(__name__)
    app.config.from_mapping(
        DATABASE=os.environ.get("SENTINEL_DB", str(Path(app.instance_path) / "sentinel.sqlite3")),
        MAX_CONTENT_LENGTH=2 * 1024 * 1024,
        MAX_FORM_MEMORY_SIZE=256 * 1024,
        MAX_FORM_PARTS=4,
    )
    if config:
        app.config.update(config)
    app.teardown_appcontext(close_db)
    with app.app_context():
        init_db()

    @app.before_request
    def protect_writes():
        if request.method == "POST" and (
            request.headers.get("X-Sentinel-Request") != "1" or
            request.headers.get("Sec-Fetch-Site") == "cross-site"
        ):
            return fail("A same-origin Sentinel request is required.", 403)

    @app.after_request
    def harden_response(response):
        response.headers["Content-Security-Policy"] = (
            "default-src 'self'; object-src 'none'; base-uri 'self'; frame-ancestors 'self'; form-action 'self'"
        )
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["Referrer-Policy"] = "same-origin"
        if request.path.startswith("/api/"):
            response.headers["Cache-Control"] = "no-store"
        return response

    @app.errorhandler(HTTPException)
    def http_error(error):
        if request.path.startswith("/api/"):
            return fail(error.description, error.code)
        return error

    @app.errorhandler(500)
    def server_error(_error):
        return fail("Sentinel could not complete the request.", 500)

    @app.get("/")
    def index():
        return render_template("index.html")

    @app.get("/manifest.webmanifest")
    def manifest():
        return send_from_directory(app.static_folder, "manifest.webmanifest", mimetype="application/manifest+json")

    @app.get("/service-worker.js")
    def service_worker():
        return send_from_directory(app.static_folder, "service-worker.js", max_age=0)

    @app.get("/samples/<kind>")
    def sample(kind):
        if kind not in {"csv", "json"}:
            return fail("Unknown sample type.", 404)
        return send_from_directory(BASE / "sample_data", f"security_logs.{kind}", as_attachment=True)

    @app.get("/api/summary")
    def summary():
        db = get_db()
        try:
            where, params = filters()
        except ValueError:
            return fail("Use valid date and severity filters.")
        rows = db.execute(
            "SELECT l.timestamp, l.category, s.severity, s.active, a.score " + EVENT_JOIN + where +
            " ORDER BY l.timestamp, l.id", params,
        ).fetchall()
        counts = Counter(r["category"] for r in rows)
        severities = Counter(r["severity"] for r in rows)
        timeline, suspicious, anomaly = Counter(), Counter(), {}
        active_count = 0
        unique_days = set(row["timestamp"][:10] for row in rows)
        time_width = 10 if len(unique_days) > 1 else 13
        for row in rows:
            period = row["timestamp"][:time_width]
            timeline[period] += 1
            if row["active"]:
                suspicious[period] += 1
                active_count += 1
            if row["score"] is not None:
                anomaly[period] = max(row["score"], anomaly.get(period, 0))
        recent = db.execute(
            f"SELECT {EVENT_COLUMNS} {EVENT_JOIN}{where}" +
            (" AND " if where else " WHERE ") +
            "s.active = 1 ORDER BY l.timestamp DESC, l.id DESC LIMIT 7", params,
        ).fetchall()
        incidents = dict(db.execute("SELECT status, COUNT(*) FROM incidents GROUP BY status").fetchall())
        model = db.execute("SELECT threshold, windows, trained_at FROM detector_state").fetchone()
        comparison = db.execute(
            """SELECT COALESCE(SUM(CASE WHEN a.is_anomaly=1 AND s.rules='[]' THEN 1 ELSE 0 END),0),
                      COALESCE(SUM(CASE WHEN COALESCE(a.is_anomaly,0)=0 AND s.rules!='[]' THEN 1 ELSE 0 END),0),
                      COALESCE(SUM(CASE WHEN a.is_anomaly=1 AND s.rules!='[]' THEN 1 ELSE 0 END),0) """
            + EVENT_JOIN + where, params,
        ).fetchone()
        return jsonify(
            total=len(rows), suspicious=active_count, high_risk=severities["High"] + severities["Critical"],
            auth_failures=counts["Authentication failure"],
            open_incidents=incidents.get("Open", 0) + incidents.get("Investigating", 0),
            resolved_incidents=incidents.get("Resolved", 0),
            severity={label: severities[label] for label in SEVERITIES}, categories=dict(counts),
            timeline=[{"time": period, "events": count, "suspicious": suspicious[period],
                       "anomaly": anomaly.get(period)} for period, count in timeline.items()],
            recent=[event_data(row) for row in recent],
            model=dict(model) if model else None,
            comparison=dict(zip(("ml_only", "rules_only", "both"), comparison)),
        )

    @app.get("/api/events")
    def events():
        try:
            where, params = filters()
            page = max(1, min(int(request.args.get("page", 1)), 2000))
        except ValueError:
            return fail("Use valid date, severity and page filters.")
        db = get_db()
        total = db.execute("SELECT COUNT(*) " + EVENT_JOIN + where, params).fetchone()[0]
        rows = db.execute(
            f"SELECT {EVENT_COLUMNS} {EVENT_JOIN}{where} ORDER BY l.timestamp DESC, l.id DESC LIMIT 25 OFFSET ?",
            (*params, (page - 1) * 25),
        ).fetchall()
        return jsonify(events=[event_data(row) for row in rows], page=page, total=total)

    @app.post("/api/import")
    def upload():
        file = request.files.get("file")
        if file is None or not file.filename:
            return fail("Choose a CSV or JSON file.")
        try:
            return jsonify(import_batch(file.filename, file.read()))
        except LogImportError as error:
            return fail(str(error))

    @app.post("/api/demo")
    def demo():
        name = "security_logs.csv"
        return jsonify(import_batch(name, (BASE / "sample_data" / name).read_bytes(), demo=True))

    @app.post("/api/detector")
    def train():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return fail("Provide a threshold from 0 to 1.")
        threshold = data.get("threshold")
        if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
            return fail("Provide a threshold from 0 to 1.")
        if not 0 <= threshold <= 1:
            return fail("Provide a threshold from 0 to 1.")
        db = get_db()
        try:
            with write_transaction(db):
                result = analyze(db, float(threshold))
                if not result["trained"]:
                    raise ValueError("Import sample or application logs before training.")
                audit(db, "Detector trained", f"{result['windows']} windows. Threshold {threshold:.4f}")
        except ValueError as error:
            return fail(str(error))
        return jsonify(result)

    @app.get("/api/incidents")
    def incidents():
        rows = get_db().execute(
            """SELECT i.*, l.path, l.client FROM incidents i JOIN security_alerts s ON s.id = i.alert_id
               JOIN security_logs l ON l.id = s.log_id ORDER BY i.updated_at DESC, i.id DESC"""
        ).fetchall()
        return jsonify([dict(row) for row in rows])

    @app.post("/api/incidents")
    def create_incident():
        data = request.get_json(silent=True)
        alert_id = data.get("alert_id") if isinstance(data, dict) else None
        if type(alert_id) is not int or not 0 < alert_id <= MAX_STORED_EVENTS:
            return fail("Choose a valid alert.")
        db = get_db()
        with write_transaction(db):
            existing = db.execute("SELECT id FROM incidents WHERE alert_id = ?", (alert_id,)).fetchone()
            if existing:
                return jsonify(id=existing["id"])
            alert = db.execute(
                """SELECT s.severity, l.category, l.path FROM security_alerts s
                   JOIN security_logs l ON l.id=s.log_id WHERE s.id=? AND s.active=1""", (alert_id,),
            ).fetchone()
            if alert is None:
                return fail("Active alert not found.", 404)
            now = timestamp()
            title = f"{alert['category']} · {alert['path']}"
            cursor = db.execute(
                """INSERT INTO incidents(alert_id, title, severity, status, created_at, updated_at)
                   VALUES (?, ?, ?, 'Open', ?, ?)""", (alert_id, title, alert["severity"], now, now),
            )
            incident_id = cursor.lastrowid
            incident_history(db, incident_id, "History", "Incident created from an alert.", now)
            audit(db, "Incident created", f"Incident #{incident_id} from alert #{alert_id}")
        return jsonify(id=incident_id), 201

    @app.get("/api/incidents/<int:incident_id>")
    def get_incident(incident_id):
        if not 0 < incident_id <= MAX_STORED_EVENTS:
            return fail("Incident not found.", 404)
        db = get_db()
        row = db.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
        if row is None:
            return fail("Incident not found.", 404)
        history = db.execute("SELECT * FROM incident_notes WHERE incident_id=? ORDER BY id DESC",
                             (incident_id,)).fetchall()
        return jsonify(incident=dict(row), history=[dict(entry) for entry in history])

    @app.post("/api/incidents/<int:incident_id>")
    def update_incident(incident_id):
        if not 0 < incident_id <= MAX_STORED_EVENTS:
            return fail("Incident not found.", 404)
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            return fail("Provide incident updates.")
        status, severity, note = data.get("status"), data.get("severity"), data.get("note", "")
        if status not in STATUSES or severity not in SEVERITIES or not isinstance(note, str) or len(note) > 2000:
            return fail("Check the status, severity and note length.")
        db = get_db()
        with write_transaction(db):
            previous = db.execute("SELECT * FROM incidents WHERE id=?", (incident_id,)).fetchone()
            if previous is None:
                return fail("Incident not found.", 404)
            now = timestamp()
            changes = [f"{label.capitalize()} changed from {previous[label]} to {value}."
                       for label, value in (("status", status), ("severity", severity)) if previous[label] != value]
            if changes or note.strip():
                db.execute("UPDATE incidents SET status=?, severity=?, updated_at=? WHERE id=?",
                           (status, severity, now, incident_id))
                if changes:
                    incident_history(db, incident_id, "History", " ".join(changes), now)
                if note.strip():
                    incident_history(db, incident_id, "Note", note.strip(), now)
                audit(db, "Incident updated", f"Incident #{incident_id}. " + (" ".join(changes) or "Note added."))
        return jsonify(id=incident_id)

    @app.get("/api/audit")
    def audit_log():
        rows = get_db().execute("SELECT * FROM audit_logs ORDER BY id DESC LIMIT 200").fetchall()
        return jsonify([dict(row) for row in rows])

    @app.get("/api/reports/incidents")
    def incident_report():
        rows = get_db().execute(
            """SELECT i.id, i.title, i.severity, i.status, i.created_at, i.updated_at,
                      n.entry_type, n.body, n.created_at
               FROM incidents i LEFT JOIN incident_notes n ON n.incident_id=i.id ORDER BY i.id, n.id"""
        )
        return csv_download("sentinel-incidents.csv",
                            ("Incident", "Title", "Severity", "Status", "Created UTC", "Updated UTC",
                             "History type", "History entry", "Entry UTC"), rows)

    @app.get("/api/reports/events")
    def event_report():
        try:
            where, params = filters()
        except ValueError:
            return fail("Use valid date and severity filters.")
        rows = get_db().execute(
            """SELECT l.timestamp,l.client,l.method,l.path,l.status,l.duration_ms,l.category,
                      s.severity,s.score,a.score,s.reasons """ + EVENT_JOIN + where + " ORDER BY l.timestamp DESC",
            params,
        )
        return csv_download("sentinel-events.csv", ("UTC timestamp", "Client", "Method", "Path", "Status",
                            "Duration (ms)", "Category", "Severity", "Risk", "Anomaly", "Reasons"), rows)

    @app.cli.command("seed")
    def seed():
        name = "security_logs.csv"
        result = import_batch(name, (BASE / "sample_data" / name).read_bytes(), demo=True)
        click.echo(f"Imported {result['inserted']} events. {result['duplicates']} duplicates.")

    return app
