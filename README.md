# Sentinel Security Monitoring and Anomaly Detection

Sentinel processes application logs, compares deterministic rules with a local Isolation Forest, and tracks incident investigations. The Flask dashboard works on laptop and Android browsers. The Android APK opens a configured Sentinel workspace in the system browser.

## Run locally

From the repository root, use Python 3.12.

```sh
python -m venv .venv
. .venv/bin/activate
python -m pip install -r sentinel/requirements.txt
flask --app sentinel.app seed
PORT=3000
gunicorn --bind "0.0.0.0:$PORT" --workers 1 --threads 4 --timeout 90 'sentinel.app:create_app()'
```

Open `http://localhost:3000/` from the computer running Flask. `seed` is optional and inserts the bundled synthetic dataset. Set `SENTINEL_DB` to select the SQLite file. Flask defaults to `instance/sentinel.sqlite3` relative to the repository when run from this checkout. Use HTTPS and an authenticated ingress for a shared or remotely hosted deployment. The app itself assumes a trusted single workspace.

## Run in Docker

```sh
docker build -f sentinel/Dockerfile -t sentinel .
docker volume create sentinel-data
docker run --rm -p 127.0.0.1:3000:3000 -v sentinel-data:/data sentinel
```

For a managed network that injects a TLS certificate, add `--secret id=pip_ca,src=/etc/ssl/certs/ca-certificates.crt` to the build command.

Use **Log Import → Load sample data** on the first visit. The named volume retains the SQLite database across container replacement. Set `PORT` to change the container listener and map the corresponding port.

## Architecture

```mermaid
flowchart LR
    W[Laptop or Android browser] -->|Same-origin HTTP| F[Flask]
    A[Android APK] -->|Open configured workspace| W
    F --> P[Validate and normalize log rows]
    P --> D[(SQLite)]
    D --> E[Pandas client and time windows]
    E --> M[Scikit-learn Isolation Forest]
    E --> R[Detection rules]
    M --> S[Risk scoring]
    R --> S
    S --> D
    D --> F
```

The eight navigation items cover the overview, searchable event log, imports, anomaly detection, risk evidence, incidents, reports and audit history. The charts use local SVG. The Flask server supplies all assets and API responses.

## Data model

```mermaid
erDiagram
    SECURITY_LOGS ||--o| ANOMALY_RESULTS : scored
    SECURITY_LOGS ||--o| SECURITY_ALERTS : assessed
    SECURITY_ALERTS ||--o| INCIDENTS : escalated
    INCIDENTS ||--o{ INCIDENT_NOTES : records
```

`security_logs` stores a unique normalized-row fingerprint. `anomaly_results` stores the model score and window features. `security_alerts` keeps stable event assessments and an active flag. `incidents` references one alert, and `incident_notes` stores status and severity history alongside investigator notes. `audit_logs` records workspace changes. The singleton `detector_state` row holds the trained estimator, threshold and training metadata. See [schema.sql](sentinel/schema.sql) for constraints and indexes and [queries.sql](sentinel/queries.sql) for an event join and incident aggregation.

## Detection and evaluation

Each client contributes one feature vector per five-minute UTC window. Features are total requests, failed authentication count, server error count, mean request duration and access violations. Training starts with 20 windows. Sentinel fits a deterministic Isolation Forest and uses the negative of `score_samples`, so higher values indicate greater isolation. The first training run sets the threshold from the 94th percentile of its training scores. Later imports retain the configured threshold and retrain on stored events. Anomaly Detection exposes threshold adjustment and compares rule-only, model-only and overlapping results.

Rule thresholds and risk weights are in [risk_engine.py](sentinel/risk_engine.py). An event’s category supplies its base severity. Window rules, the model score and an above-threshold flag add explained points. Classification boundaries are 25, 50 and 75. A window-level flag can surface normal requests in the same window.

The bundled CSV and JSON contain the same 655 synthetic requests. They include background traffic and deliberately injected bursts. The demo has no independently labeled evaluation set. Its alert counts measure detector output. To evaluate false positives and false negatives, collect labeled examples, split by time or client before training, and compare predictions and rules across thresholds on held-out windows. Record precision, recall and confusion matrices at the window level before considering deployment. Keep the estimator blob in the trusted database only and rebuild it from logs when upgrading scikit-learn.

## Screenshots

- [Laptop dashboard](docs/laptop.png)
- [Android-sized dashboard](docs/android.png)

## Android

Open your HTTPS workspace in Android Chrome for the responsive dashboard or use Chrome’s install option when offered. A separately signed native launcher APK can open that same URL in the system browser. The browser handles the workspace authentication.

To reproduce the APK, install Android SDK platform 35, build tools 35.0.0 and an Eclipse compiler JAR. Export `ANDROID_BUILD_TOOLS`, `ANDROID_JAR`, `ECJ_JAR`, `WORKSPACE_URL`, `APK_KEYSTORE` and `APK_STORE_PASSWORD`. The signing alias defaults to `sentinel`. Run `./android/build.sh` from the repository root. The signed output is served at `static/downloads/sentinel-android.apk` after building. Keep signing credentials outside source control.

## Testing and limitations

Run `python -m pytest -q`. The implementation passed 12 tests for file parsing, malformed files, upload boundaries, deduplication, literal search and SQL parameters, model prediction and persistence, risk scoring, and the incident lifecycle with audit history and CSV export.

Application data is capped at 30,000 stored events and 5,000 per upload. Training and writes are serialized in SQLite to keep each model and its assessments consistent. The model uses all stored traffic and can learn frequent anomalous patterns as normal. Minimal operational extensions would include held-out labels, baseline windows, workspace authentication for shared hosting, and configurable retention. Offline analytics are unavailable because detection and storage run on the Flask server.

### Three technical interview topics

1. **Window boundaries and model behavior.** Explain why request rate needs a fixed client-window definition, how timezone normalization affects aggregation, and how shared client identifiers can blur two different traffic profiles.
2. **Consistent training and incident history.** Explain why imports, model updates and risk results share a transaction, and how stable alert IDs preserve incident links when a model changes its classification.
3. **Interpreting anomaly scores.** Explain the difference between score thresholding and measured precision, how rules accept clear operational thresholds, and how you would compare both signals with labeled, held-out traffic.
