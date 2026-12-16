"""Generate reproducible, synthetic application traffic for the demo."""
import csv
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

rng = random.Random(42)
start = datetime(2026, 5, 5, 8, tzinfo=timezone.utc)
fields = ["timestamp", "client", "method", "path", "status", "duration_ms"]
rows = []
for day, windows in enumerate((11, 15, 10, 17, 14, 19, 16, 22)):
    for window in range(windows):
        when = start + timedelta(days=day, minutes=window * 19)
        client = f"client-{window % 13 + 1:02}"
        for index in range(rng.randint(2, 7)):
            method, path = rng.choice((("GET", "/api/catalog"), ("GET", "/api/profile"), ("POST", "/api/orders"),
                                       ("GET", "/api/orders"), ("POST", "/api/login")))
            status = rng.choices((200, 201, 401, 404, 500), weights=(86, 6, 4, 3, 1))[0]
            created = when + timedelta(seconds=index * 5)
            rows.append([created.isoformat(), client, method, path, status, rng.randint(34, 220)])
    if day in {1, 3, 5, 7}:
        burst = start + timedelta(days=day, hours=7)
        for i in range(12 + day * 3):
            method, path, status = (("POST", "/api/login", 401), ("GET", "/api/admin", 403),
                                    ("GET", "/api/orders", 503))[i % 3]
            rows.append([(burst + timedelta(seconds=i * 3)).isoformat(), "demo-burst", method, path, status,
                         rng.randint(450, 1400)])
base = Path(__file__).parent
with (base / "security_logs.csv").open("w", newline="") as output:
    writer = csv.writer(output, lineterminator="\n")
    writer.writerow(fields)
    writer.writerows(rows)
(base / "security_logs.json").write_text(json.dumps([dict(zip(fields, row)) for row in rows], indent=2) + "\n")
