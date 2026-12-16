import csv
import hashlib
import io
import json
import math
from datetime import datetime, timezone
from pathlib import Path

FIELDS = ("timestamp", "client", "method", "path", "status", "duration_ms")
METHODS = {"GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"}
MAX_ROWS = 5000


class ImportError(ValueError):
    pass


def category_for(path, status):
    if status == 401 or (status == 403 and path.rstrip("/") in {"/login", "/api/login", "/auth/login"}):
        return "Authentication failure"
    if status == 403:
        return "Access violation"
    if status >= 500:
        return "Application error"
    if status >= 400:
        return "Client error"
    return "Request"


def normalize(row):
    if not isinstance(row, dict) or any(key not in row or row[key] in (None, "") for key in FIELDS):
        raise ValueError("all six log fields are required")
    if not all(isinstance(row[key], str) for key in ("timestamp", "client", "method", "path")):
        raise ValueError("timestamp, client, method and path must be text")
    date = datetime.fromisoformat(row["timestamp"])
    if date.tzinfo is None:
        date = date.replace(tzinfo=timezone.utc)
    date = date.astimezone(timezone.utc)
    if not 1970 <= date.year <= 2099:
        raise ValueError("timestamp must be between 1970 and 2099")
    timespec = "microseconds" if date.microsecond else "seconds"
    iso_date = date.isoformat(timespec=timespec).replace("+00:00", "Z")
    # A fixed fractional width keeps lexicographic sorting correct in SQLite.
    if not date.microsecond:
        iso_date = iso_date[:-1] + ".000000Z"
    client, method, path = (str(row[key]).strip() for key in ("client", "method", "path"))
    method = method.upper()
    if not client or len(client) > 80 or not path.startswith("/") or len(path) > 256:
        raise ValueError("client and path are invalid")
    if any(ord(char) < 32 for char in client + path):
        raise ValueError("client and path cannot contain control characters")
    if any(0xD800 <= ord(char) <= 0xDFFF for char in client + path):
        raise ValueError("client and path must contain valid Unicode")
    if method not in METHODS:
        raise ValueError("unsupported HTTP method")
    status_text = str(row["status"]).strip()
    if not status_text.isascii() or not status_text.isdigit() or len(status_text) != 3:
        raise ValueError("HTTP status must be a three-digit integer")
    status, duration = int(status_text), float(row["duration_ms"])
    if isinstance(row["duration_ms"], bool) or not 100 <= status <= 599 or not math.isfinite(duration) or not 0 <= duration <= 600000:
        raise ValueError("HTTP status or duration is outside its accepted range")
    values = (iso_date, client, method, path, status, duration)
    fingerprint = hashlib.sha256(json.dumps(values).encode()).hexdigest()
    return (fingerprint, *values, category_for(path.split("?", 1)[0], status))


def parse_logs(filename, contents):
    try:
        decoded = contents.decode("utf-8-sig")
        extension = Path(filename).suffix.lower()
        if extension == ".csv":
            rows = csv.DictReader(io.StringIO(decoded), strict=True)
            if rows.fieldnames is None or not set(FIELDS).issubset(rows.fieldnames):
                raise ImportError("CSV header must include all six log fields.")
            if len(set(rows.fieldnames)) != len(rows.fieldnames):
                raise ImportError("CSV headers must be unique.")
        elif extension == ".json":
            rows = json.loads(decoded)
            if not isinstance(rows, list):
                raise ImportError("JSON must contain an array of log objects.")
        else:
            raise ImportError("Choose a CSV or JSON file.")
        cleaned = []
        for index, row in enumerate(rows, 1):
            if index > MAX_ROWS:
                raise ImportError(f"Each upload is limited to {MAX_ROWS:,} rows.")
            try:
                if isinstance(row, dict) and None in row:
                    raise ValueError("unexpected CSV columns")
                cleaned.append(normalize(row))
            except (ValueError, TypeError, OverflowError) as error:
                raise ImportError(f"Record {index} is invalid. Check its timestamp, client, HTTP fields and duration.") from error
        if not cleaned:
            raise ImportError("The file contains no log records.")
        return cleaned
    except (UnicodeError, csv.Error, json.JSONDecodeError, RecursionError) as error:
        raise ImportError("The file is malformed or is not UTF-8 encoded.") from error
