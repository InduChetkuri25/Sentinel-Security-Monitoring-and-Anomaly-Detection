-- Log, model and risk rows share a single event ID.
SELECT l.id, l.timestamp, a.score AS anomaly_score, s.severity
FROM security_logs AS l
LEFT JOIN anomaly_results AS a ON a.log_id = l.id
LEFT JOIN security_alerts AS s ON s.log_id = l.id
ORDER BY l.timestamp DESC, l.id DESC;

-- Aggregate active incidents by severity and lifecycle state.
SELECT severity, status, COUNT(*) AS total
FROM incidents
GROUP BY severity, status;
