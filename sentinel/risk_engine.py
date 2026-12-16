SEVERITIES = ("Low", "Medium", "High", "Critical")
BASE_RISK = {
    "Request": 3,
    "Client error": 12,
    "Application error": 22,
    "Authentication failure": 28,
    "Access violation": 35,
}
RULES = (
    ("auth_failures", 4, 22, "Repeated authentication failures"),
    ("requests", 24, 18, "Abnormal request volume"),
    ("access_violations", 3, 27, "Repeated access violations"),
    ("errors", 4, 18, "Repeated application errors"),
)


def assess(category, features, anomaly_score, flagged):
    score = BASE_RISK[category]
    reasons = [f"{category} (+{score})"]
    rules = []
    for feature, threshold, points, label in RULES:
        count = int(features[feature])
        if count >= threshold:
            rules.append(label)
            score += points
            reasons.append(f"{label}, {count} in 5 minutes (+{points})")
    if anomaly_score is not None:
        points = min(30, max(0, round((anomaly_score - .40) * 100)))
        score += points
        reasons.append(f"Isolation Forest score {anomaly_score:.3f} (+{points})")
    if flagged:
        score += 12
        reasons.append("Above the anomaly threshold (+12)")
    score = min(score, 100)
    severity = SEVERITIES[sum(score >= boundary for boundary in (25, 50, 75))]
    return score, severity, rules, reasons
