WEIGHTS = {"Critical": 10, "High": 7, "Medium": 4, "Low": 1}
ORDER = {"Critical": 0, "High": 1, "Medium": 2, "Low": 3}


def risk_score(findings):
    """Return (score 0-100, level). Higher score = riskier."""
    penalty = sum(WEIGHTS.get(f.severity, 0) for f in findings)
    score = min(penalty * 2, 100)
    return score, risk_level(score)


def risk_level(score):
    if score >= 75:
        return "Critical"
    if score >= 50:
        return "High"
    if score >= 25:
        return "Medium"
    return "Low"
