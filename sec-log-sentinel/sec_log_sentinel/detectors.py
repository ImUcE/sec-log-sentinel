def match_any(patterns, text: str) -> bool:
    for p in patterns:
        if p.search(text):
            return True
    return False

def detect_payload(rules, rec):
    path = rec["path"]
    hits = []
    if match_any(rules.compiled["sqli"], path):
        hits.append("SQLi")
    if match_any(rules.compiled["xss"], path):
        hits.append("XSS")
    if match_any(rules.compiled["path_traversal"], path):
        hits.append("PathTraversal")
    return hits

def detect_behavior(rules, twindow, rec):
    ip = rec["ip"]
    st = twindow.stats(ip)
    alerts = []
    if st["fail_auth"] >= rules.thresholds["brute_force_attempts"]:
        alerts.append({"type": "BruteForce", "count": st["fail_auth"]})
    if st["total"] >= rules.thresholds["scan_requests"]:
        alerts.append({"type": "AggressiveScan", "count": st["total"]})
    if st["unique_paths"] >= rules.thresholds["unique_paths_scan"]:
        alerts.append({"type": "WideScan", "count": st["unique_paths"]})
    return alerts
