from sec_log_sentinel.rules import Rules
from sec_log_sentinel.detectors import detect_payload
def test_payload_xss():
    cfg = {
      "thresholds":{"brute_force_attempts":8,"scan_requests":100,"unique_paths_scan":60},
      "time_window_seconds":60,
      "regex_rules":{
        "sqli":["(?i)union\\s+select"],
        "xss":["(?i)<\\s*script"],
        "path_traversal":["(?i)\\.\\./"]
      }
    }
    rules = Rules(cfg)
    rec = {"path":"/?q=<script>alert(1)</script>"}
    hits = detect_payload(rules, rec)
    assert "XSS" in hits
