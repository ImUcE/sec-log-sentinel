# sec-log-sentinel

A lightweight security tool that parses Nginx/Apache access logs and detects common web attack patterns (SQLi, XSS, Path Traversal, LFI/RFI, SSRF, Command Injection) as well as behavioral anomalies such as brute-force attempts and aggressive scanning.

> **Goal**: Provide an easy-to-use, configuration-driven, and extensible log-based security sentinel.

---

## Features

- **Log format**: Supports Nginx combined log (easily extensible to other formats).
- **Payload detection**:
  - Regex-based matching for SQL injection, XSS, Path Traversal, LFI/RFI, SSRF, Command Injection.
- **Behavioral detection**:
  - Failed authentication (401/403) → Brute force.
  - High request rate → Aggressive scanning.
  - High number of unique paths → Wide scanning.
- **Configuration-driven**: Control thresholds, regex rules, whitelists via `config.yaml`.
- **Output**: Alerts written to console and `alerts.jsonl` (JSON Lines).
- **Noise reduction**: Path, User-Agent, and status-code exclusions for monitoring systems (Prometheus, kube-probe, etc.).
- **Sensitive paths**: Option to increase severity for critical endpoints (`/admin`, `/api/private`, etc.).

---

## Quick Start

```bash
git clone https://github.com/ImUcE/sec-log-sentinel.git
cd sec-log-sentinel

python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Run with example log file
python -m sec_log_sentinel --log tests/samples.log --config config.yaml
