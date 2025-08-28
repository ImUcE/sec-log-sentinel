import argparse, sys
from parsers import parse_line
from rules import load_rules
from window import TimeWindow
from detectors import detect_payload, detect_behavior
from emit import to_jsonl, console

def run(log_path, cfg_path):
    rules = load_rules(cfg_path)
    tw = TimeWindow(rules.time_window)
    out = open("alerts.jsonl", "a", encoding="utf-8")

    with open(log_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            rec = parse_line(line)
            if not rec:
                continue

            tw.add(rec)


            payload_hits = detect_payload(rules, rec)
            for h in payload_hits:
                alert = {
                    "type": h,
                    "ip": rec["ip"],
                    "path": rec["path"],
                    "status": rec["status"],
                    "time": rec["time"].isoformat()
                }
                console(alert)
                to_jsonl(alert, out)


            beh_hits = detect_behavior(rules, tw, rec)
            for bh in beh_hits:
                alert = {
                    "type": bh["type"],
                    "ip": rec["ip"],
                    "count": bh["count"],
                    "time": rec["time"].isoformat()
                }
                console(alert)
                to_jsonl(alert, out)
    out.close()

def main():
    ap = argparse.ArgumentParser(description="Lightweight web log threat detector")
    ap.add_argument("--log", required=True, help="access.log path")
    ap.add_argument("--config", default="config.yaml", help="config path")
    args = ap.parse_args()
    run(args.log, args.config)

if __name__ == "__main__":
    main()
