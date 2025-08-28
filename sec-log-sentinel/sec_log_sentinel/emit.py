import ujson, sys
from datetime import datetime

def to_jsonl(alert, fp):
    fp.write(ujson.dumps(alert, ensure_ascii=False) + "\n")
    fp.flush()

def console(alert):
    ts = datetime.utcnow().isoformat()
    print(f"[{ts}] ALERT {alert['type']}: {alert.get('detail','')}")
