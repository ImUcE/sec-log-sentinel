import regex as re
from datetime import datetime


# 127.0.0.1 - - [10/Oct/2023:13:55:36 +0300] "GET /index.php?id=1 HTTP/1.1" 200 612 "-" "UA"
NGINX_COMBINED = re.compile(
    r'^(?P<ip>\S+) \S+ \S+ \[(?P<time>[^\]]+)\] '
    r'"(?P<method>\S+) (?P<path>\S+)(?: [^"]*)?" '
    r'(?P<status>\d{3}) (?P<size>\S+) "([^"]*)" "([^"]*)"'
)

def parse_time(t: str) -> datetime:
    # ör: 10/Oct/2023:13:55:36 +0300
    return datetime.strptime(t.split(' ')[0], "%d/%b/%Y:%H:%M:%S")

def parse_line(line: str, fmt="nginx_combined"):
    m = NGINX_COMBINED.match(line)
    if not m:
        return None
    d = m.groupdict()
    return {
        "ip": d["ip"],
        "time": parse_time(d["time"]),
        "method": d["method"],
        "path": d["path"],
        "status": int(d["status"]),
    }
