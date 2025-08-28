from collections import defaultdict, deque

class TimeWindow:
    def __init__(self, seconds: int):
        self.seconds = seconds
        self.events_by_ip = defaultdict(deque)
        self.paths_by_ip = defaultdict(deque)

    def add(self, rec):
        ip, ts, path, status = rec["ip"], rec["time"], rec["path"], rec["status"]
        q = self.events_by_ip[ip]
        q.append((ts, path, status))

        while q and (ts - q[0][0]).total_seconds() > self.seconds:
            q.popleft()

    def stats(self, ip):
        q = self.events_by_ip[ip]
        total = len(q)
        statuses = [s for _,_,s in q]
        paths = [p for _,p,_ in q]
        uniq = len(set(paths))
        fails = sum(1 for s in statuses if s in (401,403))
        return {"total": total, "unique_paths": uniq, "fail_auth": fails}
