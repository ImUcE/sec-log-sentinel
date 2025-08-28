import yaml, regex as re

class Rules:
    def __init__(self, cfg):
        self.thresholds = cfg["thresholds"]
        self.time_window = cfg["time_window_seconds"]
        self.compiled = {
            "sqli": [re.compile(p) for p in cfg["regex_rules"]["sqli"]],
            "xss": [re.compile(p) for p in cfg["regex_rules"]["xss"]],
            "path_traversal": [re.compile(p) for p in cfg["regex_rules"]["path_traversal"]],
        }

def load_config(path):
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)

def load_rules(path):
    return Rules(load_config(path))
