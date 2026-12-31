from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from .ui import err

_APP_DIR        = Path.home() / "OYaraX"
_CONFIG_FILE    = _APP_DIR / "config.json"
_USER_RULES_DIR = _APP_DIR / "rules"
_QUAR_DIR       = _APP_DIR / "quarantine"

_DEFAULT_CONFIG: Dict[str, Any] = {
    "workers":          8,
    "max_filesize_mb":  64,
    "chunk_kb":         1024,
    "follow_symlinks":  False,
    "entropy":          True,
    "min_entropy":      7.2,
    "hashes":           True,
    "use_builtin":      True,
    "load_user_rules":  True,
    "exclude":          ".git,node_modules,__pycache__,*.pyc,.venv",
    "include":          "",
    "max_hits_per_str": 64,
    "accept_file":      "",
    "save_dir":         str(_APP_DIR),
    "clipboard":        True,
}

def load_config() -> Dict[str, Any]:
    cfg = dict(_DEFAULT_CONFIG)
    try:
        if _CONFIG_FILE.exists():
            with open(_CONFIG_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            if isinstance(data, dict):
                for k, v in data.items():
                    if k in cfg and isinstance(v, type(cfg[k])):
                        cfg[k] = v
                    elif k in cfg and isinstance(cfg[k], float) and isinstance(v, int):
                        cfg[k] = float(v)
    except (OSError, ValueError):
        pass
    return cfg

def save_config(cfg: Dict[str, Any]) -> bool:
    try:
        _APP_DIR.mkdir(parents=True, exist_ok=True)
        with open(_CONFIG_FILE, "w", encoding="utf-8") as f:
            json.dump(cfg, f, indent=2)
        return True
    except OSError as e:
        err(f"Could not save config: {e}")
        return False

CONFIG: Dict[str, Any] = load_config()
