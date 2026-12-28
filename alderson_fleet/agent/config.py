"""Agent configuration file handling."""
from __future__ import annotations

import json
import os
from dataclasses import asdict, dataclass, field
from pathlib import Path

DEFAULT_CONFIG_PATH = "/etc/alderson-fleet/agent.json"


@dataclass
class AgentConfig:
    manager_url: str = "https://manager.example:8443"
    host: str = ""
    site: str = ""
    agent_id: str = ""
    secret: str = ""
    enroll_token: str = ""
    state_dir: str = "/var/lib/alderson-fleet"
    log_dir: str = "/var/log/alderson-fleet"
    tls_verify: bool = True
    ca_bundle: str = ""
    interval_heartbeat_sec: int = 15
    interval_config_sec: int = 60
    interval_task_sec: int = 15
    interval_send_sec: int = 5
    group: str = ""
    config_rev: int = 0
    group_config: dict = field(default_factory=dict)

    @property
    def state_path(self) -> Path:
        return Path(self.state_dir)

    @classmethod
    def load(cls, path: str) -> "AgentConfig":
        p = Path(path)
        if not p.exists():
            cfg = cls()
        else:
            raw = json.loads(p.read_text(encoding="utf-8"))
            known = {k: v for k, v in raw.items() if k in cls.__dataclass_fields__}
            cfg = cls(**known)
        if not cfg.host:
            cfg.host = os.uname().nodename
        return cfg

    def save(self, path: str) -> None:
        p = Path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        tmp = p.with_suffix(p.suffix + ".tmp")
        tmp.unlink(missing_ok=True)
        # 0600 from the first byte: the file holds the agent secret
        with os.fdopen(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as fh:
            fh.write(json.dumps(asdict(self), indent=2, ensure_ascii=False))
        os.replace(tmp, p)
