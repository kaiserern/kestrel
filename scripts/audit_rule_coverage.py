#!/usr/bin/env python3
"""Print Wazuh/built-in rule coverage and live rule-hit counts."""
from __future__ import annotations

import json
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent.parent))
from alderson_fleet.config import Settings
from alderson_fleet.manager.rule_coverage import report
from alderson_fleet.store import Store


def main() -> int:
    s = Settings.from_env()
    if not s.dsn:
        print("ALDFLEET_PG_DSN is required", file=sys.stderr)
        return 2
    st = Store(s.dsn)
    try:
        print(json.dumps(report(st, s, 24), indent=2))
    finally:
        st.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
