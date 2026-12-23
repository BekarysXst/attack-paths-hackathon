"""Shared test setup: no background checks and no waiting for agents unless a test asks."""

from __future__ import annotations

import os

os.environ["AUTO_CHECK"] = "0"
os.environ["OPS_WATCH_SEC"] = "0"
os.environ["REPORT_WAIT_SEC"] = "0"
for _name in ("AGENT_TOKENS", "OPERATOR_CODE"):
    os.environ.pop(_name, None)
