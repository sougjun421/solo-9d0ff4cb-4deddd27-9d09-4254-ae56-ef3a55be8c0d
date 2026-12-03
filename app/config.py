"""运行期配置（均可被环境变量覆盖）。"""
from __future__ import annotations

import os

DB_PATH = os.environ.get("ARCHIVE_DB_PATH", os.path.join("data", "archive.db"))
# 后台轮换线程每个 tick 的间隔，便于观察“轮换进行中”的状态
TICK_SECONDS = float(os.environ.get("ROTATION_TICK_SECONDS", "0.8"))
SEED_SAMPLES = int(os.environ.get("SEED_SAMPLES", "5"))
