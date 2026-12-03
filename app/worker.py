"""后台轮换工作线程：每个 tick 处理一个待切换包。

故意一次只处理一个包并留 tick 间隔，方便在页面上观察“轮换进行中”状态、
中途暂停某个包或在轮换过程中下载归档。
"""
from __future__ import annotations

import logging
import threading

from . import config, db

log = logging.getLogger("rotation-worker")
_started = threading.Event()


def _run(stop_event: threading.Event) -> None:
    while not stop_event.wait(config.TICK_SECONDS):
        try:
            state = db.get_state()
            if state["active_round"] is None:
                continue
            db.process_one_pending()
        except Exception:  # 单包异常不能打死线程
            log.exception("rotation worker tick failed")


def start_worker() -> None:
    if _started.is_set():
        return
    stop_event = threading.Event()
    thread = threading.Thread(target=_run, args=(stop_event,),
                              name="rotation-worker", daemon=True)
    thread.start()
    _started.set()
    _stop_event = stop_event  # 进程退出即随守护线程结束
