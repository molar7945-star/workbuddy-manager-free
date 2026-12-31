"""封禁 / 失效账号的自动移除。

背景（实测 199****4575）：
  上游对「凭据被拒」的账号会把它标成 disabled（401 Authorization Required /
  12153 session dead / 11140 …）——这是终态，需重新登录后重新导入。但账号文件
  还留在 auths/ 里、/status 也一直有它一条：不清理的话坏号就一直在池里占位，
  轮询到它的请求就被拖成 401/400（现象：new-api 调 workbuddy 报 400，而 manager
  里号池看着 9 个号全是「在线」）。

这一轮做的事（后台巡检，默认 60s 一轮）：
  · 上游 /status 里 disabled 的账号 → 删掉它的 auth 文件 + 触发一次上游重载。
  · 本面板「临时禁用」（文件名带 .disabled）的不动——那是运维手动停用的，
    随时能恢复，删了就没回头路。
  · 判断依据用 /status 的 disabled，不自己再探活：上游已按 401/12153/11140
    判死，再探一次纯属多打一轮上游。
"""
from __future__ import annotations

import asyncio
import logging
import time

from .. import config
from . import wb2api

logger = logging.getLogger('workbuddy.autoclean')

# 巡检间隔（秒）。下限 15s：一轮要拉 /status + 可能的重启，过密没意义。
INTERVAL = max(15, config.AUTO_CLEAN_INTERVAL)

_state: dict = {
    'last_run': 0.0,
    'last_removed': [],
    'last_error': '',
    'total_removed': 0,
    'runs': 0,
}
_task: asyncio.Task | None = None


def state() -> dict:
    """巡检状态（给 /api/accounts/auto-clean 用）。"""
    return dict(_state)


async def sweep_once() -> dict:
    """扫一轮：删掉上游已判死（disabled）的账号文件。

    返回 {'removed': [{file, uid, reason}], 'error': ''}。
    有任何异常都不抛出——巡检不能因为一轮 /status 抖断就死掉。
    """
    removed: list[dict] = []
    error = ''
    try:
        accounts = wb2api.list_auth_accounts()
        status = await wb2api.get_status()
        merged = wb2api.merge_pool_status(accounts, status)
        for a in merged:
            # 只清「上游判死、还在池里、不是本面板手动禁用」的号：
            #   · in_pool=False 的 disabled 值来自本地/无意义，交给其它逻辑；
            #   · disabled_by_panel 是改名停用，删了就恢复不了。
            if not (a.get('disabled') and a.get('in_pool') and not a.get('disabled_by_panel')):
                continue
            fname = str(a.get('file') or '')
            if not fname:
                continue
            try:
                if not wb2api.delete_auth_account(fname):
                    continue
            except ValueError:
                continue  # 文件名不合规（不该出现），跳过别拖垮整轮
            removed.append({
                'file': fname,
                'uid': str(a.get('uid') or ''),
                'reason': str(a.get('disabled_reason') or '')[:120],
            })
            logger.warning(
                '自动移除封禁账号：file=%s uid=%s reason=%s',
                fname, str(a.get('uid') or '')[:8], str(a.get('disabled_reason') or ''),
            )
        # 不再 reload：wb2api 已加 auths/ 目录轮询热加载（internal/pool/watch.go，
        # 5 秒一轮）→ 删掉文件后池里自动剔除账号。reload 会换 pid、打断在途请求、
        # 宿主 eBPF 探针还得重挂丢数，没必要再来一次。
    except Exception as exc:  # noqa: BLE001
        error = str(exc) or exc.__class__.__name__
        logger.warning('自动移除巡检失败：%s', error)

    _state['last_run'] = time.time()
    _state['last_removed'] = removed
    _state['last_error'] = error
    _state['total_removed'] += len(removed)
    _state['runs'] += 1
    return {'removed': removed, 'error': error}


async def _loop() -> None:
    while True:
        try:
            await sweep_once()
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            logger.exception('autoclean loop 异常')
        await asyncio.sleep(INTERVAL)


def start() -> bool:
    """启动后台巡检（幂等）。需要运行中的事件循环。"""
    global _task
    if not config.AUTO_CLEAN:
        return False
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return False
    if _task is None or _task.done():
        _task = loop.create_task(_loop())
    return True


def stop() -> None:
    global _task
    if _task and not _task.done():
        _task.cancel()
    _task = None
