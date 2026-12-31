"""a6api 供货挂牌的自动下架（workbuddy 号池没号可用时）。

背景
----
shvps 这台 new-api（:3000）在 a6api 上是一个商户渠道（渠道 8233「wb-relay」，
base_url 就是 http://43.142.84.34:3000），a6api 侧挂着几条挂牌（hy4.1-flash /
deepseek-v4.1-flash-1214 / minimax-m3.1-flash …）。这些挂牌的 own_model 会打回
new-api 的 workbuddy 模型；当 workbuddy2api 号池里**没有任何可用账号**能服务这个
模型时（比如全被 6004 限流、全被禁用），挂牌再卖出去就是必坏请求——所以主动用
a6api 商户开放 API 把它下架（PUT /api/sup/v1/listings/state  state=offline）。

判定口径（用户明确）
--------------------
  · 「全部渠道不可用」= workbuddy2api 号池内对该模型**无任何可用账号**
    （从 wb2api /status 的每账号状态判定：未 disabled、未 cooling、未 degrade/
     breaker、且该模型不在 rate_limited_models 且未到 until）。
  · new-api 里 free 与 paid 两个模型指向同一个 a6api 渠道模型：**只 free 没号而
    paid 有号时不下架**。所以候选模型 = own_model 以及它的 -free / -paid 变体，
    任一可用即不下架。
  · 只处理 state.status == online 的挂牌（已下架的跳过）。

凭据：商户中心「API 密钥」页建的管理密钥（a6sk_…，需 listings:read +
listings:write），放环境变量 A6_SUP_KEY。没配就整个功能不启用。
"""
from __future__ import annotations

import asyncio
import logging
import time
import uuid
from datetime import datetime, timezone

from .. import config
from . import wb2api

logger = logging.getLogger('workbuddy.a6takedown')

# 候选模型后缀：new-api 里同一 a6api 渠道模型的免费 / 付费变体（见模块头注释）。
# 只放「后缀」而不是写死模型名：own_model 变了也不用改代码。
_MODEL_SUFFIXES = ('', '-free', '-paid')

_state: dict = {
    'last_check': 0.0,
    'checks': 0,
    'last_listings': [],
    'taken_down': [],
    'last_error': '',
}
_task: asyncio.Task | None = None


def state() -> dict:
    return dict(_state)


def _parse_ts(s: object) -> float | None:
    """解析上游时间（RFC3339，可能带 9 位纳秒）。失败返回 None。"""
    if not isinstance(s, str) or not s:
        return None
    if s.startswith('0001-01-01'):
        return 0.0
    # Python 3.11 的 fromisoformat 最多吃 6 位小数 → 截掉多余的纳秒位
    fixed = s
    if '.' in fixed:
        head, _, tail = fixed.partition('.')
        digits = ''
        rest = ''
        for i, ch in enumerate(tail):
            if ch.isdigit():
                digits += ch
            else:
                rest = tail[i:]
                break
        fixed = head + '.' + digits[:6] + rest
    try:
        dt = datetime.fromisoformat(fixed.replace('Z', '+00:00'))
    except ValueError:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()


def _in_future(ts: object, now: float) -> bool:
    v = _parse_ts(ts)
    return v is not None and v > now


def candidate_models(own_model: str) -> list[str]:
    """该 a6api 挂牌对应的 wb2api 模型名候选（含 free/paid 变体）。"""
    base = (own_model or '').strip()
    if base.startswith('cn:'):
        base = base[3:]
    if not base:
        return []
    out: list[str] = []
    for suf in _MODEL_SUFFIXES:
        n = base + suf
        if n not in out:
            out.append(n)
    return out


def existing_model_names(models: list | None) -> set[str]:
    """wb2api /v1/models 的 id 集合（去掉 cn: 前缀，和 rate_limited_models 同口径）。"""
    out: set[str] = set()
    for m in models or []:
        if isinstance(m, dict):
            mid = str(m.get('id') or '')
        else:
            mid = str(m or '')
        if mid.startswith('cn:'):
            mid = mid[3:]
        if mid:
            out.add(mid)
    return out


def account_usable_for(a: dict, model: str, now: float) -> bool:
    """一个 wb2api /status 账号此刻对 model 是否可用（与 healthyForModel 同口径）。"""
    if a.get('disabled') or a.get('cooling'):
        return False
    if _in_future(a.get('degrade_until'), now) or _in_future(a.get('breaker_until'), now):
        return False
    for m in a.get('rate_limited_models') or []:
        if isinstance(m, dict) and m.get('model') == model and _in_future(m.get('until'), now):
            return False
    return True


def model_available(status: dict, model: str, now: float | None = None) -> bool:
    now = time.time() if now is None else now
    for a in status.get('accounts') or []:
        if isinstance(a, dict) and account_usable_for(a, model, now):
            return True
    return False


def _sup_headers() -> dict:
    return {
        'Authorization': 'Bearer ' + config.A6_SUP_KEY,
        'Content-Type': 'application/json',
    }


async def _fetch_listings(client) -> list[dict]:
    """拉全部挂牌（游标分页，limit=200）。"""
    items: list[dict] = []
    cursor = ''
    for _ in range(10):  # 防御：最多 10 页（2000 条）
        url = config.A6_SUP_BASE + '/listings?limit=200'
        if cursor:
            url += '&cursor=' + cursor
        resp = await client.get(url, headers=_sup_headers())
        if resp.status_code != 200:
            raise RuntimeError(f'listings HTTP {resp.status_code}: {resp.text[:200]}')
        data = (resp.json() or {}).get('data') or {}
        items.extend(data.get('items') or [])
        cursor = data.get('next_cursor') or ''
        if not data.get('has_more') or not cursor:
            break
    return items


async def _takedown(client, listing_ids: list[int]) -> dict:
    body = {
        'batch_id': 'wb-offline-' + uuid.uuid4().hex[:16],
        'state': 'offline',
        'listing_ids': listing_ids,
    }
    resp = await client.put(config.A6_SUP_BASE + '/listings/state',
                            headers=_sup_headers(), json=body)
    try:
        payload = resp.json()
    except Exception:  # noqa: BLE001
        payload = {'raw': resp.text[:300]}
    return {'status': resp.status_code, 'body': payload}


async def check_once() -> dict:
    """查一轮：对「号池无可用账号」的在线挂牌执行下架。"""
    if not config.A6_SUP_KEY:
        return {'skipped': 'A6_SUP_KEY 未配置'}
    _state['checks'] += 1
    _state['last_check'] = time.time()
    taken: list[dict] = []
    try:
        async with config.http_client(30, connect=8) as client:
            listings = await _fetch_listings(client)
            status = await wb2api.get_status()
            # 只把「号池里真有的模型」算作候选：-free/-paid 这类变体不一定存在
            # （wb2api 现只有 -paid 三个变体），凭空造出来的名字永远「可用」，
            # 会把下架永远卡住。
            ok_models, models = await wb2api.get_models()
            exist = existing_model_names(models if ok_models and isinstance(models, list) else [])
            rows = []
            offline_ids: list[int] = []
            for l in listings:
                if not isinstance(l, dict):
                    continue
                lid = l.get('id')
                own = str(l.get('own_model') or '')
                st = (l.get('state') or {}).get('status') or ''
                cands = candidate_models(own)
                if exist:
                    cands = [c for c in cands if c in exist] or cands[:1]
                avail = [c for c in cands if model_available(status, c)]
                row = {
                    'id': lid, 'platform_model': l.get('platform_model'), 'own_model': own,
                    'status': st, 'candidates': cands, 'available': avail,
                }
                rows.append(row)
                if st == 'online' and not avail:
                    offline_ids.append(lid)
            if offline_ids:
                res = await _takedown(client, offline_ids)
                for rid in offline_ids:
                    taken.append({'id': rid, 'result': res})
                logger.warning('a6api 下架挂牌（号池无可用账号）：ids=%s resp=%s',
                               offline_ids, str(res)[:200])
            _state['last_listings'] = rows
            _state['taken_down'] = taken
            _state['last_error'] = ''
            return {'listings': rows, 'taken_down': taken}
    except Exception as exc:  # noqa: BLE001
        _state['last_error'] = str(exc) or exc.__class__.__name__
        logger.warning('a6api 下架巡检失败：%s', _state['last_error'])
        return {'error': _state['last_error']}


async def _loop() -> None:
    while True:
        try:
            await check_once()
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001
            logger.exception('a6takedown loop 异常')
        await asyncio.sleep(max(30, config.A6_TAKEDOWN_INTERVAL))


def start() -> bool:
    global _task
    if not (config.A6_SUP_KEY and config.A6_TAKEDOWN):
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
