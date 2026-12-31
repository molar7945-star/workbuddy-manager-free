"""a6api 供货挂牌自动下架（services/a6takedown.py）的守卫。

口径（用户明确）：
  · 「全部渠道不可用」= workbuddy2api 号池里对该模型没有任何可用账号 → 下架 a6api
    侧那条挂牌（listings/state state=offline）。
  · free 与 paid 指向同一 a6api 渠道模型：只 free 没号而 paid 有号时 **不** 下架。
"""
from __future__ import annotations

import asyncio
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from server import config  # noqa: E402
from server.services import a6takedown, wb2api  # noqa: E402

FUTURE = '2099-01-01T00:00:00+08:00'
PAST = '2000-01-01T00:00:00+08:00'


class _Resp:
    def __init__(self, status=200, payload=None):
        self.status_code = status
        self._payload = payload if payload is not None else {}
        self.text = str(self._payload)[:500]

    def json(self):
        return self._payload


class _Client:
    def __init__(self, listings):
        self.listings = listings
        self.put_calls = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def get(self, url, headers=None, **kw):
        return _Resp(200, {'success': True, 'data': {
            'items': self.listings, 'has_more': False, 'next_cursor': ''}})

    async def put(self, url, headers=None, json=None, **kw):
        self.put_calls.append({'url': url, 'json': json})
        return _Resp(200, {'success': True, 'data': {'receipt': True}})


def _acct(uid: str, *, disabled=False, cooling=False, rl=None, **kw) -> dict:
    a = {
        'uid': uid, 'disabled': disabled, 'cooling': cooling,
        'rate_limited_models': rl or [],
        'degrade_until': kw.get('degrade_until', ''),
        'breaker_until': kw.get('breaker_until', ''),
    }
    return a


def _listing(lid=70730, own='hy4.1-flash', status='online'):
    return {'id': lid, 'own_model': own, 'platform_model': own,
            'state': {'status': status}}


class UnitTest(unittest.TestCase):
    def test_candidate_models_include_free_paid(self) -> None:
        self.assertEqual(a6takedown.candidate_models('hy4.1-flash'),
                         ['hy4.1-flash', 'hy4.1-flash-free', 'hy4.1-flash-paid'])
        self.assertEqual(a6takedown.candidate_models('cn:minimax-m3.1-flash'),
                         ['minimax-m3.1-flash', 'minimax-m3.1-flash-free',
                          'minimax-m3.1-flash-paid'])

    def test_account_usable_respects_rate_limit(self) -> None:
        now = time.time()
        a = _acct('u1', rl=[{'model': 'hy4.1-flash', 'until': FUTURE}])
        self.assertFalse(a6takedown.account_usable_for(a, 'hy4.1-flash', now))
        self.assertTrue(a6takedown.account_usable_for(a, 'hy4.1-flash-paid', now))
        b = _acct('u2', rl=[{'model': 'hy4.1-flash', 'until': PAST}])
        self.assertTrue(a6takedown.account_usable_for(b, 'hy4.1-flash', now))
        self.assertFalse(a6takedown.account_usable_for(_acct('u3', disabled=True), 'hy4.1-flash', now))
        self.assertFalse(a6takedown.account_usable_for(_acct('u4', cooling=True), 'hy4.1-flash', now))
        self.assertFalse(a6takedown.account_usable_for(
            _acct('u5', degrade_until=FUTURE), 'hy4.1-flash', now))

    def test_model_available_any_account(self) -> None:
        status = {'accounts': [_acct('u1', rl=[{'model': 'hy4.1-flash', 'until': FUTURE}]),
                               _acct('u2')]}
        self.assertTrue(a6takedown.model_available(status, 'hy4.1-flash'))
        status2 = {'accounts': [_acct('u1', rl=[{'model': 'hy4.1-flash', 'until': FUTURE}])]}
        self.assertFalse(a6takedown.model_available(status2, 'hy4.1-flash'))


class CheckOnceTest(unittest.TestCase):
    def _run(self, listings, accounts, catalog=None):
        client = _Client(listings)
        if catalog is None:
            catalog = [{'id': 'cn:hy4.1-flash'}, {'id': 'cn:hy4.1-flash-paid'}]
        with mock.patch.object(config, 'A6_SUP_KEY', 'a6sk_test'), \
             mock.patch.object(config, 'http_client', lambda *a, **k: client), \
             mock.patch.object(wb2api, 'get_status', mock.AsyncMock(
                 return_value={'accounts': accounts})), \
             mock.patch.object(wb2api, 'get_models', mock.AsyncMock(
                 return_value=(True, catalog))):
            res = asyncio.run(a6takedown.check_once())
        return res, client

    def test_all_accounts_unavailable_takedown(self) -> None:
        rl = [{'model': m, 'until': FUTURE}
              for m in ('hy4.1-flash', 'hy4.1-flash-free', 'hy4.1-flash-paid')]
        res, client = self._run([_listing()], [_acct('u1', rl=rl)])
        self.assertEqual(len(client.put_calls), 1)
        body = client.put_calls[0]['json']
        self.assertEqual(body['state'], 'offline')
        self.assertEqual(body['listing_ids'], [70730])
        self.assertTrue(client.put_calls[0]['url'].endswith('/listings/state'))
        self.assertEqual([t['id'] for t in res['taken_down']], [70730])

    def test_free_dead_paid_alive_keeps_listing(self) -> None:
        # 只有 free 变体被 6004 限流、paid 还能用 → 不下架
        rl = [{'model': 'hy4.1-flash', 'until': FUTURE},
              {'model': 'hy4.1-flash-free', 'until': FUTURE}]
        res, client = self._run([_listing()], [_acct('u1', rl=rl)])
        self.assertEqual(client.put_calls, [])
        self.assertEqual(res['taken_down'], [])
        rows = res['listings']
        self.assertIn('hy4.1-flash-paid', rows[0]['available'])

    def test_offline_listing_skipped(self) -> None:
        rl = [{'model': m, 'until': FUTURE}
              for m in ('hy4.1-flash', 'hy4.1-flash-free', 'hy4.1-flash-paid')]
        res, client = self._run([_listing(status='offline')], [_acct('u1', rl=rl)])
        self.assertEqual(client.put_calls, [])

    def test_candidates_filtered_by_catalog(self) -> None:
        # 号池里只有 hy4.1-flash（没有 -paid 变体）：free 一挂就该下架
        rl = [{'model': 'hy4.1-flash', 'until': FUTURE}]
        res, client = self._run([_listing()], [_acct('u1', rl=rl)],
                                catalog=[{'id': 'cn:hy4.1-flash'}])
        self.assertEqual(len(client.put_calls), 1)
        self.assertEqual(res['listings'][0]['candidates'], ['hy4.1-flash'])

    def test_no_key_skips(self) -> None:
        with mock.patch.object(config, 'A6_SUP_KEY', ''):
            res = asyncio.run(a6takedown.check_once())
        self.assertEqual(res.get('skipped'), 'A6_SUP_KEY 未配置')


if __name__ == '__main__':
    unittest.main()
