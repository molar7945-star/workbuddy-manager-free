"""封禁 / 失效账号自动移除（services/autoclean.py）的守卫。

对应真实事故：号池里一个「已过期账号 199****4575」被上游判死（401 Authorization
Required）却一直没被清走——/status 里还挂着它，轮询到它的请求被拖成 400，面板上
看着 9 个号全「在线」。这一组测试钉住：

  1. disabled（上游判死）的账号会被删文件并触发一次上游重载；
  2. 本面板「临时禁用」（disabled_by_panel）的账号不动（删了就没法再启用）；
  3. 正常账号 / 已不在池里的账号不碰；
  4. /status 抛错时这一轮不炸（巡检不能因一轮抖动就死掉），错误留在 state 里。
"""
from __future__ import annotations

import asyncio
import sys
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from server.services import autoclean, reload, wb2api  # noqa: E402


def _acc(file: str, uid: str, **kw) -> dict:
    a = {
        'file': file, 'uid': uid, 'disabled': False, 'in_pool': True,
        'disabled_by_panel': False, 'disabled_reason': '',
    }
    a.update(kw)
    return a


class SweepTest(unittest.TestCase):
    def _sweep(self, accounts: list[dict], *, with_status: bool = True):
        deleted: list[str] = []

        def fake_delete(name: str) -> bool:
            deleted.append(name)
            return True

        self.restart = mock.Mock(return_value=True)
        patches = [
            mock.patch.object(wb2api, 'list_auth_accounts', lambda: accounts),
            mock.patch.object(wb2api, 'merge_pool_status', lambda accts, st: accts),
            mock.patch.object(wb2api, 'delete_auth_account', fake_delete),
            mock.patch.object(reload, 'request_restart', self.restart),
            mock.patch.object(wb2api, 'get_status', mock.AsyncMock(return_value={'accounts': []})),
        ]
        for p in patches:
            p.start()
        try:
            res = asyncio.run(autoclean.sweep_once())
        finally:
            for p in patches:
                p.stop()
        return res, deleted

    def test_disabled_account_removed_and_reload_requested(self) -> None:
        accounts = [
            _acc('workbuddy-bad.json', 'bad-uid', disabled=True,
                 disabled_reason='401 credential rejected'),
            _acc('workbuddy-ok.json', 'ok-uid'),
        ]
        res, deleted = self._sweep(accounts)
        self.assertEqual(deleted, ['workbuddy-bad.json'])
        self.assertEqual([r['file'] for r in res['removed']], ['workbuddy-bad.json'])
        self.assertEqual(res['removed'][0]['reason'], '401 credential rejected')
        self.assertEqual(res['error'], '')
        self.restart.assert_called_once()

    def test_panel_disabled_account_kept(self) -> None:
        accounts = [
            _acc('workbuddy-manual.json', 'm-uid', disabled=True,
                 disabled_by_panel=True, disabled_reason='11140'),
        ]
        res, deleted = self._sweep(accounts)
        self.assertEqual(deleted, [])
        self.assertEqual(res['removed'], [])
        self.restart.assert_not_called()

    def test_healthy_account_untouched(self) -> None:
        accounts = [_acc('workbuddy-ok.json', 'ok-uid')]
        res, deleted = self._sweep(accounts)
        self.assertEqual(deleted, [])
        self.assertEqual(res['removed'], [])

    def test_not_in_pool_disabled_skipped(self) -> None:
        # 不在池里的「disabled」不算数（可能是本地残留），不清。
        accounts = [_acc('workbuddy-x.json', 'x-uid', disabled=True, in_pool=False)]
        res, deleted = self._sweep(accounts)
        self.assertEqual(deleted, [])

    def test_many_removed_only_one_reload(self) -> None:
        accounts = [
            _acc('workbuddy-a.json', 'a', disabled=True),
            _acc('workbuddy-b.json', 'b', disabled=True),
        ]
        res, deleted = self._sweep(accounts)
        self.assertEqual(sorted(deleted), ['workbuddy-a.json', 'workbuddy-b.json'])
        self.assertEqual(len(res['removed']), 2)
        self.restart.assert_called_once()

    def test_status_error_recorded_not_raised(self) -> None:
        with mock.patch.object(wb2api, 'list_auth_accounts', lambda: []), \
             mock.patch.object(wb2api, 'get_status', mock.AsyncMock(side_effect=RuntimeError('boom'))):
            res = asyncio.run(autoclean.sweep_once())
        self.assertIn('boom', res['error'])
        self.assertEqual(res['removed'], [])
        self.assertIn('boom', autoclean.state()['last_error'])


if __name__ == '__main__':
    unittest.main()
