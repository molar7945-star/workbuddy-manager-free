"""账号 Token 导入（`/api/auth/import`）的守卫。

背景：扫码登录要求用户手里有一台能打开腾讯授权页的设备，但凭据本来就在本机
（WorkBuddy 桌面端、WorkDaddy 这类工具都会存登录态，后者还能整份导出）。导入
接口只要求一条有效 accessToken，其余信息向上游核实，避免「为了搬一份 JSON
再扫一遍码」。

这里钉住的几条，每条都对应一个真实风险：

  1. **有效期只认 JWT 的 exp**，不认外部 JSON 的 expiresAt。WorkDaddy 导出的
     expiresAt 是**毫秒**（1795582040856）。照抄进 auth 文件，上游按 Unix 秒
     解释会得到公元五万年，于是 token 到期也不刷新、直到 401 才发现。
  2. **uid 取上游核实值**。它是文件名（`workbuddy-<uid>.json`）与账号池的键，
     不能信外部 JSON（可能拼错、也可能含路径分隔符）。
  3. **只交必要数据**：导出文件里的 exportType / uin / phoneNumber / scope
     等字段一个都不进 auth 文件。
  4. **响应不含令牌**：导入接口回的是账号摘要，不能把 accessToken / refreshToken
     再吐回去（与列表接口对代理地址的处理同一口径）。
  5. **access 过期时先续期再核实**：否则核实必然 401，用户会以为令牌坏了。
"""
from __future__ import annotations

import asyncio
import base64
import json
import sys
import tempfile
import time
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from server import config  # noqa: E402
from server.services import importer, tencent  # noqa: E402

UID = '1505060f-5e6b-473c-a681-4ebe48ca79cf'


def _jwt(exp: int, typ: str = 'Bearer', sub: str = UID,
         iss: str = 'https://www.workbuddy.cn/auth/realms/copilot') -> str:
    """造一条形态合法（未签名可验）的 JWT，只用于本地解析测试。"""
    def enc(obj: dict) -> str:
        raw = json.dumps(obj, separators=(',', ':')).encode()
        return base64.urlsafe_b64encode(raw).decode().rstrip('=')
    return f'{enc({"alg": "RS256", "typ": "JWT"})}.{enc({"sub": sub, "typ": typ, "exp": exp, "iss": iss})}.c2ln'


def _wbd_export(access: str, refresh: str) -> str:
    """WorkDaddy 的导出形态（含一堆用不上的字段）。"""
    return json.dumps({
        'exportType': 'WorkBuddy-accounts',
        'version': 1,
        'exportedAt': '2026-10-26T16:12:39.105Z',
        'count': 1,
        'accounts': [{
            'account': {
                'uid': UID, 'nickname': '19263852802', 'uin': '',
                'type': 'personal', 'enterpriseId': '', 'phoneNumber': '19263852802',
            },
            'auth': {
                'accessToken': access, 'refreshToken': refresh,
                'tokenType': 'Bearer', 'expiresIn': 2592000,
                # 毫秒：照抄就会被当成公元五万年
                'expiresAt': 1795582040856,
                'domain': 'www.workbuddy.cn',
                'scope': 'openid profile offline_access email',
            },
        }],
    }, ensure_ascii=False)


class _Resp:
    def __init__(self, status: int, payload: object) -> None:
        self.status_code = status
        self._payload = payload

    def json(self):
        if isinstance(self._payload, str):
            raise ValueError('not json')
        return self._payload


class _Client:
    """假 httpx 客户端：按 method + url 分发到预设响应，并记录请求。"""

    def __init__(self, routes: dict) -> None:
        self.routes = routes
        self.calls: list[dict] = []

    async def __aenter__(self):
        return self

    async def __aexit__(self, *exc):
        return False

    async def get(self, url, **kw):
        self.calls.append({'method': 'GET', 'url': url, **kw})
        return self.routes['GET'](url, kw)

    async def post(self, url, **kw):
        self.calls.append({'method': 'POST', 'url': url, **kw})
        return self.routes['POST'](url, kw)


def _patch_http(routes: dict) -> tuple[mock._patch, _Client]:
    client = _Client(routes)
    return mock.patch.object(config, 'http_client', lambda *a, **k: client), client


class JwtParseTest(unittest.TestCase):
    """JWT 本地解析：职责只有「读字段」，绝不参与有效性判定。"""

    def test_reads_exp_typ_sub(self) -> None:
        tok = _jwt(1795582038)
        self.assertEqual(importer.token_expiry(tok), 1795582038)
        self.assertEqual(importer.token_kind(tok), 'access')
        self.assertEqual(importer.jwt_payload(tok)['sub'], UID)

    def test_offline_token_is_refresh(self) -> None:
        self.assertEqual(importer.token_kind(_jwt(1798174038, typ='Offline')), 'refresh')
        self.assertEqual(importer.token_kind(_jwt(1, typ='')), 'unknown')

    def test_garbage_is_tolerated(self) -> None:
        for bad in ('', 'not-a-jwt', 'a.b', '...', 'eyJ!.eyJ!.x'):
            self.assertEqual(importer.jwt_payload(bad), {}, bad)
            self.assertEqual(importer.token_expiry(bad), 0, bad)


class ParseCredentialsTest(unittest.TestCase):
    """从各种粘贴形态里提取凭据。"""

    def test_workdaddy_export(self) -> None:
        acc, ref = _jwt(1795582038), _jwt(1798174038, typ='Offline')
        entries = importer.parse_credentials(text=_wbd_export(acc, ref))
        self.assertEqual(len(entries), 1)
        e = entries[0]
        self.assertEqual(e['access_token'], acc)
        self.assertEqual(e['refresh_token'], ref)
        # 外部 JSON 的 expiresAt 是毫秒，解析阶段只是**不采用**它：
        # 有效期一律从 JWT 的 exp 取（见 ImportOneTest）
        self.assertNotIn('expires_at', e)

    def test_plain_auth_file(self) -> None:
        doc = json.dumps({
            'account': {'uid': UID, 'enterpriseId': '', 'nickname': 'n'},
            'auth': {'accessToken': 'A' * 40, 'refreshToken': 'R' * 40,
                     'expiresAt': 1795582040, 'domain': 'copilot.tencent.com',
                     'realm': 'cn'},
        })
        entries = importer.parse_credentials(text=doc)
        self.assertEqual(entries[0]['access_token'], 'A' * 40)
        self.assertEqual(entries[0]['refresh_token'], 'R' * 40)

    def test_bare_access_token(self) -> None:
        tok = _jwt(1795582038)
        entries = importer.parse_credentials(text=tok)
        self.assertEqual(entries[0]['access_token'], tok)
        self.assertEqual(entries[0]['refresh_token'], '')

    def test_bare_refresh_token_goes_to_refresh_slot(self) -> None:
        """粘成 refresh token 也能用（先续期），不该报错或塞错位置。"""
        tok = _jwt(1798174038, typ='Offline')
        entries = importer.parse_credentials(text=tok)
        self.assertEqual(entries[0]['access_token'], '')
        self.assertEqual(entries[0]['refresh_token'], tok)

    def test_bearer_prefix_and_quotes(self) -> None:
        tok = _jwt(1795582038)
        entries = importer.parse_credentials(text=f'  "Bearer {tok}"  \n')
        self.assertEqual(entries[0]['access_token'], tok)

    def test_explicit_fields_win(self) -> None:
        entries = importer.parse_credentials(
            text=_wbd_export('X', 'Y'), access_token='EXPLICIT', refresh_token='R',
        )
        self.assertEqual(entries[0]['access_token'], 'EXPLICIT')

    def test_multi_account_export(self) -> None:
        a, b = _jwt(1795582038, sub='u1'), _jwt(1795582038, sub='u2')
        doc = json.dumps({'accounts': [
            {'account': {'uid': 'u1'}, 'auth': {'accessToken': a}},
            {'account': {'uid': 'u2'}, 'auth': {'accessToken': b}},
        ]})
        entries = importer.parse_credentials(text=doc)
        self.assertEqual([e['access_token'] for e in entries], [a, b])

    def test_duplicate_token_kept_once(self) -> None:
        tok = _jwt(1795582038)
        doc = json.dumps({'accounts': [
            {'account': {'uid': 'u1', 'nickname': 'n'}, 'auth': {'accessToken': tok}},
            {'auth': {'accessToken': tok}},
        ]})
        entries = importer.parse_credentials(text=doc)
        self.assertEqual(len(entries), 1)
        self.assertEqual(entries[0]['nickname'], 'n', '去重应保留信息更全的父节点')

    def test_unrelated_json_yields_nothing(self) -> None:
        self.assertEqual(importer.parse_credentials(text='{"foo": 1}'), [])
        self.assertEqual(importer.parse_credentials(text='随便说点什么'), [])

    def test_oversized_text_rejected(self) -> None:
        with self.assertRaises(ValueError):
            importer.parse_credentials(text='x' * (importer.MAX_TEXT_BYTES + 1))


class RealmPickTest(unittest.TestCase):
    """版本判定：显式 hint > issuer / domain 后缀 > cn。"""

    def test_hint_wins(self) -> None:
        self.assertEqual(importer.pick_realm('global', 'www.workbuddy.cn'), 'global')
        self.assertEqual(importer.pick_realm('cn', 'www.workbuddy.ai'), 'cn')

    def test_global_issuer(self) -> None:
        self.assertEqual(
            importer.pick_realm(None, 'www.workbuddy.ai'), 'global',
            'issuer 指向 workbuddy.ai 应判国际版',
        )

    def test_domain_fallback(self) -> None:
        self.assertEqual(importer.pick_realm(None, '', 'login.workbuddy.ai'), 'global')

    def test_workbuddy_cn_is_still_cn(self) -> None:
        """workbuddy.cn 是国内版的另一个入口域，**不是**国际版（易混点）。"""
        self.assertEqual(importer.pick_realm(None, 'www.workbuddy.cn'), 'cn')


class ImportOneTest(unittest.TestCase):
    """导入单个账号：核实、落盘、不泄露令牌、只写必要字段。"""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self._orig = config.AUTH_DIR
        config.AUTH_DIR = self.dir

    def tearDown(self) -> None:
        config.AUTH_DIR = self._orig
        self._tmp.cleanup()

    def _routes(self, uid: str = UID, nickname: str = '192****2802') -> dict:
        return {
            'GET': lambda url, kw: _Resp(200, {
                'code': 0, 'msg': 'OK',
                'data': {'uid': uid, 'nickname': nickname},
            }),
            'POST': lambda url, kw: _Resp(200, {
                'code': 0, 'msg': 'OK',
                'data': {'accessToken': _jwt(int(time.time()) + 3600),
                         'refreshToken': _jwt(int(time.time()) + 86400, typ='Offline'),
                         'expiresIn': 3600},
            }),
        }

    def test_fresh_token_written_without_refresh(self) -> None:
        acc = _jwt(int(time.time()) + 3600)
        p, client = _patch_http(self._routes())
        with p:
            out = asyncio.run(importer.import_one({'access_token': acc}))
        self.assertFalse(any(c['method'] == 'POST' for c in client.calls),
                         '未过期的新令牌不该触发续期')
        self.assertEqual(out['uid'], UID)
        self.assertEqual(out['file'], f'workbuddy-{UID}.json')
        doc = json.loads((self.dir / out['file']).read_text(encoding='utf-8'))
        self.assertEqual(doc['auth']['accessToken'], acc)
        self.assertEqual(doc['auth']['expiresAt'], importer.token_expiry(acc),
                         'expiresAt 必须取 JWT 的 exp，不能是外部 JSON 的毫秒值')
        self.assertEqual(doc['auth']['realm'], 'cn')
        self.assertEqual(doc.setdefault('account', {})['uid'], UID)

    def test_export_millisecond_expiry_is_ignored(self) -> None:
        """WorkDaddy 导出的 expiresAt 是毫秒 —— 照抄会让上游算出公元五万年。"""
        acc = _jwt(int(time.time()) + 3600)
        entries = importer.parse_credentials(text=_wbd_export(acc, ''))
        p, _ = _patch_http(self._routes())
        with p:
            out = asyncio.run(importer.import_one(entries[0]))
        doc = json.loads((self.dir / out['file']).read_text(encoding='utf-8'))
        self.assertEqual(doc['auth']['expiresAt'], importer.token_expiry(acc))
        self.assertLess(doc['auth']['expiresAt'], 10**11, '写入的是秒，不是毫秒')

    def test_expired_access_refreshes_first(self) -> None:
        acc = _jwt(int(time.time()) - 3600)
        ref = _jwt(int(time.time()) + 86400, typ='Offline')
        p, client = _patch_http(self._routes())
        with p:
            out = asyncio.run(importer.import_one(
                {'access_token': acc, 'refresh_token': ref}))
        posts = [c for c in client.calls if c['method'] == 'POST']
        self.assertEqual(len(posts), 1, '过期的 access 必须先续期')
        self.assertIn('/v2/plugin/auth/token/refresh', posts[0]['url'])
        self.assertEqual(posts[0]['headers']['X-Refresh-Token'], ref)
        doc = json.loads((self.dir / out['file']).read_text(encoding='utf-8'))
        self.assertNotEqual(doc['auth']['accessToken'], acc, '应落盘续期后的新令牌')
        self.assertTrue(doc['auth']['refreshToken'])

    def test_refresh_only_entry(self) -> None:
        ref = _jwt(int(time.time()) + 86400, typ='Offline')
        p, _ = _patch_http(self._routes())
        with p:
            out = asyncio.run(importer.import_one({'refresh_token': ref}))
        self.assertEqual(out['uid'], UID)

    def test_refresh_endpoint_has_no_authorization(self) -> None:
        """续期请求不能带 Authorization（与上游 RefreshHeaders 一致）。"""
        acc = _jwt(int(time.time()) - 3600)
        p, client = _patch_http(self._routes())
        with p:
            asyncio.run(importer.import_one(
                {'access_token': acc, 'refresh_token': _jwt(9, typ='Offline')}))
        refresh_call = next(c for c in client.calls if c['method'] == 'POST')
        self.assertNotIn('Authorization', refresh_call['headers'])

    def test_invalid_token_reports_actionable_error(self) -> None:
        p = mock.patch.object(
            config, 'http_client',
            lambda *a, **k: _Client({'GET': lambda u, kw: _Resp(401, '<html>401</html>')}),
        )
        with p:
            with self.assertRaises(importer.ImportFailure) as ctx:
                asyncio.run(importer.import_one(
                    {'access_token': _jwt(int(time.time()) + 3600)}))
        self.assertIn('无效或已过期', str(ctx.exception))
        self.assertEqual(ctx.exception.status, 400)
        self.assertEqual(list(self.dir.iterdir()), [], '校验失败不应留下文件')

    def test_upstream_5xx_is_502(self) -> None:
        p = mock.patch.object(
            config, 'http_client',
            lambda *a, **k: _Client({'GET': lambda u, kw: _Resp(503, '')}),
        )
        with p:
            with self.assertRaises(importer.ImportFailure) as ctx:
                asyncio.run(importer.import_one(
                    {'access_token': _jwt(int(time.time()) + 3600)}))
        self.assertEqual(ctx.exception.status, 502)

    def test_nickname_comes_from_upstream_not_input(self) -> None:
        """昵称取上游核实值（脱敏手机号），不把导出里的完整手机号写进文件。"""
        entries = importer.parse_credentials(text=_wbd_export(
            _jwt(int(time.time()) + 3600), ''))
        p, _ = _patch_http(self._routes(nickname='192****2802'))
        with p:
            out = asyncio.run(importer.import_one(entries[0]))
        doc = json.loads((self.dir / out['file']).read_text(encoding='utf-8'))
        self.assertEqual(doc['account']['nickname'], '192****2802')
        self.assertNotIn('19263852802', json.dumps(doc))

    def test_only_necessary_fields_written(self) -> None:
        entries = importer.parse_credentials(text=_wbd_export(
            _jwt(int(time.time()) + 3600), _jwt(9, typ='Offline')))
        p, _ = _patch_http(self._routes())
        with p:
            out = asyncio.run(importer.import_one(entries[0]))
        doc = json.loads((self.dir / out['file']).read_text(encoding='utf-8'))
        self.assertEqual(set(doc), {'account', 'auth'})
        self.assertEqual(set(doc['account']), {'uid', 'enterpriseId', 'nickname'})
        self.assertEqual(
            set(doc['auth']),
            {'accessToken', 'refreshToken', 'expiresAt', 'domain', 'realm'},
        )

    def test_result_never_contains_tokens(self) -> None:
        acc = _jwt(int(time.time()) + 3600)
        p, _ = _patch_http(self._routes())
        with p:
            out = asyncio.run(importer.import_one({'access_token': acc}))
        self.assertNotIn(acc, json.dumps(out, ensure_ascii=False))

    def test_unparseable_expiry_without_refresh_rejected(self) -> None:
        """解不出 exp 又没有 refresh = 账号每次调度都会卡在刷新，不能收。"""
        with self.assertRaises(importer.ImportFailure) as ctx:
            asyncio.run(importer.import_one({'access_token': 'not-a-jwt-token'}))
        self.assertIn('有效期', str(ctx.exception))

    def test_reimport_updates_in_place(self) -> None:
        acc = _jwt(int(time.time()) + 3600)
        p, _ = _patch_http(self._routes())
        with p:
            first = asyncio.run(importer.import_one({'access_token': acc}))
            second = asyncio.run(importer.import_one({'access_token': acc}))
        self.assertFalse(first['updated'])
        self.assertTrue(second['updated'])
        self.assertEqual(len(list(self.dir.iterdir())), 1, '同 uid 不应产生第二个文件')

    def test_revives_temporarily_disabled_account(self) -> None:
        """此前被「临时禁用」（改名为 .disabled）的账号，导入应恢复启用而不是并存两份。"""
        acc = _jwt(int(time.time()) + 3600)
        p, _ = _patch_http(self._routes())
        with p:
            asyncio.run(importer.import_one({'access_token': acc}))
        path = self.dir / f'workbuddy-{UID}.json'
        disabled = path.with_name(path.name + '.disabled')
        path.rename(disabled)
        # 禁用状态下重导入：应改回原名、保留旧文件里的 device_token
        doc = json.loads(disabled.read_text(encoding='utf-8'))
        doc['device_token'] = 'DEV-KEEP'
        disabled.write_text(json.dumps(doc), encoding='utf-8')

        with p:
            out = asyncio.run(importer.import_one({'access_token': acc}))
        self.assertTrue(out['revived'])
        self.assertTrue(path.is_file())
        self.assertFalse(disabled.exists(), '不应留下 .disabled 副本')
        kept = json.loads(path.read_text(encoding='utf-8'))
        self.assertEqual(kept.get('device_token'), 'DEV-KEEP', '设备凭据不能被冲掉')


class ImportAccountsTest(unittest.TestCase):
    """批量导入：一个坏条目不影响其它。"""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self._orig = config.AUTH_DIR
        config.AUTH_DIR = self.dir

    def tearDown(self) -> None:
        config.AUTH_DIR = self._orig
        self._tmp.cleanup()

    def test_partial_failure(self) -> None:
        good = _jwt(int(time.time()) + 3600)

        def get(url, kw):
            if kw.get('headers', {}).get('Authorization') == f'Bearer {good}':
                return _Resp(200, {'code': 0, 'data': {'uid': UID, 'nickname': 'n'}})
            return _Resp(401, '')

        p = mock.patch.object(config, 'http_client',
                              lambda *a, **k: _Client({'GET': get}))
        with p:
            out = asyncio.run(importer.import_accounts([
                {'access_token': good},
                {'access_token': _jwt(int(time.time()) + 3600, sub='other')},
            ]))
        self.assertEqual(len(out['imported']), 1)
        self.assertEqual(len(out['failed']), 1)
        self.assertIn('无效', out['failed'][0]['error'])
        # 失败条目也不能回令牌
        self.assertNotIn('eyJ', json.dumps(out['failed']))

    def test_too_many_accounts(self) -> None:
        with self.assertRaises(ValueError):
            asyncio.run(importer.import_accounts(
                [{'access_token': 'x'}] * (importer.MAX_ACCOUNTS + 1)))


class ImportEndpointHttpTest(unittest.TestCase):
    """走真实 HTTP 的导入端点（服务层单测覆盖不到鉴权、错误分档与响应形状）。"""

    @classmethod
    def setUpClass(cls) -> None:
        from fastapi.testclient import TestClient
        from server import db as _db, security as _security
        cls._tmp = tempfile.TemporaryDirectory()
        d = Path(cls._tmp.name)
        cls._orig = (config.DB_PATH, config.USERS_FILE, config.STATIC_DIR, config.AUTH_DIR)
        cls.auth_dir = d / 'auths'
        cls.auth_dir.mkdir()
        config.DB_PATH = d / 'p.db'
        config.USERS_FILE = d / 'users.json'
        config.STATIC_DIR = d / 'no-static'
        config.AUTH_DIR = cls.auth_dir
        _db._conn = None
        _db.connect()
        _security.save_users({
            'secret': 'S' * 64,
            'users': [
                {'username': 'admin', 'role': 'admin',
                 'pwd_hash': _security.make_hash('TestPw123!')},
                {'username': 'viewer', 'role': 'viewer',
                 'pwd_hash': _security.make_hash('TestPw123!')},
            ],
            'api_keys': [],
        })
        from server.main import app
        cls.c = TestClient(app, raise_server_exceptions=False)

    @classmethod
    def tearDownClass(cls) -> None:
        from server import db as _db
        if _db._conn is not None:
            _db._conn.close()
        _db._conn = None
        (config.DB_PATH, config.USERS_FILE,
         config.STATIC_DIR, config.AUTH_DIR) = cls._orig
        try:
            cls._tmp.cleanup()
        except PermissionError:
            pass

    def setUp(self) -> None:
        for p in self.auth_dir.glob('workbuddy-*.json*'):
            p.unlink()
        r = self.c.post('/api/login', json={'username': 'admin', 'password': 'TestPw123!'})
        self.assertEqual(r.status_code, 200, r.text)

    def _routes(self) -> dict:
        return {
            'GET': lambda url, kw: _Resp(200, {
                'code': 0, 'msg': 'OK',
                'data': {'uid': UID, 'nickname': '192****2802'},
            }),
            'POST': lambda url, kw: _Resp(200, {
                'code': 0, 'data': {'accessToken': _jwt(int(time.time()) + 3600),
                                    'refreshToken': _jwt(9, typ='Offline'),
                                    'expiresIn': 3600},
            }),
        }

    def _import(self, body: dict):
        p, _ = _patch_http(self._routes())
        with p:
            return self.c.post('/api/auth/import', json=body)

    def test_admin_imports_by_token(self) -> None:
        acc = _jwt(int(time.time()) + 3600)
        r = self._import({'access_token': acc})
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        self.assertTrue(body['ok'])
        self.assertEqual(body['total'], 1)
        self.assertEqual(body['imported'][0]['uid'], UID)
        self.assertEqual(body['imported'][0]['realm'], 'cn')
        self.assertTrue(body['reload_triggered'])
        # 凭据绝不回传
        self.assertNotIn(acc, r.text)
        self.assertTrue((self.auth_dir / f'workbuddy-{UID}.json').is_file())

    def test_import_by_export_text(self) -> None:
        acc = _jwt(int(time.time()) + 3600)
        r = self._import({'text': _wbd_export(acc, '')})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()['imported'][0]['uid'], UID)

    def test_empty_body_rejected(self) -> None:
        r = self._import({})
        self.assertEqual(r.status_code, 400)
        self.assertIn('accessToken', r.json()['detail'])

    def test_unrecognised_text_rejected(self) -> None:
        r = self._import({'text': '{"hello": "world"}'})
        self.assertEqual(r.status_code, 400)

    def test_single_failure_returns_its_status(self) -> None:
        p = mock.patch.object(
            config, 'http_client',
            lambda *a, **k: _Client({'GET': lambda u, kw: _Resp(401, '')}),
        )
        with p:
            r = self.c.post('/api/auth/import',
                            json={'access_token': _jwt(int(time.time()) + 3600)})
        self.assertEqual(r.status_code, 400, r.text)
        self.assertIn('无效或已过期', r.json()['detail'])

    def test_viewer_forbidden(self) -> None:
        self.c.post('/api/logout')
        r = self.c.post('/api/login', json={'username': 'viewer', 'password': 'TestPw123!'})
        self.assertEqual(r.status_code, 200, r.text)
        r = self._import({'access_token': _jwt(int(time.time()) + 3600)})
        self.assertEqual(r.status_code, 403)
        self.assertEqual(list(self.auth_dir.glob('workbuddy-*.json')), [])

    def test_realm_override(self) -> None:
        acc = _jwt(int(time.time()) + 3600)
        r = self._import({'access_token': acc, 'realm': 'global'})
        self.assertEqual(r.status_code, 200, r.text)
        self.assertEqual(r.json()['imported'][0]['realm'], 'global')
        doc = json.loads(
            (self.auth_dir / f'workbuddy-{UID}.json').read_text(encoding='utf-8'))
        self.assertEqual(doc['auth']['realm'], 'global')




class FetchLoginAccountEndpointTest(unittest.TestCase):
    """核实令牌的身份端点：新 `/v2/plugin/account` 优先，旧 `/v2/plugin/login/account` 回退。

    上游对旧端点现在一律回 12151 not choose login account（实测 2026-12-30），
    如果不先试新端点，手机号登录 / 企业切换导出的账号全部导不进来。
    """

    def _run(self, get):
        client = _Client({'GET': get})
        with mock.patch.object(config, 'http_client', lambda *a, **k: client):
            return asyncio.run(importer.fetch_login_account('tok', 'cn')), client

    def test_new_plugin_account_endpoint_wins(self) -> None:
        urls = []

        def get(url, kw):
            urls.append(url)
            return _Resp(200, {'code': 0, 'msg': 'OK',
                               'data': {'uid': UID, 'nickname': '130****3310'}})

        info, _ = self._run(get)
        self.assertEqual(info['uid'], UID)
        self.assertEqual(len(urls), 1, '新端点成功就不该再打旧端点')
        self.assertTrue(urls[0].endswith('/v2/plugin/account'))

    def test_12151_on_new_endpoint_falls_back_to_old(self) -> None:
        def get(url, kw):
            if url.endswith('/v2/plugin/account'):
                return _Resp(200, {'code': 12151, 'msg': '12151:not choose login account'})
            return _Resp(200, {'code': 0, 'msg': 'OK',
                               'data': {'uid': UID, 'nickname': '130****0000'}})

        info, client = self._run(get)
        self.assertEqual(info['uid'], UID)
        self.assertEqual(len(client.calls), 2)

    def test_both_endpoints_12151_raises_with_detail(self) -> None:
        def get(url, kw):
            return _Resp(200, {'code': 12151, 'msg': '12151:not choose login account'})

        with self.assertRaises(importer.ImportFailure) as ctx:
            self._run(get)
        self.assertIn('12151', str(ctx.exception))
        self.assertEqual(ctx.exception.status, 400)

if __name__ == '__main__':
    unittest.main()
