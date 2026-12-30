"""账号级出站代理（`auths/*.json` 顶层的 `proxy_url` / `proxy_enabled`）。

上游 workbuddy2api 新增了账号级代理：命中后该账号的**全部出站请求**（chat /
refresh / 签到 / 余额 / 模型探测…）都从该代理发出，用来把多个腾讯账号分散到
不同出口 IP、打散上游按 IP 聚合的风控（WAF 403 / 频控）。代理是**账号级**的，
既不是全局开关，也不由登录流程返回——只能在管理端按账号配置。

这里钉住的几条，每条都对应一个真实风险：

  1. **落盘口径与上游解析一致**：写地址时一并显式写 `proxy_enabled`，不依赖
     「缺键时按 URL 非空判定」的隐式规则；否则以后想单独停用还得猜语义。
  2. **改动只碰代理键**：auth / account / device_token 一个字节都不能动
     （令牌与设备凭据丢一个都得重新扫码）。
  3. **非法地址在保存时就报错**：上游遇到非法代理是**静默回落直连** + 自己日志
     一条 WARN。面板上看起来「保存成功」，实际该账号根本没走代理——必须提前拦。
  4. **列表不下发明文地址**：代理常带 `user:pass`，与 accessToken / device_token
     同等性质，只给脱敏值（`xxxxx`）。
  5. **重登不能冲掉代理**：`write_auth_file` 是整体覆盖，与 device_token 同理。
  6. **停用中的账号（`.disabled`）也能改代理**：它是面板自己改的名，仍应可见可配。
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from server import config  # noqa: E402
from server.services import tencent, wb2api  # noqa: E402

UID = '77c0ffee12345678'


def _auth_doc(uid: str = UID, **extra: object) -> dict:
    doc = {
        'account': {'uid': uid, 'nickname': '测试号', 'enterpriseId': 'e'},
        'auth': {'accessToken': 'tok-' + uid, 'refreshToken': 'ref-' + uid,
                 'expiresAt': 4102444800, 'domain': 'copilot.tencent.com',
                 'realm': 'cn'},
        'device_token': 'DEV-TOKEN',
    }
    doc.update(extra)
    return doc


class ProxyFileEditTest(unittest.TestCase):
    """`set_account_proxy`：三种语义 + 只碰代理键 + 校验 + 幂等。"""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self._orig = config.AUTH_DIR
        config.AUTH_DIR = self.dir
        self.fname = f'workbuddy-{UID}.json'
        self.path = self.dir / self.fname
        self.path.write_text(json.dumps(_auth_doc(), ensure_ascii=False), encoding='utf-8')

    def tearDown(self) -> None:
        config.AUTH_DIR = self._orig
        try:
            self._tmp.cleanup()
        except PermissionError:
            pass

    def _doc(self) -> dict:
        return json.loads(self.path.read_text(encoding='utf-8'))

    def test_set_url_and_enable(self) -> None:
        r = wb2api.set_account_proxy(self.fname, 'http://user:pw@127.0.0.1:1080', True)
        self.assertTrue(r['changed'])
        self.assertTrue(r['proxy_enabled'])
        self.assertTrue(r['proxy_configured'])
        doc = self._doc()
        self.assertEqual(doc['proxy_url'], 'http://user:pw@127.0.0.1:1080')
        self.assertIs(doc['proxy_enabled'], True)

    def test_edit_keeps_credentials_untouched(self) -> None:
        """代理键之外的内容必须逐字节保持（凭证丢失只能重新扫码）。"""
        before = _auth_doc()
        wb2api.set_account_proxy(self.fname, 'socks5://h:1080', True)
        doc = self._doc()
        self.assertEqual(doc['auth'], before['auth'])
        self.assertEqual(doc['account'], before['account'])
        self.assertEqual(doc['device_token'], 'DEV-TOKEN')

    def test_none_url_keeps_existing_address(self) -> None:
        """界面上的「停用」：只翻开关，地址保留（随时能再打开）。"""
        wb2api.set_account_proxy(self.fname, 'http://h:3128', True)
        r = wb2api.set_account_proxy(self.fname, None, False)
        self.assertTrue(r['changed'])
        self.assertFalse(r['proxy_enabled'], '应已停用')
        self.assertTrue(r['proxy_configured'], '停用不该丢掉地址')
        doc = self._doc()
        self.assertEqual(doc['proxy_url'], 'http://h:3128')
        self.assertIs(doc['proxy_enabled'], False)

    def test_none_url_re_enable(self) -> None:
        wb2api.set_account_proxy(self.fname, 'http://h:3128', True)
        wb2api.set_account_proxy(self.fname, None, False)
        r = wb2api.set_account_proxy(self.fname, None, True)
        self.assertTrue(r['proxy_enabled'])
        self.assertEqual(self._doc()['proxy_url'], 'http://h:3128')

    def test_empty_url_clears_proxy(self) -> None:
        wb2api.set_account_proxy(self.fname, 'http://h:3128', True)
        r = wb2api.set_account_proxy(self.fname, '', False)
        self.assertTrue(r['changed'])
        self.assertFalse(r['proxy_configured'])
        doc = self._doc()
        self.assertNotIn('proxy_url', doc)
        self.assertNotIn('proxy_enabled', doc)
        # 凭证仍在
        self.assertEqual(doc['auth']['accessToken'], 'tok-' + UID)

    def test_enabled_with_url_required(self) -> None:
        """开关打开但没地址 = 不生效：不落任何代理键（上游也恒判直连）。"""
        r = wb2api.set_account_proxy(self.fname, '', True)
        self.assertFalse(r['proxy_enabled'])
        self.assertNotIn('proxy_url', self._doc())

    def test_idempotent(self) -> None:
        first = wb2api.set_account_proxy(self.fname, 'http://h:1', True)
        second = wb2api.set_account_proxy(self.fname, 'http://h:1', True)
        self.assertTrue(first['changed'])
        self.assertFalse(second['changed'], '重复保存不该再写一次文件')

    def test_shorthand_url_without_enabled_key(self) -> None:
        """存量文件只写了 proxy_url（缺 proxy_enabled）时按「已启用」口径处理。"""
        self.path.write_text(json.dumps(_auth_doc(proxy_url='http://h:9'),
                                        ensure_ascii=False), encoding='utf-8')
        rows = {a['uid']: a for a in wb2api.list_auth_accounts()}
        self.assertTrue(rows[UID]['proxy_enabled'], '缺键时应按地址非空判定为启用')
        # 只翻开关：地址保留
        r = wb2api.set_account_proxy(self.fname, None, False)
        self.assertFalse(r['proxy_enabled'])
        self.assertEqual(self._doc()['proxy_url'], 'http://h:9')

    def test_missing_file_raises(self) -> None:
        with self.assertRaises(ValueError):
            wb2api.set_account_proxy('workbuddy-nosuch.json', 'http://h:1', True)

    def test_illegal_filenames_rejected(self) -> None:
        for bad in ('../workbuddy-x.json', '/etc/passwd', 'other.json',
                    'workbuddy-x.txt'):
            with self.assertRaises(ValueError, msg=repr(bad)):
                wb2api.set_account_proxy(bad, 'http://h:1', True)

    def test_disabled_file_can_be_configured(self) -> None:
        """面板临时停用的账号（改名成 .json.disabled）也要能配代理。"""
        wb2api.set_account_disabled(self.fname, True)
        r = wb2api.set_account_proxy(self.fname + '.disabled', 'http://h:2', True)
        self.assertEqual(r['file'], self.fname + '.disabled')
        doc = json.loads((self.dir / (self.fname + '.disabled')).read_text(encoding='utf-8'))
        self.assertEqual(doc['proxy_url'], 'http://h:2')


class ProxyValidationTest(unittest.TestCase):
    """非法地址必须在保存时被拦下（上游是静默回落直连，看不出来）。"""

    def test_accepts_supported_schemes(self) -> None:
        for ok in ('http://h:1', 'https://user:pw@h:8443',
                   'socks5://h:1080', 'socks5h://h:1080'):
            self.assertEqual(wb2api.check_proxy_url(ok), ok)

    def test_rejects_unsupported_scheme(self) -> None:
        for bad in ('ftp://h:1', 'h:1080', '://x'):
            with self.assertRaises(ValueError, msg=repr(bad)):
                wb2api.check_proxy_url(bad)

    def test_rejects_missing_host(self) -> None:
        with self.assertRaises(ValueError):
            wb2api.check_proxy_url('http://')

    def test_rejects_bad_port(self) -> None:
        with self.assertRaises(ValueError):
            wb2api.check_proxy_url('http://h:notaport')

    def test_rejects_empty_and_control_chars(self) -> None:
        for bad in ('', '   ', 'http://h:1\r\nX: y', 'http://h:1\t/evil'):
            with self.assertRaises(ValueError, msg=repr(bad)):
                wb2api.check_proxy_url(bad)

    def test_trims_surrounding_whitespace(self) -> None:
        """从聊天/文档里粘贴过来的地址常带首尾空白/换行：裁掉是可以预期的。

        （内部的控制字符仍然拒绝 —— 见上一条；只裁首尾，不改中间。）
        """
        for raw, want in (('  http://h:1  ', 'http://h:1'),
                          ('http://h:1\n', 'http://h:1'),
                          ('\thttp://h:1', 'http://h:1')):
            self.assertEqual(wb2api.check_proxy_url(raw), want)

    def test_set_account_proxy_propagates_validation_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            d = Path(tmp)
            (d / 'workbuddy-u.json').write_text(json.dumps(_auth_doc('u')), encoding='utf-8')
            with mock.patch.object(config, 'AUTH_DIR', d):
                with self.assertRaises(ValueError):
                    wb2api.set_account_proxy('workbuddy-u.json', 'ftp://h:1', True)
                # 校验失败不得留下半截写入
                doc = json.loads((d / 'workbuddy-u.json').read_text(encoding='utf-8'))
                self.assertNotIn('proxy_url', doc)


class ProxyMaskTest(unittest.TestCase):
    """脱敏：只换密码，其余原样（含不可解析时原样返回）。"""

    def test_masks_password_only(self) -> None:
        self.assertEqual(wb2api.mask_proxy_url('http://user:pw@h:1080'),
                         'http://user:xxxxx@h:1080')
        self.assertEqual(wb2api.mask_proxy_url('socks5://u:p@h:1'),
                         'socks5://u:xxxxx@h:1')

    def test_no_password_unchanged(self) -> None:
        for same in ('http://user@h:1080', 'http://h:1080', 'socks5://h:1080', ''):
            self.assertEqual(wb2api.mask_proxy_url(same), same)

    def test_unparsable_returned_as_is(self) -> None:
        self.assertEqual(wb2api.mask_proxy_url('not a url'), 'not a url')
        self.assertEqual(wb2api.mask_proxy_url('http://'), 'http://')


class ProxyListFieldsTest(unittest.TestCase):
    """列表接口透出代理状态（脱敏），且不发明文地址。"""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        self._orig = config.AUTH_DIR
        config.AUTH_DIR = self.dir

    def tearDown(self) -> None:
        config.AUTH_DIR = self._orig
        try:
            self._tmp.cleanup()
        except PermissionError:
            pass

    def _row(self, uid: str) -> dict:
        return next(a for a in wb2api.list_auth_accounts() if a['uid'] == uid)

    def test_disabled_account_reports_no_proxy(self) -> None:
        (self.dir / 'workbuddy-a.json').write_text(
            json.dumps(_auth_doc('a')), encoding='utf-8')
        row = self._row('a')
        self.assertFalse(row['proxy_enabled'])
        self.assertFalse(row['proxy_configured'])
        self.assertEqual(row['proxy_url_masked'], '')

    def test_enabled_account_reports_masked_url(self) -> None:
        (self.dir / 'workbuddy-b.json').write_text(
            json.dumps(_auth_doc('b', proxy_url='http://user:secret@h:1080',
                                 proxy_enabled=True), ensure_ascii=False),
            encoding='utf-8')
        row = self._row('b')
        self.assertTrue(row['proxy_enabled'])
        self.assertTrue(row['proxy_configured'])
        self.assertEqual(row['proxy_url_masked'], 'http://user:xxxxx@h:1080')
        # 明文地址绝不能出现在列表响应里
        blob = json.dumps(row, ensure_ascii=False)
        self.assertNotIn('secret', blob, '列表接口泄漏了代理密码明文')

    def test_stopped_account_reports_configured_but_off(self) -> None:
        (self.dir / 'workbuddy-c.json').write_text(
            json.dumps(_auth_doc('c', proxy_url='http://h:1080',
                                 proxy_enabled=False), ensure_ascii=False),
            encoding='utf-8')
        row = self._row('c')
        self.assertFalse(row['proxy_enabled'])
        self.assertTrue(row['proxy_configured'])
        self.assertEqual(row['proxy_url_masked'], 'http://h:1080')


class ProxySurvivesReloginTest(unittest.TestCase):
    """重登（整体覆盖写）不能冲掉用户配好的代理。"""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.dir = Path(self._tmp.name)
        p = mock.patch.object(config, 'AUTH_DIR', self.dir)
        p.start()
        self.addCleanup(p.stop)

    def tearDown(self) -> None:
        try:
            self._tmp.cleanup()
        except PermissionError:
            pass

    def _relogin(self, uid: str) -> dict:
        target = self.dir / f'workbuddy-{uid}.json'
        tencent.write_auth_file({
            'uid': uid, 'access_token': 'new-token', 'refresh_token': 'r',
            'expires_at': 123, 'domain': '', 'realm': 'cn',
            'enterprise_id': '', 'nickname': 'n',
        })
        return json.loads(target.read_text(encoding='utf-8'))

    def test_proxy_survives_relogin(self) -> None:
        target = self.dir / 'workbuddy-u1.json'
        target.write_text(json.dumps({
            'account': {'uid': 'u1'},
            'auth': {'accessToken': 'old'},
            'proxy_url': 'http://user:pw@h:1080',
            'proxy_enabled': True,
        }, ensure_ascii=False), encoding='utf-8')
        doc = self._relogin('u1')
        self.assertEqual(doc['proxy_url'], 'http://user:pw@h:1080',
                         '重登把代理冲掉了 —— 出口 IP 会静默回到共用 IP')
        self.assertIs(doc['proxy_enabled'], True)
        self.assertEqual(doc['auth']['accessToken'], 'new-token')

    def test_stopped_proxy_stays_stopped_after_relogin(self) -> None:
        target = self.dir / 'workbuddy-u2.json'
        target.write_text(json.dumps({
            'account': {'uid': 'u2'}, 'auth': {'accessToken': 'old'},
            'proxy_url': 'http://h:1080', 'proxy_enabled': False,
        }, ensure_ascii=False), encoding='utf-8')
        doc = self._relogin('u2')
        self.assertIs(doc['proxy_enabled'], False, '停用状态被重登翻回启用了')

    def test_shorthand_url_defaults_to_enabled_after_relogin(self) -> None:
        target = self.dir / 'workbuddy-u3.json'
        target.write_text(json.dumps({
            'account': {'uid': 'u3'}, 'auth': {'accessToken': 'old'},
            'proxy_url': 'http://h:1080',
        }, ensure_ascii=False), encoding='utf-8')
        doc = self._relogin('u3')
        self.assertIs(doc['proxy_enabled'], True)

    def test_new_account_has_no_proxy_keys(self) -> None:
        doc = self._relogin('u4')
        self.assertNotIn('proxy_url', doc)
        self.assertNotIn('proxy_enabled', doc)


class ProxyEndpointHttpTest(unittest.TestCase):
    """走真实 HTTP 的代理设置端点（服务层单测覆盖不到路由里的校验与重载编排）。

    与 `test_auth_bypass.UserAdminHttpTest` 同一理由：路由层有自己的实现细节
    （参数类型校验、`reload` 编排、响应形状），只测服务函数会漏掉它们。
    """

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
            'users': [{'username': 'admin', 'role': 'admin',
                       'pwd_hash': _security.make_hash('TestPw123!')}],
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
        self.fname = 'workbuddy-httpproxy.json'
        (self.auth_dir / self.fname).write_text(
            json.dumps(_auth_doc('httpproxy')), encoding='utf-8')
        r = self.c.post('/api/login', json={'username': 'admin', 'password': 'TestPw123!'})
        self.assertEqual(r.status_code, 200, r.text)

    def _url(self) -> str:
        return f'/api/accounts/{self.fname}/proxy'

    def test_sets_proxy_without_reload(self) -> None:
        r = self.c.post(self._url(), json={
            'proxy_url': 'http://user:pw@h:1080', 'proxy_enabled': True,
            'reload': False,
        })
        self.assertEqual(r.status_code, 200, r.text)
        body = r.json()
        self.assertTrue(body['ok'])
        self.assertTrue(body['proxy_enabled'])
        self.assertTrue(body['changed'])
        self.assertEqual(body['proxy_url_masked'], 'http://user:xxxxx@h:1080')
        self.assertFalse(body['reload_triggered'])
        # 响应里不能出现明文密码
        self.assertNotIn('pw@', r.text)

    def test_invalid_proxy_returns_400(self) -> None:
        r = self.c.post(self._url(), json={
            'proxy_url': 'ftp://h:1', 'proxy_enabled': True, 'reload': False,
        })
        self.assertEqual(r.status_code, 400, r.text)

    def test_non_bool_enabled_returns_400(self) -> None:
        r = self.c.post(self._url(), json={
            'proxy_url': 'http://h:1', 'proxy_enabled': 'yes', 'reload': False,
        })
        self.assertEqual(r.status_code, 400, r.text)

    def test_clear_proxy(self) -> None:
        self.c.post(self._url(), json={
            'proxy_url': 'http://h:1', 'proxy_enabled': True, 'reload': False,
        })
        r = self.c.post(self._url(), json={
            'proxy_url': '', 'proxy_enabled': False, 'reload': False,
        })
        self.assertEqual(r.status_code, 200, r.text)
        self.assertFalse(r.json()['proxy_configured'])
        doc = json.loads((self.auth_dir / self.fname).read_text(encoding='utf-8'))
        self.assertNotIn('proxy_url', doc)

    def test_proxy_fields_in_account_list(self) -> None:
        self.c.post(self._url(), json={
            'proxy_url': 'socks5://h:1080', 'proxy_enabled': True, 'reload': False,
        })
        r = self.c.get('/api/accounts')
        self.assertEqual(r.status_code, 200, r.text)
        acct = next(a for a in r.json()['accounts'] if a['uid'] == 'httpproxy')
        self.assertTrue(acct['proxy_enabled'])
        self.assertEqual(acct['proxy_url_masked'], 'socks5://h:1080')


if __name__ == '__main__':
    unittest.main()
