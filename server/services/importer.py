"""账号 Token 导入：只收一条有效 accessToken，其余信息向上游核实后落盘。

为什么要有这条路
----------------
扫码登录（`tencent.start_login` / `poll_login`）要求用户手里有一台能打开腾讯
授权页的设备。但账号凭据其实一直就躺在本地：WorkBuddy 桌面端、WorkDaddy 这类
增强工具都会把 `{account, auth}` 形式的登录态存下来（后者还能整份导出）。用户
已经把凭据拿到手了，再让他扫一遍码纯属多余。

因此这里做「**只交必要数据**」的导入：调用方给一条 accessToken 就够了，其余
（uid / 昵称 / 有效期 / 版本）全部由本地解 JWT + 向上游 `/v2/plugin/login/account`
核实得到，**不接受调用方自报**。第三方导出文件里那些用不上的字段
（exportType / uin / phoneNumber / scope …）只会被忽略，不会污染 auth 文件。

三条不变量
----------
1. **有效期只认 JWT 的 exp**，不认外部 JSON 里的 expiresAt。第三方导出的
   expiresAt 单位可能是毫秒（WorkDaddy 就是），照抄会让上游算出公元五万年的
   过期时间，于是 token 到期也不刷新，直到 401 才发现。
2. **uid 只认上游核实结果**。它是文件名的一部分（`workbuddy-<uid>.json`），
   也是上游账号池的键；来自外部 JSON 的 uid 未经核实，既可能拼错也可能带
   路径字符。
3. **凭据只进文件、不进响应**。导入结果里不出现 accessToken / refreshToken，
   与列表接口对代理地址的处理同一口径。

refresh token 是可选但强烈建议：没有它，账号在 accessToken 到期后无法续期，
届时要重新导入一次。给了就会一并落盘，并在 accessToken 已过期时**先续期再核实**。
"""
from __future__ import annotations

import base64
import json
import re
import time
from typing import Any
from urllib.parse import urlsplit

from .. import config
from . import tencent
from .realm import CN, GLOBAL, Realm, chat_base, has_global_domain
from .realm import headers as realm_headers

# 单次导入的内容上限。整份多账号导出通常几十 KB；给到 2 MB 是防「误粘贴了
# 一个巨大的日志文件」把 JSON 解析拖住，而不是限制正常用法。
MAX_TEXT_BYTES = 2 * 1024 * 1024

# 单次最多导入的账号数。批量导入是人工操作，超过这个量级多半是粘错了文件；
# 直接拒绝比静默截断更安全（截断会让用户以为全导进去了）。
MAX_ACCOUNTS = 50

# accessToken 距到期不足这么多秒就先续期，避免「导入成功、下一次请求就 401」。
CLOCK_SKEW = 60

# JWT 形态（三段 base64url）。用于「粘贴的是夹在文字里的令牌」时的兜底提取。
_JWT_RE = re.compile(r'eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}')

# 各种导出格式里 token 的常见键名（按顺序取第一个非空）。
_ACCESS_KEYS = ('accessToken', 'access_token', 'access-token')
_REFRESH_KEYS = ('refreshToken', 'refresh_token', 'refresh-token')


class ImportFailure(Exception):
    """单个账号导入失败（消息直接给界面看）。

    `status` 是建议的 HTTP 状态码：凭据本身有问题用 400，上游不可达 / 异常用 502。
    路由层据此决定「这是用户填错了」还是「这是上游的问题」。
    """

    def __init__(self, message: str, status: int = 400) -> None:
        super().__init__(message)
        self.status = status


# ── JWT 本地解析 ──────────────────────────────────────────────

def jwt_payload(token: str) -> dict:
    """解出 JWT 载荷（纯本地 base64，不发网络请求）。解不出返回空 dict。

    只用于读取 iss / exp / typ 这类**展示与派生**信息；令牌是否真的有效一律
    以上游核实为准——本地解码不做签名校验，伪造的 JWT 也能解出载荷。
    """
    try:
        parts = (token or '').split('.')
        if len(parts) < 2 or not parts[1]:
            return {}
        body = parts[1] + '=' * (-len(parts[1]) % 4)
        data = json.loads(base64.urlsafe_b64decode(body))
        return data if isinstance(data, dict) else {}
    except Exception:  # noqa: BLE001
        return {}


def _issuer_host(token: str) -> str:
    """JWT issuer 的主机名（`https://www.workbuddy.cn/auth/realms/copilot` → 域名）。"""
    iss = str(jwt_payload(token).get('iss') or '')
    try:
        return (urlsplit(iss).hostname or '').lower()
    except ValueError:
        return ''


def token_kind(token: str) -> str:
    """区分 access / refresh token。

    Keycloak 签发的两种令牌形状完全相同（同一 issuer、同一 audience），只有
    载荷里的 `typ` 不同：access 是 `Bearer`，offline refresh 是 `Offline`。
    这个判据用于「用户只粘了一条纯文本令牌」时决定把它当哪一种用——粘错方向
    不该报错，只是拿不到 refresh 能力。
    """
    typ = str(jwt_payload(token).get('typ') or '').lower()
    if typ == 'offline':
        return 'refresh'
    if typ == 'bearer':
        return 'access'
    return 'unknown'


def token_expiry(token: str) -> int:
    """JWT 的 exp（Unix 秒）；解不出返回 0。"""
    try:
        return int(jwt_payload(token).get('exp') or 0)
    except (TypeError, ValueError):
        return 0


def _looks_like_token(text: str) -> bool:
    """是不是一段可用的令牌文本（不含空白、带点、够长）。"""
    s = text.strip().strip('"\'')
    return bool(s) and len(s) >= 32 and ' ' not in s and '\n' not in s and '.' in s


# ── 从调用方给的内容里提取凭据 ────────────────────────────────

def _first_str(node: dict, keys: tuple[str, ...]) -> str:
    for key in keys:
        v = node.get(key)
        if isinstance(v, str) and v.strip():
            return v.strip()
    return ''


def _entry_from_node(node: dict) -> dict | None:
    """从一个「账号对象」里取凭据，兼容两种形态：

      {"auth": {"accessToken": …}, "account": {"uid": …}}   嵌套形（导出 / 本面板）
      {"accessToken": …, "uid": …}                          扁平形（手写 auth 文件）

    取不到 accessToken 或 refreshToken 的对象返回 None（不是账号对象）。
    """
    auth = node.get('auth') if isinstance(node.get('auth'), dict) else node
    acct = node.get('account') if isinstance(node.get('account'), dict) else {}

    access = _first_str(auth, _ACCESS_KEYS)
    if not access and auth is not node:
        # auth 段在、但令牌写在顶层：退回顶层再找一次
        access = _first_str(node, _ACCESS_KEYS)
        if access:
            auth = node
    refresh = _first_str(auth, _REFRESH_KEYS) or _first_str(node, _REFRESH_KEYS)
    if not access and not refresh:
        return None
    return {
        'access_token': access,
        'refresh_token': refresh,
        'nickname': str(acct.get('nickname') or node.get('nickname') or ''),
        'uid_hint': str(acct.get('uid') or node.get('uid') or ''),
        'enterprise_id': str(acct.get('enterpriseId') or acct.get('enterprise_id') or ''),
        'domain': str(auth.get('domain') or node.get('domain') or ''),
    }


def _walk_entries(node: Any, out: list[dict], depth: int = 0) -> None:
    """在任意 JSON 结构里递归找账号对象（父节点先于子节点，去重时父节点胜出）。

    先看父节点是因为导出的形态是
    `{"account": {…}, "auth": {"accessToken": …}}` —— 父节点能同时拿到
    uid / nickname 与 token；子节点 `auth` 只有 token，信息更少。
    """
    if depth > 8:
        return
    if isinstance(node, list):
        for item in node:
            _walk_entries(item, out, depth + 1)
        return
    if not isinstance(node, dict):
        return
    entry = _entry_from_node(node)
    if entry:
        out.append(entry)
    for value in node.values():
        if isinstance(value, (dict, list)):
            _walk_entries(value, out, depth + 1)


def _dedupe(entries: list[dict]) -> list[dict]:
    """按令牌去重，保留先出现的那个（信息更全的父节点）。"""
    seen: set[str] = set()
    out: list[dict] = []
    for e in entries:
        key = e['access_token'] or e['refresh_token']
        if key in seen:
            continue
        seen.add(key)
        out.append(e)
    return out


def parse_credentials(text: str = '', access_token: str = '',
                      refresh_token: str = '') -> list[dict]:
    """把调用方给的内容解析成账号条目列表。解析不出返回空列表（由调用方报错）。

    接受四种输入，越靠前越准：

      1. 显式 `access_token`（+ 可选 `refresh_token`）—— API 调用方的正路；
      2. 整份账号导出 JSON（`{"accounts": [...]}`）—— 第三方工具的导出文件；
      3. 单个账号对象（`{"auth": {…}, "account": {…}}`）—— 本面板的 auth 文件；
      4. 纯文本令牌（可带 `Bearer ` 前缀、引号或多余换行）。

    第 4 种会按 JWT 的 `typ` 判断是 access 还是 refresh：粘成 refresh token
    也能用（先续期换 access），不会静默失效。
    """
    raw_access = (access_token or '').strip()
    if raw_access:
        return [{
            'access_token': raw_access,
            'refresh_token': (refresh_token or '').strip(),
            'nickname': '', 'uid_hint': '', 'enterprise_id': '', 'domain': '',
        }]

    raw = (text or '').strip()
    if not raw:
        return []
    if len(raw.encode('utf-8')) > MAX_TEXT_BYTES:
        raise ValueError(
            f'导入内容过大（超过 {MAX_TEXT_BYTES // 1024 // 1024} MB）。'
            f'请只粘贴令牌或单份账号导出，不要粘贴整份日志。'
        )

    # JSON：覆盖 2 / 3 两种形态。解析失败不立刻报错——可能只是「带引号的纯令牌」。
    if raw[:1] in '{[':
        try:
            doc = json.loads(raw)
        except json.JSONDecodeError:
            doc = None
        if doc is not None:
            entries: list[dict] = []
            _walk_entries(doc, entries)
            return _dedupe(entries)

    # 纯文本：先按行切，找不到再正则扫 JWT（令牌可能夹在一句话里）。
    for line in (ln.strip().strip('"\'') for ln in raw.splitlines() if ln.strip()):
        if line.lower().startswith('bearer '):
            line = line[7:].strip()
        if _looks_like_token(line):
            return [_single_token_entry(line)]
    found = _JWT_RE.findall(raw)
    if found:
        return [_single_token_entry(found[0])]
    return []


def _single_token_entry(token: str) -> dict:
    """把一条裸令牌包装成条目：按 typ 放进制服或 refresh 位。"""
    is_refresh = token_kind(token) == 'refresh'
    return {
        'access_token': '' if is_refresh else token,
        'refresh_token': token if is_refresh else '',
        'nickname': '', 'uid_hint': '', 'enterprise_id': '', 'domain': '',
    }


# ── 上游交互 ─────────────────────────────────────────────────

def pick_realm(hint: str | None, issuer_host: str = '', domain: str = '') -> Realm:
    """决定账号版本。优先级：显式 hint > issuer 主机名 / auth.domain 的域名后缀。

    用原始推断而不是 `realm_of`（含逃生门）：落盘要写账号**真实**版本，否则
    一旦 global.enabled=false，国际版账号会被永久写成 cn（上游 BackfillRealm
    的注释专门警告过这一点，`write_auth_file` 也同口径）。
    """
    h = (hint or '').strip().lower()
    if h in ('cn', 'global'):
        return h  # type: ignore[return-value]
    if has_global_domain(domain) or has_global_domain(issuer_host):
        return GLOBAL
    return CN


def _parse_envelope(resp: Any) -> tuple[int, str, Any]:
    """腾讯统一信封 → (code, msg, data)。非 JSON 响应（APISIX 拦截页）code 取状态码。"""
    try:
        env = resp.json()
    except Exception:  # noqa: BLE001
        return resp.status_code, '', None
    if isinstance(env, dict) and 'code' in env:
        return int(env.get('code', -1)), str(env.get('msg') or ''), env.get('data')
    return resp.status_code, '', env


async def refresh_tokens(refresh_token: str, realm: Realm) -> dict:
    """用 refresh token 换一对新令牌。

    **不带 Authorization**：对齐上游 RefreshHeaders（其 CommonHeaders 不含
    Authorization）。带上一条已过期的 Bearer 反而可能被 APISIX 在鉴权层直接
    401，请求根本到不了 refresh 处理器。
    """
    if not refresh_token:
        raise ImportFailure('缺少 refresh token，无法续期；请重新登录后导出新的凭据')
    headers = realm_headers(realm)
    headers['X-Refresh-Token'] = refresh_token
    headers['X-Auth-Refresh-Source'] = 'plugin'
    try:
        async with config.http_client(config.TENCENT_TIMEOUT, connect=5) as client:
            resp = await client.post(
                f'{chat_base(realm)}/v2/plugin/auth/token/refresh', headers=headers,
            )
    except Exception as exc:  # noqa: BLE001
        raise ImportFailure(f'续期请求失败：{exc}', status=502) from exc

    code, msg, data = _parse_envelope(resp)
    if resp.status_code == 401 or code == 12153:
        raise ImportFailure(
            'refresh token 已失效（12153），无法续期；请重新登录后导出新的凭据'
        )
    if code != 0 or not isinstance(data, dict) or not data.get('accessToken'):
        raise ImportFailure(
            f'续期失败：{code} {msg}'.strip(),
            status=502 if resp.status_code >= 500 else 400,
        )
    access = str(data['accessToken'])
    expires_in = int(data.get('expiresIn') or 0)
    return {
        'access_token': access,
        'refresh_token': str(data.get('refreshToken') or refresh_token),
        # exp 优先从新令牌解（最权威）；解不出才用 expiresIn 推算
        'expires_at': token_expiry(access) or int(time.time()) + expires_in,
        'domain': str(data.get('domain') or ''),
    }


async def fetch_login_account(access_token: str, realm: Realm) -> dict:
    """向上游核实令牌并取回账号信息（uid / nickname）。

    两个候选端点（按序尝试）：
      1. `/v2/plugin/account` —— 直接按 Bearer 返回完整身份（uid / nickname / uin）。
      2. `/v2/plugin/login/account` —— 扫码流程用的旧端点。上游现在对「非 state
         登录会话」的凭据一律回 12151「not choose login account」（实测 2026-12-30：
         两个域名、带不带 X-Device-Token 都是），只作回退保留。

    错误分档：401 = 令牌无效 / 过期（用户可修）；5xx / 网络 = 上游暂时不可用
    （重试即可）。两者的处理方式完全不同，不能混成一句话。
    """
    headers = realm_headers(realm, access_token)
    tried: list[str] = []
    try:
        async with config.http_client(config.TENCENT_TIMEOUT, connect=5) as client:
            for path in ('/v2/plugin/account', '/v2/plugin/login/account'):
                resp = await client.get(f'{chat_base(realm)}{path}', headers=headers)
                if resp.status_code == 401:
                    raise ImportFailure(
                        'token 无效或已过期，请在客户端重新登录后导出新的令牌')
                if resp.status_code >= 500:
                    raise ImportFailure(
                        f'腾讯接口暂时不可用（HTTP {resp.status_code}），请稍后重试',
                        status=502,
                    )
                code, msg, data = _parse_envelope(resp)
                if code == 0 and isinstance(data, dict) and data.get('uid'):
                    return data
                tried.append(f'{path} → {code} {msg}'.strip())
    except ImportFailure:
        raise
    except Exception as exc:  # noqa: BLE001
        raise ImportFailure(f'校验令牌时无法连接腾讯接口：{exc}', status=502) from exc
    raise ImportFailure('校验失败：' + '；'.join(tried))


# ── 单个 / 批量导入 ──────────────────────────────────────────

def _revive_if_disabled(uid: str) -> bool:
    """账号此前被面板「临时禁用」时，把文件名改回来（返回是否发生过改名）。

    禁用是**改文件名**（`workbuddy-<uid>.json.disabled`），上游因此不再加载它。
    如果导入时不管这件事，`write_auth_file` 会新写一个同 uid 的 `.json`，于是
    目录里同时存在启用 / 禁用两份、账号列表出现两条同 uid 的记录。

    导入的语义是「我要用这个账号」，所以这里先恢复原名再写——凭证仍由
    `write_auth_file` 保留旧文件里的 device_token / 代理配置，不会丢设置。
    """
    if not re.fullmatch(r'[0-9A-Za-z_-]{1,80}', uid):
        return False
    enabled = config.AUTH_DIR / f'workbuddy-{uid}.json'
    disabled = config.AUTH_DIR / f'workbuddy-{uid}.json.disabled'
    if enabled.exists() or not disabled.exists():
        return False
    try:
        disabled.rename(enabled)
        return True
    except OSError:
        # 改名失败（权限 / 并发）：不阻断导入，交给后面的写文件报出真实原因
        return False


async def import_one(entry: dict, realm_hint: str | None = None,
                     verify: bool = True) -> dict:
    """导入一个账号：解析 → （必要时续期）→ 核实 → 原子落盘。

    返回的 dict **不含任何令牌**（只有 uid 等展示字段），前端与日志都不会
    因此泄露凭据。
    """
    access = str(entry.get('access_token') or '').strip()
    refresh = str(entry.get('refresh_token') or '').strip()
    domain = str(entry.get('domain') or '').strip()
    if not access and not refresh:
        raise ImportFailure('这条记录里没有可用的 accessToken')

    realm = pick_realm(realm_hint, _issuer_host(access or refresh), domain)
    expires_at = token_expiry(access) if access else 0

    # 三种情况都要先续期，否则后面的核实必然 401、用户会以为令牌坏了：
    #   · 只有 refresh token（没有 access）—— 先换一对新的；
    #   · access 已过期或即将过期；
    #   · access 解不出 exp —— 上游对 expiresAt<=0 判「需要刷新」，而刷新要
    #     refresh token，没有就在每次调度前失败，等于账号不可用。
    needs_refresh = (not access
                     or (expires_at and expires_at <= time.time() + CLOCK_SKEW)
                     or (not expires_at and bool(refresh)))
    if needs_refresh:
        renewed = await refresh_tokens(refresh, realm)
        access = renewed['access_token']
        refresh = renewed['refresh_token']
        expires_at = renewed['expires_at']
        domain = domain or renewed['domain']
    if not expires_at:
        raise ImportFailure(
            '这条令牌解不出有效期，且没有 refresh token 可以续期。'
            '请使用客户端导出的完整凭据（含 refreshToken）'
        )

    if verify:
        info = await fetch_login_account(access, realm)
        uid = str(info.get('uid') or '')
        # 昵称取上游核实值（形如 `192****2802`）：与扫码添加落盘的口径一致，
        # 也避免把第三方导出里的完整手机号写进 auth 文件。
        nickname = str(info.get('nickname') or '')
    else:
        uid = str(entry.get('uid_hint') or jwt_payload(access).get('sub') or '')
        nickname = str(entry.get('nickname') or '')
    if not uid:
        raise ImportFailure('上游没有返回 uid，无法确定账号身份')

    if not domain:
        domain = _issuer_host(access)
    revived = _revive_if_disabled(uid)
    filename, existed = tencent.write_auth_file({
        'uid': uid,
        'nickname': nickname,
        'enterprise_id': str(entry.get('enterprise_id') or ''),
        'access_token': access,
        'refresh_token': refresh,
        'expires_at': expires_at,
        'domain': domain,
        'realm': realm,
    })
    return {
        'uid': uid,
        'nickname': nickname,
        'file': filename,
        'updated': existed,
        # 导入把此前「临时禁用」的账号恢复成了启用状态（见 _revive_if_disabled）
        'revived': revived,
        'expires_at': expires_at,
        'realm': realm,
    }


def _failure(entry: dict, message: str, status: int) -> dict:
    """失败的条目：只回可展示的定位信息，绝不回令牌。"""
    return {
        'uid': str(entry.get('uid_hint') or '')[:12],
        'nickname': str(entry.get('nickname') or ''),
        'error': message,
        'status': status,
    }


async def import_accounts(entries: list[dict], realm: str | None = None,
                          verify: bool = True) -> dict:
    """逐个导入，单个失败不影响其它。返回 {imported, failed}。

    `failed` 里带用户可读的原因——批量导入时用户需要知道「哪一条不行、
    为什么」，而不是一个笼统的失败。
    """
    if len(entries) > MAX_ACCOUNTS:
        raise ValueError(
            f'一次最多导入 {MAX_ACCOUNTS} 个账号（本次 {len(entries)} 个）。'
            f'请分批导入，或检查是否粘错了文件。'
        )

    imported: list[dict] = []
    failed: list[dict] = []
    for entry in entries:
        try:
            imported.append(await import_one(entry, realm, verify=verify))
        except ImportFailure as exc:
            failed.append(_failure(entry, str(exc), exc.status))
        except ValueError as exc:
            # write_auth_file 的 uid 形态校验（uid 来自上游，属数据异常）
            failed.append(_failure(entry, str(exc), 400))
        except OSError as exc:
            # 目录权限 / 磁盘满：这是部署问题，不是凭据问题，措辞要指得准
            failed.append(_failure(
                entry, f'写入账号文件失败：{exc}（请检查 auths 目录权限）', 500,
            ))
    return {'imported': imported, 'failed': failed}
