"""流式转发：多字节字符被切在两个 chunk 之间时不能丢字。

真实场景：上游把一段 JSON 分成网络块下发，块边界**任意**，可能正好落在
一个 UTF-8 多字节字符（中文 / emoji）的中间。逐块 `chunk.decode('utf-8',
errors='ignore')` 会把这半个字符直接丢掉 —— 因为不完整序列既不是合法 UTF-8、
也无法单独解码：

    '好'.encode() = b'\\xe5\\xa5\\xbd'
    块 A 以 b'\\xe5' 结尾 → decode(ignore) 丢它
    块 B 以 b'\\xa5\\xbd' 开头 → 开头那个续字节非法，也丢

后果分两类，取决于这一层是否**重建**响应：

  · **透传层**（`gateway._chat`、`playground`）：字节原样转发，
    客户端拿到的是完整的 —— 只有旁路统计（首字延迟）可能偏。影响很小。
  · **重建层**（`/v1/messages`、`/v1/responses`）：文本被重新编码后下发，
    丢字符就是**正文损坏** —— 用户会看到「你好世界」变成「你好世」这种凭空少字。

重建层的两个协议翻译层（anthropic / responses）一直有这个缺陷，修成**增量解码器**
（把不完整序列留在内部等下一块）。本文件把它们钉住。
"""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from fastapi.testclient import TestClient  # noqa: E402

from server import config, db, keysvc, security  # noqa: E402

TEXT = '你好世界'          # 每个字 3 字节，容易在中间被切开


def _sse(obj) -> bytes:
    return ('data: ' + json.dumps(obj, ensure_ascii=False) + '\n\n').encode()


def _chunks_with_split(text: str, model: str) -> list[bytes]:
    """构造一段流，并把其中一个多字节字符从中间切开。"""
    frames = b''.join([
        _sse({'id': 'c1', 'object': 'chat.completion.chunk', 'model': model,
              'choices': [{'index': 0, 'delta': {'role': 'assistant'}, 'finish_reason': None}]}),
        _sse({'id': 'c1', 'object': 'chat.completion.chunk', 'model': model,
              'choices': [{'index': 0, 'delta': {'content': text}, 'finish_reason': None}]}),
        _sse({'id': 'c1', 'object': 'chat.completion.chunk', 'model': model,
              'choices': [], 'usage': {'prompt_tokens': 1, 'completion_tokens': 1}}),
        b'data: [DONE]\n\n',
    ])
    # 在第一个汉字（3 字节）的第 1、2 字节之间切
    cut = frames.index(text[0].encode()) + 1
    assert frames[cut] & 0xC0 == 0x80, '切点应落在多字节序列内部'
    return [frames[:cut], frames[cut:]]


class _Resp:
    headers = {'content-type': 'text/event-stream'}
    status_code = 200

    def __init__(self, chunks):
        self._chunks = chunks

    async def aiter_bytes(self):
        for c in self._chunks:
            yield c

    async def aclose(self):
        return None

    async def aread(self):
        return b''.join(self._chunks)


class _Client:
    def __init__(self, chunks):
        self._chunks = chunks

    async def __aenter__(self):
        return self

    async def __aexit__(self, *a):
        return False

    def build_request(self, method, url, json=None, headers=None, **kw):  # noqa: A002
        return object()

    async def send(self, req, stream=False):
        return _Resp(self._chunks)

    async def aclose(self):
        return None


class _Base(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self._orig = (config.DB_PATH, config.USERS_FILE, config.STATIC_DIR)
        config.DB_PATH = Path(self._tmp.name) / 'mb.db'
        config.USERS_FILE = Path(self._tmp.name) / 'users.json'
        config.STATIC_DIR = Path(self._tmp.name) / 'no-static'
        db._conn = None
        db.connect()
        security.save_users({
            'secret': 'S', 'api_keys': [],
            'users': [{'username': 'admin', 'role': 'admin',
                       'pwd_hash': security.make_hash('pw')}],
        })
        from server.main import app
        self.client = TestClient(app)
        self.token = keysvc.create_key('t')['key']

    def tearDown(self) -> None:
        if db._conn is not None:
            db._conn.close()
        db._conn = None
        (config.DB_PATH, config.USERS_FILE, config.STATIC_DIR) = self._orig
        try:
            self._tmp.cleanup()
        except PermissionError:
            pass

    def _post(self, path: str, chunks: list[bytes], body: dict):
        fake = _Client(chunks)
        with mock.patch.object(config, 'http_client', lambda *a, **k: fake):
            return self.client.post(path, headers={'Authorization': f'Bearer {self.token}'},
                                    json=body)


class MultibyteStreamTest(_Base):
    def test_anthropic_stream_keeps_split_character(self) -> None:
        r = self._post('/v1/messages', _chunks_with_split(TEXT, 'glm-5.2'),
                       {'model': 'glm-5.2', 'max_tokens': 16, 'stream': True,
                        'messages': [{'role': 'user', 'content': 'hi'}]})
        self.assertIn(TEXT, r.text, 'Anthropic 翻译层丢字（切块边界落在汉字中间）')

    def test_responses_stream_keeps_split_character(self) -> None:
        r = self._post('/v1/responses', _chunks_with_split(TEXT, 'glm-5.2'),
                       {'model': 'glm-5.2', 'stream': True, 'input': 'hi'})
        self.assertIn(TEXT, r.text, 'Responses 翻译层丢字（切块边界落在汉字中间）')

    def test_chat_passthrough_keeps_split_character(self) -> None:
        """透传路径：字节完全一致，天然不会丢。"""
        chunks = _chunks_with_split(TEXT, 'glm-5.2')
        r = self._post('/v1/chat/completions', chunks,
                       {'model': 'glm-5.2', 'stream': True,
                        'messages': [{'role': 'user', 'content': 'hi'}]})
        self.assertEqual(r.content, b''.join(chunks))


if __name__ == '__main__':
    unittest.main()
