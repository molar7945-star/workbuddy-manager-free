"""流量监听隔离标记（gateway.mark_mirror_source）的守卫。

背景：原伪装 VPS 的 new-api（shvps）访问 manager 来源是 127.0.0.1；另一个 new-api
实例（shvps-na2，30001）经 docker-proxy 进来来源是 10.99.0.1。只有 127.0.0.1 的
请求体打 `wb_mirror=1` 标记，宿主 zptap 带 --require-field wb_mirror=1 只投递带标记
的请求 → 30001 那路流量不进 mirror。
"""
from __future__ import annotations

import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from server.routers import gateway  # noqa: E402


class MirrorMarkTest(unittest.TestCase):
    def test_original_vps_ip_marked(self) -> None:
        body = {'model': 'cn:x', 'messages': []}
        gateway.mark_mirror_source('127.0.0.1', body)
        self.assertEqual(body.get(gateway.MIRROR_MARK_FIELD), gateway.MIRROR_MARK_VALUE)

    def test_other_ip_not_marked(self) -> None:
        body = {'model': 'cn:x', 'messages': []}
        gateway.mark_mirror_source('10.99.0.1', body)
        self.assertNotIn(gateway.MIRROR_MARK_FIELD, body)

    def test_non_dict_payload_safe(self) -> None:
        gateway.mark_mirror_source('127.0.0.1', None)  # 不应抛错


if __name__ == '__main__':
    unittest.main()
