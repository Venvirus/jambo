from __future__ import annotations

import unittest
from unittest.mock import Mock, patch

from jambo.modules.offensive.domain import _certificates
from jambo.modules.offensive.ports import _banner


class ModuleTests(unittest.TestCase):
    def test_banner_returns_text_lines(self) -> None:
        sock = Mock()
        sock.__enter__ = Mock(return_value=sock)
        sock.__exit__ = Mock(return_value=False)
        sock.recv.return_value = b"HTTP/1.0 200 OK\r\nContent-Type: text/plain\r\n\r\n"

        with patch("jambo.modules.offensive.ports.socket.create_connection", return_value=sock):
            banner = _banner("example.com", 80, 1.0, 100)

        self.assertEqual(banner, "HTTP/1.0 200 OK\nContent-Type: text/plain")

    def test_certificate_name_count_uses_uncapped_count(self) -> None:
        response = Mock()
        response.json.return_value = [
            {"common_name": "a.example.com"},
            {"common_name": "b.example.com"},
            {"common_name": "c.example.com"},
        ]

        with patch("jambo.modules.offensive.domain.requests.get", return_value=response):
            data, error = _certificates("example.com", 3, 2)

        self.assertFalse(error)
        self.assertEqual(data["unique_name_count"], 3)
        self.assertEqual(len(data["unique_names"]), 2)


if __name__ == "__main__":
    unittest.main()
