from __future__ import annotations

import unittest

from jambo.modules.netdns import _decode_name, _decode_rdata, _encode_name


class DnsWireTests(unittest.TestCase):
    def test_name_round_trip(self) -> None:
        packet = _encode_name("www.example.com")
        self.assertEqual(packet, b"\x03www\x07example\x03com\x00")
        name, end = _decode_name(packet, 0)
        self.assertEqual(name, "www.example.com")
        self.assertEqual(end, len(packet))

    def test_compressed_name(self) -> None:
        # "example.com" at offset 0, then a pointer to it after "www".
        message = b"\x07example\x03com\x00" + b"\x03www\xc0\x00"
        name, end = _decode_name(message, 13)
        self.assertEqual(name, "www.example.com")
        self.assertEqual(end, 19)

    def test_txt_rdata(self) -> None:
        payload = b"\x0bv=spf1 -all"
        self.assertEqual(_decode_rdata(16, payload, b"", 0), "v=spf1 -all")

    def test_a_rdata(self) -> None:
        self.assertEqual(
            _decode_rdata(1, bytes([192, 0, 2, 1]), b"", 0), "192.0.2.1"
        )


if __name__ == "__main__":
    unittest.main()
