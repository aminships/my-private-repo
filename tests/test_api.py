import base64
import unittest

from vpnslots.api import (
    RelayCandidate,
    decode_config,
    fetch_candidates,
    parse_config,
    parse_row,
    parse_rows,
    rank_candidates,
)

CONFIG = """client
dev tun
proto tcp
remote 198.51.100.10 443
dhcp-option DNS 1.1.1.1
<ca></ca>
"""


def row(ip="198.51.100.10", country="JP", ping="42", speed="10000000", b64=None):
    b64 = b64 if b64 is not None else base64.b64encode(CONFIG.encode()).decode()
    return f"vpn{ip},{ip},100,{ping},{speed},Japan,{country},0,0,0,0,0,op,msg,{b64}"


class ApiTests(unittest.TestCase):
    def test_parse_row_and_config(self):
        candidate = parse_row(row().split(","))
        self.assertEqual(candidate.ip, "198.51.100.10")
        self.assertEqual(candidate.country, "JP")
        self.assertEqual(candidate.remote_port, 443)
        self.assertEqual(candidate.protocol, "tcp")
        self.assertEqual(candidate.dns, ["1.1.1.1"])
        self.assertEqual(candidate.fingerprint, "198.51.100.10:443/JP")

    def test_decode_invalid(self):
        self.assertEqual(decode_config("!!!"), "")
        self.assertEqual(parse_config("")[1], 0)

    def test_strict_country_filter(self):
        raw = "\n".join([row(country="JP"), row(ip="203.0.113.2", country="US")])
        jp = fetch_candidates("JP", raw=raw)
        self.assertEqual([c.country for c in jp], ["JP"])
        self.assertEqual(fetch_candidates("CA", raw=raw), [])

    def test_rank_excludes_bans(self):
        candidates = [
            RelayCandidate("a", "1.1.1.1", "JP", "Japan", 50, 1, 1, 1, "", "", CONFIG, remote_port=443),
            RelayCandidate("b", "2.2.2.2", "JP", "Japan", 10, 1, 1, 1, "", "", CONFIG, remote_port=443),
        ]
        ranked = rank_candidates(candidates, banned={"1.1.1.1:443/JP"})
        self.assertEqual([c.ip for c in ranked], ["2.2.2.2"])

    def test_rows_skip_headers_and_bad_lines(self):
        raw = "*vpn_servers\n# comment\n" + row() + "\nshort,line"
        self.assertEqual(len(parse_rows(raw)), 1)

    def test_malformed_non_finite_numbers_do_not_crash_fetch(self):
        raw = "\n".join([
            row(ip="198.51.100.1", ping="1e309"),
            row(ip="198.51.100.2", speed="inf"),
            row(ip="198.51.100.3"),
            row(ip="198.51.1004"),
        ])
        # The score field is the third field; exercise nan and overflow there.
        raw = raw.replace("vpn198.51.100.3,198.51.100.3,100,", "vpn198.51.100.3,198.51.100.3,nan,")
        raw = raw.replace("vpn198.51.1004,198.51.1004,100,", "vpn198.51.1004,198.51.1004,1e999,")
        candidates = fetch_candidates("JP", raw=raw)
        self.assertEqual(
            [c.ip for c in candidates],
            ["198.51.100.3", "198.51.1004"],
        )
        self.assertEqual([c.score for c in candidates], [-1, -1])


if __name__ == "__main__":
    unittest.main()
