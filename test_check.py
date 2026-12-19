import ast
import runpy
import types
import unittest
from unittest.mock import patch

m = runpy.run_path("ux-netcheck.py")
v = m["ctstats"].__globals__


class Test(unittest.TestCase):
    def test_py38(self):
        with open("ux-netcheck.py") as f:
            ast.parse(f.read(), feature_version=8)

    def test_conntrack(self):
        text = "entries drop early_drop insert_failed\n00000020 00000002 0000000a 00000001\n00000020 00000001 00000000 00000002"
        with patch.dict(v, read=lambda _: text):
            self.assertEqual(
                m["ctstats"](),
                {"ct.drop": 3, "ct.early_drop": 10, "ct.insert_failed": 3},
            )

    def test_conntrack_no_proc(self):
        with (
            patch.dict(
                v,
                read=lambda _: "",
                run=lambda *args: (
                    "cpu=0 drop=10 early_drop=2\ncpu=1 drop=3 early_drop=0"
                ),
            ),
            patch("shutil.which", return_value="conntrack"),
        ):
            self.assertEqual(m["ctstats"](), {"ct.drop": 13, "ct.early_drop": 2})

    def test_totals(self):
        a = (
            1.0,
            dict(rx_bytes=4, rx_packets=20),
            {},
            {0: (100, 0, 0, 0, 0)},
            {"cpu0.drop": 1},
        )
        b = (
            3.0,
            dict(rx_bytes=1500000004, rx_packets=40),
            {"ct.count": 95, "ct.max": 100},
            {0: (300, 0, 10, 160, 0)},
            {"cpu0.drop": 5},
        )
        r, d, c = m["analyze"](a, b)
        self.assertEqual(r, {"rx_Gbps": 6.0, "rx_pps": 10, "ct_pct": 95.0})
        self.assertEqual(c["softirq"], (80, 0))
        self.assertEqual(d["softnet.drop"], 4)
        self.assertEqual(len(m["warnings"](d, r, {})), 2)

    def test_no_values(self):
        s = (2, {}, {}, {}, {})
        self.assertEqual(m["analyze"](s, s), ({}, {}, {}))

    def test_resets(self):
        self.assertEqual(m["diff"]({"a": 3, "b": 5}, {"a": 1, "b": 8}), {"b": 3})

    def test_no_payload(self):
        logs = []
        rec = types.SimpleNamespace(
            returncode=0,
            stdout="2026-12-19T17:17:30+0000 example kernel: nf_conntrack: table full, dropping packet. PRIVATE",
        )
        with (
            patch("shutil.which", return_value="journalctl"),
            patch.dict(v, run=lambda *a, **kw: "ok"),
            patch("subprocess.run", return_value=rec),
        ):
            m["kernel_events"](logs.append, 24)
        self.assertIn("2026-12-19T17:17Z conntrack full x1", logs)
        self.assertNotIn("PRIVATE", str(logs))

    def test_nic(self):
        with patch.dict(
            v,
            run=lambda *a: (
                " rx_queue_3_packets: 120\n rx_no_buffer_count: 7\n mac_addr: 333\n"
            ),
        ):
            self.assertEqual(
                m["nicstats"]("eth0"),
                {"rx_queue_3_packets": 120, "rx_no_buffer_count": 7},
            )

    def test_comparison(self):
        logs = []
        with (
            patch("shutil.which", return_value="ping"),
            patch(
                "subprocess.run",
                return_value=types.SimpleNamespace(
                    stdout="3 packets transmitted, 2 received"
                ),
            ) as runner,
        ):
            m["compare"](
                logs.append,
                ["192.0.2.10", "192.0.2.11"],
                {"192.0.2.10": "192.0.2.1", "192.0.2.11": "192.0.2.1"},
                "198.51.100.1",
            )
            self.assertEqual(runner.call_count, 4)
            self.assertTrue(all("2/3" in line for line in logs))

    def test_icmp_disabled(self):
        with patch("subprocess.run") as runner:
            m["compare"](print, [], {}, "198.51.100.1")
            runner.assert_not_called()


if __name__ == "__main__":
    unittest.main()
