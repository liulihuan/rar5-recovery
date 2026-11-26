"""解析层的单元测试：不依赖 hashcat，用真实输出样例验证。

运行：python -m unittest discover -s tests -v
"""
import os
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from server import hashcat as hc  # noqa: E402

SAMPLE_TEXT = """Session..........: rar5rec_ab12
Status...........: Running
Hash.Mode........: 13000 (RAR5)
Hash.Target......: $rar5$16$abcdef
Time.Started.....: Thu Nov 26 13:40:46 2026 (2 secs)
Time.Estimated...: Thu Nov 26 15:40:46 2026 (1 hour, 59 mins)
Guess.Mask.......: ?1?1?1?1 [36]
Guess.Queue......: 1/1 (100.00%)
Speed.#1.........:    18234 H/s (12.34ms) @ Accel:32 Loops:8 Thr:256 Vec:1
Recovered........: 0/1 (0.00%) Digests
Progress.........: 36128/1679616 (2.15%)
"""

SAMPLE_JSON = (
    '{"session":"rar5rec","hash_mode":13000,"status":3,'
    '"progress":[36128,1679616],"recovered_hashes":[0,1],'
    '"devices":[{"device_id":1,"device_name":"NVIDIA GeForce RTX 5070","speed":18234}]}'
)


class TestCommand(unittest.TestCase):
    def base(self, **kw):
        cfg = {"hashcat_path": "hashcat.exe", "mode": 13000, "workload": 2}
        cfg.update(kw)
        return cfg

    def test_mask_simple(self):
        cfg = self.base(
            attack="mask",
            mask="?1?1?1?1",
            custom_charset="?l?d",
            increment=True,
            length_min=4,
            length_max=8,
        )
        cmd = hc.build_command(cfg, "hash.txt", "pot")
        # 位置参数顺序：哈希文件必须在掩码之前
        self.assertLess(cmd.index("hash.txt"), cmd.index("?1?1?1?1"))
        self.assertIn("-1", cmd)
        self.assertEqual(cmd[cmd.index("-1") + 1], "?l?d")
        self.assertIn("--increment-min", cmd)
        self.assertIn("4", cmd)
        self.assertEqual(cmd[-1], "?1?1?1?1")

    def test_dict_with_rules(self):
        cfg = self.base(attack="dict", wordlist="rockyou.txt", rules="best64.rule")
        cmd = hc.build_command(cfg, "h", "pot")
        self.assertIn("-a", cmd)
        self.assertEqual(cmd[cmd.index("-a") + 1], "0")
        self.assertLess(cmd.index("h"), cmd.index("rockyou.txt"))
        self.assertLess(cmd.index("best64.rule"), cmd.index("h"))

    def test_hybrid(self):
        cfg = self.base(attack="hybrid", wordlist="w.txt", hybrid_mask="?d?d")
        cmd = hc.build_command(cfg, "h", "pot")
        self.assertEqual(cmd[cmd.index("-a") + 1], "6")
        self.assertEqual(cmd[-1], "?d?d")

    def test_show(self):
        cmd = hc.show_command(self.base(), "h", "pot")
        self.assertIn("--show", cmd)
        self.assertEqual(cmd[-1], "h")


class TestParsing(unittest.TestCase):
    def test_text_status(self):
        info = {}
        for line in SAMPLE_TEXT.splitlines():
            got = hc.parse_status_text(line)
            if got:
                info.update(got)
        self.assertEqual(info["speed"], 18234)
        self.assertEqual(info["progress_cur"], 36128)
        self.assertEqual(info["progress_total"], 1679616)
        self.assertEqual(info["recovered"], 0)
        self.assertEqual(info["recovered_total"], 1)
        self.assertEqual(info["status"], "running")

    def test_json_status(self):
        info = hc.parse_status_json(SAMPLE_JSON)
        self.assertEqual(info["status"], "running")
        self.assertEqual(info["speed"], 18234)
        self.assertEqual(info["progress_total"], 1679616)
        self.assertEqual(info["device_name"], "NVIDIA GeForce RTX 5070")

    def test_show_output(self):
        text = "$rar5$16$abcdef0123$deadbeef:MyP@ss:with:colon\n"
        self.assertEqual(hc.parse_show_output(text), "MyP@ss:with:colon")

    def test_show_empty(self):
        self.assertIsNone(hc.parse_show_output("No hashes loaded.\n"))

    def test_keyspace(self):
        # 4 位、小写+数字 = 36^4
        self.assertEqual(hc.mask_keyspace(["?l", "?d"], 4), 36 ** 4)
        # 4~5 位
        self.assertEqual(hc.mask_keyspace(["?d"], 4, 5), 10 ** 4 + 10 ** 5)


if __name__ == "__main__":
    unittest.main()
