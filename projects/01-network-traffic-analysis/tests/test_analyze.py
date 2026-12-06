
import unittest
import tempfile
from pathlib import Path

from src.analyze import analyze_csv, create_report


class TestNetworkAnalyzer(unittest.TestCase):

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.csv_file = Path(self.temp_dir.name) / "traffic.csv"

        self.csv_file.write_text(
            "ip.src,ip.dst,_ws.col.Protocol,frame.len,"
            "tcp.srcport,tcp.dstport,udp.srcport,udp.dstport\n"
            "192.168.1.10,8.8.8.8,DNS,78,,,,53\n"
            "192.168.1.10,142.250.190.14,TCP,150,51520,443,,\n"
            "192.168.1.11,192.168.1.1,DNS,72,,,,53\n"
            "192.168.1.10,142.250.190.14,TCP,120,51520,443,,\n",
            encoding="utf-8"
        )

    def tearDown(self):
        self.temp_dir.cleanup()

    def test_packet_count(self):
        result = analyze_csv(self.csv_file)
        self.assertEqual(result["packets"], 4)

    def test_total_bytes(self):
        result = analyze_csv(self.csv_file)
        self.assertEqual(result["total_bytes"], 420)

    def test_protocol_distribution(self):
        result = analyze_csv(self.csv_file)
        self.assertEqual(result["protocols"]["DNS"], 2)
        self.assertEqual(result["protocols"]["TCP"], 2)

    def test_source_addresses(self):
        result = analyze_csv(self.csv_file)
        self.assertEqual(result["sources"]["192.168.1.10"], 3)

    def test_report_generation(self):
        result = analyze_csv(self.csv_file)
        report = Path(self.temp_dir.name) / "report.md"

        create_report(result, report)

        self.assertTrue(report.exists())
        self.assertIn("420", report.read_text(encoding="utf-8"))


if __name__ == "__main__":
    unittest.main()

