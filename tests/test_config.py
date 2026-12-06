import os
import tempfile
import unittest

from core.config import DEFAULT_CONFIG, load_config, save_config


class ConfigTests(unittest.TestCase):
    def test_missing_file_returns_defaults(self):
        with tempfile.TemporaryDirectory() as folder:
            config = load_config(os.path.join(folder, "missing.yaml"))
        self.assertEqual(config, DEFAULT_CONFIG)

    def test_round_trip(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "rules.yaml")
            config = load_config(path)
            config["port_scan"]["port_threshold"] = 7
            save_config(path, config)
            reloaded = load_config(path)
        self.assertEqual(reloaded["port_scan"]["port_threshold"], 7)

    def test_partial_file_is_merged_with_defaults(self):
        with tempfile.TemporaryDirectory() as folder:
            path = os.path.join(folder, "rules.yaml")
            with open(path, "w", encoding="utf-8") as f:
                f.write("port_scan:\n  port_threshold: 9\n")
            config = load_config(path)
        self.assertEqual(config["port_scan"]["port_threshold"], 9)
        self.assertEqual(config["port_scan"]["window_seconds"], 10)
        self.assertIn("syn_flood", config)


if __name__ == "__main__":
    unittest.main()