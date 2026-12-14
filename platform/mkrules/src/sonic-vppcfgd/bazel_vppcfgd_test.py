"""Verify sonic-vppcfgd wheel contract and pure-Python unit behavior."""

from email.parser import Parser
from pathlib import Path
import sys
import unittest
import zipfile

from vppcfgd.directory import Directory
from vppcfgd.vars import VPP_CFG_STARTUP_PATH, VPP_CONFIG_JSON_PATH


WHEEL_PATH = Path(sys.argv[1])


class SonicVppcfgdTest(unittest.TestCase):
    def test_wheel_contract(self):
        self.assertEqual(WHEEL_PATH.name, "sonic_vppcfgd-1.0-py3-none-any.whl")
        with zipfile.ZipFile(WHEEL_PATH) as zf:
            names = set(zf.namelist())
            for module in (
                "vppcfgd/__init__.py",
                "vppcfgd/__main__.py",
                "vppcfgd/config.py",
                "vppcfgd/directory.py",
                "vppcfgd/main.py",
                "vppcfgd/utils.py",
            ):
                self.assertIn(module, names)
            metadata = Parser().parsestr(zf.read("sonic_vppcfgd-1.0.dist-info/METADATA").decode())
            self.assertEqual(metadata["Name"], "sonic-vppcfgd")
            self.assertEqual(metadata["Version"], "1.0")
            reqs = set(metadata.get_all("Requires-Dist", []))
            self.assertIn("jinja2>=2.10", reqs)
            self.assertIn("pyyaml>=5.4.1", reqs)
            entry_points = zf.read("sonic_vppcfgd-1.0.dist-info/entry_points.txt").decode()
            self.assertIn("vppcfgd = vppcfgd.main:main", entry_points)

    def test_directory_put_get_and_subscribe(self):
        directory = Directory()
        seen = []
        directory.subscribe(
            [("CONFIG_DB", "PORT", "Ethernet0")],
            lambda: seen.append("notified"),
        )
        directory.put("CONFIG_DB", "PORT", "Ethernet0", {"admin_status": "up"})
        self.assertEqual(directory.get("CONFIG_DB", "PORT", "Ethernet0"), {"admin_status": "up"})
        self.assertEqual(seen, ["notified"])

    def test_vpp_config_paths(self):
        self.assertEqual(VPP_CONFIG_JSON_PATH, "/etc/sonic/vpp/startup.json")
        self.assertEqual(VPP_CFG_STARTUP_PATH, "/etc/sonic/vpp/startup.conf")


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0], *sys.argv[2:]])
