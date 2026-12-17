"""Keep downloaded and locally built VPP companions in the SONiC cache group."""

import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import unittest


ROOT = Path(__file__).resolve().parents[2]
MAKE = shutil.which("make")


class PackageOutputsTest(unittest.TestCase):
    def check_package_outputs(self, fail_download):
        with tempfile.TemporaryDirectory() as tmp:
            work = Path(tmp)
            packages = work / "packages"
            packages.mkdir()
            commands = work / "bin"
            commands.mkdir()
            scripts = {
                "apt-get": '#!/bin/sh\nprintf "%s\\n" "fixture-url libnuma.deb"\n',
                "curl": """#!/usr/bin/env python3
import os
from pathlib import Path
import sys
if os.environ["FAIL_DOWNLOAD"] == "1":
    sys.exit(22)
output = Path(sys.argv[sys.argv.index("-o") + 1])
output.write_bytes(output.name.encode())
""",
                "fallback-make": """#!/usr/bin/env python3
import json
import os
from pathlib import Path
import sys
assert sys.argv[1:] == ["build_locally", "-f", "Makefile"]
for name in json.loads(os.environ["LOCAL_BUILD_OUTPUTS"]):
    (Path(os.environ["DEST"]) / name).write_bytes(name.encode())
Path("fallback-ran").touch()
""",
            }
            for name, script in scripts.items():
                command = commands / name
                command.write_text(script)
                command.chmod(0o755)
            (work / "Makefile").write_text(f"""
CONFIGURED_ARCH := amd64
BLDENV := trixie
define add_derived_package
$(1)_DERIVED_DEBS += $(2)
endef
define add_extra_package
$(1)_EXTRA_DEBS += $(2)
endef
include {ROOT / 'rules/vpp.mk'}
include {ROOT / 'vppbld/Makefile'}
.PHONY: metadata all
metadata:
\t@printf '%s\\n' $(VPP_VERSION_SONIC) $(VPPINFRA) $($(VPPINFRA)_DERIVED_DEBS) $($(VPPINFRA)_EXTRA_DEBS)
all: $(DEST)/$(VPPINFRA)
""")
            env = dict(
                os.environ, PATH=f"{commands}:{os.environ['PATH']}",
                DEST=str(packages), FAIL_DOWNLOAD=str(int(fail_download)),
            )

            def make(target):
                return subprocess.run(
                    [MAKE, "--no-print-directory", "-s",
                     f"MAKE={commands / 'fallback-make'}", target],
                    cwd=work, env=env, text=True, check=True,
                    stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                ).stdout

            version, *registered = make("metadata").splitlines()
            companions = {
                f"{name}_{version}_amd64.deb"
                for name in ("python3-vpp-api", "vpp-crypto-engines", "vpp-drivers")
            }
            expected = set(registered) | companions
            env["LOCAL_BUILD_OUTPUTS"] = json.dumps(sorted(expected))
            make("all")
            actual = {path.name for path in packages.glob("*.deb")}
            self.assertEqual(actual, expected)
            self.assertEqual(actual, set(registered))
            for name in actual:
                self.assertEqual((packages / name).read_bytes(), name.encode())
            self.assertEqual((work / "fallback-ran").exists(), fail_download)

    def test_downloads_all_cache_registered_companions(self):
        self.check_package_outputs(fail_download=False)

    def test_local_build_companions_are_all_cache_registered(self):
        self.check_package_outputs(fail_download=True)


if __name__ == "__main__":
    unittest.main()
