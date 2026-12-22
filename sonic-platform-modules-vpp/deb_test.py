"""Verify platform-modules-vpp DEB control metadata, installed paths, modes, and payload bytes."""

from email.parser import Parser
import gzip
import hashlib
import io
from pathlib import Path
import sys
import tarfile

root = Path(sys.argv[1])
expected_sources = {
    "lib/systemd/system/vpp-port-config.service": (Path(sys.argv[2]), 0o644),
    "etc/config-setup/factory-default-hooks.d/10-01-vpp-cfg-init": (Path(sys.argv[3]), 0o755),
    "usr/bin/vpp_ports_setup.sh": (Path(sys.argv[4]), 0o755),
    "usr/bin/vppcfg_load.py": (Path(sys.argv[5]), 0o755),
}

debs = list(root.glob("*.deb"))
assert [deb.name for deb in debs] == ["platform-modules-vpp_1.0.0_amd64.deb"], debs

with debs[0].open("rb") as stream:
    assert stream.read(8) == b"!<arch>\n"
    members = {}
    while header := stream.read(60):
        assert len(header) == 60 and header[58:] == b"`\n"
        name = header[:16].decode().strip().rstrip("/")
        size = int(header[48:58])
        members[name] = stream.read(size)
        if size % 2:
            stream.read(1)

assert members["debian-binary"] == b"2.0\n"

with tarfile.open(fileobj=io.BytesIO(gzip.decompress(members["control.tar.gz"]))) as archive:
    control_members = {m.name.removeprefix("./"): m for m in archive if m.isfile()}
    controls = {name: archive.extractfile(m).read() for name, m in control_members.items()}

fields = Parser().parsestr(controls["control"].decode())
assert fields["Package"] == "platform-modules-vpp", fields["Package"]
assert fields["Version"] == "1.0.0", fields["Version"]
assert fields["Architecture"] == "amd64", fields["Architecture"]
assert fields["Section"] == "main", fields["Section"]
assert fields["Priority"] == "extra", fields["Priority"]

assert controls["conffiles"].decode().splitlines() == [
    "/etc/config-setup/factory-default-hooks.d/10-01-vpp-cfg-init",
], controls["conffiles"].decode()
assert control_members["conffiles"].mode == 0o644, oct(control_members["conffiles"].mode)

for script in ("postinst", "prerm", "postrm"):
    assert script in controls, f"Missing {script} maintainer script in control.tar.gz"
    assert control_members[script].mode == 0o755, (
        f"{script}: expected mode 0o755, got {oct(control_members[script].mode)}"
    )

postinst = controls["postinst"].decode()
assert "deb-systemd-helper enable 'vpp-port-config.service'" in postinst, postinst
assert "deb-systemd-invoke $_dh_action 'vpp-port-config.service'" in postinst, postinst

prerm = controls["prerm"].decode()
assert "deb-systemd-invoke stop 'vpp-port-config.service'" in prerm, prerm

postrm = controls["postrm"].decode()
assert "systemctl --system daemon-reload" in postrm, postrm
assert "deb-systemd-helper purge 'vpp-port-config.service'" in postrm, postrm

with tarfile.open(fileobj=io.BytesIO(gzip.decompress(members["data.tar.gz"]))) as archive:
    files = {m.name.removeprefix("./"): (m, archive.extractfile(m).read()) for m in archive if m.isfile()}

for installed_path, (source_path, expected_mode) in expected_sources.items():
    assert installed_path in files, f"Missing {installed_path} in DEB payload"
    member, payload = files[installed_path]
    assert member.mode == expected_mode, f"{installed_path}: expected mode {oct(expected_mode)}, got {oct(member.mode)}"
    assert payload == source_path.read_bytes(), f"{installed_path}: payload mismatch"

for line in controls["md5sums"].decode().splitlines():
    digest, name = line.split("  ", 1)
    assert hashlib.md5(files[name][1]).hexdigest() == digest, f"md5 mismatch for {name}"

changelog = gzip.decompress(files["usr/share/doc/platform-modules-vpp/changelog.gz"][1])
assert changelog.startswith(b"sonic-platform-modules-vpp (1.0.0)")
print("platform-modules-vpp DEB control, payload, modes, and checksums verified.")
