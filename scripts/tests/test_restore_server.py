"""scripts/restore-server.sh per platform family (docs/PLATFORMS.md): the family check of a set (refuse a set of
another family, except --only databases,docker), the package list it would reinstall per family, and the old Debian
behaviour (no package reinstall unless asked). Runs the real script with --dry-run --set-dir in a fake release whose
neximus-agent is a stub printing the platform table; no root, no network. Package lists are real command outputs
captured in rockylinux:9 / archlinux containers (fixtures/restore/)."""
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = os.path.dirname(HERE)
FIX = os.path.join(HERE, "fixtures", "restore")

PLATFORMS = {
    "debian": {"COCKPIT_FAMILY": "debian", "COCKPIT_OS_ID": "ubuntu", "COCKPIT_OS_PRETTY": "Ubuntu 22.04.5 LTS", "COCKPIT_PKG": "apt",
               "COCKPIT_FIREWALL": "ufw", "COCKPIT_FTP_UNIT": "pure-ftpd", "COCKPIT_UNIT_REDIS_SERVER": "redis-server"},
    "rhel": {"COCKPIT_FAMILY": "rhel", "COCKPIT_OS_ID": "rocky", "COCKPIT_OS_PRETTY": "Rocky Linux 9.5 (Blue Onyx)", "COCKPIT_PKG": "dnf",
             "COCKPIT_FIREWALL": "firewalld", "COCKPIT_FTP_UNIT": "pure-ftpd", "COCKPIT_UNIT_REDIS_SERVER": "redis"},
    "arch": {"COCKPIT_FAMILY": "arch", "COCKPIT_OS_ID": "arch", "COCKPIT_OS_PRETTY": "Arch Linux", "COCKPIT_PKG": "pacman",
             "COCKPIT_FIREWALL": "ufw", "COCKPIT_FTP_UNIT": "neximus-pure-ftpd", "COCKPIT_UNIT_REDIS_SERVER": "valkey"},
}

OS = {
    "ubuntu": {"ID": "ubuntu", "ID_LIKE": "debian", "PRETTY_NAME": "Ubuntu 22.04.5 LTS"},
    "rocky": {"ID": "rocky", "ID_LIKE": "rhel centos fedora", "PRETTY_NAME": "Rocky Linux 9.5 (Blue Onyx)"},
    "arch": {"ID": "arch", "PRETTY_NAME": "Arch Linux"},
}


def fixture(*p):
    with open(os.path.join(FIX, *p), "rb") as f:
        return f.read()


class RestoreServer(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="restore-test-")
        rel = os.path.join(self.tmp, "rel")
        os.makedirs(os.path.join(rel, "scripts", "lib"))
        os.makedirs(os.path.join(rel, "bin"))
        shutil.copy(os.path.join(SCRIPTS, "restore-server.sh"), os.path.join(rel, "scripts"))
        for f in ("common.sh", "pkg.sh"):
            shutil.copy(os.path.join(SCRIPTS, "lib", f), os.path.join(rel, "scripts", "lib"))
        self.script = os.path.join(rel, "scripts", "restore-server.sh")
        self.agent = os.path.join(rel, "bin", "neximus-agent")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def host(self, family):
        lines = [f"{k}='{v}'" for k, v in PLATFORMS[family].items()]
        with open(self.agent, "w") as f:
            f.write("#!/bin/sh\n[ \"$1\" = platform ] || exit 1\ncat <<'EOF'\n" + "\n".join(lines) + "\nEOF\n")
        os.chmod(self.agent, 0o755)

    def set_dir(self, platform=None, os_id=None, extra=None, members=()):
        """A fetched set: manifest.json (+ its platform) and config.tar.zst with cockpit-extra/ files."""
        d = os.path.join(self.tmp, "set-" + str(len(os.listdir(self.tmp))))
        os.makedirs(d)
        m = {"version": 1, "id": "20261205-020000", "hostname": "old", "public_ipv4": "203.0.113.10", "cockpit_version": "0.2.0",
             "started_at": 1, "finished_at": 2, "status": "ok", "total_size": 1, "encrypted": False,
             "items": [{"kind": "config", "name": "server", "file": "config.tar.zst", "size": 1, "sha256": "", "ok": True,
                        "error": None, "consistent": True, "meta": {}}]}
        if platform:
            m["platform"] = platform
        with open(os.path.join(d, "manifest.json"), "w") as f:
            json.dump(m, f)
        files = dict(extra or {})
        if os_id:
            files["cockpit-extra/info.json"] = json.dumps({"hostname": "old", "os": OS[os_id], "created_at": 1}).encode()
        for name in members:
            files[name] = b"x\n"
        src = os.path.join(self.tmp, "src-" + os.path.basename(d))
        for name, data in files.items():
            p = os.path.join(src, name)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "wb") as f:
                f.write(data)
        if files:
            plain = os.path.join(self.tmp, "config.tar")
            with tarfile.open(plain, "w") as t:
                for name in sorted(files):
                    t.add(os.path.join(src, name), arcname=name)
            subprocess.run(["zstd", "-q", "-f", plain, "-o", os.path.join(d, "config.tar.zst")], check=True)
        return d

    def run_restore(self, family, setdir, *args):
        self.host(family)
        env = dict(os.environ, COCKPIT_LOG=os.path.join(self.tmp, "restore.log"), RESTORE_TMPDIR=self.tmp, LC_ALL="C.UTF-8")
        return subprocess.run(["bash", self.script, "--set-dir", setdir, "--dry-run", *args], capture_output=True, text=True, env=env, timeout=60)

    # ------------------------------------------------------------------ Debian: as before

    def test_debian_old_set_unchanged(self):
        d = self.set_dir(os_id="ubuntu", extra={"cockpit-extra/apt-manual.txt": b"nginx\nmariadb-server\n"})
        r = self.run_restore("debian", d)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("(dry-run) nothing changed", r.stdout)
        self.assertNotIn("reinstall", r.stdout)
        self.assertNotIn("warn", r.stderr)

    def test_debian_set_without_any_record_is_debian(self):
        # sets made before the port have no platform and maybe no info.json: Debian
        r = self.run_restore("debian", self.set_dir())
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_debian_with_packages(self):
        d = self.set_dir(os_id="ubuntu", extra={"cockpit-extra/apt-manual.txt": b"nginx\nlibc6:i386\nmariadb-server\nnginx\n"})
        r = self.run_restore("debian", d, "--with-packages")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("would reinstall 3 package(s) of the old server with apt: nginx libc6 mariadb-server", r.stdout)

    # ------------------------------------------------------------------ RHEL

    def test_rhel_set_on_rhel_reinstalls_user_installed(self):
        plat = {"family": "rhel", "id": "rocky", "version_id": "9.5", "pretty": "Rocky Linux 9.5"}
        d = self.set_dir(platform=plat, extra={"cockpit-extra/dnf-userinstalled.txt": fixture("rocky9", "dnf-userinstalled.txt"),
                                               "cockpit-extra/rpm-packages.txt": fixture("rocky9", "rpm-packages.txt")})
        r = self.run_restore("rhel", d)
        self.assertEqual(r.returncode, 0, r.stderr)
        want = [n for n in fixture("rocky9", "dnf-userinstalled.txt").decode().split() if n]
        self.assertIn(f"would reinstall {len(want)} package(s) of the old server with dnf: {' '.join(want[:30])}", r.stdout)
        r = self.run_restore("rhel", d, "--without-packages")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertNotIn("reinstall", r.stdout)

    def test_rhel_rpm_list_fallback(self):
        d = self.set_dir(os_id="rocky", extra={"cockpit-extra/rpm-packages.txt": fixture("rocky9", "rpm-packages.txt")})
        r = self.run_restore("rhel", d)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("with dnf: alternatives attr audit-libs", r.stdout)
        self.assertNotIn("gpg-pubkey", r.stdout)
        self.assertIn(b"gpg-pubkey", fixture("rocky9", "rpm-packages.txt"))

    def test_debian_set_refused_on_rhel(self):
        d = self.set_dir(os_id="ubuntu")
        r = self.run_restore("rhel", d)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("This set comes from a debian server (Ubuntu 22.04.5 LTS); this server is rhel", r.stderr)
        self.assertIn("--only databases,docker", r.stderr)
        # also with an explicit list that holds configuration, websites or mail
        for only in ("config", "sites", "mail", "databases,sites"):
            r = self.run_restore("rhel", d, "--only", only)
            self.assertNotEqual(r.returncode, 0, only)

    def test_data_only_across_families(self):
        d = self.set_dir(os_id="ubuntu")
        r = self.run_restore("rhel", d, "--only", "databases,docker")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("set of a debian server restored onto rhel", r.stderr)

    # ------------------------------------------------------------------ Arch

    def test_arch_set_on_arch(self):
        d = self.set_dir(os_id="arch", extra={"cockpit-extra/pacman-explicit.txt": fixture("arch", "pacman-explicit.txt") + b"yay\n",
                                              "cockpit-extra/pacman-foreign.txt": fixture("arch", "pacman-foreign.txt") + b"yay\n"})
        r = self.run_restore("arch", d)
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertIn("would reinstall 3 package(s) of the old server with pacman: base cronie nginx", r.stdout)

    def test_arch_list_recorded_without_sync_databases(self):
        # pacman -Qqm without sync databases lists every package: the foreign list is ignored then
        d = self.set_dir(os_id="arch", extra={"cockpit-extra/pacman-explicit.txt": b"base\nnginx\n", "cockpit-extra/pacman-foreign.txt": b"base\nnginx\nzlib\n"})
        r = self.run_restore("arch", d)
        self.assertIn("would reinstall 2 package(s) of the old server with pacman: base nginx", r.stdout)

    def test_arch_and_rhel_sets_refused_elsewhere(self):
        d = self.set_dir(platform={"family": "arch", "id": "arch"})
        for host in ("debian", "rhel"):
            r = self.run_restore(host, d)
            self.assertNotEqual(r.returncode, 0, host)
            self.assertIn(f"This set comes from a arch server", r.stderr)
        d = self.set_dir(os_id="rocky")
        r = self.run_restore("debian", d)
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("This set comes from a rhel server (Rocky Linux 9.5 (Blue Onyx)); this server is debian", r.stderr)


if __name__ == "__main__":
    unittest.main()
