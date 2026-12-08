"""scripts/lib/tenant-mount.sh (security review X2): /var/www/users nosuid,nodev through an fstab bind mount.

Runs the shell functions with stub mount/findmnt/mountpoint/systemctl that keep the "kernel" state in a file.
"""
import os
import shutil
import subprocess
import tempfile
import unittest

SCRIPTS = os.path.normpath(os.path.join(os.path.dirname(__file__), ".."))

STUBS = {
    # state file: "<mounted 0|1> <options>"
    "mountpoint": 'read m o <"$STATE"; [ "$m" = 1 ]',
    "findmnt": 'read m o <"$STATE"; [ "$m" = 1 ] && echo "$o" || echo "rw,relatime"',
    "mount": r'''echo "mount $*" >>"$CALLS"
[ -n "${MOUNT_FAILS:-}" ] && exit 32
read m o <"$STATE"
case "$*" in
  --bind*) echo "1 rw,relatime" >"$STATE" ;;
  *remount*nosuid,nodev*) echo "1 rw,nosuid,nodev,relatime" >"$STATE" ;;
esac''',
    "systemctl": 'echo "systemctl $*" >>"$CALLS"',
}


def _read(path):
    with open(path) as f:
        return f.read()


class TenantMount(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.bin = os.path.join(self.tmp, "bin")
        os.mkdir(self.bin)
        for name, body in STUBS.items():
            p = os.path.join(self.bin, name)
            with open(p, "w") as f:
                f.write("#!/bin/bash\n" + body + "\n")
            os.chmod(p, 0o755)
        self.dir = os.path.join(self.tmp, "users")
        os.mkdir(self.dir)
        self.fstab = os.path.join(self.tmp, "fstab")
        with open(self.fstab, "w") as f:
            f.write("UUID=1234 / ext4 errors=remount-ro 0 1\n")
        self.state = os.path.join(self.tmp, "state")
        self.calls = os.path.join(self.tmp, "calls")
        self.set_state(0, "rw")

    def tearDown(self):
        shutil.rmtree(self.tmp)

    def set_state(self, mounted, opts):
        with open(self.state, "w") as f:
            f.write("%d %s\n" % (mounted, opts))

    def run_fn(self, extra_env=None):
        env = dict(os.environ, PATH=self.bin + ":" + os.environ["PATH"], STATE=self.state, CALLS=self.calls,
                   NX_FSTAB=self.fstab, NX_TENANT_DIR=self.dir, COCKPIT_LOG=os.path.join(self.tmp, "log"))
        env.update(extra_env or {})
        src = '. "%s/lib/common.sh"; . "%s/lib/tenant-mount.sh"; tenant_mount_nosuid' % (SCRIPTS, SCRIPTS)
        r = subprocess.run(["bash", "-c", src], env=env, capture_output=True, text=True)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        return r.stdout + r.stderr

    def calls_list(self):
        if not os.path.exists(self.calls):
            return []
        return _read(self.calls).splitlines()

    def fstab_text(self):
        return _read(self.fstab)

    def test_fresh_server_gets_fstab_line_and_mount(self):
        out = self.run_fn()
        self.assertIn("%s %s none bind,nosuid,nodev 0 0" % (self.dir, self.dir), self.fstab_text())
        self.assertIn("mount --bind %s %s" % (self.dir, self.dir), self.calls_list())
        self.assertIn("mount -o remount,bind,nosuid,nodev %s" % self.dir, self.calls_list())
        self.assertIn("mounted nosuid,nodev now", out)
        self.assertIn("adding to", out)  # printed, never silent

    def test_rerun_is_idempotent(self):
        self.run_fn()
        before = self.fstab_text()
        os.remove(self.calls)
        out = self.run_fn()
        self.assertEqual(before, self.fstab_text())
        self.assertEqual(before.count("bind,nosuid,nodev"), 1)
        self.assertEqual([c for c in self.calls_list() if c.startswith("mount")], [])
        self.assertIn("is mounted nosuid,nodev", out)

    def test_fstab_line_present_but_not_mounted_yet(self):
        with open(self.fstab, "a") as f:
            f.write("%s %s none bind,nosuid,nodev 0 0\n" % (self.dir, self.dir))
        self.run_fn()
        self.assertEqual(self.fstab_text().count(self.dir + " " + self.dir), 1)
        self.assertIn("mount --bind %s %s" % (self.dir, self.dir), self.calls_list())

    def test_admins_own_entry_is_not_edited(self):
        line = "/dev/sdb1 %s ext4 defaults 0 2\n" % self.dir
        with open(self.fstab, "a") as f:
            f.write(line)
        self.set_state(1, "rw,relatime")
        out = self.run_fn()
        self.assertTrue(self.fstab_text().endswith(line))
        self.assertIn("left as it is", out)
        # remounted now (no new bind)
        self.assertNotIn("mount --bind %s %s" % (self.dir, self.dir), self.calls_list())
        self.assertIn("mount -o remount,bind,nosuid,nodev %s" % self.dir, self.calls_list())

    def test_no_privileges_warns_but_does_not_fail(self):
        out = self.run_fn({"MOUNT_FAILS": "1"})
        self.assertIn("could not bind-mount", out)

    def test_dry_run_changes_nothing(self):
        before = self.fstab_text()
        out = self.run_fn({"DRY_RUN": "1"})
        self.assertEqual(before, self.fstab_text())
        self.assertEqual([c for c in self.calls_list() if c.startswith("mount")], [])
        self.assertIn("bind,nosuid,nodev", out)

    def test_install_sh_calls_it_after_the_layout(self):
        text = _read(os.path.join(SCRIPTS, "install.sh"))
        self.assertIn('. "$HERE/lib/tenant-mount.sh"', text)
        self.assertLess(text.index("\ncreate_layout\n"), text.index("\ntenant_mount_nosuid\n"))
        # the 0.1 -> neximus rename runs first and is untouched by it
        self.assertLess(text.index("rename_legacy_layout ||"), text.index("\ntenant_mount_nosuid\n"))


if __name__ == "__main__":
    unittest.main()
