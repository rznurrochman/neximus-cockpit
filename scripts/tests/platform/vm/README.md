# Platform tests that need a real VM

The container matrix (`../run.sh`, `../matrix.sh`) boots every target with systemd as PID 1, but a container
shares the host's kernel, LSM and cgroup tree. These checks only mean something in a virtual machine:

| What | Why a container cannot test it | Targets |
|---|---|---|
| SELinux enforcing: labels, booleans, port types, the CIL module, zero AVC denials | a container has no SELinux policy of its own (the host decides; a non-RHEL host has none). `getenforce` inside says Disabled | Rocky/Alma 8, 9, 10, CentOS Stream 9/10 |
| firewalld / ufw real filtering | the container has its own network namespace: rules are written and listed (the `firewall` scenario checks that), but nothing proves a packet from outside is dropped, nor how rules interact with Docker's chains and Fail2ban's runtime bans (a ban must survive a panel rule change, i.e. no `firewall-cmd --reload`) | all |
| cgroup v1 on Rocky/Alma 8 and the installer's switch to v2 (grubby + reboot) | the container sees the host's cgroup v2 tree; v1 cannot be booted and a kernel command line cannot be changed | Rocky/Alma 8 |
| reboots: kernel update, `needs-restarting -r`, the panel's reboot flow, services coming back after boot | `docker restart` is not a reboot (same kernel, no bootloader, tmpfs /run) | all |
| `dnf-automatic.timer` really applying security updates with the exclusions; holding postfix/dovecot during an RPM upgrade | needs a real update stream and time; the `updates` scenario only checks the written configuration | Rocky/Alma |
| Arch: Pure-FTPd in its Docker container with host networking, ufw + Docker, Fail2ban banning an FTP brute force | Docker inside the test container is docker-in-docker (possible with --privileged, but its networking is not the real one) | Arch |
| RHEL proper (subscription, CRB) and the RHEL web console (`cockpit.socket`, port 9090) next to the panel | subscription images are not public container images | RHEL 9/10 |

Everything else (installer, PHP sites, databases, FTP, mail, backups, the platform detection) runs in the
container matrix first: use a VM for the rows above, and for a final full run before a release.

## Procedure: libvirt + cloud-init (preferred)

Host: `qemu-kvm`, `libvirt`, `virt-install`, `cloud-image-utils` (or `xorriso`/`genisoimage`). 2 vCPU, 4 GB RAM,
20 GB disk per VM is enough for the full scenario set (mail included).

1. Cloud images (GenericCloud qcow2; checked 2026-12):

   | target | image |
   |---|---|
   | rocky-8 | https://dl.rockylinux.org/pub/rocky/8/images/x86_64/Rocky-8-GenericCloud-Base.latest.x86_64.qcow2 |
   | rocky-9 | https://dl.rockylinux.org/pub/rocky/9/images/x86_64/Rocky-9-GenericCloud-Base.latest.x86_64.qcow2 |
   | rocky-10 | https://dl.rockylinux.org/pub/rocky/10/images/x86_64/Rocky-10-GenericCloud-Base.latest.x86_64.qcow2 |
   | alma-9 | https://repo.almalinux.org/almalinux/9/cloud/x86_64/images/AlmaLinux-9-GenericCloud-latest.x86_64.qcow2 |
   | alma-10 | https://repo.almalinux.org/almalinux/10/cloud/x86_64/images/AlmaLinux-10-GenericCloud-latest.x86_64.qcow2 |
   | centos-stream9 | https://cloud.centos.org/centos/9-stream/x86_64/images/CentOS-Stream-GenericCloud-9-latest.x86_64.qcow2 |
   | centos-stream10 | https://cloud.centos.org/centos/10-stream/x86_64/images/CentOS-Stream-GenericCloud-10-latest.x86_64.qcow2 |
   | arch | https://geo.mirror.pkgbuild.com/images/latest/Arch-Linux-x86_64-cloudimg.qcow2 |
   | ubuntu-22.04 / 24.04 | https://cloud-images.ubuntu.com/jammy/current/jammy-server-cloudimg-amd64.img, …/noble/current/noble-server-cloudimg-amd64.img |
   | debian-12 | https://cloud.debian.org/images/cloud/bookworm/latest/debian-12-genericcloud-amd64.qcow2 |

   Targets that `targets.sh` does not list (rocky-10, alma-9) run with the nearest entry's family and major
   checks by passing that name to `run-in-vm.sh` (e.g. `alma-10` for rocky-10 expects `id=almalinux`: add a row
   to `targets.sh` first if the `platform` scenario must match exactly).

2. Create a VM (example: Rocky 8; put your SSH public key into `user-data.yaml` first):

   ```sh
   T=rocky-8
   IMG=~/vm/Rocky-8-GenericCloud-Base.latest.x86_64.qcow2
   qemu-img create -f qcow2 -F qcow2 -b "$IMG" ~/vm/nxtest-$T.qcow2 20G
   virt-install --name nxtest-$T --memory 4096 --vcpus 2 --import \
       --disk ~/vm/nxtest-$T.qcow2,bus=virtio --os-variant rocky8 --network network=default \
       --cloud-init user-data=scripts/tests/platform/vm/user-data.yaml --graphics none --noautoconsole
   virsh domifaddr nxtest-$T          # the VM's address on the default NAT network (192.168.122.x)
   ```

   (Without `--cloud-init`: `cloud-localds seed.iso user-data.yaml` and attach `--disk seed.iso,device=cdrom`.)
   Snapshot right after the first boot (`virsh snapshot-create-as nxtest-$T fresh`) to go back to a clean OS
   between runs.

3. Run the scenarios in the VM (same scripts as in the containers; logs in `<results>/vm-<target>/`):

   ```sh
   scripts/tests/platform/vm/run-in-vm.sh --repo-scripts tester@192.168.122.50 rocky-8
   ```

   It copies the tarball to `/nxtest/release.tar.gz` and the working tree's `scripts/` and `packaging/` to
   `/nxtest/repo`, runs every scenario with `sudo`, then `avc-check.sh`.

4. SELinux (RHEL family). `avc-check.sh` (run last by `run-in-vm.sh`, or by hand with `sudo bash avc-check.sh`):
   - `getenforce` must print `Enforcing` (the cloud images are enforcing; never test with permissive);
   - `ausearch -m AVC,USER_AVC -ts boot` **must be empty** (`<no matches>`). Any denial is a bug in the
     labels / booleans / module of design §5, not something to allow blindly: `ausearch -m AVC -ts boot --raw |
     audit2allow -m nxtest` only shows what rule is missing;
   - `matchpathcon -V` must say `verified` for the panel binaries, `/etc/neximus`, `/var/lib/neximus`,
     `/run/neximus/agent.sock`, the nginx include tree, `/var/www/users/*` (homes, sites, logs);
   - after the run, use the panel in a browser for a few minutes (file manager, terminal, PHP site, backup,
     webmail) and run `avc-check.sh` again: the scenarios do not reach every code path.

5. firewalld / ufw for real (from the host, against the VM address):

   ```sh
   nmap -Pn -p 21,22,80,443,7843,18089,3306 192.168.122.50     # only the panel's ports are open
   ```
   - add a rule for 18089/tcp in the panel → open; remove it → filtered;
   - Fail2ban: `sudo fail2ban-client set sshd banip 192.168.122.1` (the host), then add/remove any panel rule:
     the host must stay banned (`fail2ban-client status sshd`, `firewall-cmd --direct --get-all-rules` /
     `ipset list`), i.e. the panel never ran `firewall-cmd --reload`; `sudo fail2ban-client unban --all` after;
   - Docker: install an app with a published port; it must be reachable only on 127.0.0.1.

6. Rocky/Alma 8 cgroups: on a fresh VM `stat -fc %T /sys/fs/cgroup` prints `tmpfs` (v1). Run the installer: it
   must say a reboot is needed (with `--yes` it switches with `grubby` and says so). `sudo reboot`, then
   `stat -fc %T /sys/fs/cgroup` = `cgroup2fs`, `run-in-vm.sh ... platform install` again (idempotent), and an
   app site (Node) must start (systemd 239: the transient unit properties of WP13).

7. Reboot flow (all targets): `sudo dnf -y upgrade kernel*` / `apt-get -y dist-upgrade` / `pacman -Syu`, the
   panel's Health page must report the reboot, its reboot action must bring every service back
   (`systemctl --failed` empty, panel login works, sites answer).

8. Clean up: `virsh destroy nxtest-$T; virsh undefine nxtest-$T --remove-all-storage`.

## Procedure: Vagrant (alternative)

With `vagrant-libvirt` (or VirtualBox), boxes `rockylinux/8`, `rockylinux/9`, `almalinux/9`, `almalinux/10`,
`generic/centos9s`, `archlinux/archlinux`, `ubuntu/jammy64`, `debian/bookworm64` (box names change: check
`vagrant cloud search <distro>`):

```sh
mkdir -p ~/vm/nxtest-rocky8 && cd ~/vm/nxtest-rocky8
vagrant init rockylinux/8 && vagrant up
vagrant ssh-config > ssh.cfg            # Host default, port 22 on the box's address
scripts/tests/platform/vm/run-in-vm.sh --ssh-port 22 vagrant@<address from ssh.cfg> rocky-8
vagrant destroy -f
```

Vagrant boxes are not always enforcing (some ship permissive) — check `getenforce` before trusting a clean AVC log.
