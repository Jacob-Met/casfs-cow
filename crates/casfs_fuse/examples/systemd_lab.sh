#!/usr/bin/env bash
# Boot the installed systemd as PID 1 in a new PID/user/mount/cgroup/net namespace.
# Only the new cgroup, private root, case inputs and evidence directory are exposed.
set -euo pipefail

if [[ ${1:-} != --boot ]]; then
    if [[ $# != 2 && $# != 3 ]]; then
        echo "usage: systemd_lab.sh CASFS DRIVER.py [UNIT_DIRECTORY]" >&2
        exit 2
    fi
    binary=$(realpath "$1"); driver=$(realpath "$2")
    units=""
    if [[ $# == 3 ]]; then units=$(realpath "$3"); fi
    script=$(realpath "$0")
    case_dir=$(mktemp -d)
    group=""
    cleanup() {
        local rc=$?
        trap - EXIT
        if [[ -n $group && -d $group ]]; then
            # The PID namespace must already be gone. Never kill a worker/session cgroup.
            for _ in {1..50}; do
                if grep -qx 'populated 0' "$group/cgroup.events"; then break; fi
                sleep .02
            done
            if ! find "$group" -depth -type d -exec rmdir '{}' +; then rc=1; fi
        fi
        rm -rf -- "$case_dir"
        exit "$rc"
    }
    trap cleanup EXIT
    cg_relative=$(awk -F '::' '$1=="0" {print $2}' /proc/self/cgroup)
    [[ $cg_relative == /* && $cg_relative != *..* ]]
    group=$(mktemp -d "/sys/fs/cgroup$cg_relative/casfs-systemd-XXXXXXXX")
    mkdir -p "$case_dir"/{root,evidence,input/units}
    cp "$binary" "$case_dir/input/casfs"; cp "$driver" "$case_dir/input/driver.py"
    if [[ -n $units ]]; then cp -a "$units"/. "$case_dir/input/units"/; fi
    cd "$case_dir"
    rc=0
    timeout --kill-after=2s 60s bash -c '
        echo "$$" > "$1/cgroup.procs"
        exec unshare -UrmpfnC --kill-child=KILL --mount-proc --propagation private bash "$2" --boot
    ' sandbox "$group" "$script" || rc=$?
    if [[ -f evidence/receipt.json ]]; then cat evidence/receipt.json; fi
    if [[ $rc != 0 || ! -f evidence/passed ]]; then
        [[ ! -f evidence/driver.stderr ]] || tail -c 4000 evidence/driver.stderr >&2
        [[ ! -f evidence/console ]] || tail -c 3000 evidence/console >&2
        echo "isolated manager exit=$rc, driver success marker=$(test -f evidence/passed && echo yes || echo no)" >&2
        exit 1
    fi
    exit 0
fi

base=$PWD
root=$base/root
mount -t tmpfs -o size=128m,mode=0755 tmpfs "$root"
mkdir -p "$root"/{usr,etc,proc,sys,dev,run,tmp,case,evidence,var/log,var/lib/systemd,units,root,opt}
mount --bind /usr "$root/usr"; mount -o remount,bind,ro "$root/usr"
ln -s usr/bin "$root/bin"; ln -s usr/sbin "$root/sbin"
ln -s usr/lib "$root/lib"; ln -s usr/lib64 "$root/lib64"
cp /usr/lib/os-release "$root/etc/os-release"
printf 'root:x:0:0:root:/root:/bin/sh\n' > "$root/etc/passwd"
printf 'root:x:0:\n' > "$root/etc/group"
: > "$root/etc/machine-id"
mount --bind /proc "$root/proc"
mount -t sysfs -o ro,nosuid,nodev,noexec sysfs "$root/sys"
mount -t cgroup2 -o nosuid,nodev,noexec none "$root/sys/fs/cgroup"
mount -t tmpfs -o mode=0755,size=8m tmpfs "$root/dev"
for name in null zero random urandom tty fuse; do
    touch "$root/dev/$name"; mount --bind "/dev/$name" "$root/dev/$name"
done
: > "$base/evidence/console"
touch "$root/dev/console"; mount --bind "$base/evidence/console" "$root/dev/console"
mount --bind "$base/evidence" "$root/evidence"
mount --bind "$base/input" "$root/case"; mount -o remount,bind,ro "$root/case"
cp -a "$root/case/units"/. "$root/units"/
# Normal service default dependencies resolve to stock targets. Only explicit
# case units are installed; host *.wants directories and session sockets stay outside.
for name in basic sysinit shutdown sockets paths timers slices; do
    [[ ! -f /usr/lib/systemd/system/$name.target ]] || cp "/usr/lib/systemd/system/$name.target" "$root/units/"
done
cat > "$root/units/casfs-lab.target" <<'UNIT'
[Unit]
DefaultDependencies=no
Wants=casfs-lab-driver.service
UNIT
cat > "$root/units/casfs-lab-driver.service" <<'UNIT'
[Unit]
DefaultDependencies=no
[Service]
Type=simple
ExecStart=/bin/sh /driver.sh
UNIT
cat > "$root/driver.sh" <<'DRIVER'
#!/bin/sh
/usr/bin/python3 -B /case/driver.py /case/casfs > /evidence/receipt.json 2> /evidence/driver.stderr
rc=$?
if [ "$rc" -eq 0 ]; then touch /evidence/passed; fi
exec /usr/bin/systemctl --force exit "$rc"
DRIVER
exec env -i PATH=/usr/sbin:/usr/bin:/sbin:/bin container=casfs-lab SYSTEMD_UNIT_PATH=/units \
    SYSTEMD_LOG_TARGET=console SYSTEMD_LOG_LEVEL=info /usr/sbin/chroot "$root" \
    /usr/lib/systemd/systemd --system --unit=casfs-lab.target --show-status=no
