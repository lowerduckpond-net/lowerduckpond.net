#!/bin/bash
set -euo pipefail
umask 077
if (( $# != 3 )); then
    echo "Usage: $0 BASE_CANDIDATE.tar UBUNTU_CLOUD_IMAGE.qcow2 EMULATOR_USR" >&2
    exit 2
fi
candidate=$(realpath --canonicalize-existing "$1")
ubuntu_image=$(realpath --canonicalize-existing "$2")
emulator=$(realpath --canonicalize-existing "$3")
repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
cd "$repo"
fixture="$repo/.artifacts/m312-native-recovery"
mkdir -p "$fixture"
export LD_LIBRARY_PATH="$emulator/lib/x86_64-linux-gnu"
export PYTHONDONTWRITEBYTECODE=1
run=$(mktemp -d "$fixture/run.XXXXXXXX")
printf '%s\n' "$run"
mkdir -p "$run"/seed "$run"/payload/{assets,offline-python,tests}
python_packages="${M312_FIXTURE_VENV:-$repo/.venv}/lib/python3.14/site-packages"
if [[ ${M312_FIXTURE_OWNER_LOSS_ONLY:-0} == 1 ]]; then
    touch "$run/payload/owner-loss-only"
fi
if [[ ${M312_FIXTURE_OWNER_SERVICE_ONLY:-0} == 1 ]]; then
    touch "$run/payload/owner-service-only"
    cp config/ansible/roles/static_host_agent/files/m3-12-recovery-owner scripts/stage-m3-12-recovery-owner "$run/payload/assets/"
fi
if [[ ${M312_FIXTURE_CUSTODY_ONLY:-0} == 1 ]]; then
    touch "$run/payload/custody-only"
    if [[ ${M312_FIXTURE_REPLACEMENT_CHAIN_ONLY:-0} == 1 ]]; then
        touch "$run/payload/replacement-chain-only"
    fi
    cp scripts/m3-12-recovery-custody "$run/payload/assets/"
fi
for p in ansible pytest _pytest py.py pygments iniconfig pluggy jinja2 markupsafe \
    packaging yaml resolvelib cryptography cffi; do
    cp -a "$python_packages/$p" "$run/payload/offline-python/"
done
cp -a "$python_packages"/_cffi_backend*.so "$run/payload/offline-python/"
cp -a tests/infrastructure "$run/payload/tests/"
cp -a scripts schemas "$run/payload/"
cp config/ansible/roles/podman/tasks/main.yml "$run/payload/assets/podman-role-tasks.yml"
cp config/ansible/roles/static_host_agent/files/{m3-12-successor-action,m3-12-canary-dark-recovery,verify-static-host-agent-artifact} \
    config/ansible/roles/host_recovery/files/{host-restore-gate,lowerduckpond-restore-gate.service} \
    config/ansible/plugins/connection/ldp_m3_12.py \
    config/ansible/plugins/callback/ldp_m3_11_receipt.py \
    config/ansible/tasks/m3-11-production-guard.yml scripts/m3_12_canary_recovery.py "$run/payload/assets/"
git show 39e0082831ffc9f3b6feb92fc1f088ff851ae190:scripts/m3_12_canary_recovery.py > "$run/payload/assets/original-recovery.py"
cp config/ansible/roles/caddy/files/{prepare-caddy-generation-start,launch-caddy-generation,verify-caddy-generation-start} "$run/payload/assets/"
caddy=${M312_FIXTURE_CADDY:?verified offline fixture Caddy required}
printf '%s  %s\n' 6fc999d869cfc2d23f7dd544596a4bd23c5c147c687f59e4ebbd76042cd823d0 "$caddy" | sha256sum --check --status
cp "$caddy" "$run/payload/assets/caddy-fixture"
cat > "$run/payload/assets/fixture-ssh" <<'PY'
#!/usr/bin/python3
import os
import sys
os.execv("/bin/sh", ["/bin/sh", "-c", sys.argv[-1]])
PY
chmod 0755 "$run/payload/assets/fixture-ssh"
sha256sum "$candidate" "$ubuntu_image" > "$run/inputs.sha256"
tar --same-permissions -xf "$candidate" -C "$run/payload"
/usr/bin/python3 -I -B "$run/payload/assets/verify-static-host-agent-artifact" \
    --current-owner "$run/payload/artifact"
(
    cd "$run/payload"
    export PYTHONPATH="$PWD/artifact/site-packages:$PWD/offline-python:$PWD/tests"
    /usr/bin/python3 - <<'PY_CHECK'
import runpy
import scripts
from pathlib import Path

scripts.__path__.append(str(Path.cwd() / "scripts"))
fixture = runpy.run_path("tests/infrastructure/qualify_m3_12_canary_recovery.py", run_name="_fixture_check")
fixture["predecessor_chain"](
    {
        "apiVersion": "hosting.lowerduckpond.net/v1alpha1",
        "kind": "PlatformNamespace",
        "tenantOriginSuffix": "lowerduckpond.com",
        "initializedAt": fixture["fixture_time"](5),
    }
)
PY_CHECK
)
tar -cf "$run/seed/payload.tar" --exclude='__pycache__' --exclude='*.pyc' -C "$run/payload" .
cat > "$run/seed/meta-data" <<'EOF'
instance-id: ldp-m312-native-recovery-fixture
local-hostname: m312-recovery-fixture
EOF
printf 'version: 2\nethernets: {}\n' > "$run/seed/network-config"
cat > "$run/seed/user-data" <<'EOF'
#cloud-config
ssh_pwauth: false
disable_root: true
ssh_deletekeys: true
ssh_keys: {}
package_update: false
package_upgrade: false
bootcmd:
  - [systemctl, --no-block, mask, --runtime, --now, systemd-networkd-wait-online.service]
write_files:
  - path: /root/bootstrap-recovery-fixture
    owner: root:root
    permissions: '0700'
    content: |
      #!/bin/bash
      set -eu
      umask 077
      mkdir -p /mnt/fixture /root/m312-recovery-fixture
      mount -o ro -L cidata /mnt/fixture
      tar -xf /mnt/fixture/payload.tar -C /root/m312-recovery-fixture
      umount /mnt/fixture
      cd /root/m312-recovery-fixture
      printf 'isolated-recovery-fixture\n' > disposable-vm
      export PYTHONDONTWRITEBYTECODE=1
      export PYTHONPATH="$PWD/artifact/site-packages:$PWD/offline-python:$PWD/tests"
      /usr/bin/python3 - <<'PY'
      import runpy
      import scripts

      scripts.__path__.append("/root/m312-recovery-fixture/scripts")
      runpy.run_path("tests/infrastructure/qualify_m3_12_canary_recovery.py", run_name="__main__")
      PY
runcmd:
  - [bash, -c, '/root/bootstrap-recovery-fixture > /dev/ttyS0 2>&1; result=$?; echo "M312_FIXTURE_EXIT=$result" > /dev/ttyS0; poweroff']
EOF
"$emulator/bin/genisoimage" -quiet -V cidata -rock -J -o "$run/seed.iso" "$run/seed"
"$emulator/bin/qemu-img" create -q -f qcow2 -F qcow2 -b "$ubuntu_image" "$run/disk.qcow2" 18G
boot=()
if [[ -n "${M312_FIXTURE_KERNEL:-}" || -n "${M312_FIXTURE_INITRD:-}" ]]; then
    boot=(
        -kernel "${M312_FIXTURE_KERNEL:?matching guest kernel required}" -initrd "${M312_FIXTURE_INITRD:?matching guest initramfs required}"
        -append "root=LABEL=cloudimg-rootfs ro console=ttyS0 systemd.mask=systemd-networkd-wait-online.service"
    )
fi
# Parse the shutdown and result checks before the long VM invocation.
{
    "$emulator/bin/qemu-system-x86_64" -accel tcg,thread=multi -smp 4 -m 4096 \
        -uuid f9e5f740-cf17-4b0a-926d-dc7ac7071146 -nic none -display none -vga none -serial stdio -monitor none \
        -no-reboot -bios "$emulator/share/seabios/bios-256k.bin" -L "$emulator/share/qemu" \
        "${boot[@]}" \
        -drive "file=$run/disk.qcow2,if=virtio,format=qcow2" \
        -drive "file=$run/seed.iso,if=ide,media=cdrom,readonly=on" > "$run/console.log" 2>&1
    tr -d '\r' < "$run/console.log" | awk '
        /^M312_NATIVE_RECOVERY_QUALIFIED$/ { qualified++; print }
        /^M312_FIXTURE_EXIT=/ { exits++; success += ($0 == "M312_FIXTURE_EXIT=0"); print }
        /reboot: Power down$/ { powered_off++ }
        END { exit !(qualified == 1 && exits == 1 && success == 1 && powered_off == 1) }
    '
}
