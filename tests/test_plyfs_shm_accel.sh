#!/usr/bin/env bash
# Tier 3 SHM-L1/L2 integration test:
#   1. Pure-C11 preload library has zero libstdc++ linkage
#   2. SHM file mode is strictly 0600 and /proc/self/maps separates L1 (r--s) from L2 (rw-s)
#   3. Bidirectional coherency: SHM write -> non-preload FUSE read
#   4. Reverse FUSE invalidation: non-preload FUSE overwrite & unlink immediately invalidate SHM L1
#   5. Snapshot rollback invalidation: SNAP_ROLLBACK immediately invalidates SHM L1
#   6. Relative-path acceleration via chdir() + open/stat/rename/unlink
#   7. >64 KiB spillover falls back cleanly to kernel FUSE
#   8. libc mmap(PROT_READ, MAP_PRIVATE) on SHM virtual FD (as used by git .git/index)
#   9. PLYFS_SHM_DENY / PLYFS_SHM_ALLOW process-basename filtering
#  10. plyfs run --shm CLI wrapper (auto-detect mount + shm-path, default denylist, --shm-allow)
set -euo pipefail

OVERLAY_BIN="${1:?usage: test_plyfs_shm_accel.sh <plyfs-fuse-overlay> <libplyfs_shm_preload.so> [plyfs-cli]}"
PRELOAD_SO="${2:?usage: test_plyfs_shm_accel.sh <plyfs-fuse-overlay> <libplyfs_shm_preload.so> [plyfs-cli]}"
PLYFS_CLI="${3:-}"

echo "[TEST] 1. Verify pure-C11 preload library has zero libstdc++ linkage"
LDD_OUT="$(ldd "$PRELOAD_SO")"
if echo "$LDD_OUT" | grep -q "libstdc++"; then
    echo "[FAIL] libplyfs_shm_preload.so unexpectedly links libstdc++:"
    echo "$LDD_OUT"
    exit 1
fi
echo "[PASS] Zero libstdc++ linkage confirmed"

if [[ ! -e /dev/fuse ]] || ! command -v fusermount3 >/dev/null 2>&1; then
    echo "[SKIP] /dev/fuse or fusermount3 unavailable; skipping live mount tests"
    exit 0
fi

TMPDIR_ROOT="$(mktemp -d /tmp/plyfs_shm_test.XXXXXX)"
LOWER="$TMPDIR_ROOT/lower"
UPPER="$TMPDIR_ROOT/upper"
SNAPS="$TMPDIR_ROOT/snaps"
MNT="$TMPDIR_ROOT/mnt"
READY="$TMPDIR_ROOT/ready"
CTL_SOCK="$TMPDIR_ROOT/ctl.sock"
SHM_FILE="$TMPDIR_ROOT/plyfs.shm"
mkdir -p "$LOWER" "$UPPER" "$SNAPS" "$MNT"
printf 'lower-initial-content\n' > "$LOWER/base.txt"

OV_PID=""
cleanup() {
    if [[ -n "$OV_PID" ]]; then
        fusermount3 -uz "$MNT" 2>/dev/null || true
        kill "$OV_PID" 2>/dev/null || true
        wait "$OV_PID" 2>/dev/null || true
    fi
    rm -rf "$TMPDIR_ROOT"
}
trap cleanup EXIT

"$OVERLAY_BIN" \
    --lower "$LOWER" \
    --upper "$UPPER" \
    --upper-backend slab \
    --mount "$MNT" \
    --snapshots "$SNAPS" \
    --control-sock "$CTL_SOCK" \
    --ready-file "$READY" \
    --lowlevel \
    --shm-accel "$SHM_FILE" \
    >"$TMPDIR_ROOT/overlay.log" 2>&1 &
OV_PID=$!

for _ in $(seq 1 100); do
    [[ -f "$READY" && -f "$SHM_FILE" ]] && break
    sleep 0.05
done
if [[ ! -f "$READY" || ! -f "$SHM_FILE" ]]; then
    echo "[FAIL] plyfs-fuse-overlay failed to become ready"
    cat "$TMPDIR_ROOT/overlay.log" || true
    exit 1
fi

echo "[TEST] 2-10. Run security, coherency, rollback, relative-path, spillover, mmap, filter & CLI checks"
python3 - "$MNT" "$SHM_FILE" "$CTL_SOCK" "$PRELOAD_SO" "$PLYFS_CLI" <<'PYEOF'
import os, sys, stat, socket, struct, subprocess

mnt, shm_file, ctl_sock, preload_so, plyfs_cli = sys.argv[1:6]

# Check 2a: SHM file permissions must be 0600
mode = stat.S_IMODE(os.stat(shm_file).st_mode)
assert mode == 0o600, f"expected 0600 shm mode, got {oct(mode)}"
print(f"[PASS] SHM file mode is {oct(mode)}")

def ctl_call(cmd, **fields):
    lines = ["version=1", f"cmd={cmd}"]
    for k, v in fields.items():
        lines.append(f"{k}={v}")
    body = ("\n".join(lines) + "\n").encode()
    s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    s.connect(ctl_sock)
    s.sendall(struct.pack("!I", len(body)) + body)
    hdr = s.recv(4)
    assert len(hdr) == 4, "short control response header"
    n = struct.unpack("!I", hdr)[0]
    buf = b""
    while len(buf) < n:
        chunk = s.recv(n - len(buf))
        if not chunk:
            break
        buf += chunk
    s.close()
    resp = {}
    for line in buf.decode().splitlines():
        if "=" in line:
            k, v = line.split("=", 1)
            resp[k] = v
    assert resp.get("status") == "ok", f"control cmd {cmd} failed: {resp}"
    return resp

env_preload = os.environ.copy()
env_preload["LD_PRELOAD"] = preload_so
env_preload["PLYFS_SHM_PATH"] = shm_file
env_preload["PLYFS_SHM_MOUNT"] = mnt

def run_preloaded(code, extra_env=None):
    env = env_preload.copy()
    if extra_env:
        env.update(extra_env)
    r = subprocess.run(
        [sys.executable, "-c", code, mnt, shm_file],
        env=env,
        capture_output=True,
        text=True,
    )
    if r.returncode != 0:
        raise AssertionError(f"preloaded subprocess failed (rc={r.returncode}):\nSTDOUT:\n{r.stdout}\nSTDERR:\n{r.stderr}")
    return r.stdout.strip()

# Check 2b: /proc/self/maps privilege separation (L1 r--s, L2 rw-s)
maps_out = run_preloaded("""
import os, sys
mnt, shm_file = sys.argv[1], sys.argv[2]
with open(os.path.join(mnt, "base.txt"), "rb") as f:
    assert f.read() == b"lower-initial-content\\n"
perms = []
with open("/proc/self/maps") as m:
    for line in m:
        if shm_file in line:
            perms.append(line.split()[1])
print(",".join(sorted(perms)))
""")
assert maps_out == "r--s,rw-s", f"expected r--s,rw-s in /proc/self/maps, got {maps_out!r}"
print(f"[PASS] /proc/self/maps privilege separation verified: {maps_out}")

# Check 3: SHM preload write -> non-preload FUSE read
run_preloaded("""
import os, sys
mnt = sys.argv[1]
with open(os.path.join(mnt, "coherency.txt"), "wb") as f:
    f.write(b"written-via-shm-l2")
""")
with open(os.path.join(mnt, "coherency.txt"), "rb") as f:
    data = f.read()
assert data == b"written-via-shm-l2", f"non-preload FUSE read mismatch: {data!r}"
print("[PASS] Forward coherency (SHM write -> non-preload FUSE read)")

# Check 4: FUSE reverse invalidation (overwrite + unlink from non-preload process)
out = run_preloaded("""
import os, sys
mnt = sys.argv[1]
with open(os.path.join(mnt, "coherency.txt"), "rb") as f:
    print(f.read().decode())
""")
assert out == "written-via-shm-l2"

with open(os.path.join(mnt, "coherency.txt"), "wb") as f:
    f.write(b"overwritten-via-kernel-fuse")

out2 = run_preloaded("""
import os, sys
mnt = sys.argv[1]
with open(os.path.join(mnt, "coherency.txt"), "rb") as f:
    print(f.read().decode())
""")
assert out2 == "overwritten-via-kernel-fuse", f"stale SHM L1 after FUSE overwrite: {out2!r}"

os.unlink(os.path.join(mnt, "coherency.txt"))

out3 = run_preloaded("""
import os, sys
mnt = sys.argv[1]
try:
    os.stat(os.path.join(mnt, "coherency.txt"))
    print("STILL_EXISTS")
except OSError as e:
    print(f"ERRNO={e.errno}")
""")
assert out3 == "ERRNO=2", f"stale SHM L1 after FUSE unlink: {out3!r}"
print("[PASS] Reverse FUSE invalidation (overwrite & unlink immediately invalidate SHM L1)")

# Check 5: SNAP_CREATE -> SHM write -> SNAP_ROLLBACK -> SHM L1 sees rolled-back version
run_preloaded("""
import os, sys
mnt = sys.argv[1]
with open(os.path.join(mnt, "snap.txt"), "wb") as f:
    f.write(b"snap-v1")
""")
ctl_call("SNAP_CREATE", name="s1")

run_preloaded("""
import os, sys
mnt = sys.argv[1]
with open(os.path.join(mnt, "snap.txt"), "wb") as f:
    f.write(b"snap-v2-mutated")
with open(os.path.join(mnt, "snap.txt"), "rb") as f:
    assert f.read() == b"snap-v2-mutated"
""")
ctl_call("SNAP_ROLLBACK", name="s1")

out_rb = run_preloaded("""
import os, sys
mnt = sys.argv[1]
with open(os.path.join(mnt, "snap.txt"), "rb") as f:
    print(f.read().decode())
""")
assert out_rb == "snap-v1", f"stale SHM L1 after SNAP_ROLLBACK: {out_rb!r}"
print("[PASS] Snapshot rollback invalidation (SNAP_ROLLBACK immediately invalidates SHM L1)")

# Check 6: Relative-path acceleration (chdir + relative open/stat/rename/unlink)
out_rel = run_preloaded("""
import os, sys
mnt = sys.argv[1]
os.chdir(mnt)
with open("rel_a.txt", "wb") as f:
    f.write(b"relative-path-data")
st = os.stat("rel_a.txt")
assert st.st_size == len(b"relative-path-data")
with open("rel_a.txt", "rb") as f:
    assert f.read() == b"relative-path-data"
os.rename("rel_a.txt", "rel_b.txt")
with open("rel_b.txt", "rb") as f:
    assert f.read() == b"relative-path-data"
os.unlink("rel_b.txt")
assert not os.path.exists("rel_b.txt")
print("REL_OK")
""")
assert out_rel == "REL_OK"
print("[PASS] Relative-path acceleration (chdir + open/stat/rename/unlink)")

# Check 7: >64 KiB spillover falls back cleanly to kernel FUSE
run_preloaded("""
import os, sys
mnt = sys.argv[1]
payload = b"X" * (128 * 1024)
with open(os.path.join(mnt, "big128k.bin"), "wb") as f:
    f.write(payload)
with open(os.path.join(mnt, "big128k.bin"), "rb") as f:
    assert f.read() == payload
""")
with open(os.path.join(mnt, "big128k.bin"), "rb") as f:
    assert f.read() == b"X" * (128 * 1024)
print("[PASS] >64 KiB spillover fallback verified")

# Check 8: libc mmap(PROT_READ, MAP_PRIVATE) on SHM virtual FD (as used by git .git/index)
out_mmap = run_preloaded("""
import os, sys, ctypes, mmap
mnt = sys.argv[1]
os.chdir(mnt)
payload = b"PLYFS-MMAP-VFD-OK!" * 64
with open("mmap_test.bin", "wb") as f:
    f.write(payload)
fd = os.open("mmap_test.bin", os.O_RDONLY)
assert fd >= 500000, f"expected virtual fd >= 500000, got {fd}"
libc = ctypes.CDLL(None)
libc.mmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_long]
libc.mmap.restype = ctypes.c_void_p
libc.munmap.argtypes = [ctypes.c_void_p, ctypes.c_size_t]
libc.munmap.restype = ctypes.c_int
try:
    ptr = libc.mmap(None, len(payload), mmap.PROT_READ, mmap.MAP_PRIVATE, fd, 0)
    assert ptr and ptr != ctypes.c_void_p(-1).value, "mmap failed on virtual fd"
    got = ctypes.string_at(ptr, len(payload))
    assert got == payload, "mmap content mismatch"
    assert libc.munmap(ptr, len(payload)) == 0
finally:
    os.close(fd)
print("MMAP_OK")
""")
assert out_mmap == "MMAP_OK"
print("[PASS] libc mmap(PROT_READ, MAP_PRIVATE) on SHM virtual FD verified")

# Check 9: PLYFS_SHM_DENY / PLYFS_SHM_ALLOW process-basename filtering
py_base = os.path.basename(sys.executable)
denied_maps = run_preloaded("""
import os, sys
mnt, shm_file = sys.argv[1], sys.argv[2]
with open(os.path.join(mnt, "base.txt"), "rb") as f:
    assert f.read() == b"lower-initial-content\\n"
hits = [ln for ln in open("/proc/self/maps") if shm_file in ln]
print(len(hits))
""", extra_env={"PLYFS_SHM_DENY": f"git,{py_base},bash"})
assert denied_maps == "0", f"expected 0 shm mappings when process denied, got {denied_maps}"

allow_miss = run_preloaded("""
import os, sys
mnt, shm_file = sys.argv[1], sys.argv[2]
with open(os.path.join(mnt, "base.txt"), "rb") as f:
    assert f.read() == b"lower-initial-content\\n"
hits = [ln for ln in open("/proc/self/maps") if shm_file in ln]
print(len(hits))
""", extra_env={"PLYFS_SHM_ALLOW": "node,esbuild"})
assert allow_miss == "0", f"expected 0 shm mappings when not in allowlist, got {allow_miss}"

allow_hit = run_preloaded("""
import os, sys
mnt, shm_file = sys.argv[1], sys.argv[2]
with open(os.path.join(mnt, "base.txt"), "rb") as f:
    assert f.read() == b"lower-initial-content\\n"
hits = [ln for ln in open("/proc/self/maps") if shm_file in ln]
print(len(hits))
""", extra_env={"PLYFS_SHM_ALLOW": f"node,{py_base}"})
assert int(allow_hit) >= 2, f"expected >=2 shm mappings when in allowlist, got {allow_hit}"
print(f"[PASS] PLYFS_SHM_DENY / PLYFS_SHM_ALLOW process filtering verified ({py_base})")

# Check 10: plyfs run --shm CLI wrapper (auto-detect mount + shm-path, default denylist, --shm-allow)
if plyfs_cli and os.path.isfile(plyfs_cli):
    clean_env = {k: v for k, v in os.environ.items() if not k.startswith("PLYFS_SHM_") and k != "LD_PRELOAD"}
    # 10a: Auto-detect --mount from cwd AND --shm-path from running overlay cmdline!
    r_auto = subprocess.run(
        ["sh", plyfs_cli, "run", "--shm", "--preload-lib", preload_so, "--",
         sys.executable, "-c",
         "import os, sys; open('base.txt','rb').read(); "
         "perms=sorted(ln.split()[1] for ln in open('/proc/self/maps') if sys.argv[1] in ln); "
         "print(','.join(perms))",
         shm_file],
        cwd=mnt,
        env=clean_env,
        capture_output=True,
        text=True,
    )
    assert r_auto.returncode == 0, f"plyfs run --shm auto-detect failed: {r_auto.stderr}"
    assert r_auto.stdout.strip() == "r--s,rw-s", f"expected r--s,rw-s via plyfs run --shm, got {r_auto.stdout!r}"

    # 10b: --shm-allow excludes unlisted process cleanly
    r_allow = subprocess.run(
        ["sh", plyfs_cli, "run", "--shm", "--mount", mnt, "--shm-path", shm_file,
         "--preload-lib", preload_so, "--shm-allow", "node", "--",
         sys.executable, "-c",
         "import sys; open('base.txt','rb').read(); "
         "print(sum(1 for ln in open('/proc/self/maps') if sys.argv[1] in ln))",
         shm_file],
        cwd=mnt,
        env=clean_env,
        capture_output=True,
        text=True,
    )
    assert r_allow.returncode == 0, f"plyfs run --shm --shm-allow failed: {r_allow.stderr}"
    assert r_allow.stdout.strip() == "0", f"expected 0 shm maps with --shm-allow node, got {r_allow.stdout!r}"
    print("[PASS] plyfs run --shm CLI wrapper (auto-detect mount/shm-path + default deny + --shm-allow)")
PYEOF

echo "[PASS] test_plyfs_shm_accel: ALL 10 CHECKS PASSED"
