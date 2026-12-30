#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Antigravity CLI (agy) hasValidAuth 补丁器 — 手动触发

目标：agy.exe（Antigravity CLI 单体 Go 二进制，Windows x86-64）
在 v1.6.6（335,930,880 bytes）上实测；每次 agy 更新后补丁会被覆盖，重新运行即可。

三个门控点（全部按签名动态定位，偏移不写死）：

  [1] rcx 门控 ×2
      backend.(*ServerBackend).handleAuthResult.func1
      backend.(*ServerBackend).checkConsumerPlanEligibility
        48 85 c9 | 0f 84 xx xx xx xx | 80 79 08 00 | 0f 85
      改 4 字节：80 79 08 00  →  48 85 c9 90   （test rcx,rcx ; nop）

  [2] rax 门控 ×1
      backend.IneligibilityFromResult
        48 85 c0 | 0f 84 xx xx xx xx | 80 78 08 00 | 0f 1f 40 00 | 0f 85
      改 4 字节：80 78 08 00  →  48 85 c0 90   （test rax,rax ; nop）

  [3] Validate ×1（内置 language_server 路径兜底）
      authclient.(*PersonalAuthValidator).Validate
        80 78 08 00 | 66 90 | 74 xx | 48 8b 94 24 xx xx xx xx | 48 89 50 60
      改 8 字节：80 78 08 00 66 90 74 xx  →  c6 40 08 01 90 90 90 90

原理：[1][2] 前面已经有一次空指针判断（test + je），到达这里时寄存器必非空；
      把「读 [reg+8]」换成 test reg,reg 后 ZF 恒为 0，后面的 jne 恒跳放行分支。
      [3] 直接把 hasValidAuth 写成 1。

用法：
    python agy_cli_patch.py             # 打补丁（默认，幂等）
    python agy_cli_patch.py --check     # 只检查状态，不改任何文件
    python agy_cli_patch.py --restore   # 从 .agybak 回滚
    python agy_cli_patch.py --force     # 若 agy 在运行，自动结束它
    python agy_cli_patch.py --path "E:\\app\\agy"   # 手动指定目录或 exe

安全设计：
    * 每个门控点签名必须「命中数 == 预期数」才动手，0 处或多处一律拒绝
    * 写之前一定先生成备份（agy.exe.agybak）并做 SHA256 校验
    * 写前逐个偏移复核原始字节，只做等长原地替换，文件大小不变
    * 写完做完整复验，任何一项不通过自动从备份回滚
"""

import argparse
import hashlib
import os
import re
import shutil
import struct
import subprocess
import sys
import time

# --------------------------------------------------------------------------
# 补丁定义（来自 Antigravity CLI 1.6.6 逆向分析；偏移随版本变化，靠签名定位）
# --------------------------------------------------------------------------

BAK_EXT = ".agybak"
PROC_NAMES = ["agy"]


class Gate:
    """一个门控点：orig 正则以捕获组 1 圈出要替换的字节。"""

    def __init__(self, key, title, orig, patched, new, expect):
        self.key = key
        self.title = title
        self.orig = orig          # group(1) = 原始待替换字节
        self.patched = patched    # 打补丁后的签名
        self.new = new            # 替换字节（与 group(1) 等长）
        self.expect = expect      # 该门控点在文件中的预期命中数


GATES = [
    Gate(
        key="rcx",
        title="rcx-gate ×2 (handleAuthResult / checkConsumerPlanEligibility)",
        orig=re.compile(rb"\x48\x85\xc9\x0f\x84.{4}(\x80\x79\x08\x00)\x0f\x85", re.S),
        patched=re.compile(rb"\x48\x85\xc9\x90\x0f\x85", re.S),
        new=b"\x48\x85\xc9\x90",
        expect=2,
    ),
    Gate(
        key="inelig",
        title="IneligibilityFromResult ×1 (rax gate)",
        orig=re.compile(
            rb"\x48\x85\xc0\x0f\x84.{4}(\x80\x78\x08\x00)\x0f\x1f\x40\x00\x0f\x85", re.S
        ),
        patched=re.compile(rb"\x48\x85\xc0\x90\x0f\x1f\x40\x00\x0f\x85", re.S),
        new=b"\x48\x85\xc0\x90",
        expect=1,
    ),
    Gate(
        key="validate",
        title="PersonalAuthValidator.Validate ×1 (built-in LS fallback)",
        orig=re.compile(
            rb"(\x80\x78\x08\x00\x66\x90\x74.)\x48\x8b\x94\x24.{4}\x48\x89\x50\x60", re.S
        ),
        patched=re.compile(rb"\xc6\x40\x08\x01\x90\x90\x90\x90\x48\x8b\x94\x24", re.S),
        new=b"\xc6\x40\x08\x01\x90\x90\x90\x90",
        expect=1,
    ),
]


# --------------------------------------------------------------------------
# 小工具
# --------------------------------------------------------------------------

def say(msg=""):
    print(msg, flush=True)


def ok(msg):
    say(f"  [OK] {msg}")


def bad(msg):
    say(f"  [!!] {msg}")


def note(msg):
    say(f"  [--] {msg}")


def head(title):
    say()
    say(f"=== {title} ===")


def sha256_of(path, chunk=1 << 20):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(chunk)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def fmt_size(n):
    return f"{n:,} bytes ({n / 1048576:.1f} MiB)"


# --------------------------------------------------------------------------
# 环境探测
# --------------------------------------------------------------------------

def resolve_target(user_path=None):
    """定位 agy.exe。--path 可以是目录，也可以是 exe 本身。"""
    if user_path:
        p = os.path.abspath(user_path)
        if os.path.isdir(p):
            for name in ("agy.exe", "agy"):
                c = os.path.join(p, name)
                if os.path.isfile(c):
                    return c
            return None
        return p if os.path.isfile(p) else None

    w = shutil.which("agy")
    if w and os.path.isfile(w):
        return w

    candidates = []
    for var in ("LOCALAPPDATA", "PROGRAMFILES", "PROGRAMFILES(X86)"):
        base = os.environ.get(var)
        if base:
            candidates.append(os.path.join(base, "Programs", "agy", "agy.exe"))
            candidates.append(os.path.join(base, "agy", "agy.exe"))
    candidates.append(os.path.join(os.path.expanduser("~"), ".local", "bin", "agy.exe"))
    for c in candidates:
        if os.path.isfile(c):
            return c
    return None


def get_cli_version(exe):
    """运行 agy --version 拿版本号（仅用于展示，失败不影响流程）。"""
    try:
        r = subprocess.run([exe, "--version"], capture_output=True, text=True, timeout=20)
        out = (r.stdout or "").strip() or (r.stderr or "").strip()
        if out:
            return out.splitlines()[0].strip()
    except Exception:
        pass
    return None


def running_procs():
    found = []
    if os.name != "nt":
        try:
            r = subprocess.run(["ps", "-eo", "comm"], capture_output=True, text=True, timeout=15)
            body = r.stdout or ""
            if "agy" in body.lower():
                found.append("agy")
        except Exception:
            pass
        return found

    for n in PROC_NAMES:
        try:
            r = subprocess.run(
                ["tasklist", "/FI", f"IMAGENAME eq {n}.exe", "/NH"],
                capture_output=True, text=True, timeout=20,
                encoding="utf-8", errors="ignore",
            )
            if f"{n}.exe" in (r.stdout or ""):
                found.append(n)
        except Exception:
            pass
    return found


def kill_procs():
    for n in PROC_NAMES:
        try:
            if os.name == "nt":
                subprocess.run(["taskkill", "/F", "/IM", f"{n}.exe"],
                               capture_output=True, timeout=20)
            else:
                subprocess.run(["pkill", "-x", n], capture_output=True, timeout=20)
        except Exception:
            pass
    time.sleep(1.5)


def is_locked(path):
    if os.name != "nt":
        return False
    try:
        with open(path, "r+b"):
            return False
    except OSError:
        return True


# --------------------------------------------------------------------------
# 扫描 / 校验
# --------------------------------------------------------------------------

def read_pe_arch(data):
    try:
        if data[:2] != b"MZ":
            return "未知(非PE)"
        off = struct.unpack_from("<I", data, 0x3C)[0]
        if data[off:off + 4] != b"PE\x00\x00":
            return "未知(PE头异常)"
        machine = struct.unpack_from("<H", data, off + 4)[0]
        return {0x8664: "x86-64", 0xAA64: "ARM64", 0x14C: "x86"}.get(machine, hex(machine))
    except Exception:
        return "未知"


def scan_bytes(data):
    """返回各门控点的状态（不携带文件数据本体）。"""
    rows = []
    for g in GATES:
        pats = [m.start() for m in g.patched.finditer(data)]
        origs = [(m.start(1), m.group(1)) for m in g.orig.finditer(data)]

        if len(origs) == g.expect and not pats:
            state = "unpatched"
        elif len(pats) == g.expect and not origs:
            state = "patched"
        elif not origs and not pats:
            state = "not_found"
        else:
            state = "mismatch"
        rows.append({"gate": g, "state": state, "pats": pats, "origs": origs})
    return rows


def overall_state(rows):
    states = [r["state"] for r in rows]
    if all(s == "patched" for s in states):
        return "patched"
    if all(s == "unpatched" for s in states):
        return "unpatched"
    if all(s in ("patched", "unpatched") for s in states):
        return "mixed"
    if any(s == "not_found" for s in states):
        return "not_found"
    return "mismatch"


def print_rows(rows):
    for r in rows:
        g = r["gate"]
        st = r["state"]
        if st == "patched":
            loc = ", ".join(f"0x{x:X}" for x in r["pats"])
            ok(f"{g.title:<52} 已打补丁 @ {loc}")
        elif st == "unpatched":
            loc = ", ".join(f"0x{x:X}" for x, _ in r["origs"])
            note(f"{g.title:<52} 未打补丁 @ {loc}")
        elif st == "not_found":
            bad(f"{g.title:<52} 找不到签名")
        else:
            bad(f"{g.title:<52} 异常：原始={len(r['origs'])} 补丁={len(r['pats'])}（期望 {g.expect}）")


def diagnostics(data):
    """签名失配时给点线索，方便下次版本变化排查。"""
    hints = []
    n_rcx = len(re.findall(rb"\x80\x79\x08\x00", data))
    n_rax = len(re.findall(rb"\x80\x78\x08\x00", data))
    if n_rcx or n_rax:
        hints.append(
            f"cmp byte[reg+8],0 仍在：rcx 形态 {n_rcx} 处、rax 形态 {n_rax} 处 —— 字段还在，周边指令变了"
        )
    else:
        hints.append("cmp byte[reg+8],0 一处都找不到 —— 结构体布局可能整体改变")
    if re.search(rb"\x48\x85\xc9\x0f\x84", data):
        hints.append("存在 test rcx,rcx + je 形态：门控函数还在，签名需要更新")
    return hints


# --------------------------------------------------------------------------
# 动作
# --------------------------------------------------------------------------

def do_backup(target):
    bak = target + BAK_EXT
    h_src = sha256_of(target)
    if os.path.exists(bak):
        if sha256_of(bak) == h_src:
            note(f"备份已存在且与当前文件一致，沿用：{os.path.basename(bak)}")
            return bak
        note("旧备份与当前文件不一致（应用更新过），重新生成…")
    else:
        note("生成备份…")
    shutil.copy2(target, bak)
    h_bak = sha256_of(bak)
    if h_bak != h_src:
        raise RuntimeError("备份 SHA256 与源文件不一致，已中止")
    ok(f"备份完成：{os.path.basename(bak)}  SHA256 {h_bak[:16]}…")
    return bak


def do_restore(target, bak):
    shutil.copy2(bak, target)
    data = open(target, "rb").read()
    rows = scan_bytes(data)
    if overall_state(rows) != "unpatched":
        raise RuntimeError("回滚后状态异常（签名未回到原始形态）")
    ok("已从备份恢复，文件回到原始状态")


def ensure_not_running(force):
    procs = running_procs()
    if not procs:
        return True
    bad(f"检测到进程正在运行：{', '.join(procs)}")
    if not force:
        say()
        say("  请先退出 agy / Antigravity CLI，或加上 --force 让脚本自动结束它。")
        return False
    note("正在结束相关进程…")
    kill_procs()
    left = running_procs()
    if left:
        bad(f"仍有进程未退出：{', '.join(left)}")
        return False
    ok("进程已全部退出")
    return True


# --------------------------------------------------------------------------
# 主流程
# --------------------------------------------------------------------------

def cmd_check(target):
    head("当前状态")
    if not os.path.isfile(target):
        bad(f"找不到目标文件：{target}")
        return 1

    exe = target
    v = get_cli_version(exe)
    data = open(target, "rb").read()
    rows = scan_bytes(data)
    st = overall_state(rows)

    say(f"  目标文件  : {target}")
    say(f"  大小      : {fmt_size(len(data))}")
    say(f"  架构      : {read_pe_arch(data)}")
    if v:
        say(f"  版本      : {v}")
    say()
    print_rows(rows)
    say()

    if st == "patched":
        ok("状态：已打补丁")
    elif st == "unpatched":
        bad("状态：未打补丁（可运行本脚本修复）")
    elif st == "mixed":
        bad("状态：部分门控已打补丁，部分未打 —— 建议运行本脚本补齐")
    elif st == "not_found":
        bad("状态：找不到签名 —— 当前版本可能不受支持")
        for h in diagnostics(data):
            note(f"诊断：{h}")
    else:
        bad("状态：签名数量与预期不符 —— 拒绝处理")
        for h in diagnostics(data):
            note(f"诊断：{h}")

    return 0 if st == "patched" else 1


def cmd_patch(target, force):
    head("环境检查")
    if not os.path.isfile(target):
        bad(f"找不到目标文件：{target}")
        return 1

    v = get_cli_version(target)
    if v:
        say(f"  Antigravity CLI 版本 : {v}")
    size = os.path.getsize(target)
    data = open(target, "rb").read()
    rows = scan_bytes(data)
    st = overall_state(rows)

    say(f"  目标文件             : {target}")
    say(f"  大小                 : {fmt_size(size)}")
    say(f"  架构                 : {read_pe_arch(data)}")
    say()
    print_rows(rows)
    say()

    if st == "patched":
        ok("已经是补丁状态，无需操作")
        say()
        say("  直接启动 agy 即可。")
        return 0
    if st in ("not_found", "mismatch"):
        bad("找不到目标签名 / 签名数量异常 —— 当前版本可能不受支持")
        for h in diagnostics(data):
            note(f"诊断：{h}")
        say("  未修改任何文件。")
        return 2

    # 到这里：unpatched（或 mixed，需要补齐）
    check_data = data
    del data

    # 收集所有待写入的补丁
    patches = []
    for r in rows:
        if r["state"] != "unpatched":
            continue
        g = r["gate"]
        for off, old in r["origs"]:
            if len(old) != len(g.new):
                bad(f"内部错误：门控 {g.key} 的替换长度不一致（{len(old)} vs {len(g.new)}）")
                return 2
            patches.append((off, old, g.new, g.key))

    head("进程与文件锁")
    if not ensure_not_running(force):
        return 3
    if is_locked(target):
        bad("目标文件被占用，无法写入 —— 请先退出 agy 后重试")
        return 3
    ok("文件未占用，可以写入")

    head("备份")
    try:
        bak = do_backup(target)
    except Exception as e:
        bad(f"备份失败：{e}")
        say("  未修改任何文件。")
        return 4

    head("写入补丁")
    size_before = os.path.getsize(target)
    hash_before = sha256_of(target)
    written = []
    try:
        # 写前按文件重新读一次，复核每个偏移的当前字节
        cur = open(target, "rb").read()
        for off, old, new, key in patches:
            if cur[off:off + len(old)] != old:
                raise RuntimeError(f"偏移 0x{off:X} 处原始字节不符（{key}），中止")
        del cur

        with open(target, "r+b") as f:
            for off, old, new, key in patches:
                f.seek(off)
                f.write(new)
                written.append((off, old, new, key))
            f.flush()
            os.fsync(f.fileno())
        ok(f"已写入 {len(written)} 处补丁（共 {sum(len(w[2]) for w in written)} 字节）")
        for off, old, new, key in written:
            say(f"    {key:<8} 0x{off:<9X}  {old.hex(' ')}  ->  {new.hex(' ')}")
    except Exception as e:
        bad(f"写入失败：{e}")
        head("回滚")
        try:
            do_restore(target, bak)
            ok("已回滚到原始文件")
        except Exception as e2:
            bad(f"回滚也失败了：{e2}")
            bad(f"请手动执行：copy \"{bak}\" \"{target}\"")
        return 5

    head("校验")
    data2 = open(target, "rb").read()
    rows2 = scan_bytes(data2)
    good = True

    size_after = os.path.getsize(target)
    good &= (size_after == size_before)
    (ok if size_after == size_before else bad)(f"文件大小 : {size_after:,} bytes")

    for r in rows2:
        g = r["gate"]
        if r["state"] == "patched":
            ok(f"{g.title:<52} 已打补丁 ×{len(r['pats'])}")
        elif r["state"] == "unpatched":
            bad(f"{g.title:<52} 仍未打补丁")
            good = False
        else:
            bad(f"{g.title:<52} 状态异常：{r['state']}")
            good = False

    try:
        off = struct.unpack_from("<I", data2, 0x3C)[0]
        pe_ok = data2[:2] == b"MZ" and data2[off:off + 4] == b"PE\x00\x00"
    except Exception:
        pe_ok = False
    (ok if pe_ok else bad)(f"PE 头 : {'正常' if pe_ok else '异常'}")
    good &= pe_ok

    hash_after = sha256_of(target)
    if hash_after == hash_before:
        bad("文件哈希没有变化 —— 补丁似乎未生效")
        good = False
    else:
        ok(f"哈希已变化 : {hash_before[:12]}… -> {hash_after[:12]}…")
    del data2

    if not good:
        head("回滚")
        try:
            do_restore(target, bak)
            ok("校验未通过，已自动回滚到原始文件")
        except Exception as e:
            bad(f"回滚失败：{e}")
            bad(f"请手动执行：copy \"{bak}\" \"{target}\"")
        return 6

    head("完成")
    say(f"  补丁数量 : {len(written)} 处")
    say(f"  备份文件 : {bak}")
    say()
    say("  PATCHED OK —— 现在启动 agy 即可生效。")
    say(f"  如需回滚：python {os.path.basename(__file__)} --restore")
    return 0


def cmd_restore(target, force):
    bak = target + BAK_EXT
    head("回滚")
    if not os.path.isfile(bak):
        bad(f"找不到备份：{bak}")
        return 1
    if not ensure_not_running(force):
        return 3
    if is_locked(target):
        bad("目标文件被占用 —— 请先退出 agy 后重试")
        return 3
    try:
        do_restore(target, bak)
    except Exception as e:
        bad(f"回滚失败：{e}")
        return 5
    say()
    say("  已恢复原始文件。")
    return 0


def main():
    ap = argparse.ArgumentParser(
        description="Antigravity CLI (agy) hasValidAuth 补丁器（手动触发）",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    ap.add_argument("--check", action="store_true", help="只检查状态，不修改任何文件")
    ap.add_argument("--restore", action="store_true", help="从 .agybak 备份回滚")
    ap.add_argument("--force", action="store_true", help="若 agy 在运行，自动结束它")
    ap.add_argument("--path", help="手动指定 agy.exe 或其所在目录")
    args = ap.parse_args()

    say("Antigravity CLI (agy) hasValidAuth 补丁器")

    target = resolve_target(args.path)
    if not target:
        bad("找不到 agy.exe")
        say("  请用 --path 手动指定，例如：")
        say(r'    python agy_cli_patch.py --path "E:\app\agy"')
        return 1

    if args.check:
        return cmd_check(target)
    if args.restore:
        return cmd_restore(target, args.force)
    return cmd_patch(target, args.force)


if __name__ == "__main__":
    try:
        code = main()
    except KeyboardInterrupt:
        say()
        bad("已中断")
        code = 130
    say()
    sys.exit(code)
