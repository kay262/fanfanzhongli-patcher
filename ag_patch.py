#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Antigravity 2.0 hasValidAuth 补丁器（手动触发）

作用：给 Antigravity 2.0 的 Manager 组件（language_server）打一个 6 字节补丁，
      把 auth 校验结果恒置为 true，从而绕过地区限制。

每次 Antigravity 更新后补丁会被覆盖，重新运行本脚本即可。

用法：
    python ag_patch.py            # 打补丁（默认）
    python ag_patch.py --check    # 只检查当前状态，不改任何文件
    python ag_patch.py --restore  # 从备份回滚到原始文件
    python ag_patch.py --force    # 若 Antigravity 正在运行，自动结束它
    python ag_patch.py --path "D:\\somewhere\\antigravity"   # 手动指定安装目录

安全设计：
    * 签名必须「唯一命中」才动手，命中 0 次或多于 1 次一律拒绝
    * 写之前一定先生成备份并做 SHA256 校验
    * 写完做完整复验，任何一项不通过自动从备份回滚
    * 只改 6 个字节，文件大小不变，PE 结构不动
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
# 补丁定义（来自 AvenCores-open-antigravity-patcher v1.3.8 / patcher/manager）
# --------------------------------------------------------------------------

# 原始机器码上下文（x86-64）：
#     cmp byte ptr [rax+8], 0     ; 读 hasValidAuth
#     je  <skip>                  ; 为 0 则跳到错误分支
#     mov rdx, [rsp+XX]           ; 取 token
#     mov [rax+0x60], rdx         ; 写入结构体，是这段独特的「尾锚」
#
# 版本演进（踩过的坑）：
#   2.36.0 / 2.37.0  je 位移 0x3b
#   2.38.0           je 位移 0x3e
#   2.40.0           je 位移 0x47，且栈帧变大导致取 token 的指令从
#                    disp8 编码 48 8b 54 24 70 变为 disp32 编码
#                    48 8b 94 24 90 00 00 00
#   2.43.1           je 位移 0x47，disp32 编码 48 8b 94 24 98 00 00 00（已验证）
#                    旧签名写死了 48 8b . 24 .（只认 disp8），因此在 2.40.0
#                    整体失配。现改为「je 之后 2~16 字节内出现尾锚」的宽松
#                    形式，并强制要求唯一命中，disp8 / disp32 都能吃。
SIG_ORIG = re.compile(rb"\x80\x78\x08\x00\x74.{2,16}\x48\x89.\x60", re.S)

# 打完补丁后的形态：
#     mov byte ptr [rax+8], 1 ; nop ; nop ; mov rdx,[rsp+XX] ; mov [rax+0x60],rdx
# nop nop 之后仍然隔着一条取 token 的指令（2.40.0 里是 disp32 编码），
# 所以要跳过它再找尾锚，不能用「紧跟」。
SIG_PATCHED = re.compile(rb"\xc6\x40\x08\x01\x90\x90.{0,16}\x48\x89.\x60", re.S)

# 实际写入的 6 字节：mov byte ptr [rax+8], 1 ; nop ; nop
FIX_BYTES = b"\xc6\x40\x08\x01\x90\x90"

BAK_EXT = ".agybak"

# 需要结束的进程名（不含 .exe）
PROC_NAMES = ["Antigravity", "Antigravity IDE", "language_server"]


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

def find_install_root(user_path=None):
    """定位 Antigravity 安装目录。"""
    if user_path:
        return os.path.abspath(user_path)

    candidates = []
    for var in ("LOCALAPPDATA", "PROGRAMFILES", "PROGRAMFILES(X86)"):
        base = os.environ.get(var)
        if base:
            candidates.append(os.path.join(base, "Programs", "antigravity"))
            candidates.append(os.path.join(base, "antigravity"))

    # 兜底：在 LOCALAPPDATA\Programs 下扫名字里带 antigravity 的目录
    programs = os.path.join(os.environ.get("LOCALAPPDATA", ""), "Programs")
    if os.path.isdir(programs):
        try:
            for name in os.listdir(programs):
                if "antigravity" in name.lower():
                    candidates.append(os.path.join(programs, name))
        except OSError:
            pass

    for c in candidates:
        if os.path.isfile(os.path.join(c, "resources", "bin", "language_server.exe")):
            return c
        # macOS / Linux 布局
        if os.path.isfile(os.path.join(c, "Contents", "Resources", "bin", "language_server")):
            return c
    return None


def target_path_of(root):
    for rel in (
        os.path.join("resources", "bin", "language_server.exe"),
        os.path.join("Contents", "Resources", "bin", "language_server"),
        os.path.join("resources", "bin", "language_server"),
    ):
        p = os.path.join(root, rel)
        if os.path.isfile(p):
            return p
    return None


def get_product_version(exe_path):
    """读 Antigravity 主程序的 ProductVersion（仅用于展示，失败不影响流程）。"""
    try:
        cmd = [
            "powershell", "-NoProfile", "-Command",
            f"(Get-Item -LiteralPath '{exe_path}').VersionInfo.ProductVersion",
        ]
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=25)
        v = (r.stdout or "").strip()
        return v or None
    except Exception:
        return None


def running_procs():
    """返回当前运行中的相关进程名列表。"""
    found = []
    if os.name != "nt":
        try:
            r = subprocess.run(["ps", "-eo", "comm"], capture_output=True, text=True, timeout=15)
            body = r.stdout or ""
            for n in PROC_NAMES:
                if n.lower() in body.lower():
                    found.append(n)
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
                subprocess.run(["pkill", "-f", n], capture_output=True, timeout=20)
        except Exception:
            pass
    time.sleep(1.5)


def is_locked(path):
    """Windows 下用能否以读写方式打开来判断文件是否被占用。"""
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


def scan(path):
    """返回 dict: state / offset / data / size / arch / reason"""
    size = os.path.getsize(path)
    with open(path, "rb") as f:
        data = f.read()

    arch = read_pe_arch(data)
    patched = list(SIG_PATCHED.finditer(data))
    if patched:
        return {"state": "patched", "offset": patched[0].start(),
                "data": data, "size": size, "arch": arch, "count": len(patched)}

    orig = list(SIG_ORIG.finditer(data))
    if len(orig) == 1:
        return {"state": "unpatched", "offset": orig[0].start(),
                "data": data, "size": size, "arch": arch, "count": 1}
    if len(orig) == 0:
        # 诊断：区分「字段根本没了」和「字段还在但指令形态变了」
        diag = []
        if re.search(rb"\x80\x78\x08\x00\x0f\x84", data):
            diag.append("检测到 cmp + 长跳(0F 84) 形态：编译器已改用长跳，需人工更新签名")
        if re.search(rb"\xc6\x40\x08\x01", data):
            diag.append("文件里存在 mov byte[rax+8],1 形态，字段位置可能仍是 +8")
        n_loose = len(re.findall(rb"\x80\x78\x08\x00", data))
        if n_loose:
            diag.append(f"cmp byte[rax+8],0 仍有 {n_loose} 处：hasValidAuth 字段还在，只是周边指令变了")
        else:
            diag.append("连 cmp byte[rax+8],0 都找不到：结构体布局可能整体改变")
        return {"state": "not_found", "offset": None, "data": data,
                "size": size, "arch": arch, "count": 0, "diag": diag}
    return {"state": "ambiguous", "offset": None, "data": data,
            "size": size, "arch": arch, "count": len(orig)}


def verify_patched(path, expect_size):
    """写完后的独立复验，返回 (是否通过, 报告行列表)。"""
    rows = []
    good = True
    with open(path, "rb") as f:
        d = f.read()
    size = os.path.getsize(path)

    n_pat = len(SIG_PATCHED.findall(d))
    n_ori = len(SIG_ORIG.findall(d))

    rows.append(("文件大小", f"{size:,} bytes", size == expect_size))
    rows.append(("原始签名残留", str(n_ori), n_ori == 0))
    rows.append(("补丁签名命中", str(n_pat), n_pat == 1))

    try:
        off = struct.unpack_from("<I", d, 0x3C)[0]
        pe_ok = d[:2] == b"MZ" and d[off:off + 4] == b"PE\x00\x00"
    except Exception:
        pe_ok = False
    rows.append(("PE 头", "正常" if pe_ok else "异常", pe_ok))

    for name, val, okk in rows:
        good = good and okk
        (ok if okk else bad)(f"{name:<12}: {val}")
    return good, rows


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
    s = scan(target)
    if s["state"] != "unpatched":
        raise RuntimeError(f"回滚后状态异常：{s['state']}")
    ok("已从备份恢复，文件回到原始状态")


def ensure_not_running(force):
    procs = running_procs()
    if not procs:
        return True
    bad(f"检测到进程正在运行：{', '.join(procs)}")
    if not force:
        say()
        say("  请先关闭 Antigravity，或加上 --force 让脚本自动结束它。")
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

def cmd_check(root, target):
    head("当前状态")
    s = scan(target)
    say(f"  安装目录  : {root}")
    say(f"  目标文件  : {os.path.basename(target)}")
    say(f"  大小      : {fmt_size(s['size'])}")
    say(f"  架构      : {s['arch']}")
    if s["state"] == "patched":
        ok(f"状态：已打补丁 @ 0x{s['offset']:X}")
    elif s["state"] == "unpatched":
        bad(f"状态：未打补丁（可运行本脚本修复），签名位于 0x{s['offset']:X}")
    elif s["state"] == "not_found":
        bad("状态：找不到签名 —— 当前版本可能不受支持")
        for line in s.get("diag", []):
            note(f"诊断：{line}")
    else:
        bad(f"状态：签名命中 {s['count']} 处，不唯一 —— 拒绝处理")
    return 0 if s["state"] == "patched" else 1


def cmd_patch(root, target, force):
    head("环境检查")
    exe = os.path.join(root, "Antigravity.exe")
    if os.path.isfile(exe):
        v = get_product_version(exe)
        if v:
            say(f"  Antigravity 版本 : {v}")

    s = scan(target)
    say(f"  目标文件         : {os.path.basename(target)}")
    say(f"  大小             : {fmt_size(s['size'])}")
    say(f"  架构             : {s['arch']}")

    if s["state"] == "patched":
        ok(f"已经是补丁状态 @ 0x{s['offset']:X}，无需操作")
        say()
        say("  启动 Antigravity 即可。")
        return 0
    if s["state"] == "not_found":
        bad("找不到目标签名 —— 当前版本可能不受支持")
        for line in s.get("diag", []):
            note(f"诊断：{line}")
        say("  未修改任何文件。")
        return 2
    if s["state"] == "ambiguous":
        bad(f"签名命中 {s['count']} 处，不唯一 —— 拒绝猜测")
        say("  未修改任何文件。")
        return 2
    del s["data"]  # 释放内存，后面重新读取

    say(f"  签名位置         : 0x{s['offset']:X}（唯一命中）")

    head("进程与文件锁")
    if not ensure_not_running(force):
        return 3
    if is_locked(target):
        bad("目标文件被占用，无法写入 —— 请关闭 Antigravity 后重试")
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
    try:
        s2 = scan(target)
        if s2["state"] != "unpatched":
            raise RuntimeError(f"写入前状态突变：{s2['state']}")
        off = s2["offset"]
        before = s2["data"][off:off + 10]
        say(f"  改前 10 字节 : {before.hex(' ')}")
        del s2["data"]
        with open(target, "r+b") as f:
            f.seek(off)
            f.write(FIX_BYTES)
            f.flush()
            os.fsync(f.fileno())
        ok("已写入 6 字节")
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
    good, _ = verify_patched(target, size_before)
    hash_after = sha256_of(target)
    if hash_after == hash_before:
        bad("文件哈希没有变化 —— 补丁似乎未生效")
        good = False
    else:
        ok(f"哈希已变化    : {hash_before[:12]}… -> {hash_after[:12]}…")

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
    say(f"  补丁位置 : 0x{off:X}")
    say(f"  备份文件 : {bak}")
    say(f"  原始字节 : {before.hex(' ')}")
    say(f"  补丁字节 : {FIX_BYTES.hex(' ')} + {before[6:].hex(' ')}")
    say()
    say("  PATCHED OK —— 现在启动 Antigravity 即可生效。")
    say(f"  如需回滚：python {os.path.basename(__file__)} --restore")
    return 0


def cmd_restore(root, target, force):
    bak = target + BAK_EXT
    head("回滚")
    if not os.path.isfile(bak):
        bad(f"找不到备份：{bak}")
        return 1
    if not ensure_not_running(force):
        return 3
    if is_locked(target):
        bad("目标文件被占用 —— 请关闭 Antigravity 后重试")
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
        description="Antigravity 2.0 hasValidAuth 补丁器（手动触发）",
        formatter_class=argparse.RawTextHelpFormatter,
    )
    ap.add_argument("--check", action="store_true", help="只检查状态，不修改任何文件")
    ap.add_argument("--restore", action="store_true", help="从 .agybak 备份回滚")
    ap.add_argument("--force", action="store_true", help="若 Antigravity 在运行，自动结束它")
    ap.add_argument("--path", help="手动指定 Antigravity 安装目录")
    args = ap.parse_args()

    say("Antigravity 2.0 hasValidAuth 补丁器")

    root = find_install_root(args.path)
    if not root:
        bad("找不到 Antigravity 安装目录")
        say("  请用 --path 手动指定，例如：")
        say(r'    python ag_patch.py --path "%LOCALAPPDATA%\Programs\antigravity"')
        return 1

    target = target_path_of(root)
    if not target:
        bad(f"在 {root} 下找不到 language_server")
        return 1

    if args.check:
        return cmd_check(root, target)
    if args.restore:
        return cmd_restore(root, target, args.force)
    return cmd_patch(root, target, args.force)


if __name__ == "__main__":
    try:
        code = main()
    except KeyboardInterrupt:
        say()
        bad("已中断")
        code = 130
    say()
    # 不在这里暂停：脚本要能被命令行/自动化直接调用而不阻塞。
    # 需要「看完再关窗口」的话，用同目录的 patch.bat（它负责 pause）。
    sys.exit(code)
