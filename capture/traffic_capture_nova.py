#!/usr/bin/env python3
"""traffic_capture.py —— 网络采集运行器

把 traffic_capture.js 的 agent 事件落成符合分析规范的产物：

    traffic/<capture-id>/
    ├── events.jsonl            全量事件（每行一个 JSON，实时 flush）
    ├── request_summary.csv     逐请求索引（列见规范）
    ├── bodies/                 请求/响应原始字节
    ├── bodies_index.json       body 分块索引（供 HTML 按需读取）
    ├── meta.json               本次口径（设备/包名/版本/脚本/时间窗）
    └── run.log                 人类可读运行日志

用法：
    # attach 到已运行的进程（默认；最省事）
    python traffic_capture.py --mode attach --package <包名> --seconds 300

    # 先拉起 App 再 attach（App 没在跑时）
    python traffic_capture.py --mode launch --package <包名> --seconds 300

    # 只抓某些域名
    python traffic_capture.py --mode attach --package <包名> --include api.example.com,risk.example.com

    # 换目标 App：native RVA 必须自己定位后下发（见 references/03-hookpoint-discovery.md）
    python traffic_capture.py --mode attach --package <包名> \
        --tls-module libssl.so --tls-write-rva 0x1A2B0 --tls-read-rva 0x1A9C0 \
        --quic-module '' --quic-rva 0

    # spawn（实测非 debuggable 包同样可用；但懒加载的 TLS 库要自己等，见
    #        references/05-pitfalls.md 第 2 节）
    python traffic_capture.py --mode spawn --package <包名> --seconds 120

依赖：frida（client）与设备上的 frida-server；Java 层 hook 需要 frida-tools 的
      bridges/java.js（本脚本会自动定位并前置注入，Frida 17 不再隐式提供）。
"""

from __future__ import annotations

import argparse
import base64
import csv
import hashlib
import json
import os
import re
import subprocess
import sys
import threading
import time
from datetime import datetime

HERE = os.path.dirname(os.path.abspath(__file__))
AGENT = os.path.join(HERE, "traffic_capture.js")

# ----------------------------------------------------------------- 工具


def find_java_bridge() -> str | None:
    """定位 frida-tools 打包的 java.js（Frida 17 起需要显式加载）。"""
    cands = []
    try:
        import frida_tools
        cands.append(os.path.join(os.path.dirname(frida_tools.__file__), "bridges", "java.js"))
    except Exception:
        pass
    try:
        import site
        for sp in site.getsitepackages() + [site.getusersitepackages()]:
            cands.append(os.path.join(sp, "frida_tools", "bridges", "java.js"))
    except Exception:
        pass
    for c in cands:
        if os.path.exists(c):
            return c
    return None


def load_agent_source(with_java_bridge: bool) -> str:
    src = open(AGENT, encoding="utf-8").read()
    if not with_java_bridge:
        return src
    bridge_path = find_java_bridge()
    if not bridge_path:
        print("[!] 未找到 frida_tools/bridges/java.js，Java 层 hook 将被跳过", file=sys.stderr)
        return src
    bridge = open(bridge_path, encoding="utf-8").read()
    # 关键：java.js 只声明 `var bridge=...`，必须在同一脚本作用域里赋给 globalThis.Java
    return bridge + "\n;globalThis.Java = bridge;\n" + src


def find_adb() -> str:
    """定位可执行的 adb。

    坑：`os.path.exists('...\\platform-tools')` 对**目录**也为真，
    于是会把目录当成 adb.exe 传给 subprocess，报 WinError 5（拒绝访问）——
    看起来像权限问题，其实是路径是目录。必须是文件且存在。
    """
    cands = []
    if os.environ.get("ADB"):
        cands.append(os.environ["ADB"])
    la = os.environ.get("LOCALAPPDATA", "")
    if la:
        cands += [os.path.join(la, "Android", "Sdk", "platform-tools", "adb.exe"),
                  os.path.join(la, "Android", "Sdk", "platform-tools", "adb")]
    cands += [r"D:\TOOL\platform-tools\adb.exe", r"C:\platform-tools\adb.exe", "adb"]
    for c in cands:
        if c == "adb" or os.path.isfile(c):
            return c
    return "adb"


ADB_BIN = find_adb()
_SERIAL: str | None = None


def adb(args: list[str], timeout: int = 40) -> str:
    # 2026-10-19 local fix: 本机同时连着 6 台设备，原实现不带 -s 会报
    # "more than one device/emulator"，导致 pidof 永远为空、attach 误判未启动。
    try:
        cmd = [ADB_BIN] + (["-s", _SERIAL] if _SERIAL else []) + args
        r = subprocess.run(cmd, capture_output=True, timeout=timeout)
        return ((r.stdout or b"") + (r.stderr or b"")).decode("utf-8", "replace")
    except FileNotFoundError:
        return "ERR adb not found"
    except Exception as e:
        return "ERR " + str(e)


def pidof(package: str) -> str:
    """Android 15 上 shell 用户对 pidof 会报 WinError 5（拒绝访问），必须走 root。"""
    out = adb(["shell", "su", "-c", "pidof %s" % package])
    if out.startswith("ERR") or not out.strip():
        out = adb(["shell", "pidof", package])
    return out.strip()


def device_snapshot(package: str, serial: str | None) -> dict:
    def p(*a):
        return adb(["shell"] + list(a)).strip()
    snap = {
        "serial": serial or p("getprop", "ro.boot.serialno"),
        "model": p("getprop", "ro.product.model"),
        "brand": p("getprop", "ro.product.brand"),
        "android_release": p("getprop", "ro.build.version.release"),
        "sdk": p("getprop", "ro.build.version.sdk"),
        "abi": p("getprop", "ro.product.cpu.abi"),
        "package": package,
        "package_path": p("pm", "path", package),
        "pid": p("pidof", package),
    }
    return snap


def sha256_file(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


# ----------------------------------------------------------------- 会话


class Capture:
    started_at: str = ""            # 由调用方设置；finalize 时有兜底
    device: dict = {}
    _last_ts = None

    def __init__(self, outdir: str, package: str, serial: str | None, args):
        self.outdir = outdir
        self.package = package
        self.serial = serial
        self.args = args
        self.device = {}
        self.started_at = ""
        self._last_ts = None
        os.makedirs(os.path.join(outdir, "bodies"), exist_ok=True)

        self.events_f = open(os.path.join(outdir, "events.jsonl"), "w", encoding="utf-8")
        self.runlog_f = open(os.path.join(outdir, "run.log"), "w", encoding="utf-8")
        self.lock = threading.Lock()

        self.reqs: dict[str, dict] = {}
        self.order: list[str] = []
        self.bodies_index: list[dict] = []
        self.chunk_no = 0
        self.note_seq = 0
        self.counts: dict[str, int] = {}

        # 每个 id 的分块累积器（用于算 sha256 / 拼全长）
        self._acc: dict[tuple[str, str], bytearray] = {}

    # ---------------------------------------------------------- 写入
    def log(self, msg: str) -> None:
        line = "[%s] %s" % (datetime.now().strftime("%H:%M:%S"), msg)
        print(line, flush=True)
        with self.lock:
            self.runlog_f.write(line + "\n")
            self.runlog_f.flush()

    def write_event(self, ev: dict) -> None:
        if "host_ts" not in ev:
            ev["host_ts"] = datetime.now().astimezone().isoformat(timespec="milliseconds")
        with self.lock:
            self.events_f.write(json.dumps(ev, ensure_ascii=False) + "\n")
            self.events_f.flush()                    # 实时落盘，进程被杀也不丢

    def _req(self, rid: str) -> dict:
        if rid not in self.reqs:
            self.reqs[rid] = {"id": rid}
            self.order.append(rid)
        return self.reqs[rid]

    def write_body(self, rid: str, direction: str, raw: bytes) -> dict:
        """落 bodies/<nnnnnn>_<dir>.bin，返回索引项。分块追加（HTTP/2 DATA 会多次到达）。"""
        key = (rid, direction)
        acc = self._acc.setdefault(key, bytearray())
        offset = len(acc)
        acc.extend(raw)

        self.chunk_no += 1
        fname = "%06d_%s_%s.bin" % (self.chunk_no, rid, direction)
        fpath = os.path.join(self.outdir, "bodies", fname)
        with open(fpath, "wb") as f:
            f.write(raw)

        item = {
            "seq": self.chunk_no, "id": rid, "dir": direction,
            "file": "bodies/" + fname, "offset": offset, "len": len(raw),
            "total_so_far": len(acc),
        }
        with self.lock:
            self.bodies_index.append(item)
        return item

    # ---------------------------------------------------------- 事件分发
    def on_message(self, message, data):
        if message.get("type") != "send":
            self.counts["frida_error"] = self.counts.get("frida_error", 0) + 1
            self.write_event({"event": "frida_error", "id": None,
                              "message": message.get("description") or str(message),
                              "stack": message.get("stack")})
            self.log("FRIDA ERROR: %s" % (message.get("description") or message))
            return

        p = message.get("payload") or {}
        kind = p.get("kind", "note")
        d = p.get("data") or {}
        self.counts[kind] = self.counts.get(kind, 0) + 1

        # ---- 请求开始 ----
        if kind == "request_start":
            rid = d.get("id")
            r = self._req(rid)
            r.update({
                "event": "request_start", "id": rid, "host": d.get("host"),
                "path": d.get("path"), "method": d.get("method"),
                "url": d.get("url"), "protocol": d.get("proto"),
                "start_ts": p.get("ts"),
                "headers": d.get("headers"), "raw_head": d.get("raw_head"),
                "note": d.get("note"),
            })
            self.write_event({"event": "request_start", "id": rid, "host": d.get("host"),
                              "method": d.get("method"), "path": d.get("path"),
                              "url": d.get("url"), "protocol": d.get("proto"),
                              "headers": d.get("headers"), "raw_head": d.get("raw_head")})
            self.log("→ %s %s" % (d.get("method"), (d.get("url") or "")[:130]))
            return

        # ---- 响应开始（含 QUIC 解密流）----
        if kind == "response_start":
            rid = d.get("id")
            r = self._req(rid)
            # 注意：不要覆盖 r["event"]。CSV 以 request_start 作为「一行请求」的锚点，
            # 响应只补充字段。仅对没有 request_start 的通道（QUIC）才单独成行。
            r.update({
                "protocol": d.get("proto") or r.get("protocol"),
                "status": d.get("status"),
                "rpc_service": d.get("rpc_service"),
                "rpc_method": d.get("rpc_method"),
                "rnote": d.get("note"),
            })
            if r.get("event") != "request_start":
                r["event"] = "response_start"
            r.setdefault("start_ts", p.get("ts"))
            self.write_event({"event": "response_start", "id": rid, "status": d.get("status"),
                              "protocol": d.get("proto"), "rpc_service": d.get("rpc_service"),
                              "rpc_method": d.get("rpc_method"), "note": d.get("note")})
            if d.get("rpc_method"):
                self.log("← quic %s.%s" % (d.get("rpc_service"), d.get("rpc_method")))
            return

        # ---- body（请求或响应）----
        if kind in ("request_body", "response_body"):
            rid = d.get("id")
            raw = base64.b64decode(p.get("body_b64") or "")
            direction = "request" if kind == "request_body" else "response"
            idx = self.write_body(rid, direction, raw)
            meta = d.get("meta") or {}
            r = self._req(rid)
            acc = self._acc[(rid, direction)]
            h = hashlib.sha256(bytes(acc)).hexdigest()
            if direction == "request":
                r["req_len"] = len(acc)
                r["req_sha256"] = h
                r["req_body_file"] = idx["file"] if r.get("req_body_file") is None else r.get("req_body_file")
                if meta.get("format"):
                    r["note"] = (r.get("note") or "") + (" | req:%s" % meta["format"])
            else:
                r["resp_len"] = len(acc)
                r["resp_sha256"] = h
                r["resp_body_file"] = idx["file"] if r.get("resp_body_file") is None else r.get("resp_body_file")
                if meta.get("format"):
                    r["note"] = (r.get("note") or "") + (" | resp:%s" % meta["format"])
            if d.get("source") == "java":
                r["note"] = (r.get("note") or "") + " | source=java getBytes (加密前明文)"
            self.write_event({"event": kind, "id": rid, "seq": d.get("seq"),
                              "len": d.get("len"), "dir": direction,
                              "body_file": idx["file"], "body_offset": idx["offset"],
                              "body_len": idx["len"], "meta": meta})
            prev = (meta.get("preview") or "")[:110].replace("\n", " ")
            self.log("  body %s %d B  %s" % (direction, d.get("len") or 0, prev))
            return

        # ---- 签名/风控调用点 ----
        if kind == "signed_headers":
            self.note_seq += 1
            self.write_event({"event": "signed_headers", "id": None,
                              "className": d.get("cls"), "method": d.get("method"),
                              "args": d.get("args"), "note": d.get("note")})
            self.log("  [risk] %s.%s %s" % (d.get("cls", "").split(".")[-1], d.get("method"),
                                            json.dumps(d.get("args"), ensure_ascii=False)[:120]))
            return

        if kind == "hook":
            self.write_event({"event": "hook", "id": None, "className": d.get("className") or d.get("symbol"),
                              "method": d.get("method") or d.get("name"), "ok": d.get("ok"),
                              "error": d.get("error")})
            self.log("  hook %s%s -> %s" % (d.get("symbol") or d.get("className"),
                                            ("." + d["method"]) if d.get("method") else "",
                                            "ok" if d.get("ok") else ("FAIL " + str(d.get("error")))))
            return

        if kind == "ready":
            self.write_event({"event": "ready", "id": None, "pid": d.get("pid")})
            self.log("agent ready (pid=%s)" % d.get("pid"))
            return

        if kind == "note":
            self.write_event({"event": "note", "id": d.get("id"), "message": d.get("message"),
                              **{k: v for k, v in d.items() if k not in ("id", "message")}})
            if self.args.verbose:
                self.log("  note: %s" % d.get("message"))
            return

        # 其它一律记账，不丢
        self.write_event({"event": "note", "id": d.get("id"), "message": "unmapped kind: " + kind,
                          "raw": d})

    # ---------------------------------------------------------- 收尾
    def finalize(self) -> None:
        # 补齐 cost / end_ts
        for rid in self.order:
            r = self.reqs[rid]
            st = r.get("start_ts")
            if st:
                r["end_ts"] = self._last_ts or st
                r["cost_ms"] = max(0, (r["end_ts"] - st))

        # request_summary.csv
        cols = ["id", "host", "path", "method", "status", "protocol", "url",
                "req_len", "resp_len", "start_ts", "end_ts", "cost_ms",
                "req_body_file", "resp_body_file", "req_sha256", "resp_sha256", "note"]
        cpath = os.path.join(self.outdir, "request_summary.csv")
        with open(cpath, "w", encoding="utf-8-sig", newline="") as f:
            w = csv.DictWriter(f, fieldnames=cols, extrasaction="ignore")
            w.writeheader()
            for rid in self.order:
                r = self.reqs[rid]
                if r.get("event") != "request_start" and not r.get("rpc_method"):
                    continue
                row = {c: r.get(c, "") for c in cols}
                for k in ("req_len", "resp_len", "cost_ms"):
                    if row[k] == "":
                        row[k] = 0
                w.writerow(row)

        # bodies_index.json（HTML 靠它按需取 body）
        with open(os.path.join(self.outdir, "bodies_index.json"), "w", encoding="utf-8") as f:
            json.dump(self.bodies_index, f, ensure_ascii=False, indent=1)

        # meta.json —— hook 点与缺口按「本次实际下发的配置」生成，不写死
        a = self.args
        hook_points = []

        def rva(v):
            return "0x%X" % int(v)

        if a.tls_module and a.tls_write_rva:
            hook_points.append("%s+%s  SSL_write  HTTP/1.1 与 HTTP/2 的 TLS 前请求明文"
                               % (a.tls_module, rva(a.tls_write_rva)))
        if a.tls_module and a.tls_sni_rva:
            hook_points.append("%s+%s  SSL_set_tlsext_host_name  SNI → 连接归属"
                               % (a.tls_module, rva(a.tls_sni_rva)))
        if a.tls_module and a.tls_read_rva:
            hook_points.append("%s+%s  SSL_read  已解密响应字节（响应方向）"
                               % (a.tls_module, rva(a.tls_read_rva)))
        if a.quic_module and a.quic_rva:
            hook_points.append("%s+%s  QUIC 响应回调  解密后明文（无需 QPACK 重组）"
                               % (a.quic_module, rva(a.quic_rva)))
        if not a.no_java_bodies:
            hook_points.append("com.bytedance.retrofit2.mime.TypedByteArray.getBytes()  "
                               "TTNet 系加密前的请求明文")
        for c, m in (a.risk_call_site or []):
            hook_points.append("%s.%s  签名/上报调用点（调用事实）" % (c, m))

        known_gaps = [
            "WebSocket 帧未覆盖（SSL_write 里是 WS 帧，需另加解包）",
            "子进程网络未覆盖（agent 只注入目标进程，不跨 fork/exec）",
            "系统代理 / VPN 流量不在进程内，需设备侧抓包",
            "极早期 native 请求若发生在 agent 安装之前会漏（可改用 --mode spawn 覆盖，"
            "但懒加载的 TLS 库需在初始化脚本里自己等）",
            "分块 body 的完整性依赖进程存活到 finalize；中途被杀会留下不完整分块",
        ]
        if a.tls_module and not a.tls_read_rva:
            known_gaps.append("响应方向未开（未下发 --tls-read-rva）；HTTPS 响应体本次为缺失项")
        if not a.tls_write_rva:
            known_gaps.append("请求方向 native hook 未开（--tls-write-rva 0）")
        if not a.no_java_bodies:
            known_gaps.append("Java 侧明文点写死为 TTNet 的 TypedByteArray.getBytes()；"
                              "非 TTNet 技术栈需自行替换该类")

        meta = {
            "capture_id": os.path.basename(self.outdir),
            "tool": "traffic_capture.py",
            "agent": "traffic_capture.js",
            "frida_version": getattr(__import__("frida"), "__version__", "unknown"),
            "package": self.package,
            "started_at": self.started_at,
            "ended_at": datetime.now().astimezone().isoformat(timespec="seconds"),
            "device": self.device,
            "filters": {"include_hosts": a.include, "exclude_hosts": a.exclude},
            "limits": {"body_limit": a.body_limit},
            "native_hooks": {
                "tls_module": a.tls_module, "tls_write_rva": rva(a.tls_write_rva),
                "tls_sni_rva": rva(a.tls_sni_rva), "tls_read_rva": rva(a.tls_read_rva),
                "quic_module": a.quic_module, "quic_rva": rva(a.quic_rva),
            },
            "event_counts": self.counts,
            "requests": len([1 for r in self.reqs.values() if r.get("event") == "request_start"]),
            "bodies": len(self.bodies_index),
            "hook_points": hook_points,
            "known_gaps": known_gaps,
            "interception_viewpoint": (
                "Frida 注入目标进程内、在 TLS/QUIC 加解密边界之后取字节；"
                "观察者位置在库函数调用点，App 无法感知（无 ptrace、无代理、无 VPN）"
            ),
        }
        with open(os.path.join(self.outdir, "meta.json"), "w", encoding="utf-8") as f:
            json.dump(meta, f, ensure_ascii=False, indent=1)

        self.events_f.close()
        self.runlog_f.close()
        return meta


# ----------------------------------------------------------------- 主流程


def resolve_pid(package: str, serial: str | None) -> int | None:
    out = pidof(package)
    if not out:
        return None
    try:
        return int(out.split()[0])
    except Exception:
        return None


def launch_app(package: str, serial: str | None) -> None:
    adb(["shell", "monkey", "-p", package, "-c", "android.intent.category.LAUNCHER", "1"])
    for _ in range(30):
        time.sleep(1)
        if resolve_pid(package, serial):
            return


def main() -> int:
    ap = argparse.ArgumentParser(description="网络采集运行器（Frida agent + 结构化产物）")
    ap.add_argument("--package", required=True, help="目标包名")
    ap.add_argument("--mode", choices=["attach", "launch", "spawn"], default="attach",
                    help="attach=附加到已运行进程（默认）；launch=先拉起再附加；"
                         "spawn=启动即挂起（非 debuggable 包同样可用，但懒加载 TLS 库需自己在 -S 里等）")
    ap.add_argument("--serial", default=None, help="设备 serial（多设备时必填）")
    ap.add_argument("--seconds", type=int, default=300, help="采集时长（秒）")
    ap.add_argument("--out", default=os.path.join(os.getcwd(), "traffic"),
                    help="输出根目录，实际落到 <out>/<capture-id>/")
    ap.add_argument("--include", default="", help="只保留这些 host（逗号分隔，子串匹配）")
    ap.add_argument("--exclude", default="", help="丢弃这些 host（逗号分隔）")
    ap.add_argument("--body-limit", type=int, default=262144, help="单个 body 上限字节")
    ap.add_argument("--no-java-bodies", action="store_true", help="不 hook Java 侧请求 body")
    ap.add_argument("--no-bodies", action="store_true", help="完全不抓 body（日志更小）")
    ap.add_argument("--verbose", action="store_true")
    g = ap.add_argument_group("native hook 点（缺省为字节系 App 的实测值；换目标必须重定位）")
    g.add_argument("--tls-module", default="libttboringssl.so", help="TLS 库模块名；空串=不装 TLS hook")
    g.add_argument("--tls-write-rva", default="0x48bb0", help="SSL_write 的 RVA（0=关）")
    g.add_argument("--tls-sni-rva", default="0x49ec4", help="SSL_set_tlsext_host_name 的 RVA（0=关）")
    g.add_argument("--tls-read-rva", default="0", help="SSL_read 的 RVA（0=关；开了才有 HTTPS 响应方向）")
    g.add_argument("--quic-module", default="libsscronet.so", help="QUIC 库模块名；空串=不装 QUIC hook")
    g.add_argument("--quic-rva", default="0x2906c0", help="QUIC 解密后响应回调的 RVA（0=关）")
    g.add_argument("--risk-call-site", action="append", metavar="类名#方法名",
                   help="额外记账的 Java 调用点，可重复；只记调用事实与参数，不抓 body")
    args = ap.parse_args()

    global _SERIAL
    _SERIAL = args.serial or None

    args.tls_write_rva = int(args.tls_write_rva, 0)
    args.tls_sni_rva = int(args.tls_sni_rva, 0)
    args.tls_read_rva = int(args.tls_read_rva, 0)
    args.quic_rva = int(args.quic_rva, 0)
    args.risk_call_site = [tuple(x.split("#", 1)) for x in (args.risk_call_site or []) if "#" in x]
    if not args.tls_module:
        args.tls_write_rva = args.tls_sni_rva = args.tls_read_rva = 0
    if not args.quic_module:
        args.quic_rva = 0

    if not os.path.exists(AGENT):
        print("[!] 找不到 agent：%s" % AGENT, file=sys.stderr)
        return 2

    import frida

    capture_id = datetime.now().strftime("%Y%m%d-%H%M%S")
    outdir = os.path.join(args.out, capture_id)
    os.makedirs(outdir, exist_ok=True)

    cap = Capture(outdir, args.package, args.serial, args)
    cap.started_at = datetime.now().astimezone().isoformat(timespec="seconds")
    cap.device = device_snapshot(args.package, args.serial)

    cap.log("capture-id = %s" % capture_id)
    cap.log("package    = %s" % args.package)
    cap.log("mode       = %s" % args.mode)
    cap.log("device     = %s %s / Android %s (SDK %s)" % (
        cap.device.get("brand"), cap.device.get("model"),
        cap.device.get("android_release"), cap.device.get("sdk")))
    cap.log("frida      = %s" % frida.__version__)

    dev = frida.get_usb_device(timeout=10) if not args.serial else frida.get_device(args.serial, timeout=10)

    session = None
    script = None
    try:
        if args.mode == "spawn":
            pid = dev.spawn([args.package], timeout=60)
            cap.log("spawned pid=%d（挂起中）" % pid)
            session = dev.attach(pid)
            script = session.create_script(load_agent_source(not args.no_java_bodies),
                                           name="traffic_capture", runtime="qjs")
            script.on("message", cap.on_message)
            script.load()
            cap.log("agent 已加载，恢复进程")
            dev.resume(pid)
        else:
            if args.mode == "launch":
                cap.log("拉起 App…")
                launch_app(args.package, args.serial)
            pid = resolve_pid(args.package, args.serial)
            if not pid:
                cap.log("[!] 未找到进程 %s；请先启动 App，或用 --mode launch" % args.package)
                return 3
            cap.log("attach pid=%d" % pid)
            session = dev.attach(pid, persist_timeout=0)
            script = session.create_script(load_agent_source(not args.no_java_bodies),
                                           name="traffic_capture", runtime="qjs")
            script.on("message", cap.on_message)
            script.load()

        # 下发配置
        try:
            script.exports_sync.configure({
                "includeHosts": [x for x in args.include.split(",") if x],
                "excludeHosts": [x for x in args.exclude.split(",") if x],
                "bodyLimit": args.body_limit,
                "captureBodies": not args.no_bodies,
                "javaBodies": not args.no_java_bodies,
                "tlsModule": args.tls_module,
                "tlsWriteRva": args.tls_write_rva,
                "tlsSniRva": args.tls_sni_rva,
                "tlsReadRva": args.tls_read_rva,
                "quicModule": args.quic_module,
                "quicRva": args.quic_rva,
                "riskCallSites": [list(x) for x in args.risk_call_site],
                "quiet": False,
            })
            cap.log("配置已下发: include=%s exclude=%s body_limit=%d" % (
                args.include or "-", args.exclude or "-", args.body_limit))
            cap.log("native hook: %s+%s write / +%s sni / +%s read ; %s+%s quic" % (
                args.tls_module or "-", hex(args.tls_write_rva), hex(args.tls_sni_rva),
                hex(args.tls_read_rva), args.quic_module or "-", hex(args.quic_rva)))
        except Exception as e:
            cap.log("[!] configure 失败（agent 仍以默认配置运行）: %s" % e)

        cap.log("采集中，时长 %d 秒（Ctrl+C 提前结束）…" % args.seconds)
        deadline = time.time() + args.seconds
        start_ts = time.time()
        missing_pid = 0
        while time.time() < deadline:
            time.sleep(1)
            cap._last_ts = int(time.time() * 1000)
            # 2026-10-19 local fix: spawn 后 1 秒内 pidof 会瞬时为空，原逻辑会误判退出。
            # 连续 3 次（且启动已超过 5 秒）取不到 pid 才算退出。
            if not resolve_pid(args.package, args.serial):
                missing_pid += 1
                if missing_pid >= 3 and time.time() - start_ts > 5:
                    cap.log("[!] 进程已退出（连续 %d 次 pid 为空），提前结束" % missing_pid)
                    break
                cap.log("  note: pid 瞬时为空（%d/3），继续观察" % missing_pid)
            else:
                missing_pid = 0
    except KeyboardInterrupt:
        cap.log("收到中断，收尾中…")
    finally:
        if script is not None:
            try:
                st = script.exports_sync.stats()
                cap.log("agent stats: %s" % json.dumps(st, ensure_ascii=False))
            except Exception:
                pass
            try:
                script.unload()
            except Exception:
                pass
        if session is not None:
            try:
                session.detach()
            except Exception:
                pass

    # 注意：finalize() 内部会关闭 events.jsonl / run.log。
    # 之前把收尾日志写在 finalize() 之后，于是必然抛
    # `ValueError: I/O operation on closed file` —— 抓包本身是成功的，
    # 只是最后几行统计打不出来，看起来像失败。改为**先打日志，再 finalize**。
    requests_n = len([1 for r in cap.reqs.values() if r.get("event") == "request_start"])
    bodies_n = len(cap.bodies_index)
    cap.log("采集结束：%d 个请求 / %d 个 body" % (requests_n, bodies_n))
    cap.log("产物目录：%s" % outdir)
    cap.log("用 traffic_viewer.html 打开（把整个目录拖进去即可）")
    meta = cap.finalize()
    return 0
    return 0


if __name__ == "__main__":
    sys.exit(main())
