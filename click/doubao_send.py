#!/usr/bin/env python3
"""豆包 Android UI 自动化脚本。

脚本支持两类操作：

1. 发送模式：检测豆包是否已在前台，定位输入框，发送后持续滚动到最新回复底部，直到四个回复操作按钮出现。
2. 删除模式：按文本、屏幕坐标或“最新回复”定位消息，自动执行豆包的多级删除确认。

依赖：Android platform-tools 中的 adb，uiautomator2。
"""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import time
import warnings
from typing import Any, Iterable

warnings.filterwarnings("ignore", message=r"urllib3 .*doesn't match a supported version.*")

try:
    import uiautomator2 as u2
except ImportError:
    u2 = None


# 豆包的 Android 包名，用于启动应用和拼接资源 ID。
DOUBAO_PACKAGE = "com.larus.nova"

# 豆包当前可见的模式名称。这些文字会直接用于模式菜单匹配。
MODES = ("快速", "专家", "办公任务 Turbo", "办公任务 Pro")

# 输入框的文本提示因版本或界面状态可能不同，作为资源 ID 失效时的后备匹配。
INPUT_HINTS = ("和豆包聊聊", "问问豆包", "发消息", "输入", "消息")

# 发送按钮的文本后备匹配；优先使用豆包稳定的 action_send ID。
SEND_HINTS = ("发送", "send")


def run_adb(adb: str, *args: str, check: bool = True) -> subprocess.CompletedProcess[str]:
    """统一执行 adb 子命令。

    所有 stdout/stderr 都用文本方式读取，并使用 replace 处理手机输出中偶尔出现的非标准字节。
    check=True 时遇到非零退出码会统一转换为带详细命令的异常。
    """
    command = [adb, *args]
    result = subprocess.run(command, text=True, capture_output=True, encoding="utf-8", errors="replace")
    if check and result.returncode != 0:
        detail = (result.stderr or result.stdout).strip()
        raise RuntimeError(f"ADB 命令失败: {' '.join(command)}\n{detail}")
    return result


def resolve_device(adb: str, requested: str | None) -> str:
    """选择用于本次操作的 ADB 设备序列号。

    传入 --device 时完全按用户指定。省略时优先选择唯一在线 USB 设备；这样可以避免手机重新连接后序列号变化导致脚本失败。
    """
    if requested:
        return requested

    result = run_adb(adb, "devices")
    online = []
    for line in result.stdout.splitlines()[1:]:
        columns = line.split()
        if len(columns) >= 2 and columns[1] == "device":
            online.append(columns[0])

    # IP:PORT 序列号包含冒号，没有冒号的一般是 USB 设备。
    usb_devices = [serial for serial in online if ":" not in serial]
    if len(usb_devices) == 1:
        return usb_devices[0]
    if len(online) == 1:
        return online[0]
    if not online:
        raise RuntimeError("未发现已授权的 ADB 设备，请连接 USB 并在手机上允许 USB 调试。")
    raise RuntimeError("检测到多台设备，请用 --device SERIAL 指定其中一台。")


def ensure_device(adb: str, serial: str, timeout: float = 12.0) -> None:
    """确认 ADB 设备状态为 device。

    USB 设备通常已经在线；如果是 IP:PORT 设备，则尝试执行 adb connect 并轮询等待。
    """
    state = run_adb(adb, "-s", serial, "get-state", check=False)
    if state.returncode == 0 and state.stdout.strip() == "device":
        return

    print(f"[1/4] 正在连接 {serial} ...")
    run_adb(adb, "connect", serial, check=False)
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        state = run_adb(adb, "-s", serial, "get-state", check=False)
        if state.returncode == 0 and state.stdout.strip() == "device":
            return
        time.sleep(0.5)
    raise RuntimeError(
        f"设备 {serial} 未上线。请确认手机与电脑在同一局域网，"
        "并在“开发者选项 > 无线调试”中查看当前 IP 和端口。"
    )


def selector_exists(selector: Any, timeout: float = 0.0) -> bool:
    """兼容 uiautomator2 不同版本的 exists 调用形式。"""
    try:
        return bool(selector.exists(timeout=timeout))
    except TypeError:
        return bool(selector.exists)


def first_existing(selectors: Iterable[Any], timeout: float = 0.0) -> Any | None:
    """按优先级返回第一个存在的 UI selector。"""
    for selector in selectors:
        if selector_exists(selector, timeout):
            return selector
    return None


def find_input(d: Any, timeout: float) -> Any | None:
    """定位豆包消息输入框。

    首选豆包已确认的 com.larus.nova:id/input_text，再依次回退到 EditText 类型、提示文字和资源名匹配。
    界面刚启动时可能还没有加载完，因此在 timeout 内每隔一小段时间重试。
    """
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        candidates = [
            # 豆包当前使用的稳定 ID，优先级最高。
            d(resourceId=f"{DOUBAO_PACKAGE}:id/input_text"),
            d(className="android.widget.EditText"),
        ]
        for hint in INPUT_HINTS:
            candidates.extend(
                [
                    d(textContains=hint),
                    d(descriptionContains=hint),
                    d(resourceIdMatches=r"(?i).*(input|edit|message|prompt|composer).*")
                ]
            )
        found = first_existing(candidates)
        if found is not None:
            return found
        time.sleep(0.5)
    return None


def find_send(d: Any) -> Any | None:
    """定位发送按钮。

    有文字时豆包显示 action_send；发送后该按钮会消失或切换状态。这里先按固定 ID 定位，其余匹配只用作兼容回退。
    """
    candidates: list[Any] = [d(resourceId=f"{DOUBAO_PACKAGE}:id/action_send")]
    for hint in SEND_HINTS:
        candidates.extend(
            [
                d(text=hint),
                d(textContains=hint),
                d(description=hint),
                d(descriptionContains=hint),
            ]
        )
    candidates.append(d(resourceIdMatches=r"(?i).*(send|submit).*"))
    return first_existing(candidates)


def set_message(d: Any, message: str, timeout: float) -> None:
    """写入一条消息并验证写入结果。

    uiautomator2.set_text 可以正确输入中文，避免 adb shell input text 对非 ASCII 文本的限制。
    写入后先给豆包一点界面同步时间，再重读输入框；回读只有占位文字时会报错。
    """
    def confirm_value(input_box: Any) -> None:
        """等待输入框同步到目标文字，避免立即回读导致误判。"""
        deadline = time.monotonic() + min(timeout, 5.0)
        while time.monotonic() < deadline:
            if input_box.get_text() == message:
                return
            time.sleep(0.15)
        current = input_box.get_text()
        if not current or current in INPUT_HINTS:
            raise RuntimeError("输入框没有写入待发送内容。")
        raise RuntimeError("输入框内容与待发送内容不一致。")

    input_box = find_input(d, timeout)
    if input_box is not None:
        input_box.click()
        input_box.set_text(message)
        confirm_value(input_box)
        return

    # 正常路径不会执行到这里。只有控件树缺失时，才按屏幕底部的相对位置点击并使用当前焦点输入。
    width, height = d.window_size()
    d.click(width * 0.50, height * 0.91)
    time.sleep(0.4)
    focused = d(focused=True)
    if not selector_exists(focused, timeout=1.0):
        raise RuntimeError("未找到豆包的消息输入框，请确认当前已进入对话页。")
    focused.set_text(message)
    confirm_value(focused)


def scroll_to_bottom(d: Any) -> None:
    """将聊天 RecyclerView 滚到末尾，确保最新回复的操作栏进入可见区域。"""
    message_list = d(resourceId=f"{DOUBAO_PACKAGE}:id/message_list")
    if selector_exists(message_list):
        try:
            message_list.scroll.toEnd(max_swipes=12)
        except (AttributeError, TypeError):
            message_list.scroll.toEnd()


def reply_actions_ready(d: Any) -> bool:
    """判断最新回复是否已完成。

    右下角加号在生成中也可能出现，因此不再使用它作为结束条件。豆包回复结束后，最新消息下方会同时出现复制、朗读、分享、重新生成四个操作。
    """
    scroll_to_bottom(d)
    # 四个父控件的子控件都使用 action_single_selected_button，所以同时检查父 ID 与子节点数量。
    required = (
        "msg_action_copy",
        "msg_action_re_tts",
        "msg_action_share",
        "msg_action_regenerate",
    )
    if not selector_exists(d(resourceId=f"{DOUBAO_PACKAGE}:id/start_action_container")):
        return False
    if d(resourceId=f"{DOUBAO_PACKAGE}:id/action_single_selected_button").count < 4:
        return False
    return all(selector_exists(d(resourceId=f"{DOUBAO_PACKAGE}:id/{resource_id}")) for resource_id in required)


def find_latest_reply(d: Any) -> Any | None:
    """根据最新操作栏定位最新回复的文本节点。

    它不需要知道回复的具体内容：在 start_action_container 之前的可见 TextView 中，选择底部坐标最大且可点击的一个。
    """
    action_bar = d(resourceId=f"{DOUBAO_PACKAGE}:id/start_action_container")
    if not selector_exists(action_bar):
        return None
    action_top = action_bar.info["bounds"]["top"]
    candidates = []
    text_nodes = d(className="android.widget.TextView")
    for index in range(text_nodes.count):
        node = text_nodes[index]
        info = node.info
        bounds = info.get("bounds", {})
        text = info.get("text", "")
        if not text or not info.get("visibleToUser", True):
            continue
        if bounds.get("bottom", 0) >= action_top or not info.get("clickable", False):
            continue
        candidates.append((bounds.get("bottom", 0), node))
    if not candidates:
        return None
    candidates.sort(key=lambda item: item[0], reverse=True)
    return candidates[0][1]


def wait_reply_complete(d: Any, timeout: float = 120.0, stable_seconds: float = 1.0) -> float:
    """轮询回复是否结束，并返回耗时秒数。

    发送后 action_send 会消失，用它确认已经发生状态切换；随后持续滚底并检查四个操作按钮。四个按钮连续稳定 stable_seconds 才返回，避免动画瞬间状态被误认为完成。
    """
    started = time.monotonic()
    transition_seen = False
    stable_since: float | None = None
    while time.monotonic() - started < timeout:
        send_button = d(resourceId=f"{DOUBAO_PACKAGE}:id/action_send")
        ready = reply_actions_ready(d)
        if not selector_exists(send_button):
            transition_seen = True

        if transition_seen and ready:
            if stable_since is None:
                stable_since = time.monotonic()
            elif time.monotonic() - stable_since >= stable_seconds:
                return time.monotonic() - started
        else:
            stable_since = None
        time.sleep(0.25)
    raise RuntimeError(f"超时 {timeout:.0f} 秒，滚到对话底部后仍未出现四个回复操作按钮。")


def send_message(d: Any, message: str, timeout: float = 6.0, reply_timeout: float = 120.0) -> float:
    """点击发送按钮，确认输入框清空，再等待回复完成。

    输入框清空仅表示消息已提交，回复是否完成由 wait_reply_complete 根据四个操作按钮判定。
    """
    time.sleep(0.5)
    send_button = find_send(d)
    if send_button is not None:
        send_button.click()
        input_box = d(resourceId=f"{DOUBAO_PACKAGE}:id/input_text")
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if selector_exists(input_box) and input_box.get_text() != message:
                elapsed = wait_reply_complete(d, reply_timeout)
                return elapsed
            time.sleep(0.2)
        raise RuntimeError("已点击发送按钮，但输入框未清空，消息状态未确认。")

    raise RuntimeError("内容已写入，但未找到豆包的发送按钮。")


def delete_message(d: Any, fragment: str | None = None, x: int | None = None, y: int | None = None,
                   target_selector: Any | None = None, timeout: float = 8.0) -> None:
    """执行豆包的完整删除流程。

    目标可以来自文本片段、屏幕坐标或调用方已找到的 selector。长按后兼容两种豆包菜单：直接出现删除，或先出现“更多”再进入删除。随后还会处理“选择对话”页和最终确认弹窗。
    """
    if fragment:
        target = d(className="android.widget.TextView", textContains=fragment)
        count = target.count
        if count == 0:
            raise RuntimeError(f"可视消息中没有找到“{fragment}”。")
        if count > 1:
            raise RuntimeError(f"找到 {count} 条包含“{fragment}”的消息，请提供更长的文本片段。")
        target_selector = target
        bounds = target.info["bounds"]
        x = (bounds["left"] + bounds["right"]) // 2
        y = (bounds["top"] + bounds["bottom"]) // 2
    if target_selector is None and (x is None or y is None):
        raise RuntimeError("请使用 --delete-message 文本片段或 --delete-at X Y 指定要删除的消息。")

    if target_selector is not None:
        target_selector.long_click(duration=0.8)
    else:
        d.long_click(x, y, duration=0.8)

    def menu_item(text: str) -> Any:
        """按文字取菜单项，优先尝试豆包的字符串资源 ID和 menu_text ID。"""
        if text == "删除":
            string_id = d(resourceId=f"{DOUBAO_PACKAGE}:string/larus_long_press_delete_message")
            if selector_exists(string_id):
                return string_id
        exact = d(resourceId=f"{DOUBAO_PACKAGE}:id/menu_text", text=text)
        return exact if selector_exists(exact) else d(text=text)

    def confirm_selection_page() -> None:
        """处理删除后的两次确认：底部删除按钮和弹窗 confirm 按钮。"""
        confirm = d(resourceId=f"{DOUBAO_PACKAGE}:id/normal_action_button", text="删除")
        if not selector_exists(confirm, timeout=0.8):
            return
        bounds = confirm.info["bounds"]
        d.click((bounds["left"] + bounds["right"]) // 2, (bounds["top"] + bounds["bottom"]) // 2)
        title = d(resourceId=f"{DOUBAO_PACKAGE}:id/title_text", text="选择对话")
        dialog_confirm = d(resourceId=f"{DOUBAO_PACKAGE}:id/confirm", text="删除")
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and not selector_exists(dialog_confirm):
            time.sleep(0.2)
        if selector_exists(dialog_confirm):
            bounds = dialog_confirm.info["bounds"]
            d.click((bounds["left"] + bounds["right"]) // 2, (bounds["top"] + bounds["bottom"]) // 2)
            while time.monotonic() < deadline and selector_exists(dialog_confirm):
                time.sleep(0.2)
        if selector_exists(dialog_confirm) or selector_exists(title):
            raise RuntimeError("删除确认页未关闭。")

    # 不同豆包版本会直接显示删除，也可能先显示“更多”；两条路径都按动态边界点击。
    delete = menu_item("删除")
    if selector_exists(delete, timeout=0.5):
        bounds = delete.info["bounds"]
        d.click((bounds["left"] + bounds["right"]) // 2, (bounds["top"] + bounds["bottom"]) // 2)
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline and selector_exists(delete):
            time.sleep(0.2)
        if selector_exists(delete):
            raise RuntimeError("已点击“删除”，但菜单未关闭。")
        confirm_selection_page()
        return

    more = d(resourceId=f"{DOUBAO_PACKAGE}:id/menu_text", text="更多")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and not selector_exists(more):
        time.sleep(0.2)
    if not selector_exists(more):
        raise RuntimeError("长按后没有出现“更多”菜单。")
    bounds = more.info["bounds"]
    d.click((bounds["left"] + bounds["right"]) // 2, (bounds["top"] + bounds["bottom"]) // 2)

    delete = menu_item("删除")
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and not selector_exists(delete):
        time.sleep(0.2)
    if not selector_exists(delete):
        raise RuntimeError("“更多”菜单中没有找到“删除”。")
    bounds = delete.info["bounds"]
    d.click((bounds["left"] + bounds["right"]) // 2, (bounds["top"] + bounds["bottom"]) // 2)

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline and selector_exists(delete):
        time.sleep(0.2)
    if selector_exists(delete):
        raise RuntimeError("已点击“删除”，但二级菜单未关闭。")
    confirm_selection_page()


def notify_reply_complete(elapsed: float) -> None:
    """输出可识别的完成通知。

    使用者或调度程序可以以“通知：豆包对话已结束”作为后续触发标记。
    """
    print(f"通知：豆包对话已结束，四个回复操作按钮已出现（用时 {elapsed:.1f} 秒）。")


def connect_uiautomator(serial: str) -> Any:
    """通过指定 ADB 序列号连接 uiautomator2。"""
    if u2 is None:
        raise RuntimeError("缺少依赖，请先运行: python -m pip install -r requirements.txt")
    # connect_usb 按 ADB serial 取设备，同样适用于 IP:PORT serial。
    return u2.connect_usb(serial)


def ensure_doubao_open(d: Any) -> bool:
    """检查豆包是否已在前台。

    返回 True 表示本次刚启动了豆包，返回 False 表示已在前台并跳过启动。
    """
    current = d.app_current()
    if current.get("package") == DOUBAO_PACKAGE:
        return False
    d.app_start(DOUBAO_PACKAGE, stop=False, wait=True)
    return True


def select_mode(d: Any, mode: str, timeout: float = 5.0) -> None:
    """选择对话模式。

    如果界面已经显示目标模式则不重复点击；否则先打开“深度思考”模式按钮，再按菜单项边界中心选择。
    """
    selected = d(resourceId=f"{DOUBAO_PACKAGE}:id/tv_item_name", text=mode)
    if selector_exists(selected):
        print(f"当前已是“{mode}”模式。")
        return

    menu = d(resourceId=f"{DOUBAO_PACKAGE}:id/view_create_menu")
    if not selector_exists(menu):
        trigger = d(descriptionMatches=r"深度思考，.*")
        if not selector_exists(trigger, timeout=timeout):
            raise RuntimeError("未找到对话页的模式选择按钮。")
        trigger.click()
        if not selector_exists(menu, timeout=timeout):
            raise RuntimeError("模式选择菜单未打开。")

    option = d(resourceId=f"{DOUBAO_PACKAGE}:id/menu_text", text=mode)
    if not selector_exists(option, timeout=timeout):
        raise RuntimeError(f"模式菜单中未找到“{mode}”。")

    bounds = option.info["bounds"]
    d.click((bounds["left"] + bounds["right"]) // 2, (bounds["top"] + bounds["bottom"]) // 2)

    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        selected = d(resourceId=f"{DOUBAO_PACKAGE}:id/tv_item_name", text=mode)
        if selector_exists(selected):
            print(f"已选择“{mode}”模式。")
            return
        time.sleep(0.2)
    raise RuntimeError(f"已点击“{mode}”，但界面未确认模式切换。")


def parse_args() -> argparse.Namespace:
    """解析命令行参数。

    message 与三种删除参数不同时使用；三种删除方式也互斥，由 main 做统一检查。
    """
    parser = argparse.ArgumentParser(description="自动打开豆包，输入内容并发送")
    parser.add_argument("message", nargs="?", help="要发送的内容；省略时会在终端询问")
    parser.add_argument("--device", help="ADB 设备序列号或 IP:PORT；默认自动选择 USB 设备")
    parser.add_argument("--mode", choices=MODES, help="发送前选择模式；省略时保持当前模式")
    parser.add_argument("--delete-message", help="长按并删除包含该片段的可见消息")
    parser.add_argument("--delete-at", nargs=2, type=int, metavar=("X", "Y"), help="指定长按坐标，格式: --delete-at X Y")
    parser.add_argument("--delete-latest", action="store_true", help="自动找到最新回复并执行删除")
    parser.add_argument("--timeout", type=float, default=15.0, help="等待豆包界面的秒数（默认: 15）")
    parser.add_argument("--reply-timeout", type=float, default=120.0, help="等待豆包回复完成的秒数（默认: 120）")
    return parser.parse_args()


def main() -> int:
    """脚本主入口：参数校验、设备连接、前台检测、发送或删除。"""
    args = parse_args()
    # 三种删除方式互斥：按文本、按坐标、自动删除最新回复。
    delete_modes = sum(bool(value) for value in (args.delete_message, args.delete_at, args.delete_latest))
    if delete_modes > 1:
        print("删除参数只能选一个。", file=sys.stderr)
        return 2
    deleting = delete_modes == 1
    if deleting and args.message is not None:
        print("删除模式不需要传入消息参数。", file=sys.stderr)
        return 2

    message = None if deleting else (args.message if args.message is not None else input("请输入要发送的内容: ").strip())
    if not deleting and not message:
        print("发送内容为空，已取消。", file=sys.stderr)
        return 2

    adb = shutil.which("adb")
    if not adb:
        print("未找到 adb，请安装 Android platform-tools 并将 adb 加入 PATH。", file=sys.stderr)
        return 2

    try:
        serial = resolve_device(adb, args.device)
        print(f"使用设备: {serial}")
        ensure_device(adb, serial)
        d = connect_uiautomator(serial)
        # 已在豆包前台时不重新打开，避免当前对话状态被重置。
        if ensure_doubao_open(d):
            print("[2/4] 豆包未在前台，已启动豆包。")
        else:
            print("[2/4] 豆包已打开，跳过启动步骤。")

        if args.mode:
            select_mode(d, args.mode)

        if deleting:
            print("正在长按目标消息并执行“更多 > 删除” ...")
            if args.delete_latest:
                # 最新回复模式不需要用户提供文本；从四个操作按钮上方反向找目标。
                scroll_to_bottom(d)
                if not reply_actions_ready(d):
                    raise RuntimeError("当前界面没有完成回复的四个操作按钮。")
                latest = find_latest_reply(d)
                if latest is None:
                    raise RuntimeError("没有找到最新回复文本。")
                delete_message(d, target_selector=latest)
            elif args.delete_at:
                delete_message(d, x=args.delete_at[0], y=args.delete_at[1])
            else:
                delete_message(d, fragment=args.delete_message)
            print("已执行删除。")
            return 0

        # 发送模式：写入后点击 action_send，再等回复操作栏完成。
        print("[3/4] 正在定位输入框并写入内容 ...")
        set_message(d, message, args.timeout)

        print("[4/4] 正在发送 ...")
        elapsed = send_message(d, message, reply_timeout=args.reply_timeout)
        notify_reply_complete(elapsed)
        return 0
    except Exception as exc:
        print(f"执行失败: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
