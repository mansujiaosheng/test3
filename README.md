# 豆包（com.larus.nova）UI 自动化 + 全链路抓包

两个配套工具：一个驱动手机把消息发出去（含模式切换、多级删除），一个在进程内把网络明文抓下来（HTTP/1.1、HTTP/2、QUIC，以及 Java 侧的请求 body）。

两者组合起来，就是一条完整的「自动发问 → 抓明文 → 落结构化产物」流水线。

---

## 一、解决什么问题

要批量分析豆包的网络行为，手工操作有两个卡点：

| 卡点 | 具体表现 | 本仓库的做法 |
|---|---|---|
| 手工发消息无法规模化 | 每条消息要点输入框、切模式、等回复、滚到底 | `click/doubao_send.py` 用 uiautomator2 驱动 |
| HTTPS/QUIC 抓不到明文 | 系统代理装证书后 QUIC 直连绕过代理；部分请求体仍为加密态 | `capture/` 在进程内 hook TLS/QUIC 与 Java 层 |

抓包侧的关键判断：豆包的流量分走三条通道（HTTP/1.1、HTTP/2、QUIC），且请求 body 在 TLS 层可能已是密文。工具对每条通道各自取明文止点。

## 二、两个工具

### 1. `click/doubao_send.py` — UI 自动化（551 行）

基于 adb + uiautomator2，负责把手机端操作跑完：

- **发送模式**：检测豆包是否在前台 → 定位输入框 → 写入文本 → 点发送 → 持续滚动到最新回复底部，直到四个回复操作按钮出现
- **删除模式**：按文本片段、屏幕坐标或「最新回复」定位消息，自动走完豆包的多级删除确认
- **模式切换**：`快速` / `专家` / `办公任务 Turbo` / `办公任务 Pro`，切换后回读界面确认生效

依赖：`platform-tools`（adb）与 `uiautomator2>=3.3,<4`。

### 2. `capture/traffic_capture_nova.py` — 抓包运行器（657 行）

python 侧负责 attach / spawn / 拉起 App、下发配置、把 agent 事件落盘：

```
traffic/<capture-id>/
├── events.jsonl            全量事件（逐行 JSON，实时 flush）
├── request_summary.csv     逐请求索引
├── bodies/                 请求与响应原始字节
├── bodies_index.json       body 分块索引
├── meta.json               本次口径（设备 / 包名 / 版本 / 脚本 / 时间窗）
└── run.log                 人类可读运行日志
```

### 3. `capture/traffic_capture.js` — Frida agent（649 行，QJS runtime）

真正干活的一侧。五个采集通道，每条都标出明文止于哪一层：

| 通道 | Hook 点 | 拿到什么 |
|---|---|---|
| A. HTTP/1.1 | `<tlsModule>!SSL_write` | TLS 加密前的请求明文 |
| B. HTTP/2 | 同上 + HPACK | 按连接维护动态表还原请求明文 |
| C. QUIC/HTTP3 | `<quicModule>+<quicRva>` 回调 | 解密完成后的流数据 |
| D. 请求 body | `TypedByteArray.getBytes()` 返回值 | Java 与 native 之间的明文（TTNet 系） |
| E. 签名头 | 随请求头出现在 SSL_write 明文里 | 与请求同源 |

默认 RVA 取自豆包 15.3.0（`libttboringssl.so` 的 `0x48bb0` / `0x49ec4`，`libsscronet.so` 的 `0x2906c0`），换目标 App 时通过 `rpc.exports.configure()` 重新下发。

### 4. `capture/quic_probe.js` / `quic_exports.js` — QUIC 补充探针

`quic_exports.js` 枚举进程内 QUIC/HTTP3 相关模块与导出符号；`quic_probe.js` 按**导出符号**装 hook（RVA 运行时解析），用来确认哪个回调真正交付了解密后的流数据。它和主 agent 的区别在容错方向：构建变化时 `quic_probe` 报 `resolve failed`，主 agent 的固定 RVA 只会安静地抓不到东西。

## 三、快速开始

### 抓包

```bash
# attach 到已运行的进程（默认，最省事）
python capture/traffic_capture_nova.py --mode attach --package com.larus.nova --seconds 300

# App 没在跑时先拉起
python capture/traffic_capture_nova.py --mode launch --package com.larus.nova --seconds 300

# 只抓指定域名
python capture/traffic_capture_nova.py --mode attach --package com.larus.nova \
    --include api.example.com,risk.example.com

# 换目标 App：native RVA 自己定位后下发
python capture/traffic_capture_nova.py --mode attach --package <pkg> \
    --tls-module libssl.so --tls-write-rva 0x1A2B0 --tls-read-rva 0x1A9C0 \
    --quic-module "" --quic-rva 0
```

`--mode spawn` 需要设备上有 frida-server，且目标包允许 spawn。

### 点击

```bash
pip install -r click/requirements.txt

# 发一条消息（可先切模式）
python click/doubao_send.py "帮我总结这段文字的要点" --mode 专家

# 删除包含指定片段的消息
python click/doubao_send.py --delete-message "帮我总结这段文字的要点"

# 删除最新一条回复
python click/doubao_send.py --delete-latest
```

常用参数：`--device`（序列号或 `IP:PORT`，省略时自动选 USB 设备）、`--timeout`（等界面，默认 15s）、`--reply-timeout`（等回复，默认 120s）。

## 四、踩过的坑

### 抓包侧

**坑 1：RVA 对不上不会报错，只会一条流量都抓不到。**
固定 RVA 的 hook 装到错误地址后依然「安装成功」，采集结果是空的。判断入口是 `rpc.exports.stats()`：`req` 一直是 0 就说明 hook 没落在真实调用点上。换 App 或 App 升级后，先跑 `quic_probe.js` 按符号确认回调是否还在。

**坑 2：Frida 17 不再隐式提供 Java bridge。**
`Java.perform` 在 Frida 17 里需要显式加载 `frida-tools` 的 `bridges/java.js`。运行器会自己定位该文件并前置注入，因此 python 侧要装 `frida-tools`，只装 `frida` 会在 Java 层 hook 处报错。

**坑 3：TTNet 的 `tc` 保护格式在 SSL_write 层已是密文。**
这类请求体走 A 通道拿到的是加密结果。真实明文在通道 D —— `TypedByteArray.getBytes()` 的返回值，即 Java 交给 native 加密之前的那个字节数组。两个通道都装，才能同时拿到头部（含签名）与 body 明文。

**坑 4：spawn 之后 `pidof` 会瞬时为空。**
早期逻辑每秒查一次 pid，取不到就判定进程退出，spawn 模式几乎必然误判。现在的判定是连续 3 次取不到、且启动已超过 5 秒才结束采集。

**坑 5：懒加载的 TLS 库要等。**
部分包在进程启动后才 `dlopen` 加密库，hook 时装不上。agent 用 200ms 轮询等待目标模块，120 秒仍未出现则发一条 `note` 事件说明超时。

**坑 6：QUIC 直连绕过系统代理。**
系统代理加证书的方案对 QUIC 无效，HTTP/3 流量直接走 UDP。通道 C 挂在 `libsscronet.so` 的响应回调上，取的是解密后的流数据，不需要重组 QPACK。

### 点击侧

**坑 7：`adb shell input text` 发不了中文。**
它只接受 ASCII。输入改用 `uiautomator2.set_text()`，写入后回读输入框校验；回读内容是占位提示（「和豆包聊聊」这类）时说明没写进去，脚本直接报错，避免带着空输入去点发送。

**坑 8：发送按钮在发送后消失。**
`action_send` 只在输入框有文字时存在。定位采用固定资源 ID 优先、文本/描述模糊匹配兜底的两级策略，并把「按钮存在」本身当作可发送的前提。

**坑 9：模式切换要回读确认。**
点击菜单项之后界面可能不生效。脚本在点击后轮询 `tv_item_name` 的文本，直到与目标模式一致才继续，否则报「已点击但界面未确认模式切换」。

**坑 10：多级删除确认。**
豆包的删除是一串确认弹窗，逐级出现。删除逻辑按「层」推进，每层重新查找当前可见的确认按钮，弹窗文案变化时靠层级推进兜底。

## 五、目录结构

```
click/
  doubao_send.py       UI 自动化：发送 / 删除 / 模式切换
  requirements.txt     uiautomator2>=3.3,<4
capture/
  traffic_capture_nova.py  抓包运行器（attach / launch / spawn + 落盘）
  traffic_capture.js       Frida agent（5 条采集通道）
  quic_probe.js            QUIC 明文探针（按导出符号，RVA 运行时解析）
  quic_exports.js          QUIC/HTTP3 模块与导出枚举
```

## 六、局限

- 抓包侧的默认 RVA 对应豆包 15.3.0，App 升级后需重新定位（`quic_probe.js` 与 `quic_exports.js` 用于这一步）。
- UI 侧的资源 ID 取自当前版本，界面改版时需要更新 `DOUBAO_PACKAGE:id/*` 常量；文本回退能覆盖部分改动。
- 运行抓包需要设备具备 frida-server 与对应架构的 agent。
- 仅供授权的安全测试与研究使用。
