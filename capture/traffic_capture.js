/*
 * traffic_capture.js —— Android 网络请求采集 agent（Frida 17 / QJS）
 * =============================================================================
 * 目标：把 App 的网络请求（请求明文 + 解密后响应明文 + 请求 body 明文）写成结构化事件，
 *      供 driver 落成 events.jsonl / bodies/ / request_summary.csv，再由 traffic_viewer.html 渲染。
 *
 * 采集边界（每条通道都标出明文止于哪、加密发生在哪）：
 *   A. HTTP/1.1      <tlsModule>!SSL_write                 请求明文（TLS 加密前）
 *   B. HTTP/2        <tlsModule>!SSL_write + HPACK         请求明文（按连接维护动态表）
 *   C. QUIC/HTTP3    <quicModule>!<quicRva> 回调           解密后流数据（解密已完成）
 *   D. 请求 body     TypedByteArray.getBytes() 返回值      Java 与 native 之间的明文（TTNet 系）
 *   E. 签名头        随请求头一起出现在 SSL_write 明文里
 *
 * 注意：TTNet 的 `tc` 保护格式在 SSL_write 层已是密文，本脚本不把 `tc` 当明文，
 *       而是在 D 通道（Java 侧 getBytes 返回值）取加密前的真实明文。
 *
 * 默认 RVA 取自字节系 App（libttboringssl.so / libsscronet.so）。换目标 App 时
 * 必须按 references/03-hookpoint-discovery.md 重新定位，再用 rpc configure 下发。
 * RVA 对不上**不会报错**，只会「一条流量都抓不到」——先用 stats() 确认。
 *
 * 用法（配合 traffic_capture.py，不建议手工 attach）：
 *   frida -U -n <package> -l traffic_capture.js --runtime=qjs
 *
 * 选项：由 driver 通过 rpc.exports.configure(opts) 下发。
 */

'use strict';

/* ============================ 配置 ============================ */
var CFG = {
  includeHosts: [],        // 只保留匹配的 host（子串匹配）；空 = 全收
  excludeHosts: [],        // 丢弃匹配的 host
  bodyLimit: 262144,       // 单个 body 上限（字节）
  textPreview: 4096,       // 事件里内联的文本预览上限
  captureBodies: true,     // 是否抓 body（关掉可大幅减小日志）
  javaBodies: true,        // 是否 hook TypedByteArray.getBytes
  quiet: false,

  /* native hook 点：模块名 + RVA（RVA 传 0 = 不装该 hook） */
  tlsModule: 'libttboringssl.so',
  tlsWriteRva: 0x48bb0,            // SSL_write  —— HTTP/1.1 与 HTTP/2 的加密前明文
  tlsSniRva: 0x49ec4,              // SSL_set_tlsext_host_name —— SNI，用于把连接归属到 host
  tlsReadRva: 0,                   // SSL_read   —— 非 0 时同时抓响应方向明文
  quicModule: 'libsscronet.so',
  quicRva: 0x2906c0,               // QUIC 响应回调 —— 解密后明文（无需 QPACK 重组）

  /* 额外要记账的 Java 调用点：[[类名, 方法名], ...]，只记调用事实与参数，不抓 body */
  riskCallSites: []
};

var SEQ = 0;
var REQ = 0;
var stats = { req: 0, body: 0, dropped: 0 };

function emit(kind, data, body) {
  var msg = { kind: kind, ts: Date.now(), data: data || {} };
  if (body && body.length) msg.body_b64 = body;   // driver 负责 base64→bodies/*.bin
  try { send(msg); } catch (e) { }
}

function log(msg) { if (!CFG.quiet) emit('note', { message: String(msg) }); }

function hostAllowed(h) {
  if (!h) return true;
  var i;
  for (i = 0; i < CFG.excludeHosts.length; i++) {
    if (h.indexOf(CFG.excludeHosts[i]) >= 0) return false;
  }
  if (!CFG.includeHosts.length) return true;
  for (i = 0; i < CFG.includeHosts.length; i++) {
    if (h.indexOf(CFG.includeHosts[i]) >= 0) return true;
  }
  return false;
}

function newId() { return 'r' + (++REQ); }

/* RVA → '0x48BB0' 形式，用于事件里标注 hook 点 */
function rvaStr(v) { return '0x' + Number(v).toString(16).toUpperCase(); }

/* ============================ 二进制工具 ============================ */
function toB64(u8) {
  var CH = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/';
  var out = '', i;
  for (i = 0; i < u8.length; i += 3) {
    var b0 = u8[i], b1 = i + 1 < u8.length ? u8[i + 1] : 0, b2 = i + 2 < u8.length ? u8[i + 2] : 0;
    out += CH[b0 >> 2];
    out += CH[((b0 & 3) << 4) | (b1 >> 4)];
    out += i + 1 < u8.length ? CH[((b1 & 15) << 2) | (b2 >> 6)] : '=';
    out += i + 2 < u8.length ? CH[b2 & 63] : '=';
  }
  return out;
}

function u8ToText(u8) {
  var s = '', i, c;
  for (i = 0; i < u8.length; i++) {
    c = u8[i];
    s += (c >= 0x20 && c < 0x7f) || c === 9 || c === 10 || c === 13 ? String.fromCharCode(c) : '.';
  }
  return s;
}

function printableRatio(u8) {
  var p = 0, i, c;
  for (i = 0; i < u8.length; i++) {
    c = u8[i];
    if ((c >= 0x20 && c < 0x7f) || c === 9 || c === 10 || c === 13) p++;
  }
  return p / Math.max(1, u8.length);
}

/* 尝试从 body 里认出可读内容；不修改原始字节 */
function bodyMeta(u8) {
  var meta = { len: u8.length };
  if (!u8.length) return meta;
  var head2 = String.fromCharCode(u8[0]) + (u8.length > 1 ? String.fromCharCode(u8[1]) : '');
  if (head2 === 'tc') meta.format = 'ttnet-tc(encrypted)';
  else if (u8[0] === 0x1f && u8[1] === 0x8b) meta.format = 'gzip';
  else if (u8[0] === 0x78) meta.format = 'zlib?';
  else if (printableRatio(u8) > 0.9) meta.format = 'text';
  else meta.format = 'binary';

  if (meta.format === 'text') {
    meta.preview = u8ToText(u8.slice(0, CFG.textPreview));
  } else {
    var n = Math.min(u8.length, CFG.textPreview);
    var a = u8ToText(u8.slice(0, n));
    if (/[\x20-\x7e]{6,}/.test(a)) meta.preview = a;   // 二进制里也有可读串，留个线索
  }
  meta.first2 = u8.length >= 2 ? (('0' + u8[0].toString(16)).slice(-2) + ' ' + ('0' + u8[1].toString(16)).slice(-2)) : '';
  return meta;
}

function maybeBody(id, dir, u8) {
  if (!CFG.captureBodies || !u8 || !u8.length) return;
  if (u8.length > CFG.bodyLimit) {
    stats.dropped++;
    emit('note', { message: 'body over limit, skipped', id: id, dir: dir, len: u8.length, limit: CFG.bodyLimit });
    return;
  }
  stats.body++;
  emit(dir, { id: id, seq: SEQ++, len: u8.length, meta: bodyMeta(u8) }, toB64(u8));
}

/* ============================ HPACK（HTTP/2） ============================ */
var HPACK_STATIC = [
  [':authority', ''], [':method', 'GET'], [':method', 'POST'], [':path', '/'], [':path', '/index.html'],
  [':scheme', 'http'], [':scheme', 'https'], [':status', '200'], [':status', '204'], [':status', '206'],
  [':status', '304'], [':status', '400'], [':status', '404'], [':status', '500'],
  ['accept-charset', ''], ['accept-encoding', 'gzip, deflate'], ['accept-language', ''], ['accept-ranges', ''],
  ['accept', ''], ['access-control-allow-origin', ''], ['age', ''], ['allow', ''], ['authorization', ''],
  ['cache-control', ''], ['content-disposition', ''], ['content-encoding', ''], ['content-language', ''],
  ['content-length', ''], ['content-location', ''], ['content-range', ''], ['content-type', ''],
  ['cookie', ''], ['date', ''], ['etag', ''], ['expect', ''], ['expires', ''], ['from', ''], ['host', ''],
  ['if-match', ''], ['if-modified-since', ''], ['if-none-match', ''], ['if-range', ''], ['if-unmodified-since', ''],
  ['last-modified', ''], ['link', ''], ['location', ''], ['max-forwards', ''], ['proxy-authenticate', ''],
  ['proxy-authorization', ''], ['range', ''], ['referer', ''], ['refresh', ''], ['retry-after', ''],
  ['server', ''], ['set-cookie', ''], ['strict-transport-security', ''], ['transfer-encoding', ''],
  ['user-agent', ''], ['vary', ''], ['via', ''], ['www-authenticate', '']
];

/* RFC 7541 Appendix B —— 已逐项比对标准表（257/257），Huffman 解码已用 C.4.1 测试向量验证 */
var HUFF = [
  [0x1ff8, 13], [0x7fffd8, 23], [0xfffffe2, 28], [0xfffffe3, 28], [0xfffffe4, 28], [0xfffffe5, 28], [0xfffffe6, 28], [0xfffffe7, 28],
  [0xfffffe8, 28], [0xffffea, 24], [0x3ffffffc, 30], [0xfffffe9, 28], [0xfffffea, 28], [0x3ffffffd, 30], [0xfffffeb, 28], [0xfffffec, 28],
  [0xfffffed, 28], [0xfffffee, 28], [0xfffffef, 28], [0xfffffff0, 28], [0xfffffff1, 28], [0xfffffff2, 28], [0x3ffffffe, 30], [0xfffffff3, 28],
  [0xfffffff4, 28], [0xfffffff5, 28], [0xfffffff6, 28], [0xfffffff7, 28], [0xfffffff8, 28], [0xfffffff9, 28], [0xfffffffa, 28], [0xfffffffb, 28],
  [0x14, 6], [0x3f8, 10], [0x3f9, 10], [0xffa, 12], [0x1ff9, 13], [0x15, 6], [0xf8, 8], [0x7fa, 11],
  [0x3fa, 10], [0x3fb, 10], [0xf9, 8], [0x7fb, 11], [0xfa, 8], [0x16, 6], [0x17, 6], [0x18, 6],
  [0x0, 5], [0x1, 5], [0x2, 5], [0x19, 6], [0x1a, 6], [0x1b, 6], [0x1c, 6], [0x1d, 6],
  [0x1e, 6], [0x1f, 6], [0x5c, 7], [0xfb, 8], [0x7ffc, 15], [0x20, 6], [0xffb, 12], [0x3fc, 10],
  [0x1ffa, 13], [0x21, 6], [0x5d, 7], [0x5e, 7], [0x5f, 7], [0x60, 7], [0x61, 7], [0x62, 7],
  [0x63, 7], [0x64, 7], [0x65, 7], [0x66, 7], [0x67, 7], [0x68, 7], [0x69, 7], [0x6a, 7],
  [0x6b, 7], [0x6c, 7], [0x6d, 7], [0x6e, 7], [0x6f, 7], [0x70, 7], [0x71, 7], [0x72, 7],
  [0xfc, 8], [0x73, 7], [0xfd, 8], [0x1ffb, 13], [0x7fff0, 19], [0x1ffc, 13], [0x3ffc, 14], [0x22, 6],
  [0x7ffd, 15], [0x3, 5], [0x23, 6], [0x4, 5], [0x24, 6], [0x5, 5], [0x25, 6], [0x26, 6],
  [0x27, 6], [0x6, 5], [0x74, 7], [0x75, 7], [0x28, 6], [0x29, 6], [0x2a, 6], [0x7, 5],
  [0x2b, 6], [0x76, 7], [0x2c, 6], [0x8, 5], [0x9, 5], [0x2d, 6], [0x77, 7], [0x78, 7],
  [0x79, 7], [0x7a, 7], [0x7b, 7], [0x7ffe, 15], [0x7fc, 11], [0x3ffd, 14], [0x1ffd, 13], [0xfffffffc, 28],
  [0xfffe6, 20], [0x3fffd2, 22], [0xfffe7, 20], [0xfffe8, 20], [0x3fffd3, 22], [0x3fffd4, 22], [0x3fffd5, 22], [0x7fffd9, 23],
  [0x3fffd6, 22], [0x7fffda, 23], [0x7fffdb, 23], [0x7fffdc, 23], [0x7fffdd, 23], [0x7fffde, 23], [0xffffeb, 24], [0x7fffdf, 23],
  [0xffffec, 24], [0xffffed, 24], [0x3fffd7, 22], [0x7fffe0, 23], [0xffffee, 24], [0x7fffe1, 23], [0x7fffe2, 23], [0x7fffe3, 23],
  [0x7fffe4, 23], [0x1fffdc, 21], [0x3fffd8, 22], [0x7fffe5, 23], [0x3fffd9, 22], [0x7fffe6, 23], [0x7fffe7, 23], [0xffffef, 24],
  [0x3fffda, 22], [0x1fffdd, 21], [0xfffe9, 20], [0x3fffdb, 22], [0x3fffdc, 22], [0x7fffe8, 23], [0x7fffe9, 23], [0x1fffde, 21],
  [0x7fffea, 23], [0x3fffdd, 22], [0x3fffde, 22], [0xfffff0, 24], [0x1fffdf, 21], [0x3fffdf, 22], [0x7fffeb, 23], [0x7fffec, 23],
  [0x1fffe0, 21], [0x1fffe1, 21], [0x3fffe0, 22], [0x1fffe2, 21], [0x7fffed, 23], [0x3fffe1, 22], [0x7fffee, 23], [0x7fffef, 23],
  [0xfffea, 20], [0x3fffe2, 22], [0x3fffe3, 22], [0x3fffe4, 22], [0x7ffff0, 23], [0x3fffe5, 22], [0x3fffe6, 22], [0x7ffff1, 23],
  [0x3ffffe0, 26], [0x3ffffe1, 26], [0xfffeb, 20], [0x7fff1, 19], [0x3fffe7, 22], [0x7ffff2, 23], [0x3fffe8, 22], [0x1ffffec, 25],
  [0x3ffffe2, 26], [0x3ffffe3, 26], [0x3ffffe4, 26], [0x7ffffde, 27], [0x7ffffdf, 27], [0x3ffffe5, 26], [0xfffff1, 24], [0x1ffffed, 25],
  [0x7fff2, 19], [0x1fffe3, 21], [0x3ffffe6, 26], [0x7ffffe0, 27], [0x7ffffe1, 27], [0x3ffffe7, 26], [0x7ffffe2, 27], [0xfffff2, 24],
  [0x1fffe4, 21], [0x1fffe5, 21], [0x3ffffe8, 26], [0x3ffffe9, 26], [0xfffffffd, 28], [0x7ffffe3, 27], [0x7ffffe4, 27], [0x7ffffe5, 27],
  [0xfffec, 20], [0xfffff3, 24], [0xfffed, 20], [0x1fffe6, 21], [0x3fffe9, 22], [0x1fffe7, 21], [0x1fffe8, 21], [0x7ffff3, 23],
  [0x3fffea, 22], [0x3fffeb, 22], [0x1ffffee, 25], [0x1ffffef, 25], [0xfffff4, 24], [0xfffff5, 24], [0x3ffffea, 26], [0x7ffff4, 23],
  [0x3ffffeb, 26], [0x7ffffe6, 27], [0x3ffffec, 26], [0x3ffffed, 26], [0x7ffffe7, 27], [0x7ffffe8, 27], [0x7ffffe9, 27], [0x7ffffea, 27],
  [0x7ffffeb, 27], [0xffffffe, 28], [0x7ffffec, 27], [0x7ffffed, 27], [0x7ffffee, 27], [0x7ffffef, 27], [0x7fffff0, 27], [0x3ffffee, 26],
  [0x3fffffff, 30]
];

var HUFF_LOOKUP = (function () {
  var m = {}, i;
  for (i = 0; i < HUFF.length; i++) m[HUFF[i][1] + ':' + HUFF[i][0]] = i;
  return m;
})();

function huffDecode(bytes) {
  var out = '', acc = 0, accBits = 0, i, bits, code, sym, progressed;
  for (i = 0; i < bytes.length; i++) {
    acc = ((acc << 8) | bytes[i]) & 0xFFFFFFFF;
    accBits += 8;
    progressed = true;
    while (progressed) {
      progressed = false;
      for (bits = 5; bits <= 30 && bits <= accBits; bits++) {
        code = (acc >>> (accBits - bits)) & ((1 << bits) - 1);
        sym = HUFF_LOOKUP[bits + ':' + code];
        if (sym !== undefined) {
          if (sym === 256) return out;
          out += String.fromCharCode(sym);
          accBits -= bits;
          acc = acc & ((1 << accBits) - 1);
          progressed = true;
          break;
        }
      }
    }
  }
  return out;
}

function makeHpack() {
  var dynamic = [];
  var MAX_DYN = 4096;
  var dynSize = 0;

  function evict() {
    while (dynSize > MAX_DYN && dynamic.length) {
      var e = dynamic.pop();
      dynSize -= e[0].length + e[1].length + 32;
    }
  }
  function add(n, v) { dynamic.unshift([n, v]); dynSize += n.length + v.length + 32; evict(); }
  function lookup(idx) {
    if (idx >= 1 && idx <= 61) return HPACK_STATIC[idx - 1].slice();
    var di = idx - 62;
    if (di >= 0 && di < dynamic.length) return dynamic[di].slice();
    throw new Error('bad index ' + idx);
  }
  function dint(u8, pos, prefix) {
    var max = (1 << prefix) - 1;
    var v = u8[pos] & max; pos++;
    if (v < max) return [v, pos];
    var m = 0;
    while (pos < u8.length) { var b = u8[pos]; pos++; v += (b & 0x7f) << m; m += 7; if (!(b & 0x80)) break; }
    return [v, pos];
  }
  function dstr(u8, pos) {
    var huff = (u8[pos] & 0x80) !== 0;
    var r = dint(u8, pos, 7), len = r[0]; pos = r[1];
    var b = u8.slice(pos, pos + len); pos += len;
    if (huff) return [huffDecode(b), pos];
    var s = '', i;
    for (i = 0; i < b.length; i++) s += String.fromCharCode(b[i]);
    return [s, pos];
  }
  return function (u8) {
    var out = [], pos = 0, r, idx, name, value;
    while (pos < u8.length) {
      var b = u8[pos];
      if (b & 0x80) {
        r = dint(u8, pos, 7); idx = r[0]; pos = r[1];
        var e = lookup(idx); out.push([e[0], e[1]]);
      } else if (b & 0x40) {
        r = dint(u8, pos, 6); idx = r[0]; pos = r[1];
        if (idx === 0) { r = dstr(u8, pos); name = r[0]; pos = r[1]; } else { name = lookup(idx)[0]; }
        r = dstr(u8, pos); value = r[0]; pos = r[1];
        add(name, value); out.push([name, value]);
      } else if (b & 0x20) {
        r = dint(u8, pos, 5); pos = r[1];
      } else {
        r = dint(u8, pos, 4); idx = r[0]; pos = r[1];
        if (idx === 0) { r = dstr(u8, pos); name = r[0]; pos = r[1]; } else { name = lookup(idx)[0]; }
        r = dstr(u8, pos); value = r[0]; pos = r[1];
        out.push([name, value]);
      }
    }
    return out;
  };
}

/* ============================ HTTP/2 帧解析 ============================ */
var PREFACE = 'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n';
var H2TYPES = { 0: 'DATA', 1: 'HEADERS', 2: 'PRIORITY', 3: 'RST_STREAM', 4: 'SETTINGS', 5: 'PUSH_PROMISE', 6: 'PING', 7: 'GOAWAY', 8: 'WINDOW_UPDATE', 9: 'CONTINUATION' };

function parseFrames(u8) {
  var frames = [], off = 0, i, head = '';
  if (u8.length >= 24) {
    for (i = 0; i < 24; i++) head += String.fromCharCode(u8[i]);
    if (head === PREFACE) { frames.push({ t: 'PREFACE' }); off = 24; }
  }
  while (off + 9 <= u8.length) {
    var len = (u8[off] << 16) | (u8[off + 1] << 8) | u8[off + 2];
    var type = u8[off + 3], flags = u8[off + 4];
    var sid = ((u8[off + 5] << 24) | (u8[off + 6] << 16) | (u8[off + 7] << 8) | u8[off + 8]) & 0x7fffffff;
    frames.push({ t: H2TYPES[type] || ('T' + type), flags: flags, sid: sid, data: u8.slice(off + 9, off + 9 + len) });
    off += 9 + len;
  }
  return frames;
}

/* ============================ 连接状态 ============================ */
var conns = [];
var curConn = null;
var sniQueue = [];

function newConn(host) {
  curConn = { host: host, hpack: makeHpack(), h2: false, idx: conns.length, streams: {} };
  conns.push(curConn);
  emit('note', { message: 'new TLS/QUIC context', host: host, conn: curConn.idx });
  return curConn;
}

/* 从 HTTP/2 HEADERS 里认出请求，并为它建 id */
function h2Request(c, hdrs, sid) {
  var h = {}, i;
  for (i = 0; i < hdrs.length; i++) if (!(hdrs[i][0] in h)) h[hdrs[i][0]] = hdrs[i][1];
  var method = h[':method'], path = h[':path'], auth = h[':authority'];
  if (!method || !path) return null;
  var host = auth || c.host || '';
  if (!hostAllowed(host)) return null;
  var id = newId();
  var headers = [];
  for (i = 0; i < hdrs.length; i++) headers.push({ name: hdrs[i][0], value: hdrs[i][1] });
  stats.req++;
  emit('request_start', {
    id: id, proto: 'h2', host: host, method: method, path: path,
    url: (h[':scheme'] || 'https') + '://' + host + path,
    headers: headers, conn: c.idx, stream: sid
  });
  c.streams[sid] = id;
  return id;
}

/* ============================ A/B：SSL_write ============================ */
function hookSslWrite(addr) {
  Interceptor.attach(addr, {
    onEnter: function (args) {
      this.buf = args[1];
      this.len = args[2].toInt32();
    },
    onLeave: function () {
      if (this.len <= 0) return;
      var u8;
      try { u8 = new Uint8Array(this.buf.readByteArray(Math.min(this.len, CFG.bodyLimit))); }
      catch (e) { return; }

      var head = '', i;
      for (i = 0; i < Math.min(20, u8.length); i++) head += String.fromCharCode(u8[i]);

      /* ---- HTTP/1.1 ---- */
      if (/^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) /.test(head)) {
        var txt = u8ToText(u8);
        var m = txt.match(/^([A-Z]+) (\S+) HTTP\/1\.[01]/);
        var host = (txt.match(/\r?\nHost: ([^\r\n]+)/) || [])[1] || '';
        if (!m || !hostAllowed(host)) return;
        var hid = newId();
        stats.req++;
        emit('request_start', {
          id: hid, proto: 'http/1.1', host: host, method: m[1], path: m[2],
          url: 'https://' + host + m[2], raw_head: txt.slice(0, CFG.textPreview)
        });
        /* 请求体：头之后的字节 */
        var sep = u8.length;
        for (i = 0; i < u8.length - 3; i++) {
          if (u8[i] === 13 && u8[i + 1] === 10 && u8[i + 2] === 13 && u8[i + 3] === 10) { sep = i + 4; break; }
        }
        if (sep < u8.length) maybeBody(hid, 'request_body', u8.slice(sep));
        return;
      }

      /* ---- HTTP/2 ---- */
      var frames = parseFrames(u8);
      if (!frames.length) return;
      if (frames[0].t === 'PREFACE') {
        var h = sniQueue.length ? sniQueue.shift() : null;
        newConn(h);
        curConn.h2 = true;
      }
      if (!curConn) return;

      var k, j;
      for (k = 0; k < frames.length; k++) {
        var f = frames[k];
        if (f.t === 'HEADERS') {
          var blk = f.data;
          if (f.flags & 0x8) blk = blk.slice(1, blk.length - blk[0]);
          if (f.flags & 0x20) blk = blk.slice(5);
          j = k;
          while (!(frames[j].flags & 0x4) && j + 1 < frames.length && frames[j + 1].t === 'CONTINUATION') {
            j++; blk = concat(blk, frames[j].data);
          }
          var hdrs;
          try { hdrs = curConn.hpack(blk); } catch (e) { hdrs = [[':decode_error', String(e)]]; }
          h2Request(curConn, hdrs, f.sid);
          k = j;
          continue;
        }
        if (f.t === 'DATA') {
          var d = f.data;
          if (f.flags & 0x8) d = d.slice(1, d.length - d[0]);
          var rid = curConn.streams[f.sid];
          if (d.length && rid) maybeBody(rid, 'request_body', d);
        }
      }
    }
  });
}

function concat(a, b) {
  var o = new Uint8Array(a.length + b.length);
  o.set(a, 0); o.set(b, a.length);
  return o;
}

/* ============================ A'：SSL_read（响应方向，可选） ============================ */
/* 打开方式：configure({tlsReadRva: <RVA>})。HTTPS 响应明文在 SSL_read 的 buf 里。
 *
 * 签名（BoringSSL，实测 libttboringssl.so+0x4894C）：
 *     int SSL_read(SSL *ssl, void *buf, int num)      —— 3 参数
 * **返回值就是读到的字节数**。
 *
 * 踩坑记录：本函数最初写成从 args[3] 读 `size_t *num`（那是 OpenSSL
 * `SSL_read_ex` 的 4 参数形态）。实测该库的 SSL_read 是 3 参数实现，
 * args[3] 是**调用者栈上的陈旧指针**，读它得到的"长度"是垃圾：
 *     ret=2    pre=2213923332  after=2213923332   （前后基本不变）
 *     ret=583  pre=-2          after=-9           （不可读）
 * 于是响应体一直被按错误长度截取。**改成用返回值**。
 */
function hookSslRead(addr) {
  Interceptor.attach(addr, {
    onEnter: function (args) {
      this.buf = args[1];
      this.want = args[2].toInt32();          /* num：调用者给的缓冲区上限 */
    },
    onLeave: function (ret) {
      var n = ret.toInt32();                  /* SSL_read 返回读到的字节数 */
      if (n <= 0) return;                     /* 0=连接关闭，<0=错误 */
      if (this.want > 0 && n > this.want) return;   /* 返回值不合理，丢弃 */
      var u8;
      try { u8 = new Uint8Array(this.buf.readByteArray(Math.min(n, CFG.bodyLimit))); }
      catch (e) { return; }
      if (!u8.length) return;

      var txt = u8ToText(u8);
      var m = txt.match(/^HTTP\/1\.[01] (\d{3})/);
      var id = newId();
      emit('response_start', {
        id: id, proto: 'http/1.1(read)', status: m ? parseInt(m[1], 10) : null,
        hook: CFG.tlsModule + '+' + rvaStr(CFG.tlsReadRva),
        raw_head: /^HTTP\//.test(txt) ? txt.slice(0, CFG.textPreview) : null,
        note: 'SSL_read 返回值长度的已解密响应字节'
      });
      if (/^HTTP\//.test(txt)) {
        var sep = u8.length, i;
        for (i = 0; i < u8.length - 3; i++) {
          if (u8[i] === 13 && u8[i + 1] === 10 && u8[i + 2] === 13 && u8[i + 3] === 10) { sep = i + 4; break; }
        }
        if (sep < u8.length) maybeBody(id, 'response_body', u8.slice(sep));
      } else {
        maybeBody(id, 'response_body', u8);
      }
    }
  });
}

/* ============================ C：QUIC 解密后回调 ============================ */
function hookQuic(addr) {
  Interceptor.attach(addr, {
    onEnter: function (args) {
      var i;
      for (i = 0; i < 4; i++) {
        var p = args[i];
        if (p.isNull()) continue;
        var u8;
        try { u8 = new Uint8Array(p.readByteArray(CFG.bodyLimit)); } catch (e) { continue; }
        if (printableRatio(u8) < 0.15) continue;             /* 跳过指针表 */

        var txt = u8ToText(u8);
        /* 认出 gRPC-over-HTTP3 的明文形态：<uuid> <uuid> Service.Method */
        var mm = txt.match(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}[^A-Za-z]*([A-Za-z][A-Za-z0-9_]{2,40})\.([A-Za-z][A-Za-z0-9_]{2,40})/);
        var id = newId();
        stats.req++;
        emit('response_start', {
          id: id, proto: 'quic/http3(decrypted)',
          hook: CFG.quicModule + '+' + rvaStr(CFG.quicRva),
          rpc_service: mm ? mm[1] : null, rpc_method: mm ? mm[2] : null,
          note: 'QUIC 解密已在该回调之前完成，此处即明文流'
        });
        maybeBody(id, 'response_body', u8);
        return;                                                /* 每条回调只取一次 */
      }
    }
  });
}

/* ============================ D：Java 侧请求 body 明文 ============================ */
function hookJavaBodies() {
  Java.perform(function () {
    try {
      var T = Java.use('com.bytedance.retrofit2.mime.TypedByteArray');
      T.getBytes.overloads.forEach(function (ov) {
        ov.implementation = function () {
          var r = ov.apply(this, arguments);
          try {
            if (r !== null && r.length > 0) {
              var n = Math.min(r.length, CFG.bodyLimit), u8 = new Uint8Array(n), i;
              for (i = 0; i < n; i++) u8[i] = r[i] & 0xff;
              var id = newId();
              stats.req++;
              emit('request_body', {
                id: id, source: 'java', hook: 'TypedByteArray.getBytes()',
                note: 'Java 与 native 之间的请求明文（TTNet 的 tc 加密发生在此之后）'
              }, toB64(u8));
            }
          } catch (e) { }
          return r;
        };
      });
      emit('hook', { className: 'com.bytedance.retrofit2.mime.TypedByteArray', method: 'getBytes', ok: true });
    } catch (e) {
      emit('hook', { className: 'com.bytedance.retrofit2.mime.TypedByteArray', ok: false, error: String(e) });
    }

    /* 把签名/风控相关调用点记下来（不抓 body，只记调用事实）。
       默认空；用 configure({riskCallSites:[['a.b.C','m'], ...]}) 下发。
       类/方法不存在是常态（版本差异），失败只记一条 hook 事件，不中断。 */
    (CFG.riskCallSites || []).forEach(function (pair) {
      try {
        var K = Java.use(pair[0]);
        if (!K[pair[1]] || !K[pair[1]].overloads) return;
        K[pair[1]].overloads.forEach(function (ov) {
          ov.implementation = function () {
            var a = [].slice.call(arguments), picked = [], i;
            for (i = 0; i < a.length; i++) {
              try { picked.push(a[i] === null ? null : String(a[i]).slice(0, 512)); }
              catch (e) { picked.push('<err>'); }
            }
            emit('signed_headers', { cls: pair[0], method: pair[1], args: picked,
                                     note: '签名/上报调用点（调用事实，非明文来源）' });
            return ov.apply(this, arguments);
          };
        });
        emit('hook', { className: pair[0], method: pair[1], ok: true });
      } catch (e) {
        emit('hook', { className: pair[0], method: pair[1], ok: false, error: String(e) });
      }
    });
  });
}

/* ============================ 启动 ============================ */
var installed = false;

function installNative() {
  if (installed) return true;

  var tls = CFG.tlsModule ? Process.findModuleByName(CFG.tlsModule) : null;
  var cron = CFG.quicModule ? Process.findModuleByName(CFG.quicModule) : null;

  if (CFG.tlsModule && !tls) {
    emit('note', { message: '模块未加载，等待中', module: CFG.tlsModule });
  }

  if (tls) {
    var tb = tls.base, tag = CFG.tlsModule;

    if (CFG.tlsSniRva) {
      try {
        Interceptor.attach(tb.add(CFG.tlsSniRva), {      /* SSL_set_tlsext_host_name */
          onEnter: function (args) {
            var h = null;
            try { h = args[1].isNull() ? null : args[1].readUtf8String(256); } catch (e) { }
            sniQueue.push(h);
            emit('note', { message: 'SNI', host: h });
          }
        });
        emit('hook', { symbol: tag + '+' + rvaStr(CFG.tlsSniRva), name: 'SSL_set_tlsext_host_name', ok: true });
      } catch (e) {
        emit('frida_error', { message: 'SNI hook failed: ' + e });
      }
    }

    if (CFG.tlsWriteRva) {
      try {
        hookSslWrite(tb.add(CFG.tlsWriteRva));
        emit('hook', { symbol: tag + '+' + rvaStr(CFG.tlsWriteRva), name: 'SSL_write', ok: true });
      } catch (e) {
        emit('frida_error', { message: 'SSL_write hook failed: ' + e });
      }
    }

    if (CFG.tlsReadRva) {
      try {
        hookSslRead(tb.add(CFG.tlsReadRva));
        emit('hook', { symbol: tag + '+' + rvaStr(CFG.tlsReadRva), name: 'SSL_read', ok: true });
      } catch (e) {
        emit('frida_error', { message: 'SSL_read hook failed: ' + e });
      }
    }
  }

  if (cron && CFG.quicRva) {
    try {
      hookQuic(cron.base.add(CFG.quicRva));
      emit('hook', { symbol: CFG.quicModule + '+' + rvaStr(CFG.quicRva),
                     name: 'QUIC response callback (decrypted)', ok: true });
    } catch (e) {
      emit('frida_error', { message: 'quic hook failed: ' + e });
    }
  }

  if (tls || cron) { installed = true; emit('ready', { pid: Process.id }); return true; }
  return false;
}

var tick = setInterval(function () { if (installNative()) { clearInterval(tick); tick = null; } }, 200);
setTimeout(function () {
  if (tick) { clearInterval(tick); tick = null; emit('note', { message: 'native wait timeout（未等到目标模块）' }); }
}, 120000);

setTimeout(function () { if (CFG.javaBodies) hookJavaBodies(); }, 500);

rpc.exports = {
  configure: function (opts) {
    if (!opts) return CFG;
    var before = [CFG.tlsModule, CFG.tlsWriteRva, CFG.tlsSniRva, CFG.tlsReadRva,
                  CFG.quicModule, CFG.quicRva].join('|');
    for (var k in opts) if (opts.hasOwnProperty(k)) CFG[k] = opts[k];
    var after = [CFG.tlsModule, CFG.tlsWriteRva, CFG.tlsSniRva, CFG.tlsReadRva,
                 CFG.quicModule, CFG.quicRva].join('|');
    /* native hook 点若被改写（换目标 App），允许重新安装一次 */
    if (before !== after) {
      installed = false;
      if (!tick) tick = setInterval(function () { if (installNative()) { clearInterval(tick); tick = null; } }, 200);
    }
    return CFG;
  },
  stats: function () { return stats; }
};
