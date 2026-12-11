/* QUIC plaintext probe for com.larus.nova 15.3.0
 * Goal: find which callback actually delivers decrypted stream bytes.
 * Hooks are installed by export symbol (RVAs resolved at runtime), so a
 * build change shows up as "resolve failed" instead of silent zero events.
 */
var targets = [
  { mod: 'libsscronet.so', sym: 'TTQuicHe_HttpRequestCallback_OnResponseStarted', tag: 'TTQUIC_RESP' },
  { mod: 'libsscronet.so', sym: 'Cronet_UrlRequestCallback_OnResponseStarted', tag: 'CRONET_RESP' },
  { mod: 'libsscronet.so', sym: 'TTQuicHe_HttpRequest_UnsafeWrite', tag: 'TTQUIC_WRITE' },
  { mod: 'libsdk3rd.so', sym: 'SSL_read', tag: 'SDK_SSL_READ' }
];

function resolve(modName, sym) {
  var m = Process.findModuleByName(modName);
  if (!m) return null;
  var a = null;
  try { a = m.findExportByName(sym); } catch (e) {}
  if (!a) {
    m.enumerateExports().forEach(function (e) {
      if (!a && e.name === sym && e.type === 'function') a = e.address;
    });
  }
  return a ? { addr: a, base: m.base } : null;
}

function dump(ptr, n) {
  try {
    var u8 = new Uint8Array(ptr.readByteArray(n));
    var s = '', hex = '';
    for (var i = 0; i < u8.length; i++) {
      var c = u8[i];
      s += (c >= 32 && c < 127) || c === 9 || c === 10 || c === 13 ? String.fromCharCode(c) : '.';
      hex += ('0' + c.toString(16)).slice(-2);
    }
    return { s: s, hex: hex };
  } catch (e) { return null; }
}

targets.forEach(function (t) {
  var r = resolve(t.mod, t.sym);
  if (!r) { send({ kind: 'resolve', tag: t.tag, ok: false }); return; }
  send({ kind: 'resolve', tag: t.tag, ok: true, rva: '0x' + r.addr.sub(r.base).toString(16) });
  try {
    Interceptor.attach(r.addr, {
      onEnter: function (args) {
        this.a0 = args[0]; this.a1 = args[1]; this.a2 = args[2]; this.a3 = args[3];
        if (t.tag === 'TTQUIC_WRITE') {
          var d = dump(args[1], 96);
          send({ kind: t.tag, a0: String(args[0]), a1: String(args[1]), a2: String(args[2]), a3: String(args[3]), data: d });
        }
      },
      onLeave: function (ret) {
        if (t.tag === 'TTQUIC_WRITE') { send({ kind: t.tag, ret: String(ret) }); return; }
        // try every argument as a pointer to text; report the first that looks like JSON/proto text
        var out = [];
        [this.a0, this.a1, this.a2, this.a3].forEach(function (p, i) {
          if (p.isNull()) return;
          var d = dump(p, 256);
          if (d && /[{}":]/.test(d.s) && d.s.replace(/[^\x20-\x7e]/g, '').length > 8) {
            out.push({ i: i, ptr: String(p), text: d.s });
          }
        });
        send({ kind: t.tag, ret: String(ret), a0: String(this.a0), a1: String(this.a1), a2: String(this.a2), a3: String(this.a3), hits: out });
      }
    });
    send({ kind: 'hook', tag: t.tag, ok: true });
  } catch (e) {
    send({ kind: 'hook', tag: t.tag, ok: false, err: String(e) });
  }
});
send({ kind: 'ready', pid: Process.id });
