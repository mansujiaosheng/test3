/* Enumerate QUIC/HTTP3 related modules and exports in the live process. */
var out = { modules: [], exports: [] };
Process.enumerateModules().forEach(function (m) {
  if (/quic|cronet|sscronet|ttnet|bing|boringssl|network/i.test(m.name)) {
    out.modules.push({ name: m.name, base: m.base.toString(), size: m.size });
  }
});
var mods = ['libsscronet.so', 'libttquic.so', 'libttboringssl.so'];
mods.forEach(function (mn) {
  var m = Process.findModuleByName(mn);
  if (!m) return;
  m.enumerateExports().forEach(function (e) {
    if (/OnRead|OnResponse|OnSucceeded|OnFailed|OnCanceled|OnError|Stream|HttpRequestCallback|UrlRequest|Quic/i.test(e.name)) {
      out.exports.push({ mod: mn, name: e.name, rva: '0x' + e.address.sub(m.base).toString(16) });
    }
  });
});
send(out);
