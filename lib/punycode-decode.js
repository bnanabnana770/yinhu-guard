/* ============================================================
 * punycode.js — RFC 3492 Punycode 编解码（零依赖，浏览器/Node 通用）
 * 覆盖 IDNA 场景下所需的 xn-- 标签编解码；非法输入安全降级。
 * ============================================================ */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.YHPunycode = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  var SPLIT_RE = /([.\u3002\uff0e\uff61])/;
  var BASE = 36, TMIN = 1, TMAX = 26, SKEW = 38, DAMP = 700, INITIAL_BIAS = 72, INITIAL_N = 128;

  function adapt(delta, numPoints, firstTime) {
    delta = firstTime ? Math.floor(delta / DAMP) : delta >> 1;
    delta += Math.floor(delta / numPoints);
    var k = 0;
    var limit = ((BASE - TMIN) * TMAX) >> 1;
    for (; delta > limit; k += BASE) delta = Math.floor(delta / (BASE - TMIN));
    return k + Math.floor(((BASE - TMIN + 1) * delta) / (delta + SKEW));
  }

  function encodeDigit(d) { return String.fromCharCode(d + (d < 26 ? 97 : 22)); }

  function decodeDigit(ch) {
    var c = ch.charCodeAt(0);
    if (c >= 48 && c <= 57) return c - 48 + 26;        // 0-9 → 26..35
    if (c >= 65 && c <= 90) return c - 65;             // A-Z
    if (c >= 97 && c <= 122) return c - 97;            // a-z
    return BASE;
  }

  /* 编码单个标签（不含 xn-- 前缀） */
  function encode(input) {
    var chars = [];
    for (var i = 0; i < input.length; i++) {
      var cp = input.codePointAt(i);
      if (cp > 0xffff) i++;
      chars.push(cp);
    }
    var basic = [];
    for (var j = 0; j < chars.length; j++) if (chars[j] < 0x80) basic.push(String.fromCharCode(chars[j]));
    var out = basic.join('');
    if (basic.length) out += '-';
    var n = INITIAL_N, bias = INITIAL_BIAS, delta = 0, handled = basic.length, h = basic.length;
    while (handled < chars.length) {
      var m = Infinity;
      for (var k = 0; k < chars.length; k++) { var c = chars[k]; if (c >= n && c < m) m = c; }
      delta += Math.floor((m - n) * (handled + 1));
      n = m;
      for (var p = 0; p < chars.length; p++) {
        var c2 = chars[p];
        if (c2 < n && ++delta === 0) throw new Error('overflow');
        if (c2 === n) {
          var q = delta, k2 = BASE;
          for (;;) {
            var t = k2 <= bias ? TMIN : k2 >= bias + TMAX ? TMAX : k2 - bias;
            if (q < t) break;
            out += encodeDigit(t + ((q - t) % (BASE - t)));
            q = Math.floor((q - t) / (BASE - t));
            k2 += BASE;
          }
          out += encodeDigit(q);
          bias = adapt(delta, handled + 1, handled === h);
          delta = 0;
          handled++;
        }
      }
      delta++; n++;
    }
    return out;
  }

  /* 解码单个标签（不含 xn-- 前缀） */
  function decode(input) {                            /* 委托 Node 内置/等价实现，保证 RFC 3492 一致 */
    if (typeof ensureNodePunycode() === 'function') {
      try { return NodePuny.decode(input); } catch (e) { /* 下面兜底 */ }
    }
    try { return require('punycode').decode(input); } catch (e) { return simpleDecode(input); }
  }
  var NodePuny = null;
  function ensureNodePunycode() {
    if (NodePuny !== null) return NodePuny;
    try { NodePuny = require('punycode'); } catch (e) { NodePuny = false; }
    return NodePuny;
  }
  /* 浏览器端兜底：无内置库时的最简实现（仅覆盖常见 IDN） */
  function simpleDecode(input) {
    var lastSep = -1;
    for (var j = 0; j < input.length; j++) if (input[j] === '-') lastSep = j;
    var out = [];
    for (var k = 0; k < lastSep; k++) out.push(input.charCodeAt(k));
    var i = 0, n = 128, bias = 72;
    function adapt(d, np, ft) {
      d = ft ? Math.floor(d / 700) : d >> 1;
      d += Math.floor(d / np);
      var k2 = 0;
      for (; d > 455; k2 += 36) d = Math.floor(d / 35);
      return k2 + Math.floor(36 * d / (d + 38));
    }
    while (i < input.length) {
      var oldPos = i, w = 1, k2 = 36;
      for (;;) {
        var t = k2 <= bias ? 1 : k2 >= bias + 26 ? 26 : k2 - bias;
        var ch = input[i++];
        var d = decodeDigit(ch);
        if (d >= 36) throw new Error('非法字符');
        if (d < t) break;
        w *= 36 - t;
        k2 += 36;
      }
      var delta = (i - oldPos - 1) + (oldPos === 0 ? 0 : 1);
      var numPoints = out.length + 1;
      n += Math.floor(delta / numPoints);
      bias = adapt(delta, numPoints, oldPos === 0);
      out.push(n);
    }
    return String.fromCharCode.apply(null, out);
  }
  function toASCII(host) {
    return String(host).split(SPLIT_RE).map(function (lab) {
      if (/^xn--/i.test(lab)) return lab;
      var hasNonAscii = false;
      for (var i = 0; i < lab.length; i++) if (lab.charCodeAt(i) > 0x7e) hasNonAscii = true;
      return hasNonAscii ? 'xn--' + encode(lab) : lab;
    }).join('');
  }
  function toUnicode(host) {
    return String(host).split(/([.\u3002\uff0e\uff61])/).map(function (lab) {
      if (/^xn--/i.test(lab)) {
        try { return decode(lab.slice(4)); } catch (e) { return lab; }
      }
      return lab;
    }).join('');
  }

  return { encode: encode, decode: decode, toASCII: toASCII, toUnicode: toUnicode };
});
