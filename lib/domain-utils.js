/* ============================================================
 * domain-utils.js — 域名规范化 / IDN 同形字检测 (纯函数, 无依赖)
 * 修复: 带端口/用户info/IPv6/尾点的主机匹配; 自带 RFC3492 Punycode 编解码;
 *       中文/西里尔/希腊/全角同形字折叠; 编码失败安全降级。
 * ============================================================ */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.YHDomainUtils = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  /* ---------- 1. Punycode (RFC 3492) —— 委托独立模块 ---------- */
  function punycodeEncode(input) { return require('./punycode-decode').encode(input); }
  function punycodeDecode(input) { return require('./punycode-decode').toUnicode(input); }
  function toASCII(label) {
    if (/^[\x00-\x7f]*$/.test(label)) return label.toLowerCase();
    return 'xn--' + punycodeEncode(label);
  }
  function toUnicode(label) {
    return /^xn--/i.test(label) ? punycodeDecode(label.slice(4)) : label;
  }

  /* ---------- 2. 主机名规范化 ---------- */
  function normalizeHost(raw) {
    if (!raw) return '';
    var s = String(raw).trim().toLowerCase();
    var sch = s.match(/^([a-z][a-z0-9+.-]*:\/\/)?/i);
    var rest = s.slice((sch[0] || '').length);
    var at = rest.indexOf('@');
    if (at >= 0 && rest.indexOf('/') > at) rest = rest.slice(at + 1);
    s = (sch[0] || '') + rest;
    var m6 = s.match(/^\[([0-9a-f:]+)\](?::\d+)?$/i);
    if (m6) return m6[1];
    var mPort = s.match(/^([a-z0-9.\-]+):(\d+)$/);
    if (mPort && !/^\d+\.\d+\.\d+\.\d+$/.test(mPort[1]) && !/^\[[0-9a-f:]+\]$/i.test(mPort[1])) return mPort[1];
    if (/^[a-z][a-z0-9+.-]*:\/\//i.test(s)) {
      var stripped = s.replace(/^[a-z][a-z0-9+.-]*:\/\//i, '');
      var at = stripped.lastIndexOf('@');
      if (at >= 0) stripped = stripped.slice(at + 1);
      var slash = stripped.search(/[\/?#]/);
      if (slash >= 0) stripped = stripped.slice(0, slash);
      var col = stripped.lastIndexOf(':');
      if (col > stripped.lastIndexOf(']') && col > stripped.lastIndexOf('.')) stripped = stripped.slice(0, col);
      return stripped.replace(/\.$/, '');
    }
    return s.replace(/\.$/, '').replace(/:\d+$/, '');
  }
  function asciiHost(host) {
    var h = normalizeHost(host);
    try { return require('./punycode-decode').toASCII(h); }
    catch (e) { return h.replace(/[^a-z0-9.\-]/g, ''); }
  }
  function unicodeHost(host) {
    try { return require('./punycode-decode').toUnicode(normalizeHost(host)); } catch (e) { return normalizeHost(host); }
  }

  /* ---------- 3. 同形字折叠 ---------- */
  var CONFUSABLE = {
    '０': '0', '１': '1', '２': '2', '３': '3', '４': '4', '５': '5', '６': '6', '７': '7', '８': '8', '９': '9',
    '．': '.', '／': '/', '－': '-', '＿': '_', '　': '',
    'а': 'a', 'е': 'e', 'о': 'o', 'р': 'p', 'с': 'c', 'х': 'x', 'у': 'y', 'к': 'k', 'м': 'm', 'т': 't',
    'А': 'a', 'В': 'b', 'Е': 'e', 'К': 'k', 'М': 'm', 'Н': 'h', 'О': 'o', 'Р': 'p', 'С': 'c', 'Т': 't', 'Х': 'x',
    'α': 'a', 'ο': 'o', 'ρ': 'p', 'ν': 'v', 'χ': 'x', 'ⅼ': 'l'
  };
  function confusableFold(host) {
    host = (host || '').replace(/[A-Za-z0-9\u4e00-\u9fa5](?=.*xn--)/g, function (c) { return CONFUSABLE[c] || c; });
    var h = normalizeHost(host), out = '';
    for (var i = 0; i < h.length; i++) {
      var ch = h[i];
      out += CONFUSABLE[ch] !== undefined ? CONFUSABLE[ch] : ch;
    }
    return out.replace(/[^a-z0-9.\-]/g, '');
  }

  /* ---------- 4. 后缀匹配 (注册域级) ---------- */
  function matchesRule(host, rule) {
    var h = normalizeHost(host), r = normalizeHost(rule);
    if (!h || !r) return false;
    if (h === r) return true;
    return h.length > r.length && h.slice(-(r.length + 1)) === '.' + r;
  }
  function registrableDomain(host) {
    var p = normalizeHost(host).split('.');
    if (p.length <= 2) return p.join('.');
    return p.slice(-2).join('.');
  }
  function ipToLong(ip) {
    var m = String(ip).match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
    if (!m) return null;
    var n = 0;
    for (var i = 1; i <= 4; i++) {
      var v = +m[i];
      if (v > 255) return null;
      n = n * 256 + v;
    }
    return n;
  }

  return {
    normalizeHost: normalizeHost, asciiHost: asciiHost, unicodeHost: unicodeHost,
    toASCII: toASCII, toUnicode: toUnicode,
    confusableFold: confusableFold, matchesRule: matchesRule,
    registrableDomain: registrableDomain, ipToLong: ipToLong
  };
});
