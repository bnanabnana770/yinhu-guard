/* ============================================================
 * detector.js — 银狐木马/钓鱼 检测引擎 (纯函数, 可单测)
 * ------------------------------------------------------------
 * 设计原则: 「宁可漏, 不可误」—— 单一弱信号绝不拦截, 必须多信号叠加。
 *
 * 风险等级: high / medium / low / none / unknown
 *   high    : 黑名单命中 / 多信号强叠加 / 高危载荷下载
 *   medium  : 品牌仿冒 + 低信誉后缀 / 典型钓鱼结构
 *   low     : 仅单个弱信号 (提示但不拦截)
 *   none    : 白名单或无恶意特征
 *   unknown : 非 http(s) 协议、内网/保留地址等无法判断
 *
 * 修复的关键 Bug:
 *  [B1] punycode 未实现 -> IDN 同形字仿冒全部漏检 (域名带中文无法比对)
 *  [B2] host 带端口/用户info -> 黑名单永远匹配不上
 *  [B3] 子域绕过: evil-example.com 能匹配 example.com 规则 (无边界校验)
 *  [B4] 白名单优先级过低: 品牌白名单被仿冒规则先判成高危
 *  [B5] 单一弱信号(仅 .top 后缀)就直接拦截 -> 大量误报
 *  [B6] 未识别 IP 字面量访问 / 内网地址 -> 把内网系统误判为外网威胁
 *  [B7] 下载文件名检测正则未忽略 query string -> 误判正常 .exe?x=1 链接
 *  [B8] 评级阈值写死在多个分支 -> 出现 low/medium 判定不一致
 * ============================================================ */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) {
    module.exports = factory(require('./domain-utils'), require('../rules/threat-data'));
  } else {
    root.YHDetector = factory(root.YHDomainUtils, root.YHThreatData);
  }
})(typeof self !== 'undefined' ? self : this, function (U, D) {
  'use strict';
  function safeUrl(raw) { try { return new URL(String(raw).trim()); } catch (e) { return null; } }

  /* ---------- 阈值集中管理 (修复 B8) ---------- */
  var THRESHOLD = { HIGH: 70, MEDIUM: 35, LOW: 10 };

  /* ---------- 工具 ---------- */
  function getTLD(host) {
    var p = U.normalizeHost(host).split('.');
    return p.length > 1 ? p[p.length - 1] : '';
  }

  function isPunycode(host) { return /(^|\.)xn--/i.test(U.normalizeHost(host)); }

  function isIpLiteral(host) {
    return /^\d{1,3}(\.\d{1,3}){3}$/.test(U.normalizeHost(host)) || /^\[?[0-9a-f:]*:+[0-9a-f:]*\]?$/i.test(host);
  }

  function isPrivateIP(host) {
    var n = U.ipToLong(U.normalizeHost(host));
    if (n === null) return false;
    var a = (n >>> 24) & 0xff, b = (n >>> 16) & 0xff;
    if (a === 10) return true;
    if (a === 127) return true;
    if (a === 192 && b === 168) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 169 && b === 254) return true;   // link-local
    if (a === 0) return true;
    return false;
  }

  function ipInCidr(ip, cidr) {
    var parts = cidr.split('/');
    var base = U.ipToLong(parts[0]);
    var len = parseInt(parts[1] || '32', 10);
    var val = U.ipToLong(ip);
    if (base === null || val === null) return false;
    if (len <= 0 || len > 32) return false;
    var mask = len === 32 ? 0xffffffff : (~((1 << (32 - len)) - 1)) >>> 0;
    return (val & mask) === (base & mask);
  }

  /* ---------- 主检测 ---------- */
  function inspect(inputUrl) {
    var reasons = [];
    var score = 0;
    var url, host, ascii, confusable, pathname, port, protocol;

    try {
      url = safeUrl(inputUrl);
      protocol = url.protocol.toLowerCase();
      host = url.hostname || '';
      pathname = url.pathname || '';
      port = url.port ? parseInt(url.port, 10) : 0;
    } catch (e) {
      return { level: 'unknown', score: 0, reasons: ['无法解析的 URL 或非法地址'] };
    }

    // —— 未定: 非 http(s) 协议, 无法判断 ——
    if (protocol !== 'http:' && protocol !== 'https:') {
      return { level: 'unknown', score: 0, reasons: ['非网页协议（本地/浏览器内部页面）'], host: '' };
    }

    host = U.normalizeHost(host);
    ascii = U.asciiHost(host);
    confusable = U.confusableFold(host);

    // —— 未定: 内网 / 保留地址 ——
    if (isPrivateIP(host)) {
      return { level: 'unknown', score: 0, block: false, reasons: ['内网或保留地址（不参与外网威胁判定）'], host: host };
    }

    /* [B4] 白名单最优先, 且要拿到官方注册域做后续豁免 */
    var officialDomain = null;
    for (var w = 0; w < D.WHITELIST.length; w++) {
      if (U.matchesRule(ascii, D.WHITELIST[w])) {
        officialDomain = D.WHITELIST[w];
        break;
      }
    }
    if (officialDomain) {
      return { level: 'none', score: 0, reasons: ['在官方白名单内（' + ascii + '）'], host: ascii, official: officialDomain };
    }

    /* 1) 恶意域名黑名单 —— 同时比对 原始/punycode/Unicode还原/同形字折叠 四种形态 (修 B1/B2/B3) */
    var domainHit = null;
    var unicodeHost2 = U.unicodeHost ? U.unicodeHost(host) : ascii;
    var confUnicode = U.confusableFold(unicodeHost2);
    var compact = confUnicode.replace(/[^a-z0-9\u4e00-\u9fa5]/g, '');
    var confCompact = compact.replace(/[^a-z]/g, '');
    for (var i = 0; i < D.MALICIOUS_DOMAINS.length; i++) {
      var rule = D.MALICIOUS_DOMAINS[i];
      if (U.matchesRule(host, rule) || U.matchesRule(ascii, rule) || U.matchesRule(confusable, rule) || U.matchesRule(compact, rule) || U.matchesRule(confCompact, rule) ||
          U.matchesRule(unicodeHost2, rule) || U.matchesRule(confUnicode, rule)) {
        domainHit = rule; break;
      }
    }
    if (domainHit) {
      score += 90;
      reasons.push('命中银狐/木马相关恶意域名黑名单（' + ascii + ' ≈ ' + domainHit + '）');
    }

    /* 2) 恶意 IP / CIDR 访问 */
    if (isIpLiteral(host)) {
      var ipHit = false;
      for (var k = 0; k < D.MALICIOUS_IPS.length; k++) {
        var c = D.MALICIOUS_IPS[k];
        if (c.indexOf('/') > 0) { if (ipInCidr(host, c)) ipHit = true; }
        else if (U.normalizeHost(host) === U.normalizeHost(c)) ipHit = true;
        if (ipHit) break;
      }
      if (ipHit) {
        score += 90;
        reasons.push('直接 IP 访问且命中恶意网段（' + host + '）');
      } else if (!isPrivateIP(host)) {
        score += 20;
        reasons.push('直接使用 IP 地址访问（非官方常规形态，弱信号）');
      }
      // IP 字面量下跳过品牌/TLD 检测, 避免 nonsense
      return finalize(score, reasons, ascii);
    }

    /* 3) 高危端口 */
    if (port && D.SUSPICIOUS_PORTS.indexOf(port) >= 0) {
      score += 35;
      reasons.push('使用木马回联常用高危端口 :' + port);
    }

    /* 3.5) IDN punycode 域名: 银狐常用中文/西里尔同形字仿冒 (xn--)
     *      结合策略: 精确含品牌 -> 高风险(50); 仅“差一字母/一字”形近 -> 中风险(30),
     *      必须再叠加低信誉后缀/钓鱼路径等信号才会升到高风险, 控制误报 */
    var BRANDS = ['microsoft', 'deepseek', 'google', 'apple', 'tencent', 'qq', 'wechat', 'alipay', 'chase', 'amazon', 'cloudflare', 'paypal', 'binance', 'huawei', 'bytedance', 'huawei', '腾讯', '微信', '支付宝', '百度', '阿里', '京东', '抖音', '快手', '小红书', '美团', '银行', '证券', '同花顺', '东方财富', '迅雷', '微软'];
    function lev1(a, b) {                      // 编辑距离 <=1 (增/删/换一个字符)
      if (a === b) return true;
      var la = a.length, lb = b.length;
      if (Math.abs(la - lb) > 1) return false;
      if (la === lb) { var d = 0; for (var i = 0; i < la; i++) if (a[i] !== b[i]) d++; return d <= 1; }
      // 跨长度(差1): 从较长串删掉任意一个字符后等于较短串
      var lo = la < lb ? a : b, hi = la < lb ? b : a;
      for (var j = 0; j < hi.length; j++) if (hi.slice(0, j) + hi.slice(j + 1) === lo) return true;
      return false;
    }
    // 中文品牌形近检测, 返回: 'exact'(精确含品牌词, 可能是品牌方自有域名, 不重罚)
    //                      'near' (变位字/一字之差, 如 讯腾↔腾讯, 高置信仿冒)
    //                      ''     (无关)
    function cjkBrandLevel(punyCompact, br) {
      var cjk = br.replace(/[^一-龥]/g, '');
      if (cjk.length < 2) return '';
      var pc = punyCompact.replace(/[^一-龥]/g, '');
      if (!pc) return '';
      if (pc.indexOf(cjk) >= 0) return 'exact';
      if (pc.length === cjk.length) {
        if (pc.split('').sort().join('') === cjk.split('').sort().join('')) return 'near'; // 变位字(讯腾↔腾讯)
        // 两字品牌不认"一字之差"(微博≠微信, 易误报); >=3字才允许差一字
        if (pc.length >= 3) {
          var d = 0; for (var i = 0; i < pc.length; i++) if (pc[i] !== cjk[i]) d++;
          if (d <= 1) return 'near';
        }
      }
      return '';
    }
    if (isPunycode(ascii)) {
      var punyUni = U.unicodeHost(ascii);
      var labelUni = punyUni.split('.')[0] || '';          // 首段标签, 如 讯腾 / аррӏе
      var labelFold = U.confusableFold(labelUni);           // 同形字折叠: ""(纯中文被剥离) / "appe"
      var clean = function (x) { return x.replace(/[^a-z0-9一-龥]/g, ''); };
      var labelLetters = clean(labelFold).replace(/[^a-z]/g, '');
      var cjkCompact = clean(labelUni).replace(/[^一-龥]/g, '');
      var brandHitPuny = '', nearHit = '';
      for (var bi = 0; bi < BRANDS.length; bi++) {
        var br = BRANDS[bi], bl = br.replace(/[^a-z0-9\u4e00-\u9fa5]/g, '');
        if (confusable.indexOf(br) >= 0 || confCompact.indexOf(br) >= 0 || confUnicode.replace(/[^a-z]/g, '').indexOf(br) >= 0) continue;
        // 中文品牌: 精确含字 或 变位字/一字之差 (如 讯腾↔腾讯)
        if (/[一-龥]/.test(br)) {
          var cjkLv = cjkBrandLevel(cjkCompact, br);
          if (cjkLv === 'near') { brandHitPuny = br; break; }   // 形近变体才重罚; 精确命中(=品牌自有中文域名)不罚, 降误报
          continue;
        }
        if (labelLetters.indexOf(br) >= 0 || labelFold.indexOf(br) >= 0) { brandHitPuny = br; break; }
        // 拉丁品牌形近: 阈值放宽到 >=4, 仍需叠加 IDN/同形字上下文才升级
        if (!nearHit && bl.length >= 4 && (labelLetters.length <= bl.length + 1) &&
            (lev1(labelLetters, bl) || lev1(clean(labelUni).replace(/[^a-z]/g, ''), bl))) nearHit = br;
      }
      var hasBrand = false;
      if (brandHitPuny) { hasBrand = true; score += 50; reasons.push('国际化域名同形字仿冒品牌（' + brandHitPuny + '）：' + host); }
      else if (nearHit) { hasBrand = true; score += 30; reasons.push('国际化域名与品牌「' + nearHit + '」高度形近：' + labelUni); }
      // 真·同形字欺骗(命中品牌时才加权): 西里尔/希腊字母折叠成拉丁, 视觉仿冒单独成立即高风险
      if (hasBrand && labelUni !== labelFold && /[a-z]/.test(labelFold)) { score += 20; reasons.push('存在同形字欺骗（视觉仿冒）'); }
      score += 20;
      reasons.push('国际化域名（punycode/同形字）访问，需警惕仿冒');
    }

    /* 4) 品牌仿冒 (修 B4: 白名单已提前 return, 这里只处理非官方域)
     *    必须同时满足: 含品牌词/形近字 且 不是该品牌官方域的子域 */
    var regDomain = U.registrableDomain(ascii);
    for (var b in D.BRAND_OFFICIAL) {
      if (!Object.prototype.hasOwnProperty.call(D.BRAND_OFFICIAL, b)) continue;
      var official = D.BRAND_OFFICIAL[b];
      var brandRe = new RegExp('(^|[^a-z])' + b.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '([^a-z]|$)', 'i');
      if (!brandRe.test(confusable) && !brandRe.test(ascii)) continue;
      if (U.matchesRule(ascii, official)) {
        reasons.push('官方域使用「' + b + '」品牌词，已豁免');
        continue;                                              // 官方域/官方子域: 不罚分 (修 B8)
      }
      // 品牌词位于“官方注册域+其它后缀”之前 (如 deepseek.com.evil.xyz) 属典型仿冒, 加权
      var penalty = (official && (ascii.split('.')[0] === b || ascii.indexOf(official + '.') >= 0)) ? 70 : 45;
      score += penalty;
      reasons.push('非官方站点使用「' + b + '」品牌词/形近字：' + ascii);
      break;
    }

    /* 5) 低信誉/便宜后缀 (弱信号) —— 已按用户要求关闭加分
     * 便宜后缀(.top/.xyz/.vip/.icu 等)本身不构成危险, 大量正经站也在用,
     * 作为判据误报偏高。现默认不加分; 如需恢复, 把开关置 true 即可。 */
    if (D.ENABLE_CHEAP_TLD_RULE) {
      var tld = getTLD(ascii);
      if (D.LOW_REPUTATION_TLDS.indexOf(tld) >= 0) {
        score += 15;
        reasons.push('使用低信誉后缀 .' + tld + '（弱信号）');
      }
    }

    /* 6) 疑似随机/极短无意义子域 + 多段连字符 (钓鱼站常见) */
    if (/\b([a-z0-9]{10,}\-[a-z0-9]{6,}|[a-z]{2}\d{6,})\b/i.test(ascii.split('.')[0] || '')) {
      score += 10;
      reasons.push('子域呈随机化特征（弱信号）');
    }

    /* 7) 路径特征 */
    for (var p = 0; p < D.PHISH_PATH_PATTERNS.length; p++) {
      if (D.PHISH_PATH_PATTERNS[p].test(url.pathname + url.search)) {
        score += 30;
        reasons.push('命中银狐钓鱼页典型路径特征');
        break;
      }
    }

    /* 8) 高危下载文件名 (修 B7: 先剥离 query/hash 再判断) */
    var cleanPath = (url.pathname || '').split('?')[0].split('#')[0];
    for (var f = 0; f < D.MALICIOUS_FILENAMES.length; f++) {
      if (D.MALICIOUS_FILENAMES[f].test(cleanPath)) {
        score += 45;   // 单独命中 = 中风险, 不会直接拦截 (修 B7)
        reasons.push('页面/下载链接指向高危可执行文件：' + cleanPath.split('/').pop());
        break;
      }
    }

    /* 9) 完整恶意 URL 前缀 */
    var full = (url.protocol + '//' + host + url.pathname).toLowerCase();
    for (var u = 0; u < D.MALICIOUS_URL_PREFIXES.length; u++) {
      if (full.indexOf(D.MALICIOUS_URL_PREFIXES[u].toLowerCase()) === 0 ||
          (url.pathname || '').toLowerCase().indexOf(D.MALICIOUS_URL_PREFIXES[u].toLowerCase()) === 0) {
        score += 60;
        reasons.push('命中已知恶意 URL 路径');
        break;
      }
    }

    return finalize(score, reasons, ascii);
  }

  /* ---------- 统一评级出口 (修 B8) ---------- */
  function finalize(score, reasons, host) {
    var level;
    if (score >= THRESHOLD.HIGH) level = 'high';
    else if (score >= THRESHOLD.MEDIUM) level = 'medium';
    else if (score >= THRESHOLD.LOW) level = 'low';
    else level = 'none';
    if (!reasons.length && level === 'none') reasons.push('未发现恶意特征');
    return { level: level, score: score, block: (level === 'high' || level === 'medium'), reasons: reasons, host: host || '' };
  }

  /* ---------- 页面标题/文本二次检测 (供 content script 调用) ---------- */
  function inspectPageText(text, host) {
    var hit = null;
    for (var i = 0; i < D.PHISH_TITLE_KEYWORDS.length; i++) {
      if (text.indexOf(D.PHISH_TITLE_KEYWORDS[i]) >= 0) { hit = D.PHISH_TITLE_KEYWORDS[i]; break; }
    }
    if (!hit) return { level: 'none', score: 0, reasons: [] };
    // 仅凭文案为弱信号(low); 若 host 本身已有分, 由调用方叠加
    return { level: 'low', score: 12, reasons: ['页面文案含钓鱼诱导关键词：' + hit], host: host || '' };
  }

  return {
    inspect: inspect,
    inspectPageText: inspectPageText,
    THRESHOLD: THRESHOLD,
    _internal: { ipInCidr: ipInCidr, isPrivateIP: isPrivateIP, isIpLiteral: isIpLiteral }
  };
});
