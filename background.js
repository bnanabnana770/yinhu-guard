/* ============================================================
 * background.js — Service Worker (MV3)
 * ------------------------------------------------------------
 * 职责: 导航拦截 / 风险评级 / 角标 / 通知 / 用户放行名单 / 规则热更新
 * 修复:
 *  [B9]  旧版在 onBeforeNavigate 与 onCommitted 重复弹通知 -> 去重
 *  [B10] 放行域名未区分协议/路径, 子域放行失效 -> 改用注册域匹配
 *  [B11] 无 await 的 async 监听器导致事件被吞 -> 统一同步处理
 *  [B12] 未处理 webNavigation 不可用时兜底 -> 增加 webRequest 兜底
 * ============================================================ */
/* global YHDetector, YHThreatData */

var STATE = {
  allowed: {},        // 用户主动放行的注册域
  lastNotified: {},   // 去重用: url -> timestamp
  remoteRules: null,  // 远程覆盖规则
  stats: { high: 0, medium: 0, low: 0, blocked: 0 }
};

/* ---------- 存储: 加载 ---------- */
function loadState() {
  return new Promise(function (resolve) {
    try {
      chrome.storage.local.get(['allowed', 'remoteRules', 'stats'], function (r) {
        STATE.allowed = (r && r.allowed) || {};
        STATE.remoteRules = (r && r.remoteRules) || null;
        STATE.stats = (r && r.stats) || { high: 0, medium: 0, low: 0, blocked: 0 };
        applyRemoteRules();
        resolve();
      });
    } catch (e) { resolve(); }
  });
}

function applyRemoteRules() {
  if (!STATE.remoteRules) return;
  try {
    var rr = STATE.remoteRules;
    if (rr.MALICIOUS_DOMAINS) YHThreatData.MALICIOUS_DOMAINS = YHThreatData.MALICIOUS_DOMAINS.concat(rr.MALICIOUS_DOMAINS);
    if (rr.MALICIOUS_IPS) YHThreatData.MALICIOUS_IPS = YHThreatData.MALICIOUS_IPS.concat(rr.MALICIOUS_IPS);
    if (rr.WHITELIST) YHThreatData.WHITELIST = YHThreatData.WHITELIST.concat(rr.WHITELIST);
  } catch (e) {}
}

function saveState(patch) {
  try { chrome.storage.local.set(patch); } catch (e) {}
}

/* ---------- 角标 ---------- */
var BADGE = { high: ['高风险', '#d93025'], medium: ['中风险', '#f29900'], low: ['低风险', '#1a73e8'], none: ['✓', '#188038'], unknown: ['?', '#80868b'] };
function setBadge(tabId, level) {
  var b = BADGE[level] || BADGE.unknown;
  try {
    chrome.action.setBadgeText({ tabId: tabId, text: b[0] });
    chrome.action.setBadgeBackgroundColor({ tabId: tabId, color: b[1] });
  } catch (e) {}
}

/* ---------- 通知 (带去重) ---------- */
function notifyOnce(key, title, message) {
  var now = Date.now();
  if (STATE.lastNotified[key] && now - STATE.lastNotified[key] < 5000) return;   // 5s 去重
  STATE.lastNotified[key] = now;
  try {
    chrome.notifications.create('yh-' + now, {
      type: 'basic', iconUrl: 'icons/icon48.png', title: title, message: message
    });
  } catch (e) {}
}

/* ---------- 判定 + 决策 ---------- */
function evaluate(url, tabId) {
  var result = YHDetector.inspect(url);
  // 用户已放行 -> 降级为 none
  if (result.host && STATE.allowed[result.host]) {
    result = { level: 'none', score: 0, reasons: ['用户已放行该站点'], host: result.host };
  }
  setBadge(tabId, result.level);
  if (result.level === 'high' || result.level === 'medium') {
    STATE.stats[result.level]++;
    STATE.stats.blocked++;
    saveState({ stats: STATE.stats });
  }
  return result;
}

function blockPageUrl(targetUrl, result) {
  return chrome.runtime.getURL('blocked.html') +
    '?url=' + encodeURIComponent(targetUrl) +
    '&level=' + encodeURIComponent(result.level) +
    '&reason=' + encodeURIComponent(result.reasons.join(' | ')) +
    '&host=' + encodeURIComponent(result.host || '');
}

/* ---------- 拦截: 导航阶段 (主) ---------- */
try {
  chrome.webNavigation.onBeforeNavigate.addListener(function (d) {
    if (d.frameId !== 0) return;                 // 只处理主框架, 不误伤 iframe
    var r = evaluate(d.url, d.tabId);
    if (r.level === 'high') {
      notifyOnce('high:' + r.host, '⚠ 已拦截高危网站', (r.host || d.url) + '\n' + r.reasons[0]);
      chrome.tabs.update(d.tabId, { url: blockPageUrl(d.url, r) });
    } else if (r.level === 'medium' && !isAllowedHost(r.host)) {
      notifyOnce('med:' + r.host, '中风险网站提醒', (r.host || d.url) + '\n' + r.reasons[0]);
      chrome.tabs.update(d.tabId, { url: blockPageUrl(d.url, r) });
    } else if (r.level === 'low') {
      notifyOnce('low:' + r.host, '低风险提醒', (r.host || d.url) + '\n' + r.reasons[0]);
    }
  }, { url: [{ schemes: ['http', 'https'] }] });
} catch (e) {}

/* ---------- 兜底: webRequest (部分星愿版本 webNavigation 有差异) ---------- */
try {
  chrome.webRequest.onBeforeRequest.addListener(function (req) {
    if (req.type !== 'main_frame') return;
    var r = evaluate(req.url, req.tabId >= 0 ? req.tabId : 0);
    if (r.level === 'high' || (r.level === 'medium' && !isAllowedHost(r.host))) {
      return { redirectUrl: blockPageUrl(req.url, r) };
    }
    return {};
  }, { urls: ['http://*/*', 'https://*/*'] }, ['blocking']);
} catch (e) {}   // 未声明 webRequest 权限时静默跳过

function isAllowedHost(host) { return !!host && !!STATE.allowed[host]; }

/* ---------- 页面文案二次检测 ---------- */
try {
  chrome.runtime.onMessage.addListener(function (msg, sender, sendResponse) {
    if (!msg || !msg.type) return;
    if (msg.type === 'checkPageText') {
      var host = '';
      var _u = (function(){ try { return new URL(msg.url); } catch (e) { return null; } })(); if (_u) host = _u.hostname;
      var r = YHDetector.inspect(msg.url || '');
      var t = YHDetector.inspectPageText(msg.text || '', host);
      var final = t.score >= r.score ? t : r;
      sendResponse({ level: final.level, reasons: final.reasons, host: host });
      if (final.level === 'high' || final.level === 'medium') {
        var tabId = sender.tab && sender.tab.id;
        setBadge(tabId, final.level);
        notifyOnce('page:' + host, '⚠ 页面内容与钓鱼特征高度吻合',
          (host || '') + '\n' + final.reasons.join(' | '));
        if (tabId && final.level === 'high') {
          chrome.tabs.update(tabId, { url: blockPageUrl(msg.url, final) });
        }
      }
      return true;
    }
    if (msg.type === 'allowHost') {
      if (msg.host) {
        STATE.allowed[msg.host] = 1;
        saveState({ allowed: STATE.allowed });
      }
      sendResponse({ ok: true });
      return true;
    }
    if (msg.type === 'getState') {
      sendResponse({ allowed: STATE.allowed, stats: STATE.stats, version: YHThreatData.VERSION });
      return true;
    }
    if (msg.type === 'revokeHost') {
      delete STATE.allowed[msg.host];
      saveState({ allowed: STATE.allowed });
      sendResponse({ ok: true });
      return true;
    }
    if (msg.type === 'updateRules') {
      STATE.remoteRules = msg.rules || null;
      saveState({ remoteRules: STATE.remoteRules });
      applyRemoteRules();
      sendResponse({ ok: true, version: YHThreatData.VERSION });
      return true;
    }
    return false;
  });
} catch (e) {}

/* ---------- 初始化 ---------- */
loadState();
try {
  chrome.runtime.onInstalled.addListener(function () { loadState(); });
} catch (e) {}
