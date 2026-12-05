/* popup.js — 弹窗逻辑 */
(function () {
  'use strict';
  var LABEL = { high: '高风险 · 已阻断', medium: '中风险 · 已警告', low: '低风险 · 已放行提示', none: '无风险', unknown: '未定 · 无法判断' };
  var host = '';

  function render(result) {
    var lv = result.level || 'unknown';
    var el = document.getElementById('level');
    el.textContent = LABEL[lv] || LABEL.unknown;
    el.className = 'level ' + lv;
    host = result.host || '';
    document.getElementById('host').textContent = host ? '域名：' + host : '';
    var ul = document.getElementById('reasons');
    ul.innerHTML = '';
    (result.reasons || []).forEach(function (r) {
      var li = document.createElement('li'); li.textContent = r; ul.appendChild(li);
    });
  }

  function refresh() {
    chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
      var url = tabs[0] && tabs[0].url;
      if (!url) { render({ level: 'unknown', reasons: ['无法获取当前标签页地址'] }); return; }
      render(YHDetector.inspect(url));
    });
    chrome.runtime.sendMessage({ type: 'getState' }, function (s) {
      if (!s) return;
      document.getElementById('ver').textContent = '规则库 v' + s.version;
      document.getElementById('s-high').textContent = s.stats.high || 0;
      document.getElementById('s-medium').textContent = s.stats.medium || 0;
      document.getElementById('s-low').textContent = s.stats.low || 0;
      document.getElementById('s-blocked').textContent = s.stats.blocked || 0;
    });
  }

  document.getElementById('rescan').onclick = refresh;
  document.getElementById('allow').onclick = function () {
    if (!host) return;
    chrome.runtime.sendMessage({ type: 'allowHost', host: host }, function () { refresh(); });
  };
  document.getElementById('revoke').onclick = function () {
    chrome.tabs.query({ active: true, currentWindow: true }, function (tabs) {
      var u = tabs[0] && tabs[0].url;
      var h = u ? YHDetector.inspect(u).host : '';
      if (!h) return;
      chrome.runtime.sendMessage({ type: 'revokeHost', host: h }, function () { refresh(); });
    });
  };

  refresh();
})();
