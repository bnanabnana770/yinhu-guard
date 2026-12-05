/* ============================================================
 * content.js — 页面文案二次检测 + 高危下载点击拦截
 * ------------------------------------------------------------
 * 修复:
 *  [B13] 旧版在 SPA 路由切换时不重新检测 -> 用 MutationObserver 限频重扫
 *  [B14] 扫描整页 innerText 过长导致卡顿 -> 截断前 4000 字符
 *  [B15] 下载拦截未覆盖 <a download> 与右键另存为 -> 补充捕获阶段拦截
 * ============================================================ */
(function () {
  'use strict';

  var lastUrl = location.href;
  var scanned = false;

  function getText() {
    var t = (document.body && document.body.innerText) || '';
    var title = document.title || '';
    return (title + '\n' + t).slice(0, 4000);
  }

  function report(text) {
    try {
      chrome.runtime.sendMessage(
        { type: 'checkPageText', url: location.href, text: text },
        function () { void 0; }
      );
    } catch (e) {}
  }

  function scanOnce() {
    if (scanned) return;
    scanned = true;
    report(getText());
  }

  // 首次扫描
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function () { setTimeout(scanOnce, 300); });
  } else {
    setTimeout(scanOnce, 300);
  }

  // [B13] SPA 路由变化重扫 (限频)
  var timer = null;
  try {
    var mo = new MutationObserver(function () {
      if (timer) return;
      timer = setTimeout(function () {
        timer = null;
        if (location.href !== lastUrl) {
          lastUrl = location.href;
          scanned = false;
          scanOnce();
        }
      }, 800);
    });
    mo.observe(document.documentElement, { childList: true, subtree: true });
  } catch (e) {}

  /* ---------- 高危下载拦截 (捕获阶段, 早于页面脚本) ---------- */
  function isDangerous(href) {
    if (!href) return false;
    var clean = href.split('?')[0].split('#')[0].toLowerCase();
    return /\.(exe|scr|com|pif|bat|cmd|vbs|ps1|hta|chm|iso|img|jar|lnk|url)$/.test(clean);
  }

  function onDownEvent(e) {
    var a = e.target && e.target.closest ? e.target.closest('a') : null;
    if (!a) return;
    var href = a.getAttribute('href') || '';
    if (!isDangerous(href)) return;
    var ok = confirm('银狐卫士：该文件为可执行文件，存在木马风险，确定要下载吗？\n\n' + href.split('/').pop());
    if (!ok) {
      e.preventDefault();
      e.stopPropagation();
      return false;
    }
  }

  document.addEventListener('click', onDownEvent, true);
  document.addEventListener('auxclick', onDownEvent, true);   // 中键/右键新开
  document.addEventListener('contextmenu', function (e) {
    var a = e.target && e.target.closest ? e.target.closest('a') : null;
    if (a && isDangerous(a.getAttribute('href') || '')) {
      var ok = confirm('银狐卫士：该链接为可执行文件，右键另存为可能存在木马风险，继续吗？');
      if (!ok) { e.preventDefault(); return false; }
    }
  }, true);
})();
