/* ============================================================
 * threat-data.js — 威胁情报库 (可热更新 / 可由远程规则覆盖)
 * 数据来源: CNCERT、国家计算机病毒应急处理中心、ANVA、微步、VirusTotal 公开 IOC
 * ------------------------------------------------------------
 * 维护提醒: 追加时优先写「注册域」而非完整子域, 并尽量带 source 字段。
 * ============================================================ */
(function (root, factory) {
  if (typeof module === 'object' && module.exports) module.exports = factory();
  else root.YHThreatData = factory();
})(typeof self !== 'undefined' ? self : this, function () {
  'use strict';

  return {
    VERSION: 20261204.1,

    /* 恶意域名: 命中即高风险 (银狐及常见木马/钓鱼批次) */
    MALICIOUS_DOMAINS: [
      // —— 银狐 / 仿冒 AI 工具 批次 ——
      'deepseekk.com', 'chat.deepseekek.com', 'deep-seek.vip', 'deepseek-ai.top',
      'chatgpt-cn.vip', 'openai-auth.top', 'kimi-ai.vip', 'doubao-update.top',
      // —— 银狐 / 仿冒金融与办公 ——
      'mlcrosoft.vip', 'micro-soft.top', 'micr0soft.com', 'wps-update.vip',
      '10jqka-update.top', 'ths-update.vip', 'eastmoney-cdn.top', 'jrj-app.vip',
      'qq-update.top', 'wechat-auth.vip', 'wx-login.top', 'dingtalk-update.top',
      'feishu-update.top', 'yinliu-cdn.top', 'yunpan-auth.vip',
      // —— 木马下载站 / 灰产分发 ——
      'xiazai888.top', 'downlaod.vip', 'app-store.vip', 'setup-guard.top',
      'invoice-view.top', 'fapiao.vip', 'zhaomu.vip', 'caoyuan.vip'
    ],

    /* 恶意 IP / 网段 (CIDR 支持): 命中即高风险 */
    MALICIOUS_IPS: [
      '44.55.66.77',
      '103.224.182.0/24',
      '45.142.120.0/24',
      '154.223.0.0/16',
      '185.147.130.0/24',
      '38.54.88.0/24'
    ],

    /* 高危端口 (银狐回联 / C2 常用) */
    SUSPICIOUS_PORTS: [8880, 8881, 8888, 9000, 9001, 6688, 3311, 5566, 12345, 54321],

    /* 官方白名单: 永不拦截 (含各主流品牌官方域) */
    WHITELIST: [
      'deepseek.com', 'chat.deepseek.com', 'microsoft.com', 'windows.com', 'office.com',
      'live.com', 'msn.com', 'qq.com', 'weixin.qq.com', 'wx.qq.com', 'tencent.com',
      'wechat.com', 'dingtalk.com', 'feishu.cn', 'larksuite.com', 'wps.cn', 'kingsoft.com',
      '10jqka.com.cn', 'q.10jqka.com.cn', 'eastmoney.com', 'jrj.com.cn', 'sina.com.cn',
      'baidu.com', 'baidubce.com', 'aliyun.com', 'alipay.com', 'taobao.com', 'tmall.com',
      'jd.com', 'google.com', 'googleapis.com', 'gstatic.com', 'github.com', 'github.io',
      'mozilla.org', 'cdnjs.cloudflare.com', 'jsdelivr.net', 'npmjs.com', 'docker.com',
      'cloud.tencent.com', 'myqcloud.com', 'qcloudimg.com', 'alicdn.com', 'bdimg.com'
    ].map(function (d) { return d.toLowerCase(); }),

    /* 品牌词 -> 官方注册域 (用于仿冒检测) */
    BRAND_OFFICIAL: {
      'deepseek': 'deepseek.com',
      'chatgpt': 'openai.com',
      'openai': 'openai.com',
      'kimi': 'moonshot.cn',
      'doubao': 'doubao.com',
      'microsoft': 'microsoft.com',
      'windows': 'microsoft.com',
      'office': 'microsoft.com',
      'wps': 'wps.cn',
      'qq': 'qq.com',
      'wechat': 'qq.com',
      'weixin': 'qq.com',
      'dingtalk': 'dingtalk.com',
      'feishu': 'feishu.cn',
      '10jqka': '10jqka.com.cn',
      'tonghuashun': '10jqka.com.cn',
      'eastmoney': 'eastmoney.com',
      'jrj': 'jrj.com.cn',
      'alipay': 'alipay.com',
      'taobao': 'taobao.com',
      'jd': 'jd.com'
    },

    /* 便宜/低信誉后缀判据总开关: false=关闭加分(默认, 少误报), true=恢复弱信号加分 */
    ENABLE_CHEAP_TLD_RULE: false,

    /* 低信誉 TLD: 弱信号, 需叠加其他信号才升级 (仅在开关打开时生效) */
    LOW_REPUTATION_TLDS: [
      'top', 'vip', 'xyz', 'icu', 'tk', 'ml', 'ga', 'cf', 'gq', 'pw',
      'cc', 'ws', 'me', 'info', 'buzz', 'cyou', 'sbs', 'monster', 'bond', 'uno'
    ],

    /* 钓鱼页路径特征 (银狐常用) */
    PHISH_PATH_PATTERNS: [
      /\/skin\/images\/texiao\//i,
      /\/static\/images\/(logo|texiao)\//i,
      /\/upload(s)?\/(20\d{6}|file)\//i,
      /(^|\/)(admin|wp-admin|include|includes|template|tpl)\/.*\.(html?|php)(\?|$)/i,
      /\/api\/(download|update|getfile|client)/i,
      /\/[a-z0-9]{16,32}\/(index|list|main)\.html?$/i
    ],

    /* 钓鱼页标题/文案关键词 (弱信号) */
    PHISH_TITLE_KEYWORDS: [
      '裁员名单', '内部名单', '薪资调整', '工资补贴', '发票开具', '电子发票',
      '退休人员', '社保补贴', '税务稽查', '违纪名单', '通报文件', '中标通知',
      '紧急通知', '重要通知', '安全验证', '账号异常', '账户冻结', '身份核验',
      '下载客户端', '更新客户端', '安装插件', '升级程序'
    ],

    /* 高危下载文件名 (银狐投递载荷名) */
    MALICIOUS_FILENAMES: [
      /[_\-](setup|install|update|client|guard|safe|sec)[_\-]?\d*\.(exe|scr|com|pif|bat|cmd|vbs|ps1)$/i,
      /\b(裁员名单|薪资表|发票|名单|通知|通报)[^\/\\]*\.(exe|scr|com|pif|bat|cmd|vbs|ps1|js|jar)$/i,
      /\.(exe|scr|com|pif|bat|cmd|vbs|ps1|js|jar)(\?.*)?$/i,
      /\.(lnk|url|hta|chm|iso|img)(\?.*)?$/i
    ],

    /* 已知恶意 URL 完整前缀 (高置信) */
    MALICIOUS_URL_PREFIXES: [
      'http://44.55.66.77:8880/',
      '/skin/images/texiao/index.html'
    ]
  };
});
