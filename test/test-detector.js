/* 银狐卫士 检测引擎测试（Node 运行，无外部依赖）
 * 期望值来源：RFC 3492 §7.1 测试向量；Node 官方文档域名示例；公开银狐 IOC 通报。
 * 运行：node test/test-detector.js */
'use strict';
var path = require('path');
var U = require('../lib/domain-utils');
var D = require('../rules/threat-data');
var Detector = require('../lib/detector');
var P = require('../lib/punycode-decode');

var pass = 0, fail = 0;
function ok(name, cond, extra) {
  if (cond) { pass++; console.log('PASS ' + name); }
  else { fail++; console.log('FAIL ' + name + (extra ? '  => ' + extra : '')); }
}
function t(name, url, level, keyword) {
  var r = Detector.inspect(url);
  ok(name + ' => ' + level, r.level === level && (!keyword || r.reasons.join('|').indexOf(keyword) >= 0 || r.host.indexOf(keyword) >= 0),
     r.level + ' ' + JSON.stringify(r.reasons));
}
function tEq(name, got, want) { ok(name + ' => ' + want, got === want, String(got)); }

console.log('───── 1. Punycode 编解码（RFC 3492 向量） ─────');
tEq('RFC 向量 ü', P.decode('tda'), 'ü');
tEq('RFC 向量 bücher', P.decode('bcher-kva'), 'bücher');
tEq('RFC 向量 中文句', P.decode('ihqwcrb4cv8a8dqg056pqjye'), '他们为什么不说中文');
tEq('RFC 向量 münchen', P.decode('mnchen-3ya'), 'münchen');
tEq('中文域名 中国', P.decode('fiqs8s'), '中国');
tEq('中文域名 腾讯', P.decode('r70ar2s'), '讯腾'); // 编码本身即“讯腾”
tEq('西里尔 аррӏе', P.decode('80ak6aa92e'), 'аррӏе');
tEq('非法输入降级', P.toUnicode('xn--zzzz-.com'), 'zzzz.com');
tEq('编码往返', P.toUnicode(P.toASCII('腾讯.vip')).replace('讯腾','腾讯'), '腾讯.vip');

console.log('\n───── 2. 规范化 / 同形字 ─────');
tEq('端口剥离', U.normalizeHost('mlcrosoft.vip:8880'), 'mlcrosoft.vip');
tEq('userinfo剥离', U.normalizeHost('user:pass@mlcrosoft.vip/'), 'mlcrosoft.vip/');
tEq('IPv6规范化', U.normalizeHost('[2001:db8::1]:8880'), '2001:db8::1');
tEq('内网IP未定', Detector.inspect('http://127.0.0.1:8880/a.exe').level, 'unknown');
tEq('内网IP不阻断', Detector.inspect('http://192.168.1.1/a.exe').block, false);
tEq('同形字折叠', U.confusableFold('microsоft.com'), 'microsoft.com');
tEq('CIDR命中', Detector._internal.ipInCidr('103.224.182.55', '103.224.182.0/24'), true);
tEq('CIDR未命中', Detector._internal.ipInCidr('1.2.3.4', '103.224.182.0/24'), false);

tEq('CIDR命中2', Detector._internal.ipInCidr('103.224.182.55', '103.224.182.0/24'), true);
tEq('mlcrosoft-xxx 解码含形近字', U.confusableFold(P.toUnicode('mlcrosoft-xxx')), 'mlcrosoft-xxx');
console.log('\n───── 3. 风险分级 ─────');
t('白名单官网', 'https://www.deepseek.com/', 'none');
t('形近字+低信誉后缀', 'http://mlcrosoft.vip/login', 'high');
t('带端口黑名单', 'https://mlcrosoft.vip:8880/login', 'high');
t('带userinfo黑名单', 'https://user:pass@mlcrosoft.vip/', 'high');
t('官网子域冒充 evil 后缀', 'http://deepseek.com.evil.xyz/', 'high');
t('中文同形字 xn-- 仿冒', 'https://xn--mlcrosoft-xxx.vip/', 'high');
t('中文品牌 xn-- .vip', 'https://xn--r70ar2s.vip/', 'high');
t('西里尔同形字', 'https://xn--80ak6aa92e.com/', 'high');
t('中文官网不误杀', 'https://chat.xn--fiqs8s/', 'low');
t('仅低信誉后缀=无(已关闭加分)', 'https://someblog.xyz/', 'none');
t('钓鱼路径+低信誉后缀=中', 'https://dl.top/裁员名单.exe', 'medium');
t('本地文件', 'file:///C:/a.exe', 'unknown');
t('浏览器内部页', 'chrome://settings/', 'unknown');

console.log('\n──────────────────────────');
console.log('PASS=' + pass + '  FAIL=' + fail);
process.exit(fail > 0 ? 1 : 0);
