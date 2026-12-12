---
title: 第 6 周

---

前置阅读材料：

- [PortSwigger - Web cache poisoning](https://portswigger.net/web-security/web-cache-poisoning)：缓存投毒教材本体，重点看缓存键（cache key）与 unkeyed input 的关系
- [PortSwigger - HTTP Host header attacks](https://portswigger.net/web-security/host-header)：Host 头教材本体，先读“利用”与“绕过校验”两节

参考阅读材料：

- [OWASP WSTG - Web Cache Poisoning](https://wstg.owasp.org/latest/06-Configuration_and_Deployment_Management/14-Web_Cache_Poisoning/)
- [OWASP WSTG - Host Header Injection](https://wstg.owasp.org/latest/11-Injection/21-Host_Header_Injection)

拓展材料：

- 本站速查表-[身份认证失效（A07）](../cheatsheet/26-a07-auth-failures.md)：Host 头污染密码重置链接的典型形态
- 本站速查表-[云上安全渗透测试](../cheatsheet/34-cloud-pentest.md)：`X-Forwarded-Host` 指向 `169.254.169.254` 的利用，和 week4 的 SSRF 接得上
- [PortSwigger Research - Practical Web Cache Poisoning](https://portswigger.net/research/practical-web-cache-poisoning)：Kettle 2018 年的原始研究，缓存投毒就是这篇带火的
- [PortSwigger Research - Web Cache Entanglement](https://portswigger.net/research/gotta-cache-em-all)：把缓存投毒从“反射一个参数”推进到“缓存响应里的任意片段”
- [Param Miner](https://github.com/PortSwigger/param-miner)：Burp 插件，用来找 unkeyed 参数与缓存键差异，实验里几乎必备
- [OWASP Cheat Sheet - HTTP Headers](https://cheatsheetseries.owasp.org/cheatsheets/HTTP_Headers_Cheat_Sheet.html)：防御视角，看缓存与 Host 相关头应该怎么处理

实验內容：

- Web Cache Poisoning（web 缓存投毒）：13个实验
- HTTP Host Header Attacks（HTTP 主机头攻击）：7个实验

缓存投毒可以联系 week1 中的反向代理、DMZ 思考：week1 讲过 DMZ 只放必要端口、后端默认拒绝，而缓存是横在用户和源站之间的“又一个前端”——它按 URL 键取响应，源站按参数生成响应，两边对“同一个资源”的理解一旦不一致，就能把带攻击者内容的响应存进缓存，让所有访问者都拿到。区别在于影响面：前几周的漏洞大多打一个用户，缓存投毒是把“一个人的响应”变成“所有人的响应”，所以它常被归到关键级。

Host 头可以联系 week2 中的密码重置流程、week4 中的 SSRF 思考：Host 是 HTTP/1.1 里唯一必填的请求头，应用经常拿它拼绝对 URL（密码重置链接、跳转、SSO 回调），可控 Host 就等于可控链接指向；再往前一步，把 `X-Forwarded-Host` 指向云元数据地址，就是 week4 那种 SSRF。实验里还要记住一点：真正能被利用的往往不是 `Host` 本身，而是前端不校验、后端却信任的 `X-Forwarded-Host`、`X-Host`、`Forwarded` 这些同名异姓的头——前端改了 `Host`，不代表它把其他的也改了。