---
title: 第 5 周

---

前置阅读材料：

- [PortSwigger - HTTP request smuggling](https://portswigger.net/web-security/request-smuggling)：走私教材本体，先把 CL.TE、TE.CL、TE.TE 三节读完再动手
- [PortSwigger - Server-side template injection](https://portswigger.net/web-security/server-side-template-injection)：SSTI 教材本体，重点看引擎识别与利用构造两节

参考阅读材料：

- [OWASP WSTG - HTTP Request Smuggling](https://wstg.owasp.org/latest/11-Injection/15-HTTP_Request_Smuggling)
- [OWASP WSTG - Server-side Template Injection](https://wstg.owasp.org/latest/11-Injection/17-Server-side_Template_Injection)
- [OWASP Cheat Sheet - Input Validation](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html)：防御视角。SSTI 的正解是不把用户输入拼进模板源码，输入校验只是兜底

拓展材料：

- 本站速查表-[模板注入 SSTI 全技巧](../cheatsheet/17-ssti.md)：各引擎探测 Payload、Jinja2 类链、沙箱绕过
- 本站速查表-[WAF 绕过全技巧](../cheatsheet/20-waf-bypass.md)：第 7.2 节的请求走私绕过 ModSecurity，可以顺带看看“WAF 也是一个前端”
- 本站速查表-[Web 基础与 HTTP 协议安全](../cheatsheet/01-web-basics-http.md)：报文结构与分块传输，是理解走私的地基
- [HackTricks - HTTP Request Smuggling](https://hacktricks.wiki/pentesting-web/http-request-smuggling/)：走私变形与工具用法合集
- [HackTricks - SSTI](https://hacktricks.wiki/pentesting-web/ssti-server-side-template-injection/)：按引擎整理，覆盖面比靶场广
- [PortSwigger Research - HTTP Desync Attacks](https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn)：Kettle 的原始研究，解释了这类漏洞在真实环境里的影响
- [tplmap](https://github.com/epinna/tplmap)：SSTI 版的 sqlmap，检测与利用一体

实验內容：

- HTTP Request Smuggling（HTTP 请求走私）：22个实验
- Server-Side Template Injection（SSTI）：服务端模板注入，7个实验

请求走私可以联系 week1 中的反向代理、week3 中的访问控制思考：week1 讲过前端代理与后端对路径规范化理解不一致（`..;/`、双写编码）会把请求转到不该去的地方，走私是同一件事在协议层的版本——前端按 `Content-Length` 切、后端按 `Transfer-Encoding` 切，残留的字节就成了下一个请求的开头；而它最经典的收益，正是 week3 里那种绕过前端校验、直接摸到 `/admin` 的越权。另外要记住，WAF、CDN、负载均衡都只是“另一个前端”，它们和后端对同一段字节的理解同样可能不一致。

SSTI 可以联系 week2 的命令注入、week4 的 XXE 思考：三者都是“让解析器把数据当成代码”，命令注入把输入送进 Shell，XXE 把实体送进 XML 解析器，SSTI 把输入送进模板引擎，最后一跳通常都是命令执行。它和 XSS 只差一层位置关系：XSS 在浏览器里跑 JS，SSTI 在服务端跑模板语言。所以判断标准只有一条——模板源码里拼进了用户输入，就等于把代码执行权交了出去。