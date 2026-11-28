---
title: 第 4 周

---

前置阅读材料：

- [HTB Academy-Web Attacks 模组](https://academy.hackthebox.com/course/preview/web-attacks)：包含 XXE 注入章节，作为 XXE 实验的阅读材料
- [HTB Academy-Web Service & API Attacks 模组](https://academy.hackthebox.com/course/preview/web-service--api-attacks)：包含 SSRF 与 XXE 章节，API 场景视角。可能会因为收费无法阅读，只看 PortSwigger 本站的內容也可以满足需求

参考阅读材料：

- [OWASP WSTG - Server-Side Request Forgery](https://wstg.owasp.org/latest/11-Injection/18-Server-Side_Request_Forgery/)
- [OWASP WSTG - XML Injection](https://wstg.owasp.org/latest/11-Injection/06-XML_Injection/)
- [OWASP Cheat Sheet - SSRF Prevention](https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html)：防御视角看 SSRF 应该怎么防，防御清单就是绕过手法的反面
- [OWASP Cheat Sheet - XML External Entity Prevention](https://cheatsheetseries.owasp.org/cheatsheets/XML_External_Entity_Prevention_Cheat_Sheet.html)：XXE 的防御大概率只是改一行配置，所以它至今还在出现

拓展材料：

- 本站速查表-[SSRF](../cheatsheet/15-ssrf.md)：SSRF（OWASP A10）手法速查
- 本站速查表-[XXE](../cheatsheet/16-xxe.md)：XXE 手法速查
- 本站速查表-[云上安全渗透测试](../cheatsheet/34-cloud-pentest.md)：SSRF 打云元数据的后续利用
- [HackTricks - SSRF](https://hacktricks.wiki/pentesting-web/ssrf-server-side-request-forgery/)：SSRF 绕过手法合集，覆盖面比靶场广得多
- [HackTricks - XXE](https://hacktricks.wiki/pentesting-web/xxe-xee-xml-external-entity.html)：XXE 利用手法合集
- [PayloadsAllTheThings - Server Side Request Forgery](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/Server%20Side%20Request%20Forgery)：SSRF Payload 字典
- [PayloadsAllTheThings - XXE Injection](https://github.com/swisskyrepo/PayloadsAllTheThings/tree/master/XXE%20Injection)：XXE Payload 字典，可以直接拿去做 Intruder 的字典

实验內容：

- Server-Side Request Forgery（SSRF）：服务端请求伪造，7个实验
- XML External Entity Injection（XXE）：XML 外部实体注入，9个实验

SSRF 可以联系 week1 中的企业网络拓扑思考：week1 讲过反向代理的 proxy_pass 指向用户可控地址就是 SSRF，也讲过云上环境从 SSRF 打 169.254.169.254 拿实例凭据。前几周的漏洞都是让服务器“读、执行不该碰的内容”，SSRF 是让服务器“连不该连的地方”——你的浏览器在公网，而服务器本身就在内网里，SSRF 是借服务器的位置去打内网，从 Web 面打到网络面。

XXE 可以同时联系 week1 中的文件包含和本周的 SSRF 思考：同样是读服务器上的文件，文件包含走的是 include，XXE 走的是 XML 解析器；同样是访问内网，XXE 的外部实体也常被当作 SSRF 的载体。理解了这两条联动，这两个漏洞就不是孤立的知识点了。
