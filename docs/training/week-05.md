---
title: 第 5 周

---

本周两个模块：**HTTP 请求走私**（22 个实验）与 **服务端模板注入 SSTI**（7 个实验）。

前四周的漏洞，大多还能归到“某个参数没过滤干净”。这两周要换一个视角：**同一段输入，被两个解析器理解成了不同的东西**。请求走私是前端代理和后端服务器对“这个请求到哪里结束”理解不一致；SSTI 是模板引擎把“本该是数据”的用户输入当成了“代码”。一个发生在 HTTP 解析层，一个发生在模板语言层，本质是同一种错误——边界没守住。

前置阅读材料：

- [PortSwigger - HTTP request smuggling](https://portswigger.net/web-security/request-smuggling)：请求走私教材本体，先把 CL.TE、TE.CL、TE.TE 三节读完再动手
- [PortSwigger - Server-side template injection](https://portswigger.net/web-security/server-side-template-injection)：SSTI 教材本体，重点读“如何构造利用”和“各引擎差异”两节

参考阅读材料：

- [OWASP WSTG - HTTP Request Smuggling](https://wstg.owasp.org/latest/11-Injection/15-HTTP_Request_Smuggling)：测试视角看走私，包含 CL/TE 组合与检测思路
- [OWASP WSTG - Server-side Template Injection](https://wstg.owasp.org/latest/11-Injection/17-Server-side_Template_Injection)：SSTI 的测试流程与引擎识别
- [OWASP Cheat Sheet - Input Validation](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html)：防御视角。SSTI 的正解是“不把用户输入拼进模板”，输入校验只是兜底

拓展材料：

- 本站速查表-[Web 基础与 HTTP 协议安全](../cheatsheet/01-web-basics-http.md)：报文结构、请求头与分块传输，是理解走私的地基
- 本站速查表-[模板注入 SSTI 全技巧](../cheatsheet/17-ssti.md)：各引擎探测 Payload、Jinja2 类链、沙箱绕过与防御速查
- 本站速查表-[WAF 绕过全技巧](../cheatsheet/20-waf-bypass.md)：第 7.2 节用请求走私绕过 ModSecurity，可以对照着看“WAF 也是一个前端”
- [HackTricks - HTTP Request Smuggling](https://hacktricks.wiki/pentesting-web/http-request-smuggling/)：走私变形与工具用法合集
- [HackTricks - SSTI](https://hacktricks.wiki/pentesting-web/ssti-server-side-template-injection/)：按引擎整理，比靶场覆盖面广
- [PortSwigger Research - HTTP Desync Attacks](https://portswigger.net/research/http-desync-attacks-request-smuggling-reborn)：Kettle 的原始研究，讲清楚这类漏洞为什么在真实环境里影响巨大
- [tplmap](https://github.com/epinna/tplmap)：SSTI 版的 sqlmap，检测与利用一体
- [smuggler](https://github.com/defparam/smuggler)：自动探测 CL.TE / TE.CL 的脚本，理解原理之后再用

实验內容：

- HTTP Request Smuggling：HTTP 请求走私，22 个实验
- Server-Side Template Injection：服务端模板注入，7 个实验

两个模块加起来 29 个实验，比前几周多一些，建议分批推进：

1. 第一批：走私的基础三类（CL.TE / TE.CL / TE.TE）+ 时间延迟检测 + 差分响应确认，再加 SSTI 全部 7 个
2. 第二批：走私的利用类实验（绕过前端校验、抓他人请求、反射型 XSS 放大、缓存投毒、HTTP/2 与浏览器侧 desync）

!!! warning "只在靶场里做"
    请求走私会污染后端共享连接，影响的是**同一台后端上的下一个请求**，也就是别人的流量。本地复现要用自己搭的环境，真实站点上验证约等于拒绝服务加偷别人数据，不要碰。

## 一、请求走私：前端和后端谁说了算

### 1.1 问题的起点：一个请求在哪里结束

浏览器到服务器之间往往不止一跳：CDN、负载均衡、反向代理、WAF，最后才是应用服务器，而应用服务器前面可能还有一层 Nginx。为了性能，前端把多个用户的请求复用同一条后端连接发过去，后端就得自己判断“我从哪读到哪算一个请求”。

HTTP/1.1 给了两种判断方式：

- `Content-Length`：请求体一共多少字节
- `Transfer-Encoding: chunked`：请求体是分块的，每块前面有十六进制长度，`0` 表示结束

规范说两者同时出现时以 `Transfer-Encoding` 为准。但规范是规范，实现是实现——有的服务器不支持请求里的 chunked，有的可以被构造的畸形头“骗”成不支持。于是前端按 CL 切、后端按 TE 切，或者反过来，中间那截残留字节就被后端当成了**下一个请求的开头**。

```
CL.TE：前端认 Content-Length，后端认 chunked

POST / HTTP/1.1
Host: vulnerable-website.com
Content-Length: 13          ← 前端读到第 13 字节，认为请求结束
Transfer-Encoding: chunked  ← 后端按 chunked 解析

0
SMUGGLED
```

后端看到第一个块长度是 `0`，认为请求结束，后面的 `SMUGGLED` 没有归属，就变成了下一个请求的起始字节。前端以为它只转发了一个请求，后端实际在处理一个半。

```
TE.CL：前端认 chunked，后端认 Content-Length

POST / HTTP/1.1
Host: vulnerable-website.com
Content-Length: 3           ← 后端只读 3 字节作为 body
Transfer-Encoding: chunked  ← 前端按 chunked 解析

8
SMUGGLED
0
```

前端解析出 8 字节的块，把整段原样转发；后端只读 3 字节 body（`8\r\n`），剩下的 `SMUGGLED\r\n0\r\n\r\n` 又成了下一个请求的开头。

TE.TE 则更绕一点：两边都支持 chunked，但其中一边能被某种畸形写法（多加空格、`xchunked`、重复头、Tab 分隔等）骗到不解析，效果退化成上面的 CL.TE 或 TE.CL。

### 1.2 怎么检测：先让它超时，再让它出错

走私的检测不靠回显，靠**时间**和**差分**：

- CL.TE 的时间延迟法：把 CL 设得比实际 body 短，后端进入 chunked 解析后会等一个永远不来的块长度字段，响应就会卡住（通常十几秒后超时）
- TE.CL 的时间延迟法：反过来，把 CL 设得比实际 body 多，后端按 CL 等剩余字节，同样卡住
- 差分响应法：把一个“不该被单独处理”的请求前缀塞进去，连发两次，第二次的响应会明显异常（比如本该 200 的请求变成 404 或 400）。第二次异常才是真正被污染的请求

两种方法都要注意：**必须复用同一条 TCP 连接**。Burp Repeater 里用 “Send group in sequence (single connection)” 发送一组请求，否则每次新建连接，后端还没被污染就断开了。

### 1.3 利用阶梯：从“能确认”到“能拿东西”

走私确认之后，收益通常按这个顺序往上走：

1. **绕过前端访问控制**：前端只检查你请求的路径（比如 `/home` 放行），把 `GET /admin` 藏进走私的前缀里，后端处理下一个请求时就当成了管理后台请求
2. **泄露前端重写**：让后端把下一个请求回显出来（搜索框、评论、个人资料页都是常见回显点），能看到前端给你加了哪些头，比如 `X-Forwarded-For`、内部主机名、鉴权头
3. **抓其他用户的请求**：构造前缀，让受害者的下一个请求被当成某个表单的提交内容存到你可见的位置，Cookie、密码、CSRF token 都在里面
4. **放大反射型 XSS**：前缀凑出一个完整的 `<script>` 标签，受害者自己的请求把后半截补完，响应里就出现了可执行的脚本
5. **缓存投毒 / 缓存欺骗**：让缓存层把攻击者的响应存到某个正常的资源路径下，所有访问者都中招
6. **HTTP/2 与浏览器侧 desync**：H2.CL、H2.TE 是“前端说 HTTP/2、后端只能听 HTTP/1”的降级过程引入的；CL.0 是后端干脆不读 body；客户端 desync 则用浏览器自己发起的“合法”请求完成污染

理解顺序比记住 payload 重要：前三步都是“让后端把不属于我的字节当成我的请求”，后面几步只是把这件事实变成具体收益。

### 1.4 实验里最容易卡住的几个点

- **协议版本**：Burp 对支持 HTTP/2 的站点默认用 HTTP/2，走私实验必须手动切回 HTTP/1。位置在 Repeater 的 Inspector → Request attributes
- **Content-Length 自动更新**：Repeater 菜单里把 “Update Content-Length” 关掉，否则你手改的 CL 会被它改回去
- **结尾的 `\r\n\r\n`**：TE.CL 的 chunked body 最后要有完整的 `0\r\n\r\n`，少一个换行后端就判不出结束
- **超时时间**：CL.TE 的延迟可能是 10 秒以上，Repeater 的超时短了会误判成“没反应”
- **靶场是有开关的**：部分实验只对特定路径或特定主机启用走私，先看题目描述再猜

## 二、SSTI：当模板把数据当代码

### 2.1 模板引擎在做什么

模板引擎的职责是把“静态文本 + 表达式”渲染成最终页面。表达式部分是代码，比如 `{{ user.name }}`、`${7*7}`。正常写法是模板固定、数据通过参数传进去；出问题的写法是把用户输入拼进模板源码再渲染：

```python
# 安全：用户输入是数据
render_template("hello.html", name=request.args["name"])

# 危险：用户输入变成了模板源码的一部分
render_template_string("Hello " + request.args["name"])
```

第二种写法里，用户输入 `{{7*7}}`，返回的就是 `49`。这和 SQL 注入是同一个逻辑：**数据被拼进了语法结构**。区别在于后果——SQL 注入拿到的是数据库，SSTI 拿到的是模板引擎所在的运行时，通常就是一次命令执行。

它和 XSS 也要分清：XSS 在浏览器里执行 JS，SSTI 在服务端执行模板语言。两者都可能由“模板拼接”引起，但一个在客户端、一个在服务端，危害量级不一样。

### 2.2 三步识别

1. **找反射点**：搜索结果、用户名、邮件模板预览、报表/PDF 导出、错误页、多语言文案，都是“用户内容进模板”的高发位置
2. **打一道数学题**：依次试 `${7*7}`、`{{7*7}}`、`<%= 7*7 %>`、`#{7*7}`、`{7*7}`，看页面是不是返回 `49`
3. **用差异区分引擎**：`{{7*'7'}}` 在 Jinja2 里是字符串重复，返回 `7777777`；在 Twig 里是数字乘法，返回 `49`。这一步能把引擎族缩小到一两个，后面再按引擎找利用链

| 引擎 | 探测 | 典型利用入口 |
| --- | --- | --- |
| Jinja2（Python / Flask） | `{{7*7}}` → 49；`{{7*'7'}}` → 7777777 | `''.__class__.__mro__[1].__subclasses__()` 找 `os._wrap_close` / `subprocess.Popen` |
| Twig（PHP） | `{{7*7}}`；`{{7*'7'}}` → 49 | `{{['id']\|filter('system')}}`、`_self.env` |
| Freemarker（Java） | `${7*7}` | `<#assign ex="freemarker.template.utility.Execute"?new()>${ex("id")}` |
| Velocity（Java） | `#set($x=7*7)$x` | 反射调用 `Runtime` / `ProcessBuilder` |
| Thymeleaf（Java / Spring） | `${7*7}` | `${T(java.lang.Runtime).getRuntime().exec('id')}`，常见于邮件模板与报表 |
| ERB（Ruby） | `<%= 7*7 %>` | `<%= system('id') %>` |
| Handlebars（Node） | `{{7*7}}` | 原型链与 helper 注入，注意与客户端模板注入区分 |

表只是索引，具体 payload 与过滤绕过看[速查表 17](../cheatsheet/17-ssti.md)。

### 2.3 从表达式到 RCE：Jinja2 的类链

Jinja2 没有直接给 `system()`，但它能访问 Python 对象，而 Python 的对象图是连通的：

```
{{ ''.__class__.__mro__[1].__subclasses__() }}
```

`mro[1]` 是 `object`，`__subclasses__()` 列出当前进程加载的所有子类。在这个列表里找到 `os._wrap_close`（索引每个环境不同，要么数，要么用脚本找），就能顺着 `__init__.__globals__` 拿到 `os` 模块：

```
{{ ''.__class__.__mro__[1].__subclasses__()[INDEX].__init__.__globals__['popen']('id').read() }}
```

Flask 环境里还有几条捷径，本质一样，只是入口不同：`lipsum.__globals__['os']`、`cycler.__init__.__globals__`、`joiner`、`namespace`、`request.application.__globals__`。过滤了 `__class__` 或 `__globals__` 时，用 `|attr('__class__')`、`\x5f\x5fclass\x5f\x5f`、`[]` 下标、字符串拼接构造关键字，都能绕回来。

### 2.4 沙箱不是保险箱

有的实验跑在 Jinja2 的 `SandboxedEnvironment` 里，只能访问白名单属性。这类沙箱的绕过思路是“找一个还能碰到的对象，从它身上爬出去”，比如 `cycler`、`lipsum`、`request` 这类模板全局变量：

```
{{ cycler.__init__.__globals__.os.popen('id').read() }}
```

所以防御不能只靠沙箱：**模板源码不能由用户输入拼接**，这是第一原则；沙箱、禁危险函数、最小权限运行都只是第二层。对 `render_template_string`、`Template(user_input).render()` 这类调用，代码审计里应当直接当高危。

## 三、这两个漏洞和前面几周的关系

- **和 week 1 的反向代理、DMZ**：week 1 讲过 `proxy_pass` 指向用户可控地址就是 SSRF，也讲过 `..;/`、双写编码这类“前端规范化与后端不一致”。请求走私是同一个母题在协议层的版本——前端和后端对“请求边界”的理解不一致
- **和 week 2 的命令注入**：SSTI 的最后一跳通常就是命令执行，Jinja2 的 `os.popen`、ERB 的 `system` 都是例子。两条链在 RCE 处汇合，区别只是入口在模板语言还是 Shell
- **和 week 3 的访问控制**：走私最经典的收益是绕过前端 ACL 访问 `/admin`。前端拦住了浏览器，但拦不住藏在 body 里的那个请求
- **和 week 4 的 XXE、SSRF**：XXE 是 XML 解析器对实体边界的错误处理，SSTI 是模板引擎对“代码 / 数据”边界的错误处理。前四周反复出现的主题是“解析器会按自己的规则办事”，这周把这句话又验证了两遍

## 四、本周产出

做完实验后留两份东西，比打卡截图更有用：

1. **一张字节边界图**：CL.TE 和 TE.CL 各画一次，标出“前端切在哪、后端切在哪、残留字节从哪开始被当成下一个请求”
2. **一条完整的 SSTI 链**：从探测（`{{7*7}}`）到引擎识别，再到 RCE 回显，把每一步的请求和响应贴出来。能复现、能讲清，才算真的会了

打卡照旧：截图 + 一句话结论。