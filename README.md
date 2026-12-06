# booklens — 浏览器书签审计镜

你的书签栏用了十年，里面藏着什么？

**booklens** 是一个只读的浏览器书签审计工具：四类编号判决（BL-01～04）扫出死链面、重复书签、敏感面（内网地址/带凭据的 URL/后台路径/网盘链接）、结构病灶——**只报计数和打码证据，不打印任何完整 URL**。

零依赖 · 单文件 · 全程只读 · 不需要任何磁盘权限。

## 判决体系

| 编号 | 判决 | 说明 |
|---|---|---|
| BL-01 | 死链面 | 格式损坏 / `javascript:` 等内页脚本 / 本地 `file://` 已失效 |
| BL-02 | 重复书签 | 精确重复 + 归一化重复（utm 参数/#锚点/www/http→https 合并后） |
| BL-03 | 敏感面（盲扫） | 内网地址 / URL 带凭据参数 / admin 类后台路径 / 网盘外链——只报计数，证据打码 |
| BL-04 | 结构健康 | 空文件夹 / 无标题书签 / 巨型文件夹（>50 条） |

## 为什么不需要磁盘权限

浏览器书签文件受 macOS 隐私保护（TCC）。booklens **不会**向你要「完全磁盘访问权限」——走零权限路线：

1. 浏览器 → 书签管理器 → 导出书签（HTML 文件）
2. `python3 booklens.py --path ~/Downloads/bookmarks_xxx.html`

导出的 HTML 是标准 Netscape 格式，booklens 原生解析。Chrome/Edge/Brave/Safari 导出格式全部支持；直连浏览器 profile 的路线保留给已授权的场景（被 TCC 拦下时会给出上面的引导，而不是一屏 traceback）。

## 用法

```bash
# 26 项自测（全合成数据，不含任何真实书签）
python3 booklens.py --selftest

# 审计导出的书签 HTML
python3 booklens.py --path ~/Downloads/bookmarks.html

# 列出重复/敏感证据（标题与 URL 全部打码）
python3 booklens.py --path bookmarks.html --verbose

# 公网链接活性探测（仅公网 http(s)；内网地址自动排除，绝不轰击内网）
python3 booklens.py --path bookmarks.html --net --net-limit 300

# 清洗导出：去重 + 去损坏，Netscape 格式可重新导入浏览器（不动原文件）
python3 booklens.py --path bookmarks.html --export clean_bookmarks.html

# 结构化结果
python3 booklens.py --path bookmarks.html --json-path audit.json

# 直连浏览器（自动找 Chrome/Edge/Brave/Safari 的书签文件；TCC 拦截时给出引导）
python3 booklens.py --browser chrome
```

## 归一化去重的口径

判定「同一条书签」时会合并：`utm_*`/`spm`/`fbclid` 等跟踪参数、`#fragment`、结尾 `/`、`www.` 前缀、`http→https`、默认端口。
**带凭据的参数（token/sessionid/api_key…）不会被合并丢弃**——`?token=xxx` 和不带 token 的 URL 算两条，防止清洗时把带凭据的链接悄悄变成打不开的链接。

## 盲扫承诺

BL-03 敏感面扫描只输出：**计数 + 打码证据**（host 保留、路径截断、query 丢弃、CRC 短哈希锚定）。任何完整 URL、完整标题、凭据原文都不会出现在输出里。截图分享审计结果也不容易翻车。

## 自测

`--selftest` 跑 26 项不变量检查：编号计数、归一化合并口径、跨根去重、敏感面四类、导出往返一致、标题/文件夹无标签残留……全绿才算可用。

## 演示库

`make_demo_library.py` 生成一个 1,254 条的**合成**「十年书签灾难现场」（全部 `example.*` 占位域名，不含任何真实浏览数据），用于演示与截图：

```bash
python3 make_demo_library.py
python3 booklens.py --path demo_outputs/demo_bookmarks.html --verbose
```

## License

MIT
