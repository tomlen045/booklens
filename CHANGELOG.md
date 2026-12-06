# Changelog

## 1.0.2 (2026-12-06)

- fix: `--path` 文件嗅探逻辑写反——`<!DOCTYPE` 开头的 Netscape 导出文件被误送进 JSON 解析器直接崩（演示库实跑抓到）
- fix: Netscape 解析标题/文件夹正则贪婪匹配把 HTML 标签吃进名字（verbose 显示 `[<H3>前端资料]`）
- test: +2 不变量（ST25 导出文件夹名干净 / ST26 导出标题干净），26/26

## 1.0.1 (2026-12-06)

- fix: macOS TCC 拒绝访问书签文件时不再裸崩 traceback，给出「书签管理器导出 HTML → --path」零权限引导（exit 3）

## 1.0.0 (2026-12-06)

- 初版：BL-01~04 四类判决、归一化去重（utm/#fragment/www/https 合并；凭据参数不合并）、盲扫（计数+打码）、--net 公网活性探测（内网排除）、--export 清洗导出、--json-path、24 项自测
