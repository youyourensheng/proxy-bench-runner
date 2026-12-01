# Proxy Benchmark on GitHub Actions

利用 GitHub 提供的免费远程 Linux 服务器（Actions runner）做**真正的服务器端代理测速**：

- TCP 握手延迟（服务器 → 节点 IP:Port）
- HTTP 连通性（经代理真实请求 gstatic）
- 下载速度（经代理下载 CF 测速端点）

## 为什么用 GitHub Actions

- Altare：官方容量故障，部署连续失败
- Cloudflare Workers：出站 TCP 被 `TCP Loop detected` 拦截
- GitHub Actions runner：Ubuntu 完整网络栈，免费，能跑完整 TCP 测速 —— 当前唯一可行的"服务器端"方案

## 运行方式

- 每 6 小时自动运行一次（`.github/workflows/benchmark.yml`）
- 也可在 Actions 页面手动触发 `workflow_dispatch`

## 结果

- 报告页：`https://<用户名>.github.io/<仓库名>/`（gh-pages）
- 原始报告：`out/report.txt`

## 注意

GitHub Pages 仓库内容会公开。测速结果只包含节点地址/延迟，不含任何账号凭据。如需私有，改用 Artifacts 或私有 Gist。