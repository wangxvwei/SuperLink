# SuperLink

独立的多 VPS 订阅服务，支持设备绑定、流量与续期管理、邮箱验证、Clash 订阅和 CDN 优选。沿用 SublinkX 的部分节点解析代码及 MIT 许可。两个项目独立发布，数据目录不可共用。

## Docker 安装（Linux amd64）

先在空目录中执行以下 Bash 命令。管理员初始用户名为 `admin`。初始密码需 12 至 72 字节，已有 state.json 时初始化会拒绝覆盖。

```bash
gh release download --repo wangxvwei/SuperLink --pattern '*'
sha256sum -c SHA256SUMS
docker build -t superlink:local .
sudo install -d -m 700 -o 65532 -g 65532 data updates
read -rsp 'Admin password: ' PW
printf '%s' "$PW" | docker run --rm -i -v "$PWD/data:/data" superlink:local -init
unset PW
docker run -d --name superlink --restart unless-stopped --read-only --cap-drop ALL \
  -v "$PWD/data:/data" -v "$PWD/updates:/updates" \
  -p 127.0.0.1:18625:18625 superlink:local
```

将 HTTPS 反代指向 127.0.0.1:18625，在 `/admin` 登录并配置面板及默认套餐。订阅链接使用当前访问域名。数据目录含密钥，备份时请加密保存。迁移旧实例时先停旧服务，再复制数据。仅迁移旧客户端归属时设置 `SUPERLINK_LEGACY_HOST` 为原面板主机，`SUPERLINK_CDN_HOST` 可指定备用 CDN 域名。

## 管理后台

- 在页面顶部修改管理员用户名或密码。两项操作都需要验证当前密码，保存后所有管理员会话失效。
- 在「注册默认值」中设置注册方式和邀请码。可随机生成邀请码，也可以自定义 12–64 个字符。更换后旧码立即失效，已注册用户不受影响。
- 在「用户与权限」中点击用户名下方的「添加备注」。备注仅管理员可见，最多 300 个字符，用户改名后仍保留。

## 多设备订阅

每台设备分别点击一次复制，导入客户端并更新订阅。复制本身不占用名额。客户端提供 HWID 时优先按 HWID 登记，否则按链接中的随机标识登记。同一条链接在不提供 HWID 的多台设备上会共用一个名额。客户端重装后，可在「已登记设备」复制原设备链接。旧链接仍按原规则识别，若两台电脑已共用旧链接，只需在其中一台换用新复制的链接。

## 设备状态与访问记录

每台设备只保留最近一次成功拉取订阅的时间、客户端类别和来源 IP，移除设备时一并清除。管理员可查看 IP，普通用户只能看到自己的设备状态、客户端和时间。默认使用 TCP 对端地址。仅在最后一跳反向代理会覆盖或追加真实来源地址时，才将该代理的单个 IP 写入 /data/trusted-proxy.txt 并重启。此时只读取 X-Forwarded-For 最右侧的地址，缺失时显示暂无记录。

后台约每 30 秒向 3x-ui 查询在线客户端和近期 IP，界面点击刷新查看。90 秒未取得有效在线样本时显示未知。节点 IP 仅在内存中处理。管理员看到的是在线凭据最近 3 分钟的来源地址，已过滤常见内网及 Cloudflare 中转地址。同一设备至少出现 3 个不同公网 IP 时标记疑似共享。网络切换、双栈、中转和共用出口都会影响判断，系统不自动封禁。

强制下线会拒绝该设备继续拉取订阅，并在面板同步时停用该设备的各线路凭据。已有连接可能延迟断开，面板不可达时需等待同步恢复。恢复设备后将重新启用原凭据。撤销设备会移除登记并清理节点凭据，持有仍有效的个人链接者仍可重新登记。订阅泄露时还需重置个人订阅。

## 更新

管理员在顶部「系统更新」中点击「检查更新」。发现新版后，点击「立即更新」并确认，程序才会下载本仓库最新正式版 Linux amd64 文件，验证 GitHub 返回的 SHA-256 摘要后重启。容器需要可写的 /updates 和自动重启策略，无需访问 Docker 套接字。新程序读取配置、绑定端口之前失败时，下次启动会退回上个程序。更新前备份 /data，程序回退不会还原数据。镜像或启动脚本变更时请重新构建并重建容器，先移走旧 /updates 目录并新建空目录。

版本接口为 `GET /api/v1/version`。发布时同步修改 VERSION，提交后推送同名 `v主版本.次版本.修订号` 标签。GitHub Actions 测试通过后生成 Release，并推送镜像 `ghcr.io/wangxvwei/superlink`。

本地开发使用 `go test ./...`，通过标准输入提供密码运行 `go run . -init`，再运行 `go run .`。
