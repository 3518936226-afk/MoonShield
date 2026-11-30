# MoonShield 评审复现指南

在 Windows x64 上下载并解压发布包，进入包含 `MoonShield.exe` 的目录。开发者也可在对应标签的源码目录执行相同步骤。[下载 Windows 发布包](https://github.com/3518936226-afk/MoonShield/releases/tag/v1.3.0)

## 准备

已配置同版本独立工具链时，设置 `MOONSHIELD_TOOLCHAIN` 指向该目录。首次使用可在项目目录运行以下命令，下载并校验固定版本的官方工具链。建议在 D 盘保留约 500 MiB 空间。

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\bootstrap.ps1 -Download
.\MoonShield.exe doctor
```

看到 `READY` 后继续。下面每条命令执行完都可用 `$LASTEXITCODE` 查看退出码。

## 第一次审计

示例脚本申请读取所有文件、导入全部宿主环境变量并调用命令解释器。先查看脚本，再查看工具如何解释这三项权限。

```powershell
Get-Content .\examples\risky.mbtx
.\MoonShield.exe audit .\examples\risky.mbtx --format text
```

退出码为 1。中文报告显示“需要人工复核”，并列出 `FS_BROAD_SCOPE`、`ENV_HOST_ALL` 和 `PROCESS_INTERPRETER`。示例正文含有主动终止语句，静态审计只读取声明。

## 对照同一个脚本

```powershell
.\MoonShield.exe audit .\examples\risky.mbtx --policy .\examples\policies\deny.json --format text
```

这次选择的外部策略内容为 `{}`。预期退出码为 0，中文报告标明选用了外部策略。移除 `--format text` 可在 JSON 的 `embedded` 与 `selected` 字段中分别看到原始声明与生效策略。

## 检验运行时

```powershell
.\MoonShield.exe verify --repeat 3
```

此命令用固定工具链运行内置合成脚本。正常结果是 13 个场景各执行 3 次，`verdict` 为 `GO`，`tests` 与 `passed` 均为 39。输出中的 `evidence` 是本次证据目录，保留逐次命令、退出码及输出。网络授权目前只有静态检查。

[查看 Windows 自动验收记录](https://github.com/3518936226-afk/MoonShield/actions/workflows/verify.yml)
