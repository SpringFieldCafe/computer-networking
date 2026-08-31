# 计算机网络综合实验

综合实验使用 eNSP 配置 RIPv2 路由、模拟 DNS 与 WWW 服务。Client1 对两个实验地址和域名发出 ping，Client2 获取 WWW 测试文件。

## 准备和采集

在仓库根目录运行以下命令。工程各批次写在 `exp-comprehensive/local/topology/`。

```powershell
python exp-comprehensive/scripts/comprehensive_lab.py prepare
python exp-comprehensive/scripts/assistant.py check
```

双击准备命令输出的 `.topo` 文件，在 eNSP 启动所有设备。等两台路由器出现 CLI 后，打开 DNS、WWW、Client1 的命令行和 Client2 的 HttpClient 窗口。双击「启动助手.cmd」，选择采集。也可用 `--project` 指定本实验的另一份本地拓扑。

Client2 出现 HTTP 200 后，将下载文件保存到助手列出的本轮路径。采集检查会在 `exp-comprehensive/figure/` 的对应批次尝试保存 eNSP 窗口截图。Windows 的 Pillow 和 pywin32 用于截图，工具会将缺图原因写入本地记录。

## 接续和离线复核

```powershell
python exp-comprehensive/scripts/assistant.py finish
python exp-comprehensive/scripts/assistant.py verify
```

`finish` 按字节哈希核对待保存的 HTTP 下载。`verify` 读取同批 Console 原文、Client1 回显、服务器记录和 HTTP 文件，列出仍缺的项目。默认选择最近的记录，可用 `--records` 指定当前工程的批次。分阶段命令 `routers`、`stations` 和 `save-routers` 用于单独采集或保存路由配置。

课程原件、报告、现场截图、原始 Console 回显和下载文件保存在本地忽略目录。
