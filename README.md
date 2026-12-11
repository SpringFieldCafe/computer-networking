# Computer Networking

本仓库公开计算机网络课程的理论推导、配置、辅助脚本，以及经过审查的脱敏工程和仿真实测数据。

| 实验 | 内容 | 入口 |
| --- | --- | --- |
| 实验二 | 交换机自学习、eNSP 工程与助手、逐步转发表、脱敏日志及 UDP/MSTP 抓包 | [实验二](exp2/README.md) |
| 实验三 | VLAN 划分、VLAN 间互通、eNSP 工程与证据采集工具 | [实验三](exp3/README.md) |
| 实验四 | RIPv2 有效路由、断链后的下一跳与 ICMP 转发核对 | [实验四](exp4/scripts/assistant.py) |
| 实验五 | Telnet、DNS、HTTP、FTP 仿真与同批证据归档 | [实验五](exp5/scripts/assistant.py) |
| 综合实验 | RIPv2、DNS、WWW 仿真和同批证据复核 | [综合实验](exp-comprehensive/README.md) |

以下命令在仓库根目录运行。

- 实验四先运行`python exp4/scripts/rip_lab.py prepare`生成工程，再从实验四的启动助手进入正常和断链阶段。
- 实验五先运行`python exp5/scripts/transport_lab.py prepare`生成工程，再用`python exp5/scripts/assistant.py check`核对拓扑和材料位置。

公开示例采用主机代号、文档用IP地址和模型MAC。脚本生成的模型数据带有模型标记，设备实测输出默认写入已忽略的本地目录。

实验二的公开实测副本见 [资料说明](exp2/evidence/README.md)。所有图片、课程原件、个人报告、原始抓包和原始日志继续保留在本地。

自编代码、说明和工程配置采用 [MIT 许可证](LICENSE)。eNSP、Wireshark、设备镜像和其他第三方程序由使用者自行安装。

默认分支为 `main`。特性分支在 `dev` 集成，验证后同步到 `main`。
