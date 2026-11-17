# 实验三 VLAN 和 VLAN 间互通

实验三包含两个部分：第一部分用 4 台 PC、1 台 S3700 观察 VLAN 划分前后的通信；第二部分用 4 台 PC、3 台 S3700 配置 VLAN100、VLAN200 及 Vlanif 网关。

两部分分别生成独立工程，原生 PC 的 IP、掩码和网关已写入工程参数。交换机保留初始状态，由配置助手分阶段下发命令，方便记录配置前后的变化。

## 使用

需要 Python 3.10 或更高版本、eNSP；离线抓包分析需要 TShark。先在仓库根目录生成准备材料：

```powershell
python -X utf8 .\exp3\scripts\assistant.py prepare
python -X utf8 .\exp3\scripts\assistant.py check
```

已有准备工程时直接运行 `check`。生成器每次新建批次和设备 ID，保留之前的文件。工程、参考配置和 PC 参数表写入 `exp3/local/topology/批次/`；两份工程名为 `实验3-部分1.topo`、`实验3-部分2.topo`。

在 eNSP 中打开同一批次的对应工程并启动全部设备，然后双击本目录的 `启动助手.cmd`。入口会核对 eNSP 权限；若 eNSP 已以管理员身份运行，Windows 会请求以相同权限启动助手。

主菜单选 **7“完成第一个工程”** 或 **8“完成第二个工程”**。助手后台回读 PC 参数、执行有限次数的 ping、配置交换机、等待接口与 STP 就绪、采集表项，并填写本轮实测记录。若后台控件尚未就绪，按具体提示打开相应 PC 的命令行页；命令仍由脚本输入。

菜单7回读四台PC的IP、MAC、掩码和网关，仅由PC1发起配置前后三组ping。每组单独检查四条链路的ARP广播范围：默认阶段四条均应观察到，VLAN2阶段仅PC1/PC2链路应观察到；连通目标还需在源、目标链路取得ARP及ICMP请求/应答，并核对ICMP请求的标识符、序号、负载、MAC和TTL。关键报文缺项时停止后续配置，保留当前阶段供补采，不自动重发。

菜单8同样回读四台PC的IP、MAC、掩码和网关。先配置S2/S3，采集PC1→PC2的失败测试，再配置S1 trunk与Vlanif，采集PC1→PC3、PC3→PC1、PC1→PC2、PC2→PC1、PC1→PC4五组测试，每组4次。每组按实际路径核对源/目标接入口及必要trunk的ICMP配对、ARP和双向MAC/TTL/VLAN变化；PC1与PC2经同一条S1-S2 trunk往返时，分别检查VLAN100、200两侧报文。路径之外的链路允许没有本次报文。

两部分均另存本轮工程来源副本和 `collection-checklist.json`。其中 `automatic_status: complete` 表示四台PC参数、两阶段配置和发包后表项、六组测试、各路原包与字段分析已通过核对；第二部分检查三台交换机的回读与哈希、必要路径及同/跨VLAN ICMP和三类ARP配对。拓扑、配置页面及所需报文详情截图按本轮现场补拍清单人工核对，自动截图缺失单独列项。缺项时可用 `run part1 --repeat-current` 或 `run part2 --repeat-current` 补采当前阶段；早期阶段缺项保留在清单中。

PC输入期间检测到Shift/Ctrl/Alt按下时，助手暂停输入，最多等待15秒，松开后继续同一条命令。等待期间输入行被改写或持续占键超时会停止；尚未提交的ping直接显示输入失败原因，不将其归为抓包缺项。继续采集时退出旧助手、重新打开入口并选择7；同一工程和活动抓包中的已核验测试会复用。

抓包可以提前开启并保持运行。助手查询交换机的实际桥MAC，再用BPDU发送端口或明确接口元数据定位物理链路，并核对捕获进程出生时刻及原始完整帧持续追加情况，无需按窗口编号选择。同链路有多份捕获时优先保留仍在写入的现绑定；旧进程仍在而文件已停写时，自动改用该链路的活动捕获。尚未开启或无法确认的链路再逐条提示操作；需要重开时先另存已定位的旧捕获，再提示对具体连线停止并开始抓包。原始捕获与提取窗口分别归档，旧数据不覆盖。

抓包延迟写入时，助手最多导出4次，沿用发包前的同一个检查点重读数据，保留各次快照；不会为此重发ping。阶段汇总窗口遇到换绑或文件变化时，可用各次已通过核验的独立测试窗口分析。单次测试的必要路径证据仍不齐时停止，具体链路、ARP或ICMP缺项写入本轮记录及 `capture-export-failure.json`。

再次选择 7/8 时，助手先回读当前交换机的 VLAN、端口和 Vlanif，识别已到达的阶段。同一工程、同一eNSP进程中的历史测试，经命令原文、PC身份、配置记录、抓包哈希和必要路径实际帧重新核验后复用；捕获文件变化还须有可追溯的换绑记录。已符合本阶段要求的配置只读回读，继续余下测试。已进入后续阶段但缺少早期证据时，保留缺项。软件更新后退出旧助手并重新启动，eNSP 和已有抓包可保持开启。

命令行也可查看计划，或在与 eNSP 匹配的权限下运行：

```powershell
python -X utf8 .\exp3\scripts\assistant.py run part1 --plan
python -X utf8 .\exp3\scripts\assistant.py run part1
python -X utf8 .\exp3\scripts\assistant.py run part2
python -X utf8 .\exp3\scripts\assistant.py run part2 --inspect
```

`--inspect` 只读查看已有状态和接续位置，不向 PC 发命令。需要为当前配置阶段重新采集流量时，使用 `run part2 --repeat-current`（第一部分相应改为 `part1`）；补采另存新一轮，保留较早阶段的有效证据。现场截图单独补拍。

本轮原始 PC 输出、参数、真实控件截图、各阶段交换机回读、抓包、数据表与诊断保存在 `local/runs/批次-部分/`。抓包的字段分析另存到本地 `analysis/`。截图、ARP/ICMP 或逐帧证据缺失时保持待补状态；错误或超时停止后续操作，不自动重发 ping。Word 报告在证据齐备后另填模板副本。

菜单仍保留单独的准备检查、阶段配置、只读采集、抓包分析和证据归档，供排查或补采使用。Console 使用第一部分的 2100，以及第二部分的 2200、2201、2202。运行前核对 eNSP 打开的是助手显示的批次。

## 阶段与理论预期

下表是配置推导，待在 eNSP 中采集真实结果。两部分使用各自的 PC 地址表。

| 阶段 | 配置状态 | PC1→PC2 | PC1→PC3 | PC1→PC4 |
| --- | --- | --- | --- | --- |
| `part1-default` | 第一部分，默认 VLAN1 | 通 | 通 | 通 |
| `part1-vlan2` | 第一部分，Ethernet13～22 划入 VLAN2 | 通 | 不通 | 不通 |
| `part2-access` | 第二部分，S2/S3 已配置，S1 保持默认 | 不通 | 不通 | 不通 |
| `part2-routing` | 第二部分，S1 的 trunk、Vlanif 均已配置 | 通 | 通 | 通 |

另有 `part2-l2-optional`，用于补充观察仅配置 S1 VLAN/trunk、尚未配置 Vlanif 时的通信；此时 PC1→PC3 通，PC1→PC2/PC4 不通。该阶段为辅助验证，可跳过，须在 `part2-routing` 之前执行。

单独调用配置与采集：

```powershell
python -X utf8 .\exp3\scripts\collect_switches.py --stage part2-access --apply
python -X utf8 .\exp3\scripts\collect_switches.py --stage part2-routing --apply
python -X utf8 .\exp3\scripts\collect_switches.py --stage part2-routing
```

`--apply` 下发本阶段配置并回读；省略时只查询。每次查询新建记录目录。ICMP、ARP 和截图按本地操作清单单独收集，配置回读成功与通信结果分别记录。

## 文件与验证

| 文件 | 用途 |
| --- | --- |
| `scripts/lab_spec.py` | 两部分的设备、地址、连线与理论连通矩阵 |
| `scripts/prepare_topology.py` | 生成独立工程、预填原生 PC 参数、只读校验 |
| `scripts/collect_switches.py` | Telnet 协商、分页、分阶段配置、回读与诊断日志 |
| `scripts/analyze_capture.py` | 离线提取 Ethernet、802.1Q、ARP、IPv4、ICMP 字段及请求应答 |
| `scripts/assistant.py` | 菜单入口与证据归档 |
| `scripts/run_project.py` | 两个完整工程的自动运行、实测表填写与逐帧证据对照 |
| `scripts/continuation.py` | 当前阶段识别、历史原文与原包核验、接续证据选择 |
| `scripts/part1_evidence.py` | 第一部分四观察点ARP广播范围、端点ARP/ICMP配对及二层转发核对 |
| `scripts/part2_evidence.py` | 第二部分必要路径、双向MAC/TTL/VLAN及端点/网关ARP核对 |
| `scripts/capture_identity.py` | 实际桥MAC和BPDU发送端口的链路识别 |
| `scripts/pc_console.py` | PC 后台控件输入、身份/参数回读、有限 ping、ARP清理与真实控件截图 |
| `scripts/capture_workflow.py` | 活动抓包绑定、阶段检查点、原始归档与 PCAP/PCAPNG 分段 |
| `scripts/launch_assistant.py` | 用户主动启动时核对并匹配 eNSP 权限 |

```powershell
python -X utf8 .\exp3\scripts\analyze_capture.py "已保存的抓包.pcapng" --scenario inter-vlan
python -X utf8 -m unittest discover -s .\exp3\scripts -p 'test_*.py' -v
python -X utf8 .\exp3\scripts\verify_preparation.py
```

`inter-vlan` 对应实验三第二部分，`port-vlan` 对应第一部分，`auto` 仅解析实际字段。测试数据标为测试夹具；协议测试与 XML 校验分别验证脚本行为和文件结构，eNSP 导入、设备通信及现场截图在实际运行时验收。

课程原件、个人操作清单、全部图片、工程、抓包和运行记录均保留在已忽略的本地目录。公开内容为通用配置数据、辅助脚本和测试。
