```mermaid
---
title: 第 3 题（4） TCP 确认丢失与超时重传
config:
  theme: base
  themeVariables:
    darkMode: true
    background: '#10141b'
    textColor: '#e6edf5'
    fontFamily: 'Microsoft YaHei, Noto Sans CJK SC, sans-serif'
    fontSize: '16px'
    actorBkg: '#1b2431'
    actorBorder: '#54677f'
    actorTextColor: '#e6edf5'
    actorLineColor: '#65758a'
    signalColor: '#6ebaff'
    signalTextColor: '#e6edf5'
    noteBkgColor: '#35291f'
    noteBorderColor: '#bb7f4c'
    noteTextColor: '#ffc58d'
  sequence:
    mirrorActors: false
    actorMargin: 105
    height: 48
    diagramMarginX: 32
    diagramMarginY: 28
    messageMargin: 23
    noteMargin: 12
  themeCSS: |
    .messageLine1 { stroke: #7dd3bf; }
    line[marker-end$='-crosshead)'] { stroke: #ff8f91; }
    marker[id$='-crosshead'] path { stroke: #ff8f91; }
    marker[id$='-arrowhead'] path { fill: context-stroke; stroke: context-stroke; }
    .actor-line { stroke-dasharray: 5 5; }
    .actor, .note { filter: none; }
---
sequenceDiagram
    participant A as 主机 A
    participant N as 网络（在途）
    participant B as 主机 B

    A->>N: 发出 Seq=127，80 字节
    A->>N: 发出 Seq=207，40 字节
    N->>B: Seq=127，80 字节到达
    B--xN: ACK=207 途中丢失
    N->>B: Seq=207，40 字节到达
    B-->>N: 发出累计 ACK=247

    Note over A: 首段 RTO 到期
    A->>N: 重传 Seq=127，80 字节
    N-->>A: 原 ACK=247 超时后到达
    N->>B: 重传段 Seq=127，80 字节到达
    B-->>N: 重复确认 ACK=247
    N-->>A: 重复确认 ACK=247 到达
```
