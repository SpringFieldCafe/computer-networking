"""第一部分单次 ping 的四链路证据核对；结果只来自捕获窗口中的实际帧。"""


def check_port_vlan(stage, target, hosts, exported):
    source = hosts['PC1']
    destination = hosts[target]
    items = exported.get('capture_evidence', {})
    if isinstance(items, list):
        items = {item['link']: item for item in items}
    domain = set(hosts) if stage == 'part1-default' else {'PC1', 'PC2'}
    reachable = target in domain
    issues, observations = [], []
    source_requests = []
    source_echo = set()

    def mac(value):
        return str(value or '').lower().replace('-', ':')

    def request(row):
        return (row.get('protocol') == 'ARP' and row.get('arp_opcode') == 1
                and row.get('source_ip') == source['ip']
                and row.get('destination_ip') == destination['ip']
                and mac(row.get('source_mac')) == mac(source['mac'])
                and mac(row.get('arp_source_mac')) == mac(source['mac'])
                and mac(row.get('destination_mac')) == 'ff:ff:ff:ff:ff:ff')

    def echo_key(row):
        if (row.get('icmp_type') == 8 and row.get('icmp_code') == 0
                and row.get('icmp_complete') and row.get('source_ip') == source['ip']
                and row.get('destination_ip') == destination['ip']):
            return tuple(row.get(k) for k in ('icmp_id', 'icmp_seq', 'icmp_payload_hex',
                                             'source_mac', 'destination_mac', 'ip_ttl'))

    origin = items.get('S1-PC1', {}).get('analysis', {})
    source_requests = [r for r in origin.get('frames', []) if request(r)]
    source_echo = {echo_key(r) for r in origin.get('frames', []) if echo_key(r) is not None}
    if not source_requests:
        issues.append('PC1链路缺少本次目标的ARP广播请求')
    for name in hosts:
        link = 'S1-'+name
        item = items.get(link)
        if item is None:
            issues.append(link+' 缺少单次测试捕获窗口')
            continue
        analysis = item.get('analysis', {})
        frames = analysis.get('frames', [])
        requests = [r for r in frames if request(r)]
        echoes = [r for r in frames if echo_key(r) is not None]
        arp_pairs = [p for p in analysis.get('arp_pairs', [])
                     if (p.get('source_ip'), p.get('destination_ip')) == (source['ip'], destination['ip'])]
        echo_pairs = [p for p in analysis.get('icmp_echo_pairs', [])
                      if (p.get('source_ip'), p.get('destination_ip')) == (source['ip'], destination['ip'])]
        expected_broadcast = name in domain
        if expected_broadcast and not requests:
            issues.append(link+' 缺少应收到的本次ARP广播')
        if not expected_broadcast and (requests or echoes):
            issues.append(link+' 出现跨广播域的本次ARP/ICMP请求')
        if reachable and name in ('PC1', target):
            if not arp_pairs:
                issues.append(link+' 缺少本次ARP请求/应答配对')
            if not echo_pairs:
                issues.append(link+' 缺少本次ICMP请求/应答配对')
            if not any(echo_key(r) in source_echo for r in echoes):
                issues.append(link+' 缺少与PC1链路MAC、TTL及标识符一致的ICMP请求')
        if not reachable and (echo_pairs or arp_pairs):
            issues.append(link+' 出现隔离目标的ARP/ICMP应答配对')
        observations.append({'link': link, 'expected_arp_broadcast': expected_broadcast,
            'arp_request_frames': [r['source_frame'] for r in requests],
            'arp_pairs': arp_pairs, 'icmp_pairs': echo_pairs,
            'icmp_request_frames': [r['source_frame'] for r in echoes],
            'window_path': item.get('window_path'), 'window_sha256': item.get('window_sha256')})
    return {'stage': stage, 'source': 'PC1', 'target': target,
            'basis': '单次ping捕获窗口；ARP源IP/MAC、目标IP及广播MAC；ICMP标识符、序号、负载、MAC和TTL',
            'expected_broadcast_hosts': sorted(domain), 'links': observations,
            'status': 'verified' if not issues else 'incomplete', 'missing': issues}
