"""第二部分单次测试的路径、配对、二/三层转发与ARP证据核对。"""


def route_links(hosts, source, target):
    a, b = hosts[source], hosts[target]
    access_a, access_b = f'{a["switch"]}-{source}', f'{b["switch"]}-{target}'
    cross = a['vlan'] != b['vlan']
    uplinks = [f'S1-{a["switch"]}', f'S1-{b["switch"]}'] if cross or a['switch'] != b['switch'] else []
    return list(dict.fromkeys([access_a, *uplinks, access_b]))


def check_routed_test(stage, source, target, hosts, exported):
    items = exported.get('capture_evidence', {})
    if isinstance(items, list):
        items = {x['link']: x for x in items}
    a, b = hosts[source], hosts[target]
    cross = a['vlan'] != b['vlan']
    access_a, access_b = f'{a["switch"]}-{source}', f'{b["switch"]}-{target}'
    up_a, up_b = f'S1-{a["switch"]}', f'S1-{b["switch"]}'
    needed = [access_a, up_a] if stage == 'part2-access' else route_links(hosts, source, target)
    issues, observations, common = [], [], None
    requests, replies = {}, {}

    def normalized(value):
        return str(value or '').lower().replace('-', '').replace(':', '')

    def echo(row, reverse=False):
        return (row.get('icmp_complete') and row.get('icmp_code') == 0
                and row.get('icmp_type') == (0 if reverse else 8)
                and (row.get('source_ip'), row.get('destination_ip')) ==
                    ((b['ip'], a['ip']) if reverse else (a['ip'], b['ip'])))

    def key(row):
        return row.get('icmp_id'), row.get('icmp_seq'), row.get('icmp_payload_hex')

    for link in needed:
        item = items.get(link, {})
        frames = item.get('analysis', {}).get('frames', [])
        req, rep, pending, paired = {}, {}, set(), set()
        for row in frames:
            if echo(row):
                req.setdefault(key(row), []).append(row)
                pending.add(key(row))
            elif echo(row, True):
                rep.setdefault(key(row), []).append(row)
                if key(row) in pending:
                    paired.add(key(row))
        requests[link] = req
        replies[link] = rep
        if stage == 'part2-routing':
            if not paired:
                issues.append(link+' 缺少本次ICMP请求/应答配对')
            common = paired if common is None else common & paired
        observations.append({'link': link, 'icmp_request_frames': [r['source_frame'] for rows in req.values() for r in rows],
                             'icmp_pairs': len(paired), 'window_path': item.get('window_path')})

    arp_checks = []
    def arp(requester, destination, link, vlan=None, reply=True):
        item = items.get(link, {})
        frames = item.get('analysis', {}).get('frames', [])
        def tagged(row):
            tags = [x['vlan'] for x in row.get('vlan_tags', [])]
            return tags == [vlan] if vlan is not None else not tags
        req = [r for r in frames if r.get('arp_opcode') == 1 and tagged(r)
               and (r.get('source_ip'), r.get('destination_ip')) == (requester, destination)
               and normalized(r.get('destination_mac')) == 'ffffffffffff'
               and normalized(r.get('source_mac')) == normalized(r.get('arp_source_mac'))]
        host = next((h for h in hosts.values() if h['ip'] == requester), None)
        if host:
            req = [r for r in req if normalized(r.get('arp_source_mac')) == normalized(host['mac'])]
        pairs = []
        for q in req:
            for p in frames:
                if (p.get('arp_opcode') == 2 and tagged(p) and p.get('source_frame', 0) > q['source_frame']
                        and (p.get('source_ip'), p.get('destination_ip')) == (destination, requester)
                        and normalized(p.get('arp_target_mac')) == normalized(q.get('arp_source_mac'))
                        and normalized(p.get('source_mac')) == normalized(p.get('arp_source_mac'))
                        and normalized(p.get('destination_mac')) == normalized(q.get('arp_source_mac'))
                        and p.get('arp_target_mac') and q.get('arp_source_mac')):
                    pairs.append([q['source_frame'], p['source_frame']])
        ok = bool(pairs if reply else req)
        label = f'{link} ARP {requester}→{destination}'+('请求/应答' if reply else '请求')
        if not ok:
            issues.append(label+'待补')
        arp_checks.append({'link': link, 'requester': requester, 'target': destination,
                           'vlan': vlan, 'request_frames': [r['source_frame'] for r in req], 'pairs': pairs})

    if stage == 'part2-access':
        arp(a['ip'], a['gateway'], access_a, reply=False)
        arp(a['ip'], a['gateway'], up_a, a['vlan'], reply=False)
    elif cross:
        arp(a['ip'], a['gateway'], access_a)
        arp(a['ip'], a['gateway'], up_a, a['vlan'])
        arp(b['gateway'], b['ip'], up_b, b['vlan'])
        arp(b['gateway'], b['ip'], access_b)
    else:
        for link in needed:
            arp(a['ip'], b['ip'], link, a['vlan'] if link.startswith('S1-') else None)

    forwarding = []
    if stage == 'part2-routing':
        if not common:
            issues.append('必要观察点缺少同一标识符、序号和负载的ICMP配对')

        def gateway_macs(link, ip):
            return {normalized(r.get('arp_source_mac')) for r in items.get(link, {}).get('analysis', {}).get('frames', [])
                    if r.get('arp_opcode') in (1, 2) and r.get('source_ip') == ip
                    and normalized(r.get('source_mac')) == normalized(r.get('arp_source_mac'))}

        def compare(ident, reverse):
            x, y = (b, a) if reverse else (a, b)
            ax, ay, ux, uy = (access_b, access_a, up_b, up_a) if reverse else (access_a, access_b, up_a, up_b)
            packets = replies if reverse else requests
            found = []
            for before in packets[ax][ident]:
                for after in packets[ay][ident]:
                    before_macs = normalized(before.get('source_mac')), normalized(before.get('destination_mac'))
                    after_macs = normalized(after.get('source_mac')), normalized(after.get('destination_mac'))
                    valid = (before_macs[0] == normalized(x['mac']) and after_macs[1] == normalized(y['mac'])
                             and not before.get('vlan_tags') and not after.get('vlan_tags')
                             and isinstance(before.get('ip_ttl'), int) and isinstance(after.get('ip_ttl'), int))
                    valid = valid and (before['ip_ttl'] == after['ip_ttl'] + 1 and before_macs != after_macs
                                       if cross else before['ip_ttl'] == after['ip_ttl'] and before_macs == after_macs)
                    if cross:
                        valid = valid and before_macs[1] in gateway_macs(ax, x['gateway']) and after_macs[0] in gateway_macs(ay, y['gateway'])
                    legs = [(ux, x['vlan'], before), (uy, y['vlan'], after)] if cross else [
                        (link, x['vlan'], before) for link in needed if link.startswith('S1-')]
                    for link, vlan, endpoint in legs:
                        valid = valid and any([t['vlan'] for t in r.get('vlan_tags', [])] == [vlan]
                            and r.get('ip_ttl') == endpoint.get('ip_ttl')
                            and (normalized(r.get('source_mac')), normalized(r.get('destination_mac'))) ==
                                (normalized(endpoint.get('source_mac')), normalized(endpoint.get('destination_mac')))
                            for r in packets.get(link, {}).get(ident, []))
                    if valid:
                        found.append({'icmp_id': ident[0], 'icmp_seq': ident[1], 'direction': 'reply' if reverse else 'request',
                            'source_frame': before['source_frame'], 'target_frame': after['source_frame'],
                            'source_ttl': before['ip_ttl'], 'target_ttl': after['ip_ttl'], 'cross_vlan': cross})
            return found

        for ident in common or []:
            req_proof, rep_proof = compare(ident, False), compare(ident, True)
            if req_proof and rep_proof:
                forwarding += req_proof+rep_proof
        if not forwarding:
            issues.append('端点与trunk间双向MAC/TTL/VLAN转发对照待补')
    return {'stage': stage, 'source': source, 'target': target, 'required_links': needed,
            'unused_links': sorted(set(items)-set(needed)), 'observations': observations,
            'arp_checks': arp_checks, 'forwarding': forwarding, 'missing': list(dict.fromkeys(issues)),
            'status': 'incomplete' if issues else 'verified'}
