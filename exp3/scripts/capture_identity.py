"""按实际桥MAC及BPDU端口定位eNSP链路；不以文件数量或主机MAC猜测。"""
import re


def mac(value):
    return re.sub(r'[^0-9a-f]', '', str(value).lower())


def bridge_mac(text):
    match = re.search(r'(?im)^\s*CIST Bridge\s*:\s*\d+\.([0-9a-f-]+)\s*$', text)
    value = mac(match[1]) if match else ''
    return value if len(value) == 12 else None


def bpdu_endpoints(frames):
    """仅STP/RSTP/MSTP配置BPDU；桥ID字段与端口字段均须完整。"""
    found = set()
    for frame in frames:
        p = frame.packet
        if (frame.linktype != 1 or len(p) < 52 or p[14:17] != b'\x42\x42\x03'
                or int.from_bytes(p[12:14], 'big') > 1500 or p[17:19] != b'\0\0'
                or p[19] not in (0, 2, 3) or p[20] not in (0, 2)):
            continue
        port = int.from_bytes(p[42:44], 'big') & 0x0fff
        if port:
            found.add((p[36:42].hex(), port))
    return found


def identify_link(frames, metadata):
    observed = bpdu_endpoints(frames)
    matched = {link for link, info in metadata.items() for endpoint in info.get('endpoints', [])
               if endpoint.get('bridge_mac') and (mac(endpoint['bridge_mac']), endpoint.get('port')) in observed}
    # 一份文件若出现多个拓扑边的BPDU，不将其归入某一条边。
    return next(iter(matched)) if len(matched) == 1 else None
