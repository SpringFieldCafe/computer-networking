"""配置和核对综合实验的模拟服务器及终端。"""

import comprehensive_lab as lab
from native_windows import child_device, record_photo
from router_session import save_json
import server_session


def setup_services(project, pid, package, figures):
    folder = (project.parent / "www").resolve()
    if not folder.is_relative_to(project.parent) or not (folder / lab.HTTP_FILE).is_file():
        raise ValueError("本轮的 WWW 根目录缺少测试文件。")
    dns = child_device(pid, "DNS")
    www = child_device(pid, "WWW")
    with server_session.accessibility():
        native, windows, root = dns
        native.configure_dns(windows, entries={lab.DOMAIN: lab.ENDPOINTS["WWW"][0]})
        listing = server_session.control(windows, "SysListView32", 1011)
        result = {"dns": {"ip": lab.DNS_IP, "port": 53, "records": native.dns_rows(listing)}}
        record_photo(pid, native, root.hwnd, figures / "dns.png", package)

        native, windows, root = www
        native.configure_files(
            windows, folder, "80", tree_id=3006, port_id=3013, root_id=3004,
            browse_id=3005, start_id=3007, stop_id=3012,
        )
        result["www"] = {"ip": lab.ENDPOINTS["WWW"][0], "port": 80, "file": lab.HTTP_FILE}
        record_photo(pid, native, root.hwnd, figures / "www.png", package)
    save_json(package / "server-results.json", result)
    print("DNS 记录和 WWW 根目录均已回读。", flush=True)
