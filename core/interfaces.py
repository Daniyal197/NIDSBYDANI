from scapy.all import conf


def list_interfaces() -> list:
    interfaces = []
    try:
        for iface in conf.ifaces.values():
            ip = getattr(iface, "ip", "") or ""
            if ip in ("", "0.0.0.0"):
                continue
            interfaces.append({
                "name": iface.name,
                "description": getattr(iface, "description", "") or iface.name,
                "ip": ip,
            })
    except Exception:
        return []
    return interfaces