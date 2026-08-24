"""Parse `nmap -oX` XML into service facts. Uses stdlib ElementTree."""
import xml.etree.ElementTree as ET


def parse(*, output_path=None, text=None, ctx=None):
    facts = []
    if output_path:
        try:
            root = ET.parse(output_path).getroot()
        except (ET.ParseError, FileNotFoundError):
            return facts
    elif text:
        try:
            root = ET.fromstring(text)
        except ET.ParseError:
            return facts
    else:
        return facts

    for host in root.iter("host"):
        st = host.find("status")
        if st is not None and st.get("state") == "down":
            continue
        for port in host.iter("port"):
            state = port.find("state")
            if state is None or state.get("state") != "open":
                continue
            svc = port.find("service")
            facts.append({
                "type": "service",
                "port": int(port.get("portid")),
                "proto": port.get("protocol", "tcp"),
                "name": (svc.get("name") if svc is not None else None),
                "product": (svc.get("product") if svc is not None else None),
                "version": (svc.get("version") if svc is not None else None),
            })
    return facts
