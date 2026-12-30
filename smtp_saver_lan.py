import asyncio
import ipaddress
import os
import re
from email import policy
from email.parser import BytesParser
from pathlib import Path
from aiosmtpd.controller import Controller

OUTPUT_DIR = Path(os.environ.get("OUTPUT_DIR", "/scans"))
OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

WILDCARD_ENTRIES = {"*", "0.0.0.0", "0.0.0.0/0", "::", "::/0"}


def parse_allowed_networks(raw: str):
    entries = [item.strip() for item in raw.split(",") if item.strip()]
    if not entries or any(item in WILDCARD_ENTRIES for item in entries):
        return []
    networks = []
    for item in entries:
        try:
            networks.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            print(f"Ungültiger ALLOWED_IPS-Eintrag ignoriert: {item}", flush=True)
    return networks


ALLOWED_NETWORKS = parse_allowed_networks(os.environ.get("ALLOWED_IPS", ""))


def is_ip_allowed(peer_ip: str) -> bool:
    if not ALLOWED_NETWORKS:
        return True
    try:
        addr = ipaddress.ip_address(peer_ip)
    except ValueError:
        return False
    if addr.ipv4_mapped:
        addr = addr.ipv4_mapped
    return any(addr in net for net in ALLOWED_NETWORKS)


def safe_filename(name: str) -> str:
    base = Path(name).name
    cleaned = re.sub(r"[^A-Za-z0-9._-]", "_", base).strip("._")
    return cleaned or "scan.pdf"


def unique_path(directory: Path, filename: str) -> Path:
    target = directory / filename
    counter = 1
    while target.exists():
        target = directory / f"{target.stem}_{counter}{target.suffix}"
        counter += 1
    return target


class CanonScanHandler:
    async def handle_DATA(self, server, session, envelope):
        peer_ip = session.peer[0]
        if not is_ip_allowed(peer_ip):
            print(f"Abgelehnt (IP nicht erlaubt): {peer_ip}", flush=True)
            return "550 Sender IP not allowed"

        msg = BytesParser(policy=policy.default).parsebytes(envelope.content)

        for part in msg.iter_attachments():
            raw_name = part.get_filename() or "scan.pdf"
            payload = part.get_payload(decode=True)
            if payload is None:
                continue

            dest = unique_path(OUTPUT_DIR, safe_filename(raw_name))
            dest.write_bytes(payload)
            print(f"Scan gespeichert: {dest} (von {peer_ip})", flush=True)

        return "250 OK"


async def main():
    controller = Controller(
        CanonScanHandler(),
        hostname="0.0.0.0",
        port=8025,
        data_size_limit=50 * 1024 * 1024,
    )
    controller.start()
    filter_info = (
        ", ".join(str(net) for net in ALLOWED_NETWORKS)
        if ALLOWED_NETWORKS
        else "deaktiviert (alle IPs erlaubt)"
    )
    print(f"SMTP bereit auf Port 8025 | IP-Filter: {filter_info}", flush=True)
    try:
        await asyncio.Event().wait()
    finally:
        controller.stop()


if __name__ == "__main__":
    asyncio.run(main())
