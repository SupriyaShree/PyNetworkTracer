import argparse
import sys

from scapy.all import ARP, Ether, conf, srp


DEFAULT_TARGET = "192.168.1.1/24"
BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"


def scan_network(target_ip: str, timeout: float = 3.0, retry: int = 0) -> list[dict[str, str]]:
    """Discover active devices on a local IPv4 network using ARP requests."""
    arp_request = ARP(pdst=target_ip)
    ethernet_broadcast = Ether(dst=BROADCAST_MAC)
    packet = ethernet_broadcast / arp_request

    answered_packets, _ = srp(packet, timeout=timeout, retry=retry, verbose=False)

    clients = []
    seen_ips = set()
    for _, received in answered_packets:
        if received.psrc in seen_ips:
            continue

        seen_ips.add(received.psrc)
        clients.append({"ip": received.psrc, "mac": received.hwsrc})

    return sorted(clients, key=lambda client: tuple(int(part) for part in client["ip"].split(".")))


def print_clients(clients: list[dict[str, str]]) -> None:
    print("Available devices in the network:")
    print(f"{'IP':16} MAC")

    if not clients:
        print("No devices found.")
        return

    for client in clients:
        print(f"{client['ip']:16} {client['mac']}")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Lightweight ARP-based network scanner built with Scapy."
    )
    parser.add_argument(
        "target",
        nargs="?",
        default=DEFAULT_TARGET,
        help=f"Target IPv4 range in CIDR format, such as {DEFAULT_TARGET}.",
    )
    parser.add_argument(
        "--timeout",
        type=float,
        default=3.0,
        help="Seconds to wait for ARP replies. Lower values save time and energy.",
    )
    parser.add_argument(
        "--retry",
        type=int,
        default=0,
        help="Number of retries for unanswered packets.",
    )
    return parser


def main() -> int:
    conf.verb = 0
    parser = build_parser()
    args = parser.parse_args()

    try:
        clients = scan_network(args.target, timeout=args.timeout, retry=args.retry)
    except PermissionError:
        print(
            "Permission denied. Run this scanner with administrator/root privileges.",
            file=sys.stderr,
        )
        return 1
    except OSError as exc:
        print(f"Network scan failed: {exc}", file=sys.stderr)
        return 1

    print_clients(clients)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
