import socket
from concurrent.futures import ThreadPoolExecutor, as_completed
from rich.console import Console
from rich.progress import (
    BarColumn,
    Progress,
    TextColumn,
    TimeRemainingColumn,
)
from bugscanx.utils.prompts import get_input
from bugscanx.utils.config import get as cfg_get

console = Console()

COMMON_PORTS = [
    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143,
    443, 445, 993, 995, 1723, 3306, 3389, 5900, 8080,
    8443, 8888
]


def _parse_custom_ports(text):
    """Accept comma list and ranges, e.g. ``80,443,8000-8100``."""
    ports = set()
    for chunk in text.split(','):
        chunk = chunk.strip()
        if not chunk:
            continue
        if '-' in chunk:
            try:
                start, end = (int(p.strip()) for p in chunk.split('-', 1))
            except ValueError:
                continue
            if start > end:
                start, end = end, start
            for p in range(max(1, start), min(65535, end) + 1):
                ports.add(p)
        else:
            try:
                p = int(chunk)
            except ValueError:
                continue
            if 1 <= p <= 65535:
                ports.add(p)
    return sorted(ports)


def scan_port(ip, port, timeout):
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            return port if sock.connect_ex((ip, port)) == 0 else None
    except OSError:
        return None


def main():
    target = get_input("Enter target", validators="required")
    try:
        ip = socket.gethostbyname(target)
    except (socket.gaierror, socket.herror, socket.timeout, OSError):
        console.print(
            "\n[bold red] Failed to resolve hostname",
            "\n[bold red] Please check your target and try again.",
        )
        return

    scan_type = get_input(
        "Select scan type",
        input_type="choice",
        choices=["Common ports", "All ports (1-65535)", "Custom"]
    )

    if scan_type == "Common ports":
        ports = COMMON_PORTS
    elif scan_type == "Custom":
        port_text = get_input(
            "Enter ports",
            instruction="(e.g. 80,443,8000-8100)",
            validators="required",
        )
        ports = _parse_custom_ports(port_text)
        if not ports:
            console.print("[bold red] No valid ports parsed from input[/bold red]")
            return
    else:
        ports = list(range(1, 65536))

    default_timeout = str(cfg_get("port_scan_timeout", 1.0))
    default_workers = str(cfg_get("port_scan_workers", 100))

    timeout_text = get_input(
        "Enter timeout",
        default=default_timeout,
        instruction="(seconds)",
    )
    try:
        timeout = max(0.1, float(timeout_text))
    except ValueError:
        timeout = 1.0

    workers = int(
        get_input(
            "Enter workers",
            default=default_workers,
            validators="number",
        )
    )
    workers = max(1, min(workers, 1000))

    console.print(
        f"\n[bold green] Target Info:[/]\n"
        f" • Host: {target}\n"
        f" • IP: {ip}\n"
        f" • Ports: {len(ports)}\n"
        f" • Timeout: {timeout}s\n"
        f" • Workers: {workers}\n"
    )
    console.print(f"[bold blue] Starting scan...[/]\n")

    open_ports = []
    with Progress(
        TextColumn("[bold blue]│[/] {task.description}"),
        BarColumn(complete_style="green"),
        TextColumn("{task.percentage:>3.0f}%"),
        TimeRemainingColumn(),
        console=console,
        transient=True,
    ) as progress:
        task = progress.add_task(" Scanning ports", total=len(ports))

        with ThreadPoolExecutor(max_workers=workers) as executor:
            futures = [executor.submit(scan_port, ip, port, timeout) for port in ports]
            for future in as_completed(futures):
                if result := future.result():
                    open_ports.append(result)
                    progress.console.print(f" [green]✓[/] Port {result} is open")
                progress.advance(task)

    if not open_ports:
        console.print("\n[yellow] No open ports found.[/]\n")
    else:
        console.print(
            f"\n[bold green] {len(open_ports)} open port(s):[/] "
            f"{', '.join(str(p) for p in sorted(open_ports))}\n"
        )
