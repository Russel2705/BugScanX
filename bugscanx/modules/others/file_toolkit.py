import os
import re
import socket
import ipaddress
from collections import defaultdict
from concurrent.futures import ThreadPoolExecutor, as_completed
from rich import print
from rich.panel import Panel
from rich.padding import Padding
from rich.progress import Progress, TimeElapsedColumn
from bugscanx.utils.prompts import get_input, get_confirm, clear_screen
from bugscanx.utils.parsers import parse_scan_line, extract_domains_and_ips
from bugscanx import ascii


def read_lines(file_path):
    try:
        with open(file_path, "r", encoding="utf-8") as file:
            return [line.strip() for line in file.readlines()]
    except Exception as e:
        print(f"[red] Error reading file {file_path}: {e}[/red]")
        return []


def write_lines(file_path, lines):
    try:
        with open(file_path, "w", encoding="utf-8") as file:
            file.writelines(f"{line}\n" for line in lines)
        return True
    except Exception as e:
        print(f"[red] Error writing to file {file_path}: {e}[/red]")
        return False


def split_file():
    file_path = get_input("Enter filename", input_type="file", validators="file")
    parts = int(get_input("Number of parts", validators="number"))
    lines = read_lines(file_path)
    if not lines:
        return
    
    lines_per_file = len(lines) // parts
    file_base = os.path.splitext(file_path)[0]
    created_files = []
    
    for i in range(parts):
        start_idx = i * lines_per_file
        end_idx = None if i == parts - 1 else (i + 1) * lines_per_file
        part_file = f"{file_base}_part_{i + 1}.txt"
        
        if write_lines(part_file, lines[start_idx:end_idx]):
            created_files.append((part_file, len(lines[start_idx:end_idx])))
    
    if created_files:
        print("\n[bold cyan]FILE SPLIT RESULTS[/bold cyan]")
        print(f"[green]Split '{os.path.basename(file_path)}' into {len(created_files)} parts:[/green]")
        for file_path, line_count in created_files:
            print(f"[green] • {os.path.basename(file_path)}: {line_count} lines[/green]")
        print()


def merge_files():
    directory = get_input("Enter directory path", default=os.getcwd())
    
    if get_confirm(" Merge all txt files?"):
        files_to_merge = [f for f in os.listdir(directory) if f.endswith('.txt')]
    else:
        filenames = get_input("Files to merge (comma-separated)")
        files_to_merge = [f.strip() for f in filenames.split(',') if f.strip()]
    
    if not files_to_merge:
        print("[red] No files found to merge[/red]")
        return
    
    output_file = get_input("Enter output filename")
    output_path = os.path.join(directory, output_file)
    lines = []
    for filename in files_to_merge:
        file_path = os.path.join(directory, filename)
        lines.extend(read_lines(file_path))
    
    if write_lines(output_path, lines):
        print("\n[bold cyan]FILE MERGE RESULTS[/bold cyan]")
        print(f"[green]Successfully merged {len(files_to_merge)} files into '{output_file}'[/green]")
        print(f"[green] • Total lines: {len(lines)}[/green]")
        print(f"[green] • Output location: {directory}[/green]")
        print()


def clean_file():
    input_file = get_input("Enter filename", input_type="file", validators="file")
    domain_output_file = get_input("Enter domains output filename")
    ip_output_file = get_input("Enter IP output filename")
    
    content = read_lines(input_file)
    if not content:
        return
    
    domain_pattern = r'\b(?:[a-zA-Z0-9-]+\.)+[a-zA-Z]{2,6}\b'
    ip_pattern = r'\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b'
    
    domains = sorted(set(re.findall(domain_pattern, '\n'.join(content))))
    ips = sorted(set(re.findall(ip_pattern, '\n'.join(content))))
    
    domains_success = write_lines(domain_output_file, domains)
    ips_success = write_lines(ip_output_file, ips)
    
    if domains_success or ips_success:
        print(f"\n[bold cyan]FILE CLEANER RESULTS[/bold cyan]")
        print(f"[green]Results for '{os.path.basename(input_file)}':[/green]")
        if domains_success:
            print(f"[green] • Extracted {len(domains)} unique domains to '{os.path.basename(domain_output_file)}'[/green]")
        if ips_success:
            print(f"[green] • Extracted {len(ips)} unique IP addresses to '{os.path.basename(ip_output_file)}'[/green]")
        print()


def remove_duplicates():
    file_path = get_input("Enter filename", input_type="file", validators="file")
    lines = read_lines(file_path)
    if not lines:
        return
    
    unique_lines = sorted(set(lines))
    duplicates_removed = len(lines) - len(unique_lines)
    
    if write_lines(file_path, unique_lines):
        print(f"\n[bold cyan]DEDUPLICATION RESULTS[/bold cyan]")
        print(f"[green]Successfully removed duplicates from '{os.path.basename(file_path)}':[/green]")
        print(f"[green] • Original count: {len(lines)} lines[/green]")
        print(f"[green] • Unique count: {len(unique_lines)} lines[/green]")
        print(f"[green] • Duplicates removed: {duplicates_removed} lines[/green]")
        print()


def filter_by_tlds():
    file_path = get_input("Enter filename", input_type="file", validators="file")
    tlds_input = get_input("Enter TLDs ", instruction="(e.g. com, org)")
    
    domains = read_lines(file_path)
    if not domains:
        return
    
    tld_dict = defaultdict(list)
    for domain in domains:
        parts = domain.split('.')
        if len(parts) > 1:
            tld = parts[-1].lower()
            tld_dict[tld].append(domain)
    
    base_name = os.path.splitext(file_path)[0]
    if tlds_input.lower() != 'all':
        target_tlds = [tld.strip().lstrip('.').lower() 
                      for tld in tlds_input.split(',')]
    else:
        target_tlds = list(tld_dict.keys())
    
    success_count = 0
    print(f"\n[bold cyan]TLD FILTER RESULTS[/bold cyan]")
    print(f"[green]Filtering domains by TLDs from '{os.path.basename(file_path)}':[/green]")
    
    for tld in target_tlds:
        if tld in tld_dict:
            tld_file = f"{base_name}_{tld}.txt"
            if write_lines(tld_file, sorted(tld_dict[tld])):
                success_count += 1
                print(f"[green] • Created '{os.path.basename(tld_file)}' with {len(tld_dict[tld])} domains[/green]")
        else:
            print(f"[yellow] • No domains found with .{tld} TLD[/yellow]")
    print()


def filter_by_keywords():
    file_path = get_input("Enter filename", input_type="file", validators="file")
    keywords = [k.strip().lower() for k in get_input("Enter keyword(s)").split(',')]
    output_file = get_input("Enter output filename")
    
    lines = read_lines(file_path)
    if not lines:
        return
    
    filtered_lines = [
        line for line in lines if any(k in line.lower() for k in keywords)
    ]
    
    if write_lines(output_file, filtered_lines):
        print(f"\n[bold cyan]KEYWORD FILTER RESULTS[/bold cyan]")
        print(f"[green]Successfully filtered content by keywords:[/green]")
        print(f"[green] • Input lines: {len(lines)}[/green]")
        print(f"[green] • Matched lines: {len(filtered_lines)}[/green]")
        print(f"[green] • Keywords used: {', '.join(keywords)}[/green]")
        print(f"[green] • Output file: '{os.path.basename(output_file)}'[/green]")
        print()


def cidr_to_ip():
    cidr_input = get_input("Enter CIDR range", validators="cidr")
    output_file = get_input("Enter output filename")
    
    try:
        network = ipaddress.ip_network(cidr_input.strip(), strict=False)
        ip_addresses = [str(ip) for ip in network.hosts()]
    except ValueError as e:
        print(f"[red] Invalid CIDR range: {cidr_input} - {str(e)}[/red]")
        return
    
    if ip_addresses and write_lines(output_file, ip_addresses):
        print(f"\n[bold cyan]CIDR RESULTS[/bold cyan]")
        print(f"[green]Successfully converted CIDR to IP addresses:[/green]")
        print(f"[green] • CIDR range: {cidr_input}[/green]")
        print(f"[green] • Total IPs: {len(ip_addresses)}[/green]")
        print(f"[green] • Output file: '{os.path.basename(output_file)}'[/green]")
        print()


def domains_to_ip():
    file_path = get_input("Enter filename", input_type="file", validators="file")
    output_file = get_input("Enter output filename")

    raw_lines = read_lines(file_path)
    if not raw_lines:
        return

    # Parse every line - works for plain "foo.com" lists AND for column-
    # aligned BugScanX scan outputs. Pre-resolved IPs from scan rows are
    # captured so we can skip redundant DNS lookups later.
    parsed_domains = []
    pre_resolved = {}
    for line in raw_lines:
        domain, ip = parse_scan_line(line)
        if domain:
            parsed_domains.append(domain)
            if ip:
                pre_resolved.setdefault(domain, ip)

    if not parsed_domains:
        print(f"[red] No valid domains found in '{os.path.basename(file_path)}'[/red]")
        print(f"[yellow] Tip: if this file is a scan output, try menu [9] EXTRACT FROM SCAN first.[/yellow]")
        return

    unique_domains = sorted(set(parsed_domains))
    if pre_resolved:
        print(
            f"[cyan] Detected {len(unique_domains)} unique domain(s); "
            f"{len(pre_resolved)} already have an IP from the input file[/cyan]"
        )

    ip_addresses = set()
    resolved_count = 0
    failed_count = 0

    # Honour pre-resolved IPs to avoid hitting the DNS resolver for nothing
    domains_needing_lookup = []
    for domain in unique_domains:
        if domain in pre_resolved:
            ip_addresses.add(pre_resolved[domain])
            resolved_count += 1
        else:
            domains_needing_lookup.append(domain)

    if domains_needing_lookup:
        socket.setdefaulttimeout(1)

        with Progress(
            *Progress.get_default_columns(), TimeElapsedColumn(), transient=True
        ) as progress:
            task = progress.add_task(
                "[yellow] Resolving", total=len(domains_needing_lookup)
            )

            with ThreadPoolExecutor(max_workers=100) as executor:
                def resolve_domain(domain):
                    # Catch the full family of resolver failures. socket.herror
                    # is raised by Bionic/Termux when the resolver returns an
                    # ambiguous status, IndexError can happen if the response
                    # has no addresses, and OSError covers underlying network
                    # failures. Anything that escapes here would crash the
                    # whole batch via future.result().
                    try:
                        result = socket.gethostbyname_ex(domain.strip())
                        addresses = result[2] if len(result) > 2 else []
                        if not addresses:
                            return domain, None
                        return domain, addresses[0]
                    except (
                        socket.gaierror,
                        socket.herror,
                        socket.timeout,
                        OSError,
                        UnicodeError,
                        IndexError,
                    ):
                        return domain, None

                futures = [
                    executor.submit(resolve_domain, domain)
                    for domain in domains_needing_lookup
                ]
                for future in as_completed(futures):
                    domain, ip = future.result()
                    if ip:
                        ip_addresses.add(ip)
                        resolved_count += 1
                    else:
                        failed_count += 1
                    progress.update(task, advance=1)

    if ip_addresses and write_lines(output_file, sorted(ip_addresses)):
        print(f"\n[bold cyan]DOMAIN RESOLUTION RESULTS[/bold cyan]")
        print(f"[green]Successfully resolved domains to IP addresses:[/green]")
        print(f"[green] • Input domains: {len(unique_domains)}[/green]")
        print(f"[green] • Pre-resolved from input: {len(pre_resolved)}[/green]")
        print(f"[green] • Resolved via DNS: {resolved_count - len(pre_resolved)}[/green]")
        print(f"[green] • Failed to resolve: {failed_count}[/green]")
        print(f"[green] • Unique IP addresses: {len(ip_addresses)}[/green]")
        print(f"[green] • Output file: '{os.path.basename(output_file)}'[/green]")
        print()
    else:
        print("\n[red]No domains could be resolved or there was an error writing to the output file[/red]\n")


def extract_from_scan():
    """Pull clean domain / IP lists out of a BugScanX scan-output file.

    BugScanX scanners write column-aligned text such as::

        TLS       IP               SNI
        TLSv1.3   23.45.67.89      static.whatsapp.net

    Other toolkit functions expect plain "one item per line", so this
    option does the conversion. The same code path also works for plain
    files, in which case it just deduplicates the input.
    """
    file_path = get_input("Enter scan output file", input_type="file", validators="file")
    extract_choice = get_input(
        "What to extract?",
        input_type="choice",
        choices=[
            "Domains only",
            "IPs only",
            "Both (separate files)",
        ],
    )

    raw_lines = read_lines(file_path)
    if not raw_lines:
        return

    domains, ips = extract_domains_and_ips(raw_lines)
    if not domains and not ips:
        print(f"[red] No domains or IPs found in '{os.path.basename(file_path)}'[/red]")
        return

    base, _ = os.path.splitext(file_path)

    print(f"\n[bold cyan]EXTRACT FROM SCAN[/bold cyan]")
    print(f"[green]Source: '{os.path.basename(file_path)}' ({len(raw_lines)} lines)[/green]")
    print(f"[green] • Unique domains parsed: {len(domains)}[/green]")
    print(f"[green] • Unique IPs parsed:     {len(ips)}[/green]")

    if extract_choice == "Domains only":
        out = get_input("Output filename", default=f"{base}_domains.txt")
        if write_lines(out, domains):
            print(f"[green] • Wrote {len(domains)} domain(s) to '{os.path.basename(out)}'[/green]")
    elif extract_choice == "IPs only":
        out = get_input("Output filename", default=f"{base}_ips.txt")
        if write_lines(out, ips):
            print(f"[green] • Wrote {len(ips)} IP(s) to '{os.path.basename(out)}'[/green]")
    else:
        d_out = get_input("Domains output filename", default=f"{base}_domains.txt")
        i_out = get_input("IPs output filename", default=f"{base}_ips.txt")
        if write_lines(d_out, domains):
            print(f"[green] • Wrote {len(domains)} domain(s) to '{os.path.basename(d_out)}'[/green]")
        if write_lines(i_out, ips):
            print(f"[green] • Wrote {len(ips)} IP(s) to '{os.path.basename(i_out)}'[/green]")
    print()


def main():
    options = {
        "1": ("SPLIT FILE", split_file, "bold cyan"),
        "2": ("MERGE FILES", merge_files, "bold blue"),
        "3": ("CLEAN FILE", clean_file, "bold cyan"),
        "4": ("DEDUPLICATE", remove_duplicates, "bold yellow"),
        "5": ("FILTER BY TLD", filter_by_tlds, "bold magenta"),
        "6": ("FILTER BY KEYWORD", filter_by_keywords, "bold yellow"),
        "7": ("CIDR TO IP", cidr_to_ip, "bold green"),
        "8": ("DOMAIN TO IP", domains_to_ip, "bold blue"),
        "9": ("EXTRACT FROM SCAN", extract_from_scan, "bold magenta"),
        "0": ("BACK", lambda: None, "bold red"),
    }

    while True:
        print("\n".join(
            f"[{color}] [{key}] {desc}" for key, (desc, _, color) in options.items()
        ))

        choice = input("\n\033[36m [-] Your Choice: \033[0m").strip()

        if choice == '0':
            raise KeyboardInterrupt

        action = options.get(choice)
        if not action:
            ascii("FILE TOOLKIT")
            continue

        desc, func, color = action

        try:
            clear_screen()
            print(Padding(Panel.fit(
                f"[{color}]{desc}[/{color}]",
                border_style=color
            ), (0, 0, 1, 2)))
            func()
            print("\n[yellow] Press Enter to continue...", end="")
            input()
        except KeyboardInterrupt:
            pass
        finally:
            ascii("FILE TOOLKIT")
