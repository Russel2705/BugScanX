from collections import defaultdict
from rich.console import Console


class SubFinderConsole(Console):
    def __init__(self):
        super().__init__()
        self.total_subdomains = 0
        self.domain_stats = {}
        # Per-source counters. NOTE: a subdomain found by multiple sources
        # is counted in each, so the sum of source_stats values may exceed
        # total_subdomains. That's intentional - it shows which source
        # contributed what.
        self.source_stats = defaultdict(int)
        self.source_errors = defaultdict(int)

    def print_domain_start(self, domain):
        self.print(f"[cyan]Processing: {domain}[/cyan]")

    def update_domain_stats(self, domain, count):
        self.domain_stats[domain] = count
        self.total_subdomains += count

    def update_source_stats(self, source_name, count, errored=False):
        self.source_stats[source_name] += count
        if errored:
            self.source_errors[source_name] += 1

    def print_domain_complete(self, domain, count):
        self.print(f"[green]{domain}: {count} subdomains found[/green]")

    def print_final_summary(self, output_file):
        print("\r\033[K", end="")
        self.print(
            f"\n[green]Total: [bold]{self.total_subdomains}[/bold] subdomains found"
        )
        if self.source_stats:
            self.print("\n[bold cyan]Source breakdown:[/bold cyan]")
            ranked = sorted(
                self.source_stats.items(),
                key=lambda item: item[1],
                reverse=True,
            )
            for source_name, count in ranked:
                err = self.source_errors.get(source_name, 0)
                err_label = f" [red](errors: {err})[/red]" if err else ""
                self.print(f"  • {source_name}: {count}{err_label}")
        self.print(f"[green]Results saved to {output_file}[/green]")

    def print_progress(self, current, total):
        self.print(f"Progress: {current} / {total}", end="\r")

    def print_error(self, message):
        self.print(f"[red]{message}[/red]")
