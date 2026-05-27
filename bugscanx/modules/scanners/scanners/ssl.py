import os
import ssl
import socket

from .base import BaseScanner, resolve_host


class SSLScannerBase(BaseScanner):
    def __init__(
        self,
        **kwargs
    ):
        super().__init__(**kwargs)

    def _build_ssl_context(self):
        # Modern, non-deprecated TLS context. We disable cert verification
        # because bug-host scanning frequently encounters self-signed or
        # mismatched certificates - we only care if the SNI handshake works.
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context

    def _write_companion_files(self, domain_key, ip_key=None):
        """Spit out ``<base>_domains.txt`` and (optionally) ``<base>_ips.txt``
        next to the main txt output, so users can feed them straight into
        downstream toolkit menus without parsing the tabular format.

        Only runs for txt outputs - JSON already preserves structured data.
        """
        if not self.output_file or self.output_format != 'txt':
            return
        if not self._success:
            return
        base, _ = os.path.splitext(self.output_file)

        domains = sorted({r[domain_key] for r in self._success if r.get(domain_key)})
        if domains:
            try:
                with open(base + '_domains.txt', 'w', encoding='utf-8') as f:
                    f.write('\n'.join(domains) + '\n')
            except OSError:
                pass

        if ip_key:
            ips = sorted({
                r[ip_key] for r in self._success
                if r.get(ip_key) and r.get(ip_key) != 'Unknown'
            })
            if ips:
                try:
                    with open(base + '_ips.txt', 'w', encoding='utf-8') as f:
                        f.write('\n'.join(ips) + '\n')
                except OSError:
                    pass

    def resolve_ip(self, host):
        return resolve_host(host) or "Unknown"

    def task(self, payload):
        sni = payload['host']

        if not sni:
            return

        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as socket_client:
                socket_client.settimeout(2)
                socket_client.connect((sni, 443))
                context = self._build_ssl_context()
                with context.wrap_socket(
                    socket_client,
                    server_hostname=sni,
                    do_handshake_on_connect=True,
                ) as ssl_socket:

                    data = {
                        'sni': sni,
                        'tls_version': ssl_socket.version() or 'Unknown',
                    }

                    self._handle_success(data)
        except Exception:
            pass

        self.progress(sni)


class HostSSLScanner(SSLScannerBase):
    def __init__(
        self,
        input_file=None,
        threads=50,
        output_file=None,
        **kwargs
    ):
        super().__init__(threads=threads, is_cidr_input=False, output_file=output_file, **kwargs)
        self.input_file = input_file

        if self.input_file:
            self.set_host_total(self.input_file)

    def log_info(self, **kwargs):
        messages = [
            self.logger.colorize('{tls_version:<8}', 'CYAN'),
            self.logger.colorize('{ip:<15}', 'YELLOW'),
            self.logger.colorize('{sni}', 'LGRAY'),
        ]
        formatted_message = '  '.join(messages).format(**kwargs)
        self.logger.log(formatted_message)
        
        if self.output_file and 'tls_version' in kwargs and kwargs['tls_version']:
            plain_message = f"{kwargs['tls_version']:<8}  {kwargs['ip']:<15}  {kwargs['sni']}"
            self.write_to_file(plain_message)

    def generate_tasks(self):
        for host in self.generate_hosts_from_file(self.input_file):
            yield {
                'host': host,
            }

    def init(self):
        self.write_scan_metadata(self.input_file)
        self.log_info(tls_version='TLS', ip='IP', sni='SNI')
        self.log_info(tls_version='---', ip='--', sni='---')

    def _handle_success(self, data):
        data['ip'] = self.resolve_ip(data['sni'])
        self.success(data)
        self.log_info(**data)

    def complete(self):
        super().complete()
        # Write <base>_domains.txt and <base>_ips.txt next to the main file
        self._write_companion_files(domain_key='sni', ip_key='ip')


class CIDRSSLScanner(SSLScannerBase):
    def __init__(
        self,
        cidr_ranges=None,
        threads=50,
        output_file=None,
        **kwargs
    ):
        super().__init__(threads=threads, is_cidr_input=True, cidr_ranges=cidr_ranges, output_file=output_file, **kwargs)
        self.cidr_ranges = cidr_ranges or []
        
        if self.cidr_ranges:
            self.set_cidr_total(self.cidr_ranges)

    def log_info(self, **kwargs):
        messages = [
            self.logger.colorize('{tls_version:<8}', 'CYAN'),
            self.logger.colorize('{sni}', 'LGRAY'),
        ]
        formatted_message = '  '.join(messages).format(**kwargs)
        self.logger.log(formatted_message)
        
        if self.output_file and 'tls_version' in kwargs and kwargs['tls_version']:
            plain_message = f"{kwargs['tls_version']:<8}  {kwargs['sni']}"
            self.write_to_file(plain_message)

    def generate_tasks(self):
        for host in self.generate_cidr_hosts(self.cidr_ranges):
            yield {
                'host': host,
            }

    def init(self):
        self.write_scan_metadata()
        self.log_info(tls_version='TLS', sni='SNI')
        self.log_info(tls_version='---', sni='---')

    def _handle_success(self, data):
        self.success(data)
        self.log_info(**data)

    def complete(self):
        super().complete()
        # CIDR scans yield IP-as-SNI (no domain column), so we just write
        # <base>_ips.txt - the "sni" value is literally an IPv4 string.
        if self.output_file and self.output_format == 'txt' and self._success:
            base, _ = os.path.splitext(self.output_file)
            ips = sorted({r['sni'] for r in self._success if r.get('sni')})
            if ips:
                try:
                    with open(base + '_ips.txt', 'w', encoding='utf-8') as f:
                        f.write('\n'.join(ips) + '\n')
                except OSError:
                    pass
