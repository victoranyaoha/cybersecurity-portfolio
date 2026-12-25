
import socket
import ssl
import http.client
import ipaddress

from urllib.parse import urlsplit
from modules.common import normalize_domain


# Maximum time allowed for a connection.
DEFAULT_TIMEOUT = 10

# Maximum response body NEON will read.
MAX_RESPONSE_SIZE = 2 * 1024 * 1024


class PinnedHTTPConnection(http.client.HTTPConnection):
    """
    HTTP connection that connects to a previously validated IP.
    """

    def __init__(self, host, port, pinned_ip, timeout):
        super().__init__(host, port, timeout=timeout)
        self.pinned_ip = pinned_ip

    def connect(self):
        self.sock = socket.create_connection(
            (self.pinned_ip, self.port),
            self.timeout
        )


class PinnedHTTPSConnection(http.client.HTTPSConnection):
    """
    HTTPS connection that connects to a validated IP
    while preserving TLS certificate verification and SNI.
    """

    def __init__(self, host, port, pinned_ip, timeout):
        context = ssl.create_default_context()

        super().__init__(
            host,
            port,
            timeout=timeout,
            context=context
        )

        self.pinned_ip = pinned_ip

    def connect(self):
        raw_socket = socket.create_connection(
            (self.pinned_ip, self.port),
            self.timeout
        )

        try:
            self.sock = self._context.wrap_socket(
                raw_socket,
                server_hostname=self.host
            )
        except Exception:
            raw_socket.close()
            raise


def resolve_public_ips(hostname):
    """
    Resolve a hostname and reject private or unsafe IP addresses.

    Returns validated IP addresses.
    """

    try:
        results = socket.getaddrinfo(
            hostname,
            None,
            type=socket.SOCK_STREAM
        )
    except socket.gaierror as error:
        raise ValueError(
            f"DNS resolution failed: {error}"
        )

    addresses = set()

    for result in results:
        address = result[4][0]

        try:
            ip = ipaddress.ip_address(address)
        except ValueError:
            continue

        if not ip.is_global:
            raise ValueError(
                f"Unsafe destination IP rejected: {ip}"
            )

        addresses.add(ip.compressed)

    if not addresses:
        raise ValueError(
            "No valid public IP addresses were found."
        )

    return sorted(addresses)


def safe_http_get(target, timeout=DEFAULT_TIMEOUT):
    """
    Safely retrieve a website without following redirects
    or performing another DNS lookup during connection.
    """

    if not isinstance(timeout, (int, float)) or timeout <= 0:
        raise ValueError("Timeout must be a positive number.")

    if timeout > 60:
        raise ValueError("Timeout cannot exceed 60 seconds.")

    if not isinstance(target, str) or not target.strip():
        raise ValueError("A website address is required.")

    target = target.strip()

    if "://" not in target:
        parsed = urlsplit("//" + target)
        scheme = "https"
    else:
        parsed = urlsplit(target)
        scheme = parsed.scheme.lower()

    if scheme not in ("http", "https"):
        raise ValueError("Only HTTP and HTTPS are supported.")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("Credentials in URLs are not allowed.")

    try:
        explicit_port = parsed.port
    except ValueError:
        raise ValueError("Invalid port number.")

    default_port = 443 if scheme == "https" else 80

    if explicit_port is not None and explicit_port != default_port:
        raise ValueError("Only standard HTTP and HTTPS ports are supported.")

    if not parsed.hostname:
        raise ValueError("A valid hostname is required.")

    hostname = normalize_domain(parsed.hostname)

    port = default_port

    # Resolve DNS only once.
    validated_ips = resolve_public_ips(hostname)

    path = parsed.path or "/"

    if parsed.query:
        path += "?" + parsed.query

    if ":" in hostname:
        host_header = f"[{hostname}]"
    else:
        host_header = hostname

    last_error = None

    # Try only the IP addresses already validated.
    for pinned_ip in validated_ips:

        connection = None

        try:
            if scheme == "https":
                connection = PinnedHTTPSConnection(
                    hostname,
                    port,
                    pinned_ip,
                    timeout
                )
            else:
                connection = PinnedHTTPConnection(
                    hostname,
                    port,
                    pinned_ip,
                    timeout
                )

            connection.request(
                "GET",
                path,
                headers={
                    "Host": host_header,
                    "User-Agent": "NEON-Security-Scanner/1.0",
                    "Connection": "close"
                }
            )

            response = connection.getresponse()

            body = response.read(MAX_RESPONSE_SIZE + 1)

            truncated = len(body) > MAX_RESPONSE_SIZE

            body = body[:MAX_RESPONSE_SIZE]

            charset = response.headers.get_content_charset() or "utf-8"

            text = body.decode(
                charset,
                errors="replace"
            )

            return {
                "url": f"{scheme}://{host_header}{path}",
                "hostname": hostname,
                "connected_ip": pinned_ip,
                "status_code": response.status,
                "reason": response.reason,
                "headers": dict(response.getheaders()),
                "text": text,
                "truncated": truncated
            }

        except (OSError, ssl.SSLError, http.client.HTTPException) as error:
            last_error = error

        finally:
            if connection is not None:
                connection.close()

    raise ConnectionError(
        f"Could not connect to the validated IP addresses: {last_error}"
    )
