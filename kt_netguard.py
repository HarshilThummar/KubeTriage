"""Outbound URL guard (SSRF defence) for user-supplied endpoints. Stdlib only.

Used for uploaded kubeconfig servers, AI base URLs and notification webhooks.
Set KUBETRIAGE_ALLOW_PRIVATE_URLS=1 to opt out (for example on a private network you trust).

Limitation: hostnames are resolved when checked; a hostile DNS server could answer differently
later (DNS rebinding). Redirects are not followed by :func:`open_no_redirect`.
"""
import ipaddress
import os
import socket
import urllib.request
from urllib.parse import urlparse

_BLOCKED_NAMES = {"metadata.google.internal", "metadata", "instance-data"}


def opted_out():
    return os.environ.get("KUBETRIAGE_ALLOW_PRIVATE_URLS") == "1"


def _always_blocked(ip):
    """Never acceptable: link-local (cloud metadata), multicast, unspecified."""
    return ip.is_link_local or ip.is_multicast or ip.is_unspecified


def check_url(url, schemes=("https",), allow_local=False, resolve=True):
    """Return `url` if it is acceptable, else raise ValueError with a safe message.

    allow_local permits loopback/private addresses (e.g. a local Ollama daemon) but still
    rejects link-local/metadata addresses.
    """
    parsed = urlparse(str(url or "").strip())
    if parsed.scheme not in schemes:
        raise ValueError("URL scheme must be " + " or ".join(schemes))
    host = (parsed.hostname or "").lower()
    if not host:
        raise ValueError("URL has no host")
    if opted_out():
        return url
    if host in _BLOCKED_NAMES:
        raise ValueError("URL host is a cloud metadata endpoint")
    if host == "localhost" or host.endswith(".localhost"):
        if allow_local:
            return url
        raise ValueError("URL host must not be localhost")
    try:
        addrs = [ipaddress.ip_address(host)]
    except ValueError:
        if not resolve:
            return url
        try:
            infos = socket.getaddrinfo(host, parsed.port or 443, proto=socket.IPPROTO_TCP)
        except OSError:
            return url  # unresolvable here: the request itself will fail
        addrs = [ipaddress.ip_address(i[4][0].split("%")[0]) for i in infos]
    for ip in addrs:
        if getattr(ip, "ipv4_mapped", None):
            ip = ip.ipv4_mapped
        if _always_blocked(ip):
            raise ValueError("URL host is a link-local, multicast or unspecified address")
        if not ip.is_global and not allow_local:
            raise ValueError("URL host resolves to a private or loopback address "
                             "(set KUBETRIAGE_ALLOW_PRIVATE_URLS=1 to allow)")
    return url


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args, **kwargs):  # noqa: D401 - refuse every redirect
        return None


def open_no_redirect(req, timeout):
    """urlopen that does not follow redirects (a redirect could point at an internal host)."""
    return urllib.request.build_opener(_NoRedirect()).open(req, timeout=timeout)  # noqa: S310
