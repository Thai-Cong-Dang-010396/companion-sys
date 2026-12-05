from __future__ import annotations

from pathlib import Path

from cryptography import x509
from cryptography.x509.oid import ExtensionOID

from ogk_server.dev_cert import ensure_dev_tls_cert_with_status


def test_dev_cert_regenerates_automatically_when_dynamic_ip_changes(
    tmp_path: Path,
) -> None:
    cert_dir = tmp_path / "certs"

    first = ensure_dev_tls_cert_with_status(cert_dir, extra_ips=["192.168.1.50"])
    assert first.regenerated is True
    assert "192.168.1.50" in first.ips

    # Calling again with the same IP reuses existing cert.pem
    second = ensure_dev_tls_cert_with_status(cert_dir, extra_ips=["192.168.1.50"])
    assert second.regenerated is False
    assert second.reason == "up_to_date"

    # Simulate DHCP dynamic IP change -> cert.pem must auto-regenerate with new IP in SAN
    third = ensure_dev_tls_cert_with_status(cert_dir, extra_ips=["192.168.1.88"])
    assert third.regenerated is True
    assert "ip_or_host_changed" in third.reason

    cert = x509.load_pem_x509_certificate(third.cert_path.read_bytes())
    san = cert.extensions.get_extension_for_oid(
        ExtensionOID.SUBJECT_ALTERNATIVE_NAME
    ).value
    san_ips = {str(ip) for ip in san.get_values_for_type(x509.IPAddress)}
    assert "127.0.0.1" in san_ips
    assert "192.168.1.88" in san_ips

    # Force renewal flag always regenerates
    forced = ensure_dev_tls_cert_with_status(
        cert_dir, extra_ips=["192.168.1.88"], force=True
    )
    assert forced.regenerated is True
    assert forced.reason == "forced"
