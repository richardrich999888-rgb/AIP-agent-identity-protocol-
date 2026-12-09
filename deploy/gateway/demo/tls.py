"""One ephemeral CA for the gateway and its private policy-server connection."""
from datetime import datetime, timedelta, timezone
from ipaddress import ip_address
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID


def issue(work):
    now = datetime.now(timezone.utc)
    ca = ec.generate_private_key(ec.SECP256R1())
    issuer = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "VANIAN demo CA")])

    def template(name, pub):
        return (x509.CertificateBuilder().subject_name(name).issuer_name(issuer).public_key(pub)
                .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=1))
                .not_valid_after(now + timedelta(hours=1)))

    ca_cert = (template(issuer, ca.public_key()).add_extension(x509.BasicConstraints(True, 0), True)
               .sign(ca, hashes.SHA256()))
    (work / "ca.pem").write_bytes(ca_cert.public_bytes(serialization.Encoding.PEM))
    for name, usage in [("gateway", ExtendedKeyUsageOID.CLIENT_AUTH), ("dp", ExtendedKeyUsageOID.SERVER_AUTH), ("reader", ExtendedKeyUsageOID.SERVER_AUTH)]:
        key = ec.generate_private_key(ec.SECP256R1())
        cert = (template(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, name)]), key.public_key())
                .add_extension(x509.BasicConstraints(False, None), True)
                .add_extension(x509.ExtendedKeyUsage([usage]), False)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(name), x509.IPAddress(ip_address("127.0.0.1"))]), False)
                .sign(ca, hashes.SHA256()))
        (work / (name + ".pem")).write_bytes(cert.public_bytes(serialization.Encoding.PEM))
        (work / (name + ".key")).write_bytes(key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8, serialization.NoEncryption()))
