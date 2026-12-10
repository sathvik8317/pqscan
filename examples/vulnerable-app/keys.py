"""Demo only: planted quantum-vulnerable crypto for pqscan to find."""
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, rsa

signing_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
legacy_key = RSA.generate(1024)
device_key = ec.generate_private_key(ec.SECP256R1())
signature = device_key.sign(b"hello", ec.ECDSA(hashes.SHA256()))
