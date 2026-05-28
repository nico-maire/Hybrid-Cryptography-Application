from dataclasses import dataclass

@dataclass(frozen = True)
class EncryptedPackage:
    # Cifrado Híbrido)
    encrypted_session_key: bytes
    iv_nonce: bytes
    tag: bytes
    ciphertext: bytes
    # Firma y PKI
    sender_certificate: bytes
    signature: bytes