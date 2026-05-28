import datetime
from cryptography import x509
from cryptography.x509.oid import NameOID
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives.serialization import load_pem_private_key, load_pem_public_key
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPrivateKey, RSAPublicKey

Certificate = x509.Certificate
CertificateSigningRequest = x509.CertificateSigningRequest


class CertificateAuthority:
    def __init__(self, name: str, private_key: RSAPrivateKey, certificate: Certificate = None):
        """
        Inicializa una Autoridad de Certificación (CA).
        
        Args:
            name: Nombre de la CA
            private_key: Clave privada RSA de la CA
            certificate: Certificado de la CA (opcional, se crea con create_self_signed_certificate)
        """
        self.name = name
        self.private_key = private_key
        self.certificate = certificate
        self.public_key = private_key.public_key()
    
    def _create_subject_name(self, common_name: str) -> x509.Name:
        """
        Crea un objeto x509.Name con los atributos del sujeto.
        
        Args:
            common_name: El nombre común (CN) del sujeto
            
        Returns:
            Un objeto x509.Name con los atributos configurados
        """
        return x509.Name([
            x509.NameAttribute(NameOID.COUNTRY_NAME, "ES"),
            x509.NameAttribute(NameOID.STATE_OR_PROVINCE_NAME, "Madrid"),
            x509.NameAttribute(NameOID.ORGANIZATION_NAME, "CryptoSafe Inc."),
            x509.NameAttribute(NameOID.COMMON_NAME, common_name)
        ])
    
    def create_self_signed_certificate(self) -> Certificate:
        """
        Crea un certificado auto-firmado para la AC Raíz.
        
        Returns:
            El certificado auto-firmado
        """
        # El subject y el issuer son el mismo (auto-firmado)
        subject = self._create_subject_name(self.name)
        issuer = subject
        
        # Construir el certificado
        cert_builder = x509.CertificateBuilder()
        cert_builder = cert_builder.subject_name(subject)
        cert_builder = cert_builder.issuer_name(issuer)
        cert_builder = cert_builder.public_key(self.public_key)
        cert_builder = cert_builder.serial_number(x509.random_serial_number())
        cert_builder = cert_builder.not_valid_before(datetime.datetime.now(datetime.timezone.utc))
        cert_builder = cert_builder.not_valid_after(
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=3650)  # 10 años
        )
        
        # Añadir extensiones para AC Raíz
        cert_builder = cert_builder.add_extension(
            x509.BasicConstraints(ca=True, path_length=1),
            critical=True
        )
        cert_builder = cert_builder.add_extension(
            x509.KeyUsage(
                digital_signature=False,
                content_commitment=False,
                key_encipherment=False,
                data_encipherment=False,
                key_agreement=False,
                key_cert_sign=True,
                crl_sign=True,
                encipher_only=False,
                decipher_only=False
            ),
            critical=True
        )
        cert_builder = cert_builder.add_extension(
            x509.SubjectAlternativeName([
                x509.DNSName(self.name)  # self.name es "CryptoSafe_Root_CA"
            ]),
            critical=False
        )
        # ExtendedKeyUsage para CA Raíz
        cert_builder = cert_builder.add_extension(
            x509.ExtendedKeyUsage([
                x509.oid.ExtendedKeyUsageOID.SERVER_AUTH,
                x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH
            ]),
            critical=False
        )
        
        # Firmar el certificado auto-firmado
        certificate = cert_builder.sign(self.private_key, hashes.SHA256())
        
        # Guardar y devolver el certificado
        self.certificate = certificate
        return certificate
    
    def sign_certificate(self, subject_name_str: str, subject_public_key: RSAPublicKey, is_ca: bool = False) -> Certificate:
        """
        Firma un certificado para otro sujeto (AC Subordinada o usuario final).
        
        Args:
            subject_name_str: Nombre común del sujeto
            subject_public_key: Clave pública del sujeto
            is_ca: True si el sujeto es una CA, False si es un usuario final
            
        Returns:
            El certificado firmado
        """
        # El issuer es esta CA
        issuer_name = self.certificate.subject
        
        # El subject es el nuevo sujeto
        subject_name = self._create_subject_name(subject_name_str)
        
        # Construir el certificado
        cert_builder = x509.CertificateBuilder()
        cert_builder = cert_builder.subject_name(subject_name)
        cert_builder = cert_builder.issuer_name(issuer_name)
        cert_builder = cert_builder.public_key(subject_public_key)
        cert_builder = cert_builder.serial_number(x509.random_serial_number())
        cert_builder = cert_builder.not_valid_before(datetime.datetime.now(datetime.timezone.utc))
        cert_builder = cert_builder.not_valid_after(
            datetime.datetime.now(datetime.timezone.utc) + datetime.timedelta(days=365)  # 1 año
        )
        
        # Añadir extensiones según el tipo de certificado
        if is_ca:
            # Para AC Subordinada
            cert_builder = cert_builder.add_extension(
                x509.BasicConstraints(ca=True, path_length=0),
                critical=True
            )
            cert_builder = cert_builder.add_extension(
                x509.KeyUsage(
                    digital_signature=False,
                    content_commitment=False,
                    key_encipherment=False,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=True,
                    crl_sign=True,
                    encipher_only=False,
                    decipher_only=False
                ),
                critical=True
            )
            cert_builder = cert_builder.add_extension(
                x509.SubjectAlternativeName([
                    x509.DNSName(subject_name_str)  # subject_name_str es "CryptoSafe_Sub_CA"
                ]),
                critical=False
            )
            # ExtendedKeyUsage para CA subordinada
            cert_builder = cert_builder.add_extension(
                x509.ExtendedKeyUsage([
                    x509.oid.ExtendedKeyUsageOID.SERVER_AUTH,
                    x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH
                ]),
                critical=False
            )
        else:
            # Para usuario final
            cert_builder = cert_builder.add_extension(
                x509.BasicConstraints(ca=False, path_length=None),
                critical=True
            )
            cert_builder = cert_builder.add_extension(
                x509.KeyUsage(
                    digital_signature=True,
                    content_commitment=False,
                    key_encipherment=True,
                    data_encipherment=False,
                    key_agreement=False,
                    key_cert_sign=False,
                    crl_sign=False,
                    encipher_only=False,
                    decipher_only=False
                ),
                critical=True
            )
            cert_builder = cert_builder.add_extension(
                x509.SubjectAlternativeName([
                    # Añadimos el nombre de usuario como un "DNS Name" en el SAN
                    x509.DNSName(subject_name_str)
                ]),
                critical=False  # SAN no necesita ser crítico
            )
            # ExtendedKeyUsage para usuarios (clientAuth para autenticación de cliente)
            cert_builder = cert_builder.add_extension(
                x509.ExtendedKeyUsage([
                    x509.oid.ExtendedKeyUsageOID.CLIENT_AUTH
                ]),
                critical=False
            )
        
        # Firmar el certificado
        certificate = cert_builder.sign(self.private_key, hashes.SHA256())
        
        return certificate
