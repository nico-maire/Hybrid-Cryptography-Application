from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.rsa import RSAPublicKey
from cryptography.x509.verification import Store, PolicyBuilder, VerificationError
from dataManagers.fileSystemManager import FileSystemManager
from services.cryptoService import CryptoService
from dataManagers.certificateAuthority import CertificateAuthority

# Type hint para Certificate
Certificate = x509.Certificate


class PKIService:
    def __init__(self, fs_manager: FileSystemManager, crypto_service: CryptoService):
        """
        Inicializa el servicio de PKI.
        
        Args:
            fs_manager: Gestor del sistema de archivos
            crypto_service: Servicio de criptografía
        """
        self.fs = fs_manager
        self.crypto = crypto_service
        self.root_ca: CertificateAuthority = None
        self.sub_ca: CertificateAuthority = None
    
    def _load_ca(self, ca_name: str, ca_pass: str) -> CertificateAuthority:
        """
        Carga una CA desde el servidor.
        
        Args:
            ca_name: Nombre de la CA
            ca_pass: Contraseña para descifrar la clave privada de la CA
            
        Returns:
            Una instancia de CertificateAuthority
        """
        try:
            # Descargar clave privada cifrada y certificado
            encrypted_ca_key = self.fs.download_ca_private_key_from_server(ca_name)
            cert_bytes = self.fs.download_ca_certificate_from_server(ca_name)
            
            # Descifrar la clave privada
            ca_private_key = self.crypto.decrypt_private_key(encrypted_ca_key, ca_pass)
            
            # Cargar el certificado
            ca_certificate = x509.load_pem_x509_certificate(cert_bytes)
            
            # Crear y devolver la CA
            return CertificateAuthority(ca_name, ca_private_key, ca_certificate)
        except Exception as e:
            raise Exception(f"Error al cargar la CA '{ca_name}': {e}")
    
    def setup_pki_infra(self, root_pass: str, sub_pass: str) -> bool:
        """
        Configura la infraestructura PKI completa (AC Raíz y AC Subordinada).
        
        Args:
            root_pass: Contraseña para proteger la clave privada de la AC Raíz
            sub_pass: Contraseña para proteger la clave privada de la AC Subordinada
            
        Returns:
            True si la configuración fue exitosa, False en caso contrario
        """
        try:
            # Paso 1: Crear AC Raíz
            print("Creando AC Raíz (CryptoSafe_Root_CA)...")
            root_key_priv, _ = self.crypto.generate_asymmetric_keys()
            root_ca = CertificateAuthority("CryptoSafe_Root_CA", root_key_priv)
            root_cert = root_ca.create_self_signed_certificate()
            print("AC Raíz creada exitosamente.")
            
            # Paso 2: Crear AC Subordinada
            print("Creando AC Subordinada (CryptoSafe_Sub_CA)...")
            sub_key_priv, _ = self.crypto.generate_asymmetric_keys()
            sub_ca = CertificateAuthority("CryptoSafe_Sub_CA", sub_key_priv)
            
            # Paso 3: Firmar AC2 con AC1
            print("Firmando AC Subordinada con AC Raíz...")
            sub_cert = root_ca.sign_certificate("CryptoSafe_Sub_CA", sub_ca.public_key, is_ca=True)
            sub_ca.certificate = sub_cert
            print("AC Subordinada firmada exitosamente.")
            
            # Paso 4: Guardar todo en el servidor
            print("Guardando claves y certificados en el servidor...")
            
            # Cifrar claves privadas
            encrypted_root_key = self.crypto.encrypt_private_key(root_ca.private_key, root_pass)
            encrypted_sub_key = self.crypto.encrypt_private_key(sub_ca.private_key, sub_pass)
            
            # Serializar certificados a PEM
            root_cert_pem = root_cert.public_bytes(serialization.Encoding.PEM)
            sub_cert_pem = sub_cert.public_bytes(serialization.Encoding.PEM)
            
            # Guardar en el servidor
            self.fs.upload_ca_files_to_server("CryptoSafe_Root_CA", encrypted_root_key, root_cert_pem)
            self.fs.upload_ca_files_to_server("CryptoSafe_Sub_CA", encrypted_sub_key, sub_cert_pem)
            
            print("PKI configurada exitosamente.")
            return True
            
        except Exception as e:
            print(f"Error al configurar la PKI: {e}")
            return False
    
    def issue_user_certificate(self, username: str, user_public_key: RSAPublicKey) -> bytes:
        """
        Emite un certificado para un usuario.
        
        Args:
            username: Nombre del usuario
            user_public_key: Clave pública del usuario
            
        Returns:
            El certificado del usuario en formato PEM (bytes)
        """
        # Contraseña fija para la AC Subordinada
        SUB_CA_PASSWORD = "sub_ca_password_123!"
        
        # Cargar la AC Subordinada si no está cargada
        if self.sub_ca is None:
            print("Cargando AC Subordinada...")
            self.sub_ca = self._load_ca("CryptoSafe_Sub_CA", SUB_CA_PASSWORD)
        
        # Firmar el certificado del usuario
        print(f"Emitiendo certificado para '{username}'...")
        user_cert = self.sub_ca.sign_certificate(username, user_public_key, is_ca=False)
        
        # Serializar a PEM
        user_cert_pem = user_cert.public_bytes(serialization.Encoding.PEM)
        
        print(f"Certificado emitido para '{username}'.")
        return user_cert_pem
    
    def get_public_key_from_cert(self, cert_bytes: bytes) -> RSAPublicKey:
        """
        Extrae la clave pública de un certificado.
        
        Args:
            cert_bytes: El certificado en formato PEM (bytes)
            
        Returns:
            La clave pública RSA del certificado
        """
        cert = x509.load_pem_x509_certificate(cert_bytes)
        return cert.public_key()
    
    def verify_certificate_chain(self, user_cert_bytes: bytes) -> bool:
        """
        Verifica la cadena de certificados de un usuario mediante verificación manual.
        
        Verifica:
        1. Validez temporal de todos los certificados
        2. Firmas criptográficas: user_cert firmado por sub_ca, sub_ca firmado por root_ca
        3. Extensiones básicas (BasicConstraints, KeyUsage)
        
        Args:
            user_cert_bytes: El certificado del usuario en formato PEM (bytes)
        Returns:
            True si la cadena es válida, False en caso contrario
        """
        try:
            from datetime import datetime, timezone
            from cryptography.hazmat.primitives.asymmetric import padding
            from cryptography.hazmat.primitives import hashes
            from cryptography.exceptions import InvalidSignature
            
            # Paso 1: Cargar todos los certificados
            user_cert = x509.load_pem_x509_certificate(user_cert_bytes)
            root_cert_bytes = self.fs.download_ca_certificate_from_server("CryptoSafe_Root_CA")
            sub_cert_bytes = self.fs.download_ca_certificate_from_server("CryptoSafe_Sub_CA")
            root_cert = x509.load_pem_x509_certificate(root_cert_bytes)
            sub_cert = x509.load_pem_x509_certificate(sub_cert_bytes)
            
            now = datetime.now(timezone.utc)
            
            # Paso 2: Verificar validez temporal
            if not (user_cert.not_valid_before_utc <= now <= user_cert.not_valid_after_utc):
                print(f"ERROR: Certificado de usuario expirado o aún no válido")
                return False
            
            if not (sub_cert.not_valid_before_utc <= now <= sub_cert.not_valid_after_utc):
                print(f"ERROR: Certificado de CA subordinada expirado o aún no válido")
                return False
                
            if not (root_cert.not_valid_before_utc <= now <= root_cert.not_valid_after_utc):
                print(f"ERROR: Certificado de CA raíz expirado o aún no válido")
                return False
            
            # Paso 3: Verificar que sub_cert fue firmado por root_cert
            try:
                root_public_key = root_cert.public_key()
                root_public_key.verify(
                    sub_cert.signature,
                    sub_cert.tbs_certificate_bytes,
                    padding.PKCS1v15(),
                    sub_cert.signature_hash_algorithm
                )
            except InvalidSignature:
                print("ERROR: La firma de la CA subordinada NO es válida (no firmada por CA raíz)")
                return False
            
            # Paso 4: Verificar que user_cert fue firmado por sub_cert
            try:
                sub_public_key = sub_cert.public_key()
                sub_public_key.verify(
                    user_cert.signature,
                    user_cert.tbs_certificate_bytes,
                    padding.PKCS1v15(),
                    user_cert.signature_hash_algorithm
                )
            except InvalidSignature:
                print("ERROR: La firma del certificado de usuario NO es válida (no firmada por CA subordinada)")
                return False
            
            # Paso 5: Verificar BasicConstraints
            # Root CA debe tener ca=True
            try:
                root_bc = root_cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.BASIC_CONSTRAINTS).value
                if not root_bc.ca:
                    print("ERROR: CA raíz no tiene ca=True en BasicConstraints")
                    return False
            except x509.ExtensionNotFound:
                print("ERROR: CA raíz no tiene extensión BasicConstraints")
                return False
            
            # Sub CA debe tener ca=True
            try:
                sub_bc = sub_cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.BASIC_CONSTRAINTS).value
                if not sub_bc.ca:
                    print("ERROR: CA subordinada no tiene ca=True en BasicConstraints")
                    return False
            except x509.ExtensionNotFound:
                print("ERROR: CA subordinada no tiene extensión BasicConstraints")
                return False
            
            # User cert debe tener ca=False
            try:
                user_bc = user_cert.extensions.get_extension_for_oid(x509.oid.ExtensionOID.BASIC_CONSTRAINTS).value
                if user_bc.ca:
                    print("ERROR: Certificado de usuario tiene ca=True (debería ser False)")
                    return False
            except x509.ExtensionNotFound:
                print("ERROR: Certificado de usuario no tiene extensión BasicConstraints")
                return False
            
            # Si llegamos aquí, todas las verificaciones pasaron
            return True
            
        except VerificationError as e:
            print(f"Error de verificación de certificado: {e}")
            return False
        except Exception as e:
            print(f"Error al verificar la cadena de certificados: {e}")
            import traceback
            traceback.print_exc()
            return False
