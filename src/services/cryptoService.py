import os
import hmac
import pickle

from cryptography.hazmat.backends import default_backend
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, padding, utils
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidKey, InvalidSignature

from dataManagers.encryptedPackage import EncryptedPackage

class PrivateKey: pass

class CryptoService:
    def hash_password(self, password: str) -> tuple[bytes, bytes]:
        """
        Genera un hash seguro de la contraseña usando PBKDF2-HMAC-SHA256.
        
        Args:
            password: La contraseña en texto plano
            
        Returns:
            Una tupla (salt, key) donde salt es la sal (salt) generada y key es el hash derivado
        """
        # 1. Generar una sal (salt) de 16 bytes
        salt = os.urandom(16)
        
        # 2. Definir el backend por defecto
        backend = default_backend()
        
        # 3. Crear instancia de PBKDF2HMAC 
        # (usamos un salt combinado con SHA256 para que no sea tan rápido y evitar fuerza bruta)
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=600_000,
            backend=backend
        )
        
        # 4. Codificar la contraseña a UTF-8
        password_bytes = password.encode('utf-8')
        
        # 5. Ejecutar el proceso completo de PBKDF2 para obtener el hash final
        # (despues de aplicar el algoritmo HMAC-SHA256 600.000 veces, obtenemos la clave de 32 bytes)
        key = kdf.derive(password_bytes)
        
        # 6. Devolver la salt y la key
        return (salt, key)
    
    def verify_password(self, password: str, salt: bytes, expected_hash: bytes) -> bool:
        """
        Verifica si una contraseña coincide con el hash esperado.
        
        Args:
            password: La contraseña en texto plano a verificar
            salt: La sal (salt) que se usó para generar el hash original
            expected_hash: El hash esperado para comparar
            
        Returns:
            True si la contraseña es correcta, False en caso contrario
        """
        # 1. Definir el backend
        backend = default_backend()
        
        # 2. Crear instancia de PBKDF2HMAC con los mismos parámetros que hash_password
        kdf = PBKDF2HMAC(
            algorithm=hashes.SHA256(),
            length=32,
            salt=salt,
            iterations=600_000,
            backend=backend
        )
        
        # 3. Codificar la contraseña a UTF-8
        password_bytes = password.encode('utf-8')
        
        # 4. Intentar verificar la contraseña
        try:
            # 5. Verificar que la contraseña genera el mismo hash
            kdf.verify(password_bytes, expected_hash)
            return True
        except InvalidKey:
            # 6. Si la clave no es válida, retornar False
            return False
    
    def generate_asymmetric_keys(self) -> tuple:
        """
        Genera un par de claves asimétricas RSA (privada y pública).
        
        Returns:
            Una tupla (private_key, public_key) con las claves generadas
        """
        # 1. Generar la clave privada RSA
        private_key = rsa.generate_private_key(
            public_exponent=65537, # es un número primo estándar, es el "exponente público"
            key_size=2048 # tamaño más equilibrado para este caso de uso
        )
        
        # 2. Obtener la clave pública a partir de la privada
        public_key = private_key.public_key()
        
        # 3. Devolver la tupla (private_key, public_key)
        return (private_key, public_key)
    
    def serialize_public_key(self, public_key) -> bytes:
        """
        Serializa una clave pública a formato PEM.
        
        Args:
            public_key: La clave pública RSA a serializar
            
        Returns:
            La clave pública serializada en formato PEM (bytes)
        """
        return public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
    
    def encrypt_private_key(self, private_key, password: str) -> bytes:
        """
        Cifra una clave privada con una contraseña.
        
        Args:
            private_key: La clave privada RSA a cifrar
            password: La contraseña para proteger la clave privada
            
        Returns:
            La clave privada cifrada en formato PEM
        """
        
        # 1. Codificar la contraseña a UTF-8
        password_bytes = password.encode('utf-8')
        
        # 2. Serializar y cifrar la clave privada
        encrypted_private_key = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.BestAvailableEncryption(password_bytes)
        )
        
        # 3. Devolver la clave privada cifrada
        return encrypted_private_key
    
    def decrypt_private_key(self, encrypted_key: bytes, password: str):
        """
        Descifra una clave privada protegida con contraseña.
        
        Args:
            encrypted_key: La clave privada cifrada en formato PEM
            password: La contraseña para descifrar la clave privada
            
        Returns:
            La clave privada descifrada (objeto RSA private key)
        """
        # 1. Definir el backend por defecto
        backend = default_backend()
        
        # 2. Codificar la contraseña a UTF-8
        password_bytes = password.encode('utf-8')
        
        # 3. Cargar y descifrar la clave privada
        private_key = serialization.load_pem_private_key(
            encrypted_key,
            password=password_bytes,
            backend=backend
        )
        
        # 4. Devolver la clave privada descifrada
        return private_key
    
    def deserialize_public_key(self, public_key_bytes: bytes):
        """
        Deserializa una clave pública desde formato PEM.
        
        Args:
            public_key_bytes: La clave pública en formato PEM (bytes)
            
        Returns:
            La clave pública deserializada (objeto RSA public key)
        """
        # 1. Definir el backend por defecto
        backend = default_backend()
        
        # 2. Cargar la clave pública desde PEM
        public_key = serialization.load_pem_public_key(
            public_key_bytes,
            backend=backend
        )
        
        return public_key
    
    def encrypt_hybrid(self, data: bytes, pub_key) -> bytes:
        """
        Cifra datos usando cifrado híbrido (AES + RSA).
        
        Args:
            data: Los datos a cifrar
            pub_key: La clave pública RSA del destinatario
            
        Returns:
            El paquete cifrado serializado
        """
        
        # 1. Generar una clave de sesión AES de 32 bytes
        session_key = os.urandom(32)
        
        # 2. Crear un objeto AESGCM usando la clave de sesión
        aesgcm = AESGCM(session_key)
        
        # 3. Generar un nonce de 12 bytes
        nonce = os.urandom(12)
        
        # 4. Cifrar los datos usando AESGCM
        ciphertext = aesgcm.encrypt(nonce, data, None)
        
        # 5. Obtener la etiqueta (tag) - En AESGCM la etiqueta está incluida en ciphertext
        # Separamos los últimos 16 bytes como tag
        tag = ciphertext[-16:]
        ciphertext = ciphertext[:-16]

        # 6. Cifrar la clave de sesión usando RSA con la clave pública
        encrypted_session_key = pub_key.encrypt(
            session_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )

        # 7. Crear una instancia de EncryptedPackage con las 4 piezas
        package = EncryptedPackage(
            encrypted_session_key=encrypted_session_key,
            iv_nonce=nonce,
            tag=tag,
            ciphertext=ciphertext
        )
        
        # 8. Serializar el paquete usando pickle (forma estándar en Python)
        serialized_package = pickle.dumps(package)
        
        # 9. Devolvemos el objeto paquete en bytes
        return serialized_package
    
    def decrypt_hybrid(self, package: bytes, priv_key) -> bytes:
        """
        Descifra datos usando cifrado híbrido (AES + RSA).
        
        Args:
            package: El paquete cifrado serializado
            priv_key: La clave privada RSA del destinatario
            
        Returns:
            Los datos descifrados
        """
        # 1. Deserializar el paquete usando pickle
        encrypted_package_obj = pickle.loads(package)
        
        # 2. Descifrar la clave de sesión usando RSA con la clave privada
        session_key = priv_key.decrypt(
            encrypted_package_obj.encrypted_session_key,
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None
            )
        )
        
        # 3. Crear un objeto AESGCM usando la clave de sesión descifrada
        aesgcm = AESGCM(session_key)
        
        # 4. Reconstruir el ciphertext con el tag (AESGCM espera tag al final)
        ciphertext_with_tag = encrypted_package_obj.ciphertext + encrypted_package_obj.tag
        
        # 5. Descifrar los datos usando AESGCM
        decrypted_data = aesgcm.decrypt(
            encrypted_package_obj.iv_nonce,
            ciphertext_with_tag,
            None
        )
        
        # 6. Devolvemos el file desencriptado para poder ser leido por el destinatario
        return decrypted_data
    
    def sign_data(self, data: bytes, private_key) -> bytes:
        """
        Firma datos usando una clave privada RSA.
        
        Args:
            data: Los datos a firmar
            private_key: La clave privada RSA para firmar
            
        Returns:
            La firma digital de los datos
        """
        # Firmar los datos usando PSS padding y SHA256
        signature = private_key.sign(
            data,
            padding.PSS(
                mgf=padding.MGF1(hashes.SHA256()),
                salt_length=padding.PSS.MAX_LENGTH
            ),
            hashes.SHA256()
        )
        
        return signature
    
    def verify_signature(self, data: bytes, signature: bytes, public_key) -> bool:
        """
        Verifica una firma digital usando una clave pública RSA.
        
        Args:
            data: Los datos originales que fueron firmados
            signature: La firma digital a verificar
            public_key: La clave pública RSA para verificar la firma
            
        Returns:
            True si la firma es válida, False en caso contrario
        """
        try:
            # Intentar verificar la firma
            public_key.verify(
                signature,
                data,
                padding.PSS(
                    mgf=padding.MGF1(hashes.SHA256()),
                    salt_length=padding.PSS.MAX_LENGTH
                ),
                hashes.SHA256()
            )
            return True
        except InvalidSignature:
            return False