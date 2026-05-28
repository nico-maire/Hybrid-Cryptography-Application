from services.cryptoService import CryptoService
from services.pkiService import PKIService
from services.DatabaseService import DatabaseService
from dataManagers.fileSystemManager import FileSystemManager
from dataManagers.encryptedPackage import EncryptedPackage

import pickle
from pathlib import Path
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.asymmetric import padding
from cryptography.hazmat.primitives import hashes
import os
from cryptography.exceptions import InvalidSignature

# Ruta de la base de datos
DATABASE_PATH = "server_storage/crypto_app.db"

class LogicOrchestrator:
    def __init__(self):        
        # Inicializar servicios
        self.db = DatabaseService()
        self.crypto = CryptoService()
        self.fs = FileSystemManager()
        self.pki = PKIService(self.fs, self.crypto)
        
        # Conectar la base de datos
        self.db.connect(DATABASE_PATH)
        
        print("LogicOrchestrator inicializado con todos sus servicios.\n")

    def pki_setup(self, root_pass: str, sub_pass: str) -> bool:
        """Llama al servicio de PKI para crear la infraestructura."""
        return self.pki.setup_pki_infra(root_pass, sub_pass)

    def check_mailbox(self, username: str, account_psswd: str) -> None:
        """Revisa el buzón de un usuario y muestra los archivos pendientes."""
        # Verificación de credenciales
        print(f"Verificando credenciales para acceder al buzón de '{username}'...")
        recipient_salt, recipient_hashed_psswd = self.db.get_user_credentials(username)
        if not self.crypto.verify_password(account_psswd, recipient_salt, recipient_hashed_psswd):
            raise ValueError("Contraseña de cuenta incorrecta. No se puede acceder al buzón.")
        
        
        print(f"Revisando el buzón de '{username}' en el servidor...")
        files = self.fs.list_files_in_mailbox(username)
        if not files:
            print("Tu buzón está vacío.")
        else:
            print("Tienes los siguientes archivos pendientes de recibir:")
            for filename in files:
                print(f" - {filename}")

    def register_user(self, username: str, account_psswd: str, key_psswd: str) -> bool:
        """ Orquesta el proceso completo de registro de un nuevo usuario. Devuelve True si el registro es exitoso, False si falla."""
        try:
            # 1. Comprobar si el usuario ya existe.
            if self.db.user_exists(username):
                raise ValueError(f"El usuario '{username}' ya existe.")

            # 2. Generar el par de claves (pública/privada)
            private_key, public_key = self.crypto.generate_asymmetric_keys()
            # 3. Cifrar la clave privada con la contraseña.
            encrypted_private_key = self.crypto.encrypt_private_key(private_key, key_psswd)
            # 4. Hashear la contraseña de la cuenta.
            salt, hashed_psswd = self.crypto.hash_password(account_psswd)
            # 5. Guardar el hash y la salt en la BBDD.
            self.db.create_user(username, salt, hashed_psswd)
            # 6. *** NUEVO (Entrega 2) ***
            # Llamar al PKIService para emitir un certificado para la clave pública del usuario
            print(f"Contactando con la PKI para emitir el certificado de {username}...")
            user_certificate_bytes = self.pki.issue_user_certificate(username, public_key)
            
            # 7. Guardar la clave privada cifrada y el NUEVO certificado en el disco.
            self.fs.upload_user_credentials_to_server(username, encrypted_private_key, user_certificate_bytes)
            # Éxito
            print(f"Usuario '{username}' registrado con éxito en el orquestador.")
            return True
        
        except Exception as e:
            print(f"ERROR: Fallo en el registro de '{username}'. Causa: {e}")
            return False

    def send_file(self, input_filepath: str, sender_username: str, sender_account_psswd: str, sender_key_psswd: str, recipient_username: str) -> bool:
        """ Orquesta el proceso de firmar y cifrar un archivo para un destinatario """
        try:
            # 1. Validaciones previas
            if not self.db.user_exists(sender_username):
                raise ValueError(f"El usuario emisor '{sender_username}' no existe.")
            if not self.db.user_exists(recipient_username):
                raise ValueError(f"El usuario destinatario '{recipient_username}' no existe.")
            file_to_send = Path(input_filepath)
            if not file_to_send.exists():
                raise FileNotFoundError(f"El archivo de origen '{input_filepath}' no se ha encontrado.")
            # 2. Autenticación del EMISOR (para firmar)
            print(f"Verificando credenciales de {sender_username} para firmar...")
            sender_salt, sender_hashed_psswd = self.db.get_user_credentials(sender_username)
            if not self.crypto.verify_password(sender_account_psswd, sender_salt, sender_hashed_psswd):
                raise ValueError("Contraseña de cuenta del emisor incorrecta.")
            
            # Descifrar clave privada del EMISOR
            sender_encryp_priv_key = self.fs.download_encrypted_private_key_from_server(sender_username)
            sender_priv_key = self.crypto.decrypt_private_key(sender_encryp_priv_key, sender_key_psswd)
            print("Clave privada del emisor descifrada con éxito.")
            # 3. Cargar contenido del fichero
            file_content = self.fs.load_file_locally(input_filepath)
            # 4. Firmar los datos ***
            print(f"Firmando archivo '{input_filepath}' como {sender_username}...")
            signature = self.crypto.sign_data(file_content, sender_priv_key)
            
            # 5. Preparación de datos del DESTINATARIO (para cifrar)
            print(f"Obteniendo certificado del destinatario {recipient_username}...")
            # 5.1. Carga el certificado del destinatario
            recipient_cert_bytes = self.fs.download_user_certificate_from_server(recipient_username)
            
            # 5.2. Verificar cadena de confianza del DESTINATARIO ***
            if not self.pki.verify_certificate_chain(recipient_cert_bytes):
                raise Exception(f"El certificado del destinatario {recipient_username} NO es válido. Abortando.")
            print(f"Certificado del destinatario {recipient_username} verificado con éxito (confiable).")
            # 5.3. Extrae la clave pública del certificado
            recipient_public_key_obj = self.pki.get_public_key_from_cert(recipient_cert_bytes)
            # 6. Cifrado Híbrido (lógica interna, antes en CryptoService)
            print("Realizando cifrado híbrido...")
            session_key = os.urandom(32)
            aesgcm = AESGCM(session_key)
            nonce = os.urandom(12)
            ciphertext_with_tag = aesgcm.encrypt(nonce, file_content, None)
            tag = ciphertext_with_tag[-16:]
            ciphertext_no_tag = ciphertext_with_tag[:-16]
            encrypted_session_key = recipient_public_key_obj.encrypt(
                session_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            
            # 7. Empaquetado final ***
            # Cargar el certificado del EMISOR para adjuntarlo
            sender_cert_bytes = self.fs.download_user_certificate_from_server(sender_username)
            
            # Crear el nuevo paquete DTO
            package = EncryptedPackage(
                encrypted_session_key=encrypted_session_key,
                iv_nonce=nonce,
                tag=tag,
                ciphertext=ciphertext_no_tag,
                sender_certificate=sender_cert_bytes,
                signature=signature
            )
            
            # Serializar el paquete
            serialized_package = pickle.dumps(package)
            
            # 8. Guardar el resultado en el buzón
            output_filename = Path(input_filepath).name + ".safe"
            self.fs.upload_file_to_mailbox(recipient_username, output_filename, serialized_package)
            print(f"Fichero '{output_filename}' firmado y cifrado, enviado con éxito al buzón de '{recipient_username}'.")
            return True
        except Exception as e:
            print(f"ERROR: Fallo en el envío del archivo. Causa: {e}")
            return False


        
    def receive_file(self, filename_in_mailbox: str, recipient_username: str, recipient_psswd: str, recipient_key_psswd: str) -> bool:
        """ Orquesta el proceso de bajar, verificar firma y descifrar un archivo """

        # 1. Autenticación del DESTINATARIO (para descifrar)
        print(f"Verificando credenciales de '{recipient_username}'...")
        recipient_salt, recipient_hashed_psswd = self.db.get_user_credentials(recipient_username)
        if not self.crypto.verify_password(recipient_psswd, recipient_salt, recipient_hashed_psswd):
            print("ERROR: Contraseña de cuenta incorrecta.")
            return False
        # 2. Descifrar clave privada del DESTINATARIO
        print(f"Verificando contraseña de la clave privada...")
        recipient_encryp_priv_key = self.fs.download_encrypted_private_key_from_server(recipient_username)
        try:
            recipient_priv_key = self.crypto.decrypt_private_key(recipient_encryp_priv_key, recipient_key_psswd)
        except ValueError:
            print("ERROR: No se pudo descifrar la clave privada. La contraseña de la clave es incorrecta.")
            return False
        print("Clave privada del destinatario descifrada con éxito.")
        try:
            # 3. Bajar el paquete cifrado del buzón
            print(f"Intentando bajar '{filename_in_mailbox}' del buzón de '{recipient_username}'...")
            serialized_package = self.fs.download_file_from_mailbox(recipient_username, filename_in_mailbox)
            print("Descarga completada.")
            
            # 4. Deserializar el paquete DTO
            package: EncryptedPackage = pickle.loads(serialized_package)
            
            # 5. Descifrado Híbrido (lógica interna, antes en CryptoService)
            session_key = recipient_priv_key.decrypt(
                package.encrypted_session_key,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
            aesgcm = AESGCM(session_key)
            ciphertext_with_tag = package.ciphertext + package.tag
            
            # NOTA: aesgcm.decrypt verifica el tag (MAC) automáticamente.
            # Si el tag es inválido, lanzará una excepción (InvalidTag).
            decrypted_package_content = aesgcm.decrypt(
                package.iv_nonce,
                ciphertext_with_tag,
                None
            )
            print("Archivo descifrado y autenticidad (MAC/Tag) comprobada con éxito.")
            # 6. Verificar la PKI y la Firma Digital ***
            
            # 6.1. Verificar la cadena de confianza del EMISOR
            print("Verificando certificado del remitente...")
            if not self.pki.verify_certificate_chain(package.sender_certificate):
                raise InvalidSignature(f"¡CERTIFICADO INVÁLIDO! El certificado del remitente NO es confiable.")
            print("Certificado del remitente verificado con éxito (confiable).")
            # 6.2. Extraer la clave pública del EMISOR (del certificado)
            sender_public_key = self.pki.get_public_key_from_cert(package.sender_certificate)
            
            # 6.3. Verificar la firma digital
            print("Verificando firma digital del remitente...")
            if not self.crypto.verify_signature(decrypted_package_content, package.signature, sender_public_key):
                raise InvalidSignature("¡FIRMA INVÁLIDA! El contenido del archivo no coincide con la firma.")
            print("¡Firma digital verificada con éxito!")
            # 7. Guardar el resultado final en el disco local
            output_filepath = filename_in_mailbox.removesuffix('.safe')
            self.fs.save_file_locally(output_filepath, decrypted_package_content)
            print(f"Fichero '{filename_in_mailbox}' recibido, verificado y guardado como '{output_filepath}' en tu máquina local.")
            return True
        except (FileNotFoundError, InvalidSignature) as e:
            print(f"ERROR: {e}")
            return False
        except Exception as e:
            print(f"ERROR: No se pudo recibir el fichero. Causa: {e}")
            return False

  