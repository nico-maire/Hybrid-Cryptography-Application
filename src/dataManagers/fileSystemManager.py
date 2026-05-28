from pathlib import Path

class FileSystemManager:
    def __init__(self):
        # Asignar lso directorios
        self.server_base_dir = Path("server_storage")
        self.server_users_dir = self.server_base_dir / "users"
        self.server_pki_dir = self.server_base_dir / "pki"
        self.server_mailboxes_dir = self.server_base_dir / "mailboxes"

        # Asegurarse de que los directorios existen...
        self.server_base_dir.mkdir(exist_ok=True)
        self.server_users_dir.mkdir(exist_ok=True)
        self.server_pki_dir.mkdir(exist_ok=True)
        self.server_mailboxes_dir.mkdir(exist_ok=True)

        # Asiganr los directorios del cliente
        self.client_workspace_dir = Path("client_workspace")
        self.client_workspace_dir.mkdir(exist_ok=True)

    # Métodos para guardar y cargar claves y certificados

    def _save_credentials(self, base_folder: Path, private_key: bytes, certificate: bytes) -> None:
        """Método para guardar clave privada y certificado en una carpeta"""
        base_folder.mkdir(parents=True, exist_ok=True)
        
        # Guardar clave privada
        private_key_path = base_folder / "private_key.pem"
        private_key_path.write_bytes(private_key)
        
        # Guardar certificado
        certificate_path = base_folder / "certificate.pem"
        certificate_path.write_bytes(certificate)

    def _load_credentials(self, base_folder: Path) -> tuple[bytes, bytes]:
        """Método para cargar clave privada y certificado desde una carpeta"""
        private_key_path = base_folder / "private_key.pem"
        certificate_path = base_folder / "certificate.pem"
        
        return (
            private_key_path.read_bytes(),
            certificate_path.read_bytes()
        )

    # Métodos que simulan conexión con el servidor

    def upload_user_credentials_to_server(self, username: str, enc_priv_key: bytes, certificate: bytes) -> None:
        """Sube las credenciales de un usuario al almacenamiento del servidor."""
        user_folder = self.server_users_dir / username
        self._save_credentials(user_folder, enc_priv_key, certificate)

    def upload_ca_files_to_server(self, ca_name: str, private_key: bytes, certificate: bytes) -> None:
        """Sube los archivos de una CA al almacenamiento del servidor."""
        ca_folder = self.server_pki_dir / ca_name
        self._save_credentials(ca_folder, private_key, certificate)

    def download_encrypted_private_key_from_server(self, username: str) -> bytes:
        """Baja la clave privada cifrada de un usuario desde el servidor."""
        user_folder = self.server_users_dir / username
        private_key, _ = self._load_credentials(user_folder)
        return private_key

    def download_user_certificate_from_server(self, username: str) -> bytes:
        """Baja el certificado de un usuario desde el servidor."""
        user_folder = self.server_users_dir / username
        _, certificate = self._load_credentials(user_folder)
        return certificate

    def download_ca_certificate_from_server(self, ca_name: str) -> bytes:
        """Baja el certificado de una CA desde el servidor."""
        ca_folder = self.server_pki_dir / ca_name
        _, certificate = self._load_credentials(ca_folder)
        return certificate

    def download_ca_private_key_from_server(self, ca_name: str) -> bytes:
        """Baja la clave privada de una CA desde el servidor."""
        ca_folder = self.server_pki_dir / ca_name
        private_key, _ = self._load_credentials(ca_folder)
        return private_key

    # Métodos para gaurdar los archivos cifrados en el servidor

    def upload_file_to_mailbox(self, recipient_username: str, filename: str, content: bytes) -> None:
        """Sube un archivo al buzón de un destinatario en el servidor."""
        recipient_mailbox = self.server_mailboxes_dir / recipient_username
        recipient_mailbox.mkdir(exist_ok=True)
        
        # Guardamos el archivo con su nombre original dentro del buzón
        file_path = recipient_mailbox / filename
        file_path.write_bytes(content)

    def list_files_in_mailbox(self, username: str) -> list[str]:
        """Devuelve una lista con los nombres de los archivos en el buzón de un usuario."""
        user_mailbox = self.server_mailboxes_dir / username
        if not user_mailbox.exists():
            return [] # Si no tiene buzón, no tiene archivos
        
        # Devuelve solo los nombres de los archivos, no la ruta completa
        return [f.name for f in user_mailbox.iterdir() if f.is_file()]

    def download_file_from_mailbox(self, username: str, filename: str) -> bytes:
        """Baja un archivo específico desde el buzón de un usuario en el servidor."""
        file_path = self.server_mailboxes_dir / username / filename
        if not file_path.exists():
            raise FileNotFoundError(f"El archivo '{filename}' no se encontró en el buzón de '{username}'.")
        return file_path.read_bytes()


    # Métodos que simulan conexión la conexión local

    def save_file_locally(self, filepath: str, content: bytes) -> None:
        """Guarda un archivo (paquete cifrado o descifrado) en la máquina local del cliente."""
        Path(filepath).write_bytes(content)

    def load_file_locally(self, filepath: str) -> bytes:
        """Carga un archivo desde la máquina local del cliente."""
        return Path(filepath).read_bytes()
    
