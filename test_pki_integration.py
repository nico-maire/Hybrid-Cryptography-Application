"""
Test de Integración PKI - Entrega 2
====================================

Suite de tests de integración para verificar:
1. Infraestructura PKI (AC Raíz y AC Subordinada)
2. Emisión de certificados de usuario
3. Verificación de cadenas de confianza
4. Operaciones de buzón
5. Firmas digitales
6. Flujo completo de envío y recepción
7. Detección de firmas inválidas

INSTRUCCIONES:
--------------
Este test requiere que la PKI y los usuarios estén configurados ANTES de ejecutar.
El script te guiará paso a paso y te pedirá la información necesaria.
"""

import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "src"))

from logicOrch import LogicOrchestrator


def show_welcome_message():
    """Muestra el mensaje de bienvenida e instrucciones"""
    print("\n" + "="*80)
    print("  SUITE DE TESTS DE INTEGRACIÓN PKI - Entrega 2")
    print("="*80)
    print("\n📋 REQUISITOS PREVIOS:")
    print("   Este test requiere que PREVIAMENTE hayas configurado:")
    print("   1. La infraestructura PKI (AC Raíz y AC Subordinada)")
    print("   2. Al menos 2 usuarios registrados con sus certificados")
    print("\n🔧 PASOS A SEGUIR (si aún no lo has hecho):")
    print("   1. Abre otra terminal (o usa Ctrl+C para salir y ejecuta esto primero)")
    print("   2. Configura PKI:")
    print("      python src/main.py pki-setup")
    print("   3. Registra usuarios (ejemplo sugerido):")
    print("      python src/main.py register alice")
    print("         - Contraseña de cuenta sugerida: AlicePass123!")
    print("         - Contraseña de clave privada sugerida: AliceKey456!")
    print("      python src/main.py register bob")
    print("         - Contraseña de cuenta sugerida: BobPass789!")
    print("         - Contraseña de clave privada sugerida: BobKey101!")
    print("\n⚠️  IMPORTANTE: Anota las contraseñas que uses, las necesitarás a continuación.")
    print("="*80 + "\n")


def prompt_user_input():
    """Solicita al usuario la información de los usuarios registrados"""
    print("📝 CONFIGURACIÓN DE CREDENCIALES PARA LOS TESTS")
    print("-" * 80)
    print("\nAhora necesito que me proporciones la información de los usuarios que registraste.")
    print("Los tests usarán estas credenciales para verificar el sistema.\n")
    
    # Usuario 1
    print("👤 USUARIO 1 (Emisor):")
    user1_name = input("   Nombre de usuario (presiona Enter para 'alice'): ").strip() or "alice"
    user1_account_pass = input(f"   Contraseña de CUENTA de '{user1_name}' (Enter para 'AlicePass123!'): ").strip() or "AlicePass123!"
    user1_key_pass = input(f"   Contraseña de CLAVE PRIVADA de '{user1_name}' (Enter para 'AliceKey456!'): ").strip() or "AliceKey456!"
    
    print()
    
    # Usuario 2
    print("👤 USUARIO 2 (Receptor):")
    user2_name = input("   Nombre de usuario (presiona Enter para 'bob'): ").strip() or "bob"
    user2_account_pass = input(f"   Contraseña de CUENTA de '{user2_name}' (Enter para 'BobPass789!'): ").strip() or "BobPass789!"
    user2_key_pass = input(f"   Contraseña de CLAVE PRIVADA de '{user2_name}' (Enter para 'BobKey101!'): ").strip() or "BobKey101!"
    
    print("\n" + "-" * 80)
    print("✅ RESUMEN DE CONFIGURACIÓN:")
    print(f"   Usuario 1 (Emisor):  {user1_name}")
    print(f"   Usuario 2 (Receptor): {user2_name}")
    print("-" * 80)
    
    return {
        'user1_name': user1_name,
        'user1_account_pass': user1_account_pass,
        'user1_key_pass': user1_key_pass,
        'user2_name': user2_name,
        'user2_account_pass': user2_account_pass,
        'user2_key_pass': user2_key_pass
    }


def verify_prerequisites(config):
    """Verifica que PKI y usuarios existen"""
    print("\n🔍 VERIFICANDO PRERREQUISITOS...")
    print("-" * 80)
    
    errors = []
    
    # Verificar PKI
    pki_root = Path("server_storage/pki/CryptoSafe_Root_CA")
    pki_sub = Path("server_storage/pki/CryptoSafe_Sub_CA")
    
    if not pki_root.exists() or not pki_sub.exists():
        errors.append("❌ PKI no configurada")
        print("   ❌ PKI: NO encontrada")
        print("      Ejecuta: python src/main.py pki-setup")
    else:
        print("   ✅ PKI: Configurada correctamente")
    
    # Verificar usuarios
    user1_dir = Path(f"server_storage/users/{config['user1_name']}")
    user2_dir = Path(f"server_storage/users/{config['user2_name']}")
    
    if not user1_dir.exists():
        errors.append(f"❌ Usuario '{config['user1_name']}' no registrado")
        print(f"   ❌ Usuario '{config['user1_name']}': NO encontrado")
        print(f"      Ejecuta: python src/main.py register {config['user1_name']}")
    else:
        print(f"   ✅ Usuario '{config['user1_name']}': Encontrado")
    
    if not user2_dir.exists():
        errors.append(f"❌ Usuario '{config['user2_name']}' no registrado")
        print(f"   ❌ Usuario '{config['user2_name']}': NO encontrado")
        print(f"      Ejecuta: python src/main.py register {config['user2_name']}")
    else:
        print(f"   ✅ Usuario '{config['user2_name']}': Encontrado")
    
    print("-" * 80)
    
    if errors:
        print("\n⚠️  ERRORES ENCONTRADOS:")
        for error in errors:
            print(f"   {error}")
        print("\n❌ No se puede continuar con los tests.")
        print("   Completa los pasos necesarios y vuelve a ejecutar el test.\n")
        return False
    
    print("\n✅ Todos los prerrequisitos están cumplidos.")
    return True


def confirm_start():
    """Pide confirmación para iniciar los tests"""
    print("\n" + "="*80)
    response = input("¿Deseas INICIAR los tests ahora? (s/n): ").strip().lower()
    if response in ['s', 'si', 'sí', 'y', 'yes']:
        print("\n🚀 Iniciando tests...\n")
        return True
    else:
        print("\n❌ Tests cancelados por el usuario.\n")
        return False


class TestPKIIntegration(unittest.TestCase):
    """Tests de integración PKI - Todos los tests usan el mismo entorno"""
    
    # Variables de clase para almacenar configuración
    user_config = None
    
    @classmethod
    def setUpClass(cls):
        """Setup UNA VEZ para todos los tests"""
        # Mostrar mensaje de bienvenida
        show_welcome_message()
        
        # Solicitar configuración al usuario
        cls.user_config = prompt_user_input()
        
        # Verificar prerrequisitos
        if not verify_prerequisites(cls.user_config):
            raise Exception("Prerrequisitos no cumplidos. Configura PKI y usuarios primero.")
        
        # Pedir confirmación
        if not confirm_start():
            raise Exception("Tests cancelados por el usuario.")
        
        # Crear orquestador (sin mostrar mensaje)
        import sys
        from io import StringIO
        old_stdout = sys.stdout
        sys.stdout = StringIO()
        cls.orch = LogicOrchestrator()
        sys.stdout = old_stdout
        
        # Guardar credenciales en variables de clase para los tests
        cls.user1_name = cls.user_config['user1_name']
        cls.user1_acc = cls.user_config['user1_account_pass']
        cls.user1_key = cls.user_config['user1_key_pass']
        cls.user2_name = cls.user_config['user2_name']
        cls.user2_acc = cls.user_config['user2_account_pass']
        cls.user2_key = cls.user_config['user2_key_pass']
        
        print("="*60)
        print("  EJECUTANDO TESTS")
        print("="*60)
    
    @classmethod
    def tearDownClass(cls):
        """Cleanup final"""
        if hasattr(cls.orch, 'db') and hasattr(cls.orch.db, 'connection'):
            if cls.orch.db.connection:
                cls.orch.db.connection.close()
        print("\n" + "="*60)
        print("✅ Tests completados")
        print("="*60 + "\n")
    
    def test_1_setup_environment(self):
        """Test 1: Verificar que el entorno está configurado"""
        pki_root = Path("server_storage/pki/CryptoSafe_Root_CA")
        pki_sub = Path("server_storage/pki/CryptoSafe_Sub_CA")
        self.assertTrue(pki_root.exists())
        self.assertTrue(pki_sub.exists())
        
        user1_dir = Path(f"server_storage/users/{self.user1_name}")
        user2_dir = Path(f"server_storage/users/{self.user2_name}")
        self.assertTrue(user1_dir.exists())
        self.assertTrue(user2_dir.exists())
    
    def test_2_pki_infrastructure(self):
        """Test 2: Verificar infraestructura PKI"""
        from cryptography import x509
        
        root_cert_path = Path("server_storage/pki/CryptoSafe_Root_CA/certificate.pem")
        sub_cert_path = Path("server_storage/pki/CryptoSafe_Sub_CA/certificate.pem")
        
        root_cert = x509.load_pem_x509_certificate(root_cert_path.read_bytes())
        sub_cert = x509.load_pem_x509_certificate(sub_cert_path.read_bytes())
        
        root_cn = root_cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value
        sub_cn = sub_cert.subject.get_attributes_for_oid(x509.oid.NameOID.COMMON_NAME)[0].value
        
        self.assertEqual(root_cn, "CryptoSafe_Root_CA")
        self.assertEqual(sub_cn, "CryptoSafe_Sub_CA")
        
        root_bc = root_cert.extensions.get_extension_for_oid(
            x509.oid.ExtensionOID.BASIC_CONSTRAINTS
        ).value
        sub_bc = sub_cert.extensions.get_extension_for_oid(
            x509.oid.ExtensionOID.BASIC_CONSTRAINTS
        ).value
        
        self.assertTrue(root_bc.ca)
        self.assertTrue(sub_bc.ca)
    
    def test_3_user_certificates(self):
        """Test 3: Verificar certificados de usuario"""
        user1_cert_path = Path(f"server_storage/users/{self.user1_name}/certificate.pem")
        user1_cert_bytes = user1_cert_path.read_bytes()
        
        is_valid = self.orch.pki.verify_certificate_chain(user1_cert_bytes)
        self.assertTrue(is_valid)
        
        user2_cert_path = Path(f"server_storage/users/{self.user2_name}/certificate.pem")
        user2_cert_bytes = user2_cert_path.read_bytes()
        
        is_valid = self.orch.pki.verify_certificate_chain(user2_cert_bytes)
        self.assertTrue(is_valid)
    
    def test_4_mailbox_operations(self):
        """Test 4: Verificar operaciones de buzón"""
        import sys
        from io import StringIO
        
        # Suprimir output de check_mailbox
        old_stdout = sys.stdout
        sys.stdout = StringIO()
        try:
            self.orch.check_mailbox(self.user2_name, self.user2_acc)
        finally:
            sys.stdout = old_stdout
        
        # Verificar rechazo con contraseña incorrecta
        with self.assertRaises(ValueError):
            old_stdout = sys.stdout
            sys.stdout = StringIO()
            try:
                self.orch.check_mailbox(self.user2_name, "ContraseñaIncorrecta!")
            finally:
                sys.stdout = old_stdout
    
    def test_5_digital_signatures(self):
        """Test 5: Verificar firmas digitales"""
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.backends import default_backend
        
        # Cargar clave privada del usuario 1
        encrypted_key = self.orch.fs.download_encrypted_private_key_from_server(self.user1_name)
        user1_priv_key = serialization.load_pem_private_key(
            encrypted_key,
            password=self.user1_key.encode('utf-8'),
            backend=default_backend()
        )
        
        # Firmar datos
        test_data = b"Datos para firmar"
        signature = self.orch.crypto.sign_data(test_data, user1_priv_key)
        self.assertIsNotNone(signature)
        
        # Verificar firma válida
        user1_cert_bytes = self.orch.fs.download_user_certificate_from_server(self.user1_name)
        user1_pub_key = self.orch.pki.get_public_key_from_cert(user1_cert_bytes)
        
        is_valid = self.orch.crypto.verify_signature(test_data, signature, user1_pub_key)
        self.assertTrue(is_valid)
        
        # Verificar con datos manipulados
        tampered_data = b"Datos manipulados"
        is_invalid = self.orch.crypto.verify_signature(tampered_data, signature, user1_pub_key)
        self.assertFalse(is_invalid)
    
    def test_6_send_and_receive(self):
        """Test 6: Flujo completo de envío y recepción"""
        import sys
        from io import StringIO
        
        # Crear archivo de prueba
        test_file = Path(f"data/users/{self.user1_name}/mensaje.txt")
        test_file.parent.mkdir(parents=True, exist_ok=True)
        test_content = f"Mensaje de {self.user1_name} para {self.user2_name}"
        test_file.write_text(test_content)
        
        # Suprimir output de send_file
        old_stdout = sys.stdout
        sys.stdout = StringIO()
        success = self.orch.send_file(
            str(test_file),
            self.user1_name,
            self.user1_acc,
            self.user1_key,
            self.user2_name
        )
        sys.stdout = old_stdout
        self.assertTrue(success)
        
        # Verificar que llegó al buzón
        safe_file = Path(f"server_storage/mailboxes/{self.user2_name}/mensaje.txt.safe")
        self.assertTrue(safe_file.exists())
        
        # Suprimir output de receive_file
        old_stdout = sys.stdout
        sys.stdout = StringIO()
        success = self.orch.receive_file(
            "mensaje.txt.safe",
            self.user2_name,
            self.user2_acc,
            self.user2_key
        )
        sys.stdout = old_stdout
        self.assertTrue(success)
        
        # Verificar contenido
        received_file = Path("mensaje.txt")
        self.assertTrue(received_file.exists())
        received_content = received_file.read_text()
        self.assertEqual(test_content, received_content)
        
        # Limpiar
        received_file.unlink()
    
    def test_7_invalid_signature(self):
        """Test 7: Detectar firmas inválidas"""
        import sys
        from io import StringIO
        import pickle
        from dataManagers.encryptedPackage import EncryptedPackage
        
        # Crear y enviar archivo
        test_file = Path(f"data/users/{self.user1_name}/secreto.txt")
        test_file.parent.mkdir(parents=True, exist_ok=True)
        test_file.write_text("Información confidencial")
        
        old_stdout = sys.stdout
        sys.stdout = StringIO()
        self.orch.send_file(
            str(test_file),
            self.user1_name,
            self.user1_acc,
            self.user1_key,
            self.user2_name
        )
        sys.stdout = old_stdout
        
        # Manipular firma
        safe_file = Path(f"server_storage/mailboxes/{self.user2_name}/secreto.txt.safe")
        serialized = safe_file.read_bytes()
        package = pickle.loads(serialized)
        
        # Corromper firma
        tampered_sig = package.signature[:-1] + b'\x00'
        tampered_pkg = EncryptedPackage(
            encrypted_session_key=package.encrypted_session_key,
            iv_nonce=package.iv_nonce,
            tag=package.tag,
            ciphertext=package.ciphertext,
            sender_certificate=package.sender_certificate,
            signature=tampered_sig
        )
        
        safe_file.write_bytes(pickle.dumps(tampered_pkg))
        
        # Intentar recibir (debe fallar)
        old_stdout = sys.stdout
        sys.stdout = StringIO()
        success = self.orch.receive_file(
            "secreto.txt.safe",
            self.user2_name,
            self.user2_acc,
            self.user2_key
        )
        sys.stdout = old_stdout
        self.assertFalse(success)
        
        # Verificar que no se guardó
        received_file = Path("secreto.txt")
        self.assertFalse(received_file.exists())


if __name__ == '__main__':
    unittest.main(verbosity=2)
