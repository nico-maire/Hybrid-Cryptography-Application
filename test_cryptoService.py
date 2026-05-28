import unittest
import os
import sys

sys.path.append('src')

from services.cryptoService import CryptoService


class TestCryptoService(unittest.TestCase):
    
    @classmethod
    def setUpClass(cls):
        cls.crypto = CryptoService()
        cls.priv_key, cls.pub_key = cls.crypto.generate_asymmetric_keys()
        cls.password = 'SuperPassword123!'
    
    def test_password_hash_verify(self):
        salt, hashed_pass = self.crypto.hash_password(self.password)
        self.assertTrue(self.crypto.verify_password(self.password, salt, hashed_pass))
        self.assertFalse(self.crypto.verify_password('ContraseñaErronea', salt, hashed_pass))
    
    def test_private_key_encryption(self):
        encrypted_key = self.crypto.encrypt_private_key(self.priv_key, self.password)
        decrypted_key = self.crypto.decrypt_private_key(encrypted_key, self.password)
        self.assertIsNotNone(decrypted_key)
        with self.assertRaises(ValueError):
            self.crypto.decrypt_private_key(encrypted_key, 'ContraseñaErronea')
    
    def test_digital_signature(self):
        """
        Prueba la creación y verificación de firmas digitales (RSA-PSS).
        """
        print("\nEjecutando test: test_digital_signature")
        test_data = b"Este es un mensaje que vamos a firmar."
        # 1. Firmar los datos
        signature = self.crypto.sign_data(test_data, self.priv_key)
        self.assertIsNotNone(signature)
        print("  PASSED: Datos firmados")
        # 2. Verificar la firma (camino feliz)
        is_valid = self.crypto.verify_signature(test_data, signature, self.pub_key)
        self.assertTrue(is_valid)
        print("  PASSED: Firma verificada correctamente")
        # 3. Verificar con datos manipulados (debe fallar)
        tampered_data = b"Este es un mensaje manipulado."
        is_invalid = self.crypto.verify_signature(tampered_data, signature, self.pub_key)
        self.assertFalse(is_invalid)
        print("  PASSED: Falla correctamente con datos manipulados")
        # 4. Verificar con una clave pública diferente (debe fallar)
        other_priv_key, other_pub_key = self.crypto.generate_asymmetric_keys()
        is_invalid_key = self.crypto.verify_signature(test_data, signature, other_pub_key)
        self.assertFalse(is_invalid_key)
        print("  PASSED: Falla correctamente con clave pública incorrecta")


if __name__ == '__main__':
    unittest.main()
