import click
import getpass
import re
from logicOrch import LogicOrchestrator

# Instancia global del orquestador
orchestrator = LogicOrchestrator()

def es_contrasena_segura(password: str):
    """
    Verifica si una contraseña cumple con los siguientes criterios usando regex:
    - Al menos 8 caracteres de longitud.
    - Al menos una letra minúscula.
    - Al menos una letra mayúscula.
    - Al menos un número.
    - Al menos un carácter especial.
    """

    regex = r"^(?=.*[a-z])(?=.*[A-Z])(?=.*[0-9])(?=.*[!@#$%^&*()-_=+`~\[\]{};:'\",.<>/?]).{8,}$"
    
    # comprobar si TODA la cadena coincide con el patrón
    if re.fullmatch(regex, password):
        return True
    else:
        return False

@click.group()
def cli():
    """CriptoApp - Aplicación de criptografía y PKI"""
    pass

@cli.command("pki-setup")
@click.option('--root-pass', prompt='Introduce contraseña para la AC Raíz (AC1)', hide_input=True, confirmation_prompt=True)
@click.option('--sub-pass', prompt='Introduce contraseña para la AC Subordinada (AC2)', hide_input=True, confirmation_prompt=True)
def pki_setup(root_pass, sub_pass):
    """
    [ADMIN] Inicializa la Infraestructura de Clave Pública (PKI).
    Crea la AC Raíz y la AC Subordinada. ¡¡SOLO EJECUTAR UNA VEZ!!
    """
    try:
        print("\nADVERTENCIA: Esta operación solo debe realizarse una vez.")
        if click.confirm('¿Está seguro de que desea crear una nueva PKI? Esto sobrescribirá la existente.'):
            # Simplificación de la práctica: usamos una contraseña fija para la AC2
            # para que el servidor pueda emitir certificados automáticamente sin pedirla.
            print("\nUsando contraseña fija 'sub_ca_password_123!' para la AC Subordinada.")
            SUB_CA_PASSWORD_FIXED = "sub_ca_password_123!"
            
            success = orchestrator.pki_setup(root_pass, SUB_CA_PASSWORD_FIXED)
            if success:
                print("\nPKI configurada exitosamente.")
            else:
                print("\nERROR: No se pudo configurar la PKI.")
    except Exception as e:
        print(f"\nERROR durante la configuración de la PKI: {e}")

@cli.command()
@click.argument("username")
def register(username):
    """Registrar un nuevo usuario."""
    try:
        # 1. Solicitar contraseña de la cuenta
        print("\n=== Contraseña de la Cuenta ===")
        account_password = getpass.getpass("Introduce la contraseña para tu cuenta: ")
        account_password_check = getpass.getpass("Repite la contraseña de la cuenta: ")
        
        # 2. Verificar que las contraseñas de cuenta coincidan
        if account_password != account_password_check:
            print("ERROR: Las contraseñas de la cuenta no coinciden")
            return
        
        # 3. Verificar que la contraseña de cuenta sea segura
        if not es_contrasena_segura(account_password):
            print("ERROR: La contraseña no es segura. Debe tener más de 8 caracteres y al menos una minúscula, mayúscula, número y carácter especial")
            return
        
        # 4. Solicitar contraseña para proteger la clave privada
        print("\n=== Contraseña para Proteger tu Clave Privada ===")
        key_password = getpass.getpass("Introduce una contraseña para proteger tu clave privada: ")
        key_password_check = getpass.getpass("Repite la contraseña de la clave privada: ")
        
        # 5. Verificar que las contraseñas de clave privada coincidan
        if key_password != key_password_check:
            print("ERROR: Las contraseñas de la clave privada no coinciden")
            return
        
        # 6. Verificar que la contraseña de clave privada sea segura
        if not es_contrasena_segura(key_password):
            print("ERROR: La contraseña de la clave privada no es segura. Debe tener más de 8 caracteres y al menos una minúscula, mayúscula, número y carácter especial")
            return
        
        # 7. Llamar al orquestador para registrar el usuario
        success = orchestrator.register_user(username, account_password, key_password)
        
        if success:
            print(f"\nUsuario '{username}' registrado exitosamente")
        else:
            print(f"\nNo se pudo registrar el usuario '{username}'")
            
    except Exception as e:
        print(f"\nERROR durante el registro: {e}")

@cli.command()
@click.argument("sender")
@click.argument("recipient")
@click.argument("file")
def send(sender, recipient, file):
    """Enviar un archivo firmado y cifrado a otro usuario."""
    try:
        # Pedir credenciales del REMITENTE (para firmar)
        print(f"\nAutenticando a {sender} para firmar el archivo...")
        account_password = getpass.getpass(f"Introduce la contraseña de cuenta de {sender}: ")
        key_password = getpass.getpass(f"Introduce la contraseña para tu clave privada ({sender}): ")
        
        success = orchestrator.send_file(
            input_filepath=file,
            sender_username=sender,
            sender_account_psswd=account_password,
            sender_key_psswd=key_password,
            recipient_username=recipient
        )
        
        if success:
            print(f"\nArchivo enviado exitosamente")
        else:
            print(f"\nNo se pudo enviar el archivo")
            
    except Exception as e:
        print(f"\nERROR durante el envío: {e}")

@cli.command("check-mail")
@click.argument("username")
def check_mail(username):
    """Revisa tu buzón en el servidor para ver los archivos pendientes."""
    try:
        # Solicitar contraseña de la cuenta
        account_password = getpass.getpass("Introduce tu contraseña de cuenta: ")
        
        orchestrator.check_mailbox(username, account_password)
    except Exception as e:
        print(f"\nERROR al revisar el buzón: {e}")

@cli.command()
@click.argument("username")
@click.argument("file")
def receive(username, file):
    """Recibir, verificar y descifrar un archivo."""
    try:
        # Solicitar contraseña de la cuenta
        account_password = getpass.getpass("Introduce tu contraseña de cuenta: ")
        
        # Solicitar contraseña de la clave privada
        key_password = getpass.getpass("Introduce la contraseña de tu clave privada: ")
        
        success = orchestrator.receive_file(file, username, account_password, key_password)
        
        if success:
            print(f"\nArchivo recibido, verificado y descifrado exitosamente")
        else:
            print(f"\nNo se pudo recibir el archivo")
            
    except Exception as e:
        print(f"\nERROR durante la recepción: {e}")