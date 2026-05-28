# Requisitos

## 0. Calidad de software
### Requisitos funcionales
- **FR.0.1**: El código debe tener pruebas de errores en la entrada de usuario
- **FR.0.2**: El proyecto debe especificar claramente todas las librerías externas que necesita para funcionar, junto con sus versiones exactas y ser actualizado. Es decir, un `requirements.txt`
- **FR.0.3**: Un nuevo usuario (o el evaluador) debe poder poner en marcha la aplicación con un número mínimo de pasos.

### Requisitos no funcionales
- **NFR.0.1**: El código debe estar comentado
- **NFR.0.2**: Debe existir un documento principal que sirva como punto de entrada para entender el proyecto (`README.md`).
- **NFR.0.3**: Cada componente del sistema debe seguir el **Principio de Mínimo Privilegio**: solo debe tener acceso a la información y a las funciones que son estrictamente necesarias para su tarea.

## 1. Registro y autenticación de usuarios.
### Requisitos funcionales
- **FR.1.1**:  Registro y autenticación de usuarios: basado en algo que sabemos: contraseñas; se deben almacenar convenientemente.

- **FR.1.2**: Los usuarios de autenticarán con un mensaje al correo.

- **FR.1.3**: Habrá un *checker* que compruebe `NR1`
### Requisitos no funcionales

- **NR.1.1**: Las contraseñas deben ser robustas.

## 2. Cifrado y descifrado simétrico y/o asimétrico
### Requisitos funcionales
- **FR.2.1**: El archivo al subirse se debe cifrar

- **FR.2.2**: El archivo al bajarse se debe descifrar

- **FR.2.3**: Se debe loguear `FR1` y `FR2`

- **FR.2.3**: `FR3` debe mostrar un ***debug***, el tipo de 
**algortimo** y la **longitud de la clave**.
### Requisitos no funcionales

- **NFR.2.1**: Las claves han de tener una longitud apropiada y en relación con el algoritmo que se
esté utilizando.

## 3. Generación/verificación de etiquetas de autenticación de mensajes
### Requisitos funcionales

- **FR.3.1**: Los archivos intercambiados cifrados deben estar
autenticados. 

- **FR.3.2**: `FR1` se hará con algoritmos de autenticación.

- **FR.3.3**: `FR2` se logueará junto a su **algoritmo** y **longitud de clave**.
### Requisitos no funcionales

- **NFR.3.1**: 

## 4.  Generación/verificación de firma digital
### Requisitos funcionales

- **FR.4.1**: El sistema debe permitir a un usuario autenticado (el emisor) generar una **firma digital** para cualquier archivo que desee enviar.

- **FR.4.2**: El sistema debe verificar automáticamente la integridad y autenticidad de un archivo recibido comprobando su firma digital.

- **FR.4.3**:  Antes de utilizar la clave pública de un emisor para verificar una firma, el sistema debe asegurarse de que dicha clave es legítima y realmente pertenece a quien dice ser.

- **FR.4.4**: El sistema debe informar al usuario receptor de manera explícita e inequívoca sobre el resultado de la verificación de la firma.
### Requisitos no funcionales

- **NFR.4.1**: Las claves y los algoritmos utilizados para la firma digital deben ser seguros y no estar comprometidos.

- **NFR.4.2**: Para fines de depuración y evaluación, el sistema debe registrar información técnica sobre las operaciones de firma y verificación.

- **NFR.4.3**: La clave privada de un usuario, que es el elemento esencial para crear firmas, debe estar protegida en todo momento contra el acceso no autorizado.

## 5. Autenticación de las claves públicas mediante certificados (despliegue de PKI)
### Requisitos funcionales

- **FR.5.1**: El sistema debe ser capaz de generar y configurar una jerarquía de Autoridades de Certificación (CAs) de al menos dos niveles.

- **FR.5.2**: El sistema debe expedir **obligatoriamente** un certificado de clave pública a **todos los usuarios** en el momento de su registro. Este certificado es esencial para que puedan generar firmas digitales y para que otros usuarios puedan cifrarles archivos de forma segura.

- **FR.5.3**: En cualquier operación que requiera el uso de la clave pública de otro usuario (como la verificación de una firma o el cifrado de un archivo para ese usuario), el sistema debe primero usar la PKI para autenticar dicha clave.

- **FR.5.3**: Si la validación de la cadena de confianza falla en cualquier punto, el sistema debe detener la operación y notificar al usuario.
### Requisitos no funcionales

- **NFR.5.1**: Las claves privadas de la AC Raíz y la AC Subordinada son los activos más críticos del sistema. Su compromiso invalidaría toda la infraestructura de confianza.

## 6. Generación y almacenamiento de claves
### Requisitos funcionales

- **FR.6.1**: El sistema debe gestionar el ciclo de vida completo de los pares de claves asimétricas de los usuarios (una clave pública y una privada) de forma segura.

- **FR.6.2**: El sistema utilizará claves simétricas para el cifrado masivo de datos (cifrado híbrido). Estas claves son efímeras y su gestión debe ser distinta a la de las claves asimétricas.

- **FR.6.3**: El sistema debe garantizar la integridad y autenticidad de los mensajes cifrados.
### Requisitos no funcionales

- **NFR.6.1**: Todas las claves generadas deben tener una longitud que se considere segura según los estándares actuales para resistir ataques de fuerza bruta.

- **NFR.6.2**: Las claves sensibles (especialmente las claves privadas descifradas) no deben permanecer en la memoria del programa más tiempo del necesario para minimizar el riesgo de que sean extraídas por otros procesos (ataques de "cold boot", etc.).

- **NFR.6.3**: La lógica que maneja directamente las claves debe estar aislada en un módulo específico para facilitar su auditoría y reducir la superficie de ataque.

## 7. Base de datos
### Requisitos funcionales

- **FR.7.1**:  La base de datos debe almacenar de forma segura la información necesaria para verificar la identidad de un usuario a través de su contraseña de cuenta. **Bajo ninguna circunstancia debe almacenar la contraseña en sí misma.**

- **FR.7.2**: La base de datos **no debe** ser utilizada para almacenar claves privadas, claves simétricas o cualquier otro material criptográfico que, si se viera comprometido, pondría en riesgo la seguridad del sistema o de los usuarios.

- **FR.7.3**: El sistema debe asegurar que no puedan existir dos usuarios con el mismo nombre de usuario.
### Requisitos no funcionales

- **NFR.7.1**:  El motor de base de datos debe ser adecuado para una aplicación de escritorio/línea de comandos, sin requerir un servidor separado y siendo fácil de desplegar.

- **NFR.7.2**: La base de datos debe hacer cumplir las reglas de integridad de los datos para prevenir estados inconsistentes.

- **NFR.7.3**:  Aunque no contiene secretos criptográficos, el archivo de la base de datos contiene información personal identificable (lista de nombres de usuario) y las credenciales hash. Debe estar protegido a nivel de sistema de archivos.

- **NFR.7.4**: El resto de la aplicación no debe interactuar directamente con la base de datos a través de consultas SQL. El acceso debe estar encapsulado en una capa de servicio.


## 8. Command Line Interface (CLI)
### Requisitos funcionales

- **FR.8.1**: `cryptosafe pki-setup`
Debe ejecutar el proceso único de creación de la Autoridad de Certificación Raíz (AC1) y la Autoridad de Certificación Subordinada (AC2).

- **FR.8.2**: `cryptosafe register <username>`
Debe permitir la creación de un nuevo usuario en el sistema.

- **FR.8.3**: `cryptosafe send <archivo> <destinatario>`
Debe preparar un archivo para una transferencia segura, realizando tanto la firma digital como el cifrado en una sola operación.

- **FR.8.4**: `cryptosafe receive <archivo_seguro>`
Debe procesar un archivo seguro recibido, verificando la firma y descifrando el contenido.

- **FR.8.5**: `cryptosafe users`
Debe proporcionar una lista de todos los usuarios registrados en el sistema, para que los usuarios sepan a quién pueden enviar archivos.

- **FR.8.6**: `cryptosafe --help`
La CLI debe ser auto-documentada.
### Requisitos no funcionales

- **NFR.8.1**: La CLI debe **ser fácil de entender y usar**, con nombres de comandos y argumentos lógicos.

- **NFR.8.2**: La aplicación no debe cerrarse de forma inesperada (*crash*). **Debe manejar los errores de forma controlada y proporcionar mensajes útiles al usuario**.

- **NFR.8.3**: La aplicación **debe mantener al usuario** informado sobre lo que está sucediendo, especialmente durante operaciones que pueden tardar unos segundos.

- **NFR.8.4**: Las contraseñas **nunca deben ser visibles** en la pantalla ni quedar registradas en el historial de la terminal.

- **NFR.8.5**: El estilo de los comandos, los mensajes y la forma de presentar la información deben **ser consistentes** en toda la aplicación.