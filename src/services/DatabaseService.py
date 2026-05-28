import sqlite3


class DatabaseService :
        def __init__(self):
            self.db_connection: sqlite3.Connection
        
        def connect(self, db_path) -> None:
            """Establece la conexión a la base de datos y crea las tablas necesarias si no existen."""

            self.db_connection = sqlite3.connect(db_path)
            cursor = self.db_connection.cursor()
            # Usar BLOB para salt y hashed_pass ya que son datos binarios (bytes)
            cursor.execute('''CREATE TABLE IF NOT EXISTS users (
                                            username TEXT PRIMARY KEY,
                                            salt BLOB NOT NULL,
                                            hashed_pass BLOB NOT NULL
                                        )''')
            self.db_connection.commit()



        def create_user(self, username, salt, hashed_pass) -> None:
            """Crea un nuevo usuario en la base de datos."""

            cursor = self.db_connection.cursor()
            try:
                cursor.execute("INSERT INTO users (username, salt, hashed_pass) VALUES (?, ?, ?)",
                               (username, salt, hashed_pass))
                self.db_connection.commit()
            except sqlite3.Error:
                print(f"Error en la base de datos: el usuario {username} ya existe.")


        def get_user_credentials(self, username) -> tuple|None:
            """Obtiene las credenciales (salt y hashed_pass) de un usuario dado."""

            cursor = self.db_connection.cursor()
            cursor.execute("SELECT salt, hashed_pass FROM users WHERE username = ?", (username,))
            result = cursor.fetchone()
            return result
        


        def user_exists(self, username) -> bool:
            """Verifica si un usuario existe en la base de datos."""

            cursor = self.db_connection.cursor()
            cursor.execute("SELECT 1 FROM users WHERE username = ?", (username,))
            # Devuelve True si se encuentra al menos una fila, False en caso contrario
            return cursor.fetchone() is not None