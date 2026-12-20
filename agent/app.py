import hashlib
import hmac
import os
import sqlite3

_DB_PATH = "bando_de_usuarios.db"

# Parâmetros do scrypt (ajuste conforme o hardware; n deve ser potência de 2)
_N = 2 ** 15
_R = 8
_P = 1
_DKLEN = 32
# scrypt consome ~128 * N * r bytes; o limite padrão do OpenSSL é 32 MB
_MAXMEM = 64 * 1024 * 1024


def _gerar_hash(senha: str, salt: bytes | None = None) -> str:
    """Retorna 'scrypt$<salt_hex>$<hash_hex>' para armazenar no banco."""
    salt = salt if salt is not None else os.urandom(16)
    digest = hashlib.scrypt(
        senha.encode("utf-8"),
        salt=salt,
        n=_N,
        r=_R,
        p=_P,
        dklen=_DKLEN,
        maxmem=_MAXMEM,
    )
    return f"scrypt${salt.hex()}${digest.hex()}"


def _verificar_hash(senha: str, armazenado: str) -> bool:
    try:
        algoritmo, salt_hex, digest_hex = armazenado.split("$")
        if algoritmo != "scrypt":
            return False
        salt = bytes.fromhex(salt_hex)
        esperado = bytes.fromhex(digest_hex)
    except (ValueError, AttributeError):
        return False

    calculado = hashlib.scrypt(
        senha.encode("utf-8"),
        salt=salt,
        n=_N,
        r=_R,
        p=_P,
        dklen=len(esperado),
        maxmem=_MAXMEM,
    )
    # compare_digest evita vazamento de tempo na comparação
    return hmac.compare_digest(calculado, esperado)


# Hash "falso" usado quando o usuário não existe, para reduzir a diferença de tempo
# entre usuário inexistente e senha incorreta (enumerate de usuários).
_HASH_DUMMY = _gerar_hash("senha-aleatoria-nao-usada")


def fazer_login(usuario: str, senha: str) -> str:
    # Entrada inválida (None, int, etc.) nunca chega ao banco
    if not isinstance(usuario, str) or not isinstance(senha, str):
        return "Acesso Negado"
    if not usuario or not senha:
        return "Acesso Negado"

    conexao = sqlite3.connect(_DB_PATH)
    try:
        with conexao:
            cursor = conexao.cursor()
            # Parâmetros bindados: o valor do usuário nunca é interpretado como SQL
            cursor.execute(
                "SELECT password FROM usuarios WHERE username = ?",
                (usuario,),
            )
            linha = cursor.fetchone()
    finally:
        conexao.close()

    if linha is None:
        # Executa a verificação mesmo assim, para uniformizar o tempo de resposta
        _verificar_hash(senha, _HASH_DUMMY)
        return "Acesso Negado"

    if _verificar_hash(senha, linha[0]):
        return "Acesso Permitido"
    return "Acesso Negado"