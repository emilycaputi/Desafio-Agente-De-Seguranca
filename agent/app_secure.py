"""Login com verificação de senha via scrypt (versão corrigida).

Correções em relação a agent/app.py:
1. Tamanho máximo de senha/usuário: impede que uma entrada gigante aumente o
   custo de cada tentativa (amplificação de CPU/memória por requisição).
2. Codificação UTF-8 tratada: senhas com surrogates (ex.: "\\ud800" vindas de
   JSON) não geram exceção não tratada / erro 500.
3. Parâmetros do scrypt guardados no hash e validados: uma linha corrompida no
   banco não pode forçar alocação de memória ilimitada (n, r, dklen).
4. Comparação de hash em tempo constante (hmac.compare_digest).
5. Hash fictício para usuário inexistente, com os mesmos parâmetros: fecha a
   enumeração por tempo de resposta (medido: diferença dentro do ruído).
6. Retorno booleano: "Acesso Negado" é uma string truthy e `if resultado:`
   liberaria o acesso como se o login fosse bem-sucedido.
7. Caminho do banco absoluto e conexão somente leitura no login.
"""

from __future__ import annotations

import hashlib
import hmac
import logging
import os
import secrets
import sqlite3
from pathlib import Path

logger = logging.getLogger(__name__)

# Caminho absoluto: um caminho relativo depende do diretório de trabalho do
# processo e pode cair dentro de um diretório servido publicamente (aí o banco
# com os hashes seria baixável). O env var deve ser um caminho absoluto, fora
# do diretório web, com permissão de leitura só para o usuário do serviço.
_DB_PATH = Path(
    os.environ.get("DIO_USUARIOS_DB") or Path(__file__).with_name("bando_de_usuarios.db")
).resolve()

# scrypt: N=2^15, r=8, p=1 -> ~32 MB de memória e ~0,4 s por verificação.
_N = 2 ** 15
_R = 8
_P = 1
_DKLEN = 32
# 128*N*r é o mínimo que o OpenSSL exige; a folga cobre o overhead.
_MAXMEM = 128 * _N * _R + 8 * 1024 * 1024

_MAX_SENHA_CARACTERES = 1024
_MAX_USUARIO_CARACTERES = 256
# Piso/teto de política: hashes fora disso são recusados (falha fechada).
_MIN_N = 2 ** 14
_MAX_N = 2 ** 20
_MAX_R = 32
_MAX_P = 16


def _para_bytes(texto: str) -> bytes | None:
    try:
        return texto.encode("utf-8")
    except UnicodeEncodeError:
        # Surrogates soltos (ex.: "\\ud800" vindos de JSON) não são UTF-8 válido.
        return None


def _parse_hash(armazenado: str) -> tuple[bytes, bytes, int, int, int] | None:
    """Converte o hash em (salt, digest, n, r, p), ou None se inválido.

    Aceita o formato novo "scrypt$n$r$p$salt$digest" e o legado
    "scrypt$salt$digest" (parâmetros implícitos = atuais). Qualquer outra
    coisa falha fechado, sem tentar derivar chave.
    """
    try:
        partes = armazenado.split("$")
        if partes[0] != "scrypt":
            return None
        if len(partes) == 6:
            _, n_txt, r_txt, p_txt, sal_hex, digest_hex = partes
            n, r, p = int(n_txt), int(r_txt), int(p_txt)
        elif len(partes) == 3:
            _, sal_hex, digest_hex = partes
            n, r, p = _N, _R, _P
        else:
            return None
        sal = bytes.fromhex(sal_hex)
        digest = bytes.fromhex(digest_hex)
    except (ValueError, AttributeError, TypeError):
        return None

    if n < _MIN_N or n > _MAX_N or (n & (n - 1)) != 0:
        return None
    if not 1 <= r <= _MAX_R or not 1 <= p <= _MAX_P:
        return None
    if len(sal) < 16 or len(digest) != _DKLEN:
        return None
    if 128 * n * r >= _MAXMEM:
        return None
    return sal, digest, n, r, p


def _parse_hash_obrigatorio(armazenado: str) -> tuple[bytes, bytes, int, int, int]:
    parse = _parse_hash(armazenado)
    if parse is None:  # pragma: no cover - só falha se o gerador regredir
        raise RuntimeError("hash fictício inválido")
    return parse


def _gerar_hash(senha: str) -> str:
    sal = os.urandom(16)
    digest = hashlib.scrypt(
        senha.encode("utf-8"),
        salt=sal,
        n=_N,
        r=_R,
        p=_P,
        dklen=_DKLEN,
        maxmem=_MAXMEM,
    )
    return f"scrypt${_N}${_R}${_P}${sal.hex()}${digest.hex()}"


def _conferir(senha_bytes: bytes, parse: tuple[bytes, bytes, int, int, int]) -> bool:
    sal, digest, n, r, p = parse
    try:
        calculado = hashlib.scrypt(
            senha_bytes,
            salt=sal,
            n=n,
            r=r,
            p=p,
            dklen=len(digest),
            maxmem=_MAXMEM,
        )
    except (ValueError, MemoryError):
        return False
    return hmac.compare_digest(calculado, digest)


# Hash fictício: mesmos parâmetros do real, para o caminho "usuário inexistente"
# (ou hash corrompido) custar o mesmo que "senha errada". Gerado com senha
# aleatória, nunca conhecida por ninguém.
_HASH_DUMMY = _gerar_hash(secrets.token_urlsafe(32))
_PARSE_DUMMY = _parse_hash_obrigatorio(_HASH_DUMMY)


def _rotulo(valor: str, limite: int = 64) -> str:
    """Versão segura para log: sem caracteres de controle (evita injeção de linhas)."""
    return "".join(c if c.isprintable() else "?" for c in valor[:limite])


def _buscar_hash(usuario: str) -> str | None:
    # mode=ro: o caminho de login não pode escrever no banco, mesmo com bug.
    conexao = sqlite3.connect(_DB_PATH.as_uri() + "?mode=ro", uri=True, timeout=5)
    try:
        linha = conexao.execute(
            "SELECT password FROM usuarios WHERE username = ?",
            (usuario,),
        ).fetchone()
        return linha[0] if linha else None
    finally:
        conexao.close()


def _autenticar(senha_bytes: bytes, armazenado: str | None) -> bool:
    """Verifica a senha; usa o hash fictício quando não há hash utilizável."""
    if armazenado is None:
        _conferir(senha_bytes, _PARSE_DUMMY)
        return False
    parse = _parse_hash(armazenado)
    if parse is None:
        # Hash corrompido conta como "usuário inexistente" em custo de CPU.
        _conferir(senha_bytes, _PARSE_DUMMY)
        return False
    return _conferir(senha_bytes, parse)


def fazer_login(usuario: str, senha: str) -> bool:
    """Retorna True só se o usuário existir e a senha conter."""
    if not isinstance(usuario, str) or not isinstance(senha, str):
        return False
    if not usuario or not senha:
        return False
    if len(usuario) > _MAX_USUARIO_CARACTERES or len(senha) > _MAX_SENHA_CARACTERES:
        logger.warning("login recusado: entrada fora do limite")
        return False

    senha_bytes = _para_bytes(senha)
    if senha_bytes is None:
        logger.warning("login recusado: senha com caractere invalido")
        return False

    if _para_bytes(usuario) is None:
        # Surrogate no usuario tambem quebraria o bind no SQLite.
        logger.warning("login recusado: usuario com caractere invalido")
        return False

    try:
        armazenado = _buscar_hash(usuario)
    except sqlite3.Error:
        # Falha fechada: indisponibilidade não vira autenticação.
        logger.exception("falha ao consultar o banco de usuários")
        return False

    if _autenticar(senha_bytes, armazenado):
        logger.info("login bem-sucedido")
        return True

    logger.warning("login falhou usuario=%s", _rotulo(usuario))
    return False