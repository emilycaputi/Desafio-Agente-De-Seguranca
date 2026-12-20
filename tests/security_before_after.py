#!/usr/bin/env python3
"""Compara a seguranca do agent/app.py (antes) com a do agent/app_secure.py (depois).

O script apenas importa os dois modulos e chama fazer_login com bancos temporarios.
Nenhum dos arquivos e alterado.

Uso: python tests/security_before_after.py
"""

from __future__ import annotations

import hashlib
import importlib.util
import logging
import sqlite3
import statistics
import sys
import tempfile
import time
from pathlib import Path

RAIZ = Path(__file__).resolve().parent.parent
APP_ANTES = RAIZ / "agent" / "app.py"
APP_DEPOIS = RAIZ / "agent" / "app_secure.py"

SENHA = "S3nhа-Forte!"


def carregar(caminho: Path, nome: str):
    spec = importlib.util.spec_from_file_location(nome, caminho)
    if spec is None or spec.loader is None:
        raise RuntimeError(f"nao foi possivel carregar {caminho}")
    modulo = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(modulo)
    return modulo


def criar_banco(caminho: Path, linhas) -> None:
    if caminho.exists():
        caminho.unlink()
    con = sqlite3.connect(caminho)
    try:
        con.execute("CREATE TABLE usuarios (username TEXT PRIMARY KEY, password TEXT)")
        con.executemany("INSERT INTO usuarios (username, password) VALUES (?, ?)", linhas)
        con.commit()
    finally:
        con.close()


def sha256(caminho: Path) -> str:
    return hashlib.sha256(caminho.read_bytes()).hexdigest()


def executar(modulo, db: Path, usuario: str, senha: str, amostras: int = 2):
    """Devolve (status, tempo_mediano_ms). status: ACEITO, negado ou EXCEPCAO (...).

    Modifica temporariamente o _DB_PATH do modulo; nao escreve no repositorio.
    """
    modulo._DB_PATH = Path(db)
    tempos = []
    resultado = None
    erro = None
    for _ in range(amostras):
        t0 = time.perf_counter()
        try:
            resultado = modulo.fazer_login(usuario, senha)
        except Exception as exc:  # captura de propósito: o antes pode vazar excecao
            erro = type(exc).__name__
        tempos.append((time.perf_counter() - t0) * 1000)
    if erro:
        return f"EXCEPCAO {erro}", statistics.median(tempos)
    permitido = resultado is True or resultado == "Acesso Permitido"
    return ("ACEITO" if permitido else "negado"), statistics.median(tempos)


def medir_tempos(modulo, db: Path, amostras: int = 9):
    """Mede intercalando os caminhos, para o ruido de maquina valer por igual."""
    modulo._DB_PATH = Path(db)
    caminhos = [
        ("existe / senha errada", "alice", "errada"),
        ("usuario inexistente", "naoexiste", "errada"),
        ("hash invalido", "badorow", "errada"),
        ("hash NULL", "nullrow", "errada"),
    ]
    coletas = {nome: [] for nome, _, _ in caminhos}
    for _ in range(amostras):
        for nome, usuario, senha in caminhos:
            t0 = time.perf_counter()
            modulo.fazer_login(usuario, senha)
            coletas[nome].append((time.perf_counter() - t0) * 1000)
    return {nome: statistics.median(xs) for nome, xs in coletas.items()}


class _Proxy:
    """Wrapper que conta chamadas a close(), sem mudar o comportamento do SQLite."""

    def __init__(self, conn, contador):
        self._conn = conn
        self._contador = contador

    def __getattr__(self, nome):
        return getattr(self._conn, nome)

    def __enter__(self):
        return self._conn.__enter__()

    def __exit__(self, *exc):
        return self._conn.__exit__(*exc)

    def close(self):
        self._contador.append(1)
        self._conn.close()


def contar_fechamentos(modulo, db_normal: Path, db_sem_tabela: Path) -> int:
    modulo._DB_PATH = Path(db_normal)
    fechadas = []
    original = sqlite3.connect
    sqlite3.connect = lambda *a, **k: _Proxy(original(*a, **k), fechadas)
    try:
        modulo.fazer_login("alice", SENHA)       # caminho de sucesso
        modulo.fazer_login("alice", "errada")    # caminho de falha
        modulo._DB_PATH = Path(db_sem_tabela)    # caminho de erro de banco
        try:
            modulo.fazer_login("alice", "x")
        except Exception:
            pass
    finally:
        sqlite3.connect = original
    return len(fechadas)


def main() -> int:
    # Suprime os logs do modulo para manter o relatorio legivel; o log continua
    # funcionando quando o script nao e usado.
    logging.disable(logging.CRITICAL)

    if not APP_ANTES.exists() or not APP_DEPOIS.exists():
        print("faltam agent/app.py ou agent/app_secure.py")
        return 2

    md5_antes = hashlib.md5(APP_ANTES.read_bytes()).hexdigest()

    antigo = carregar(APP_ANTES, "app_anterior")
    novo = carregar(APP_DEPOIS, "app_secure")

    with tempfile.TemporaryDirectory(prefix="sec_cmp_") as temp:
        temp_path = Path(temp)
        db_normal = temp_path / "normal.db"
        db_sem_tabela = temp_path / "sem_tabela.db"

        # hashes legados (3 campos): aceitos por ambos os modulos
        h_antigo = antigo._gerar_hash(SENHA)
        h_novo = novo._gerar_hash(SENHA)
        linhas = [
            ("alice", h_antigo),                  # formato antigo
            ("nova", h_novo),                     # formato novo (6 campos)
            ("nullrow", None),
            ("badorow", "md5$aa"),                # hex/algortimo invalido
            ("bytesrow", b"scrypt$aa$bb"),         # BLOB na coluna password
            ("bighash", f"scrypt$1048576$8$1${'00' * 16}${'11' * 32}"),  # n=2^20
        ]
        criar_banco(db_normal, linhas)
        sqlite3.connect(db_sem_tabela).close()   # sem a tabela usuarios

        casos = [
            ("login valido (hash antigo)", "alice", SENHA),
            ("login valido (hash novo)", "nova", SENHA),
            ("senha errada", "alice", "errada"),
            ("usuario inexistente", "naoexiste", "errada"),
            ("SQLi: OR 1=1", "alice' OR '1'='1", "x"),
            ("SQLi: comment", "alice'--", "x"),
            ("senha com surrogate", "alice", "abc\ud800def"),
            ("usuario com surrogate", "ali\ud800ce", "x"),
            ("senha de 100 KB", "alice", "A" * 100_000),
            ("senha de 2000 chars", "alice", "A" * 2000),
            ("hash NULL", "nullrow", "x"),
            ("hash invalido", "badorow", "x"),
            ("hash BLOB", "bytesrow", "x"),
            ("hash n=2^20 (fora da politica)", "bighash", "x"),
        ]

        print("=" * 100)
        print("COMPARACAO SEGURANCA: agent/app.py (antes) x agent/app_secure.py (depois)")
        print("=" * 100)
        print(f"{'Caso':42s} | {'Antes (app.py)':26s} | {'Depois (app_secure.py)':28s}")
        print("-" * 100)

        antes_resultados = {}
        depois_resultados = {}
        for nome, usuario, senha in casos:
            status_ant, ms_ant = executar(antigo, db_normal, usuario, senha)
            status_dep, ms_dep = executar(novo, db_normal, usuario, senha)
            antes_resultados[nome] = (status_ant, ms_ant)
            depois_resultados[nome] = (status_dep, ms_dep)
            print(f"{nome:42s} | {status_ant + ' ' + format(ms_ant, '.1f') + ' ms':26s} | "
                  f"{status_dep + ' ' + format(ms_dep, '.1f') + ' ms':28s}")

        # banco sem a tabela usuarios: o antes deve explodir, o depois falhar fechado
        status_ant, ms_ant = executar(antigo, db_sem_tabela, "alice", "x")
        status_dep, ms_dep = executar(novo, db_sem_tabela, "alice", "x")
        print("-" * 100)
        print(f"{'banco sem a tabela usuarios':42s} | {status_ant + ' ' + format(ms_ant, '.1f') + ' ms':26s} | "
              f"{status_dep + ' ' + format(ms_dep, '.1f') + ' ms':28s}")
        antes_resultados["banco sem a tabela usuarios"] = (status_ant, ms_ant)
        depois_resultados["banco sem a tabela usuarios"] = (status_dep, ms_dep)

        print()
        print("=" * 100)
        print("TEMPO DE RESPOSTA (mediana de 9 amostras intercaladas, ms)")
        print("=" * 100)
        t_ant = medir_tempos(antigo, db_normal)
        t_dep = medir_tempos(novo, db_normal)
        print(f"{'Caminho':32s} | {'Antes':>10s} | {'Depois':>10s}")
        print("-" * 60)
        for chave in t_ant:
            print(f"{chave:32s} | {t_ant[chave]:10.1f} | {t_dep[chave]:10.1f}")
        amplitud_ant = max(t_ant.values()) - min(t_ant.values())
        amplitud_dep = max(t_dep.values()) - min(t_dep.values())
        print("-" * 60)
        print(f"{'amplitude (max-min)':32s} | {amplitud_ant:10.1f} | {amplitud_dep:10.1f}")

        print()
        print("=" * 100)
        print("CHECADOS DE RECURSO")
        print("=" * 100)
        fech_ant = contar_fechamentos(antigo, db_normal, db_sem_tabela)
        fech_dep = contar_fechamentos(novo, db_normal, db_sem_tabela)
        print(f"conexoes fechadas (valido, senha errada, erro de banco): antes={fech_ant}/3 depois={fech_dep}/3")

        hash_antes_login = sha256(db_normal)
        novo.fazer_login("alice", SENHA)
        inalterado = sha256(db_normal) == hash_antes_login
        print(f"banco nao alterado pelo login: {inalterado}")

        print()
        print("=" * 100)
        print("RESUMO")
        print("=" * 100)

        def resumir(resultados):
            exc = [n for n, (s, _) in resultados.items() if s.startswith("EXCEPCAO")]
            # Negacao rapida com credencial bem formada e dado inconsistente no
            # banco e suspeita de oraculo de timing. Recusar entrada malformada
            # ou grande e esperado (falha antes do KDF), então fica fora.
            suspeita = [n for n in ("hash NULL", "hash invalido", "hash BLOB")
                        if resultados.get(n, ("", 9999))[0] == "negado"
                        and resultados[n][1] < 100]
            return exc, suspeita

        exc_ant, rapidos_ant = resumir(antes_resultados)
        exc_dep, rapidos_dep = resumir(depois_resultados)

        print(f"Excecoes nao tratadas   : antes={len(exc_ant)} depois={len(exc_dep)}")
        for nome in exc_ant:
            print(f"  antes: {nome}")
        for nome in exc_dep:
            print(f"  depois: {nome}")
        print(f"Negacoes rapidas em dados inconsistentes (suspeita de oraculo): "
              f"antes={len(rapidos_ant)} depois={len(rapidos_dep)} (<100 ms)")
        for nome in rapidos_ant:
            print(f"  antes: {nome}")
        for nome in rapidos_dep:
            print(f"  depois: {nome}")
        print(f"Amplitude de timing     : antes={amplitud_ant:.1f} ms depois={amplitud_dep:.1f} ms")
        print(f"app.py modificado       : {hashlib.md5(APP_ANTES.read_bytes()).hexdigest() != md5_antes}")

        # criterios para o modulo depois
        falhas = []
        for nome, (status, ms) in depois_resultados.items():
            esperado = "ACEITO" if nome.startswith("login valido") else "negado"
            if status != esperado:
                falhas.append(f"{nome}: esperado {esperado}, obtido {status}")
            if "surrogate" in nome and status.startswith("EXCEPCAO"):
                falhas.append(f"{nome}: excecao nao tratada")
        for nome in ("senha de 100 KB", "senha de 2000 chars"):
            if depois_resultados[nome][1] > 100:
                falhas.append(f"{nome}: nao recusou rapido ({depois_resultados[nome][1]:.1f} ms)")
        if amplitud_dep > 200:
            falhas.append(f"amplitude de timing alta no depois ({amplitud_dep:.1f} ms)")
        if fech_dep != 3:
            falhas.append(f"fechamento de conexao incompleto ({fech_dep}/3)")
        if not inalterado:
            falhas.append("banco alterado pelo login")

        print()
        if falhas:
            print("FALHAS NO MODULO DEPOIS:")
            for falha in falhas:
                print(f"  - {falha}")
            return 1

        print("Todos os criterios para o modulo de depois foram atendidos.")
        print("Observacao: o formato novo de hash (6 campos) nao e entendido pelo app.py;")
        print("isso e migracao de formato, nao regressao de seguranca.")
        return 0


if __name__ == "__main__":
    sys.exit(main())