# Comparacao de seguranca: agent/app.py x agent/app_secure.py

Gerado por `tests/security_before_after.py`. Os tempos variam entre execucoes
(dependem da maquina e da carga); o que importa e a comparacao entre as duas
colunas na mesma execucao.

## Como rodar

```
python tests/security_before_after.py
```

- So le e executa os dois modulos com bancos temporarios; nao altera
  `agent/app.py` nem `agent/app_secure.py`.
- Exit 0 = todos os criterios do modulo de depois foram atendidos.
- Exit 1 = algum criterio falhou (o script lista o que falhou).

## Resultado por caso

| Caso | Antes (app.py) | Depois (app_secure.py) |
|---|---|---|
| login valido (hash antigo) | ACEITO ~378 ms | ACEITO ~457 ms |
| login valido (hash novo) | negado ~0.3 ms (nao le o formato de 6 campos) | ACEITO ~448 ms |
| senha errada | negado ~357 ms | negado ~419 ms |
| usuario inexistente | negado ~460 ms | negado ~370 ms |
| SQLi: OR 1=1 | negado ~296 ms | negado ~318 ms |
| SQLi: comment | negado ~309 ms | negado ~326 ms |
| senha com surrogate | EXCEPCAO UnicodeEncodeError | negado, sem excecao |
| usuario com surrogate | EXCEPCAO UnicodeEncodeError | negado, sem excecao |
| senha de 100 KB | negado ~315 ms | negado ~0 ms (recusa por limite) |
| senha de 2000 chars | negado ~474 ms | negado ~0 ms (recusa por limite) |
| hash NULL | negado ~1 ms (instantaneo) | negado ~478 ms (custo igual) |
| hash invalido | negado ~0.6 ms (instantaneo) | negado ~513 ms (custo igual) |
| hash BLOB | EXCEPCAO TypeError | negado ~502 ms (custo igual) |
| hash n=2^20 (fora da politica) | negado ~0.7 ms (instantaneo) | negado ~513 ms (custo igual) |
| banco sem a tabela usuarios | EXCEPCAO OperationalError | negado, sem excecao |

## Tempo de resposta (mediana de 9 amostras intercaladas)

| Caminho | Antes | Depois |
|---|---|---|
| existe / senha errada | ~318 ms | ~308 ms |
| usuario inexistente | ~305 ms | ~312 ms |
| hash invalido | ~0.5 ms | ~308 ms |
| hash NULL | ~0.2 ms | ~338 ms |
| amplitude (max-min) | ~318 ms | ~30 ms |

O modulo de depois tem amplitude residuais de ~30 ms, dentro do ruido da
maquina (medições anteriores na mesma maquina variaram entre ~8 ms e ~30 ms).
O modulo original tem ~318 ms de amplitude justamente por tratar hash NULL e
invalido em 1 ms.

## Checagens de recurso

- Conexoes fechadas nos tres caminhos (login valido, senha errada, erro de
  banco): antes 3/3, depois 3/3.
- Banco de dados nao alterado pelo login: sim (conexao somente leitura).
- agent/app.py modificado pelo script: nao.

## Resumo do antes e depois

- Excecoes nao tratadas: 4 -> 0 (surrogate na senha, surrogate no usuario,
  hash BLOB, banco sem a tabela).
- Negacao rapida com dado inconsistente no banco (oraculo de timing):
  2 casos -> 0.
- Amplitude de tempo entre caminhos: ~318 ms -> ~30 ms (ruido).
- Recusa rapida por limite de tamanho: esperado nos dois (o antigo apenas
  nao tem o limite e processa a entrada grande).

## Diferencas de contrato (importantes para integrar)

- `app.py` devolve string ("Acesso Permitido"/"Acesso Negado"); 
  `app_secure.py` devolve bool. Chamadores que comparam a string precisam
  ser ajustados para `if autenticado:`.
- `app_secure.py` guarda n/r/p no hash (formato de 6 campos). O `app.py`
  original nao entende esse formato e recusaria o login — migração de
  formato é necessária se os hashes forem regerados.
- Durante a execucao dos testes, o `app_secure.py` foi corrigido para
  validar o encoding do usuario (surrogate no usuario tambem quebrava o
  bind no SQLite). Essa correcao esta no arquivo.

## Nao coberto por este teste

- Rate limiting, backoff e lockout: sao controle de borda (proxy/WAF/fila),
  nao de uma funcao pura. Sem isso, forca bruta e credential stuffing
  continuam possiveis (MITRE T1110.001/.003/.004).
- MFA, politica de senha, verificacao em listas de vazamento, gestao de
  sessao/token e TLS: fora do escopo desta funcao.
- Plano de migracao dos hashes existentes (rehash no proximo login).