# **Desafio-Agente-De-Seguranca**

#DIO Agent — AppSec Mentor (Hermes Agent)

Evolução do **DIO Agent** (baseado no repositório oficial da DIO) especializado em **AppSec e segurança defensiva** rodando no **Hermes Agent**, com foco em diagnóstico de vulnerabilidades, mapeamento para o MITRE ATT&CK, remediação segura e validação antes × depois em ambiente de laboratório.

## Por que essa especialização?

Em vez de apenas responder comandos isolados ou gerar payloads prontos de exploração, o agente foi configurado via arquivos Markdown para atuar como mentor defensivo:

- **Contexto antes da ação:** verifica o alvo, a linguagem/banco e o estado da revisão (pré ou pós-correção).
- **Critério técnico e educacional:** separa **falha mitigada** de **risco residual**, sem expor segredos ou scripts ofensivos.
- **Reprodutibilidade:** todo o comportamento vem de skills, base de conhecimento e regras de roteamento versionadas no repositório.

## Arquivos criados e alterados

- `AGENTS.md` — registra `vulnerability-analysis` na tabela de skills e aponta para `agent/knowledge/security-basics.md`.
- `agent/persona.md` — adiciona a especialização em AppSec/segurança defensiva e atualiza a lista de skills.
- `agent/knowledge/security-basics.md` — base com vulnerabilidade, ameaça, risco, tríade CIA, SQL Injection, MITRE ATT&CK e boas práticas.
- `skills/vulnerability-analysis/SKILL.md` — roteiro da skill com frontmatter (`name` e `description`) e regras defensivas.
- `skills/vulnerability-analysis/README.md` — documentação da skill voltada para leitura humana.
- `agent/app.py` — código de laboratório original (mantido intacto para comparação).
- `agent/app_secure.py` — versão endurecida usada na validação pós-correção.
- `tests/security_before_after.py` — suíte comparativa de laboratório entre `app.py` e `app_secure.py`.
- `docs/security-tests-report.md` — relatório qualitativo/comparativo, notas de contrato e limitações fora do escopo.

## Como rodar no Hermes

Abra o terminal **na raiz do repositório** (para o Hermes localizar `AGENTS.md`, `agent/` e `skills/`):

```powershell
& "$env:LOCALAPPDATA\hermes\bin\hermes.exe" chat -q "Use a skill vulnerability-analysis para auditar agent/app.py, mapear para MITRE ATT&CK e validar a correcao."
```

Ou inicie o chat interativo na pasta do projeto e envie uma pergunta direta:

```text
Tô com dúvida nesse código de login do app.py — tem algum risco grave aí? Como eu resolvo sem deixar brecha?
```

## Melhoria escolhida

**Validação comparativa antes × depois com suíte automatizada e relatório de riscos residuais** (`tests/security_before_after.py` e `docs/security-tests-report.md`):

- Preserva o `agent/app.py` original (sem alteração de hash/MD5) e valida o `agent/app_secure.py` com saída `exit 0`.
- Cobriu casos de borda que costumam passar despercebidos em revisões superficiais, incluindo validação de encoding/surrogates em entradas, tratamento de erros de banco/hash, eliminação de diferença abrupta de tempo em falhas e fechamento de conexões.
- Documenta explicitamente o que muda no contrato de retorno (`str` vs `bool`) e o que fica fora da função (controles de borda como rate limiting, lockout, MFA e TLS, além de técnicas de força bruta/credential stuffing no MITRE ATT&CK).

## Aviso de laboratório

Os testes e exemplos deste repositório utilizam apenas código e dados fictícios/locais para fins educacionais. Não versionar arquivos `.env`, tokens ou credenciais reais.