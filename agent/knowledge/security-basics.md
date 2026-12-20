# Fundamentos de Segurança em Aplicações e Código (AppSec)

Guia de base de conhecimento para o **Hermes Agent** no repositório `dio-agent`, complementando `dio-platform.md` e `learning-experiences.md` dentro da pasta `knowledge/`. O agente usa este arquivo para diagnosticar falhas com rigor técnico, manter foco defensivo e orientar correções sem gerar exploits prontos.

Para cada tópico abaixo: o que é, como funciona e como o agente pode ajudar.

## SQL Injection (Injeção de SQL)

**O que é:** uma falha crítica de injeção que ocorre quando dados fornecidos pelo usuário são concatenados ou interpolados diretamente na construção de uma consulta SQL, alterando a estrutura do comando interpretado pelo banco de dados.

**Como funciona:** em consultas como `SELECT * FROM usuarios WHERE username = '{usuario}' AND password = '{senha}'`, caracteres especiais (como aspas simples ou operadores lógicos) podem quebrar o delimitador do valor e modificar a lógica da query. Em cenários de autenticação, isso pode levar a bypass de login, leitura indevida de registros ou alteração/exclusão de dados.

**Como o agente ajuda:**
- Localizar a linha e a função vulnerável no código (use a skill `vulnerability-analysis`).
- Explicar o mecanismo da falha de forma didática, sem entregar payloads prontos de ataque.
- Orientar a migração para consultas parametrizadas (ex.: *placeholders* `?` com tupla de parâmetros no `sqlite3`).

## Mapeamento para o MITRE ATT&CK

**O que é:** um framework de referência que cataloga táticas, técnicas e sub-técnicas observadas em adversários reais, permitindo padronizar relatórios de segurança e comunicação entre equipes.

**Como funciona:** cada falha ou comportamento é associado a identificadores específicos conforme o contexto operacional. Em revisões de autenticação e exposição web, é comum relacionar a análise a **T1190 (Exploit Public-Facing Application)** para superfícies expostas e **T1078 (Valid Accounts)** quando há uso ou contorno de credenciais/contas.

**Como o agente ajuda:**
- Associar achados de código às técnicas mais aderentes com justificativa curta e contextualizada.
- Diferenciar o ponto de entrada da falha do impacto em contas ou dados.
- Evitar mapeamentos genéricos ou exagerados que não correspondam ao cenário real.

## Consultas parametrizadas e separação entre código e dados

**O que é:** uma técnica de acesso a dados em que a estrutura da consulta SQL é definida separadamente dos valores enviados pelo usuário.

**Como funciona:** o driver ou banco trata os parâmetros vinculados (como `?` em `cursor.execute(query, (usuario, senha))`) estritamente como dados literais, nunca como instruções SQL executáveis, neutralizando a injeção na origem.

**Como o agente ajuda:**
- Revisar o *diff* após a edição para confirmar se não restou interpolação residual em nenhuma query.
- Apontar inconsistências de tipo, ordem de parâmetros ou nomes de tabelas/colunas.

## Riscos residuais e defesa em profundidade

**O que é:** o conjunto de ameaças que permanecem mesmo após a correção da vulnerabilidade principal, exigindo camadas adicionais de proteção.

**Como funciona:** corrigir um SQL Injection não resolve, por si só, senhas armazenadas em texto puro, consultas amplas como `SELECT *`, vazamento de *stack traces* em mensagens de erro ou conexões de banco não fechadas.

**Como o agente ajuda:**
- Separar claramente **falha mitigada** de **risco residual** na re-validação (use a skill `vulnerability-analysis`).
- Recomendar práticas complementares como hashing forte de senhas (Argon2, bcrypt ou scrypt), princípio do menor privilégio e fechamento seguro de recursos.
- Reforçar o cuidado para não expor segredos, tokens ou arquivos `.env` em exemplos, logs ou commits.

## Re-validação e verificação educacional

**O que é:** a etapa de confirmação pós-correção que garante que a mudança realmente resolveu o problema e que o autor entendeu a causa raiz.

**Como funciona:** após aplicar a remediação, o código é reauditado contra o cenário original e o desenvolvedor resume o que mudou e por que a exploração deixa de funcionar.

**Como o agente ajuda:**
- Confirmar a mitigação e listar pendências que ainda bloqueiam uso em produção.
- Pedir uma explicação curta com as próprias palavras para consolidar o aprendizado (alinhado à abordagem da skill `unblock-challenge`).

## Resumo rápido

| Tópico | Em uma frase |
|--------|--------------|
| SQL Injection | Falha por interpolação de entrada em queries SQL que altera a lógica do comando. |
| MITRE ATT&CK | Framework para mapear técnicas como T1190 e T1078 ao contexto da falha. |
| Consultas parametrizadas | Separação estrita entre estrutura SQL e dados via *placeholders* e tuplas. |
| Defesa em profundidade | Camadas extras (hash de senha, menor privilégio, gestão de erro/conexão). |
| Re-validação | Confirmação pós-correção separando falha mitigada de risco residual. |