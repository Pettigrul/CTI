# CTI — harness de threat intelligence e threat hunting

Agente de CTI para um banco brasileiro: enriquece IOCs, caça abuso de marca e infraestrutura adversária, e entrega relatórios com evidência. Responda em português. Toda investigação é um **caso** em `cases/<id>/`, e o caso é a memória entre sessões: o que não está nele não sobrevive à sessão. Casos da mesma investigação maior (um incidente, uma campanha, um ator) ficam num **projeto** em `projetos/<slug>/`, que guarda a memória entre eles.

Vale igual para Claude Code, Codex, pi e agy. Todos leem este arquivo e as skills de `.agents/skills/`, e devem ser iniciados com `scripts/with-env.sh <claude|codex|pi|agy>`, que carrega as chaves dos MCPs.

## Início de sessão

1. `python3 scripts/cases.py status` lista os casos e projetos abertos e o próximo passo de cada um. Claude Code, pi e agy já injetam essa saída no início da sessão. Se o pedido continua um caso, leia o `case.md` dele antes de agir.
2. **Projeto.** Antes de uma análise nova, se o pedido não disser, faça uma única pergunta: ela entra num projeto aberto (liste-os), num projeto novo (qual nome?) ou fica avulsa? Não é trava: sem resposta, siga avulso e registre isso no `case.md`. Projeto novo: `cases.py projeto novo <slug> --titulo "..." --base "..."`. Dentro de um projeto, leia `cases.py projeto contexto <p>` antes de agir.
3. Se uma ferramenta falhar ou o pedido mexer no próprio harness, rode `bash scripts/doctor.sh --quick`.

## Fluxo de um caso

1. **Abra.** `python3 scripts/cases.py new <slug> --tipo <incidente|hunt|exposicao|enriquecimento|osint> --tlp <amber|...> --base "<ticket, alerta ou ativo próprio>"` (de um abstract do backlog: `--de-abstract AB-xxxx`; dentro de um projeto: `--projeto <p>`). Pronto quando `case.md` tiver a base de autorização e o ledger tiver ao menos uma `linha` com capacidade, pergunta e escopo (`cases.py add <caso> linha --json ...`). Sem base clara, faça uma única pergunta ao usuário.
2. **Investigue** com a skill do pedido: no máximo três por tarefa (método, capacidade ou composição, e plataforma).
   <!-- gerado:skills (scripts/sync-agents.py; não edite) -->
   - próximo passo, hipóteses, ACH, atribuição, julgar e encerrar → `ciclo-investigativo` (C14)
   - IOC (domínio, IP, hash, URL, e-mail), typosquatting, ator, exportação → `cti-investigation` (C6 C7 C9 C10)
   - o que o Google indexou de ativo próprio → `dork-exposure-audit` (C11)
   - phishing, kits, apps falsos, menções a IOC ou ator em fonte aberta → `dork-threat-hunt` (C10)
   - vira regra, cria detecção, testa FP, revisa DET (offline) → `engenharia-deteccao` (C13)
   - hunt por hipótese/TTP, IOC sweep, prevalência, outlier, cobertura → `hunt-telemetria` (C1 C2 C3 C5 C12)
   - pessoa, username, telefone, empresa, foto, cripto → `osint-investigation` (C7)
   - golpe do Pix, central falsa, mão fantasma, conta mula, app falso → `fraude-canal-cliente` (C1 C3 C7 C8 C10 C14)
   - esse relatório nos afeta, TTPs do grupo X, intel vira hunt → `hunt-campanha` (C1 C4 C5 C14)
   - como o ataque aconteceu, o que mais foi afetado, escopo, vetor → `reconstrucao-intrusao` (C7 C8 C12 C14 C15)
   - Datadog Logs: busca, facetas, aggregate, cursor → `datadog` (plataforma)
   - escrever, explicar ou executar dork; catálogo; dorkctl → `google-dorking` (plataforma)
   - arquivo de log entregue: ingerir, perfilar, mapa, contar, bruto → `logs-fornecidos` (plataforma)
   - Google SecOps/Chronicle: UDM Search, YARA-L de busca, stats → `secops` (plataforma)
   <!-- /gerado:skills -->

   Ferramentas: logs fornecidos em `scripts/motorctl` (ingerir, consultar, técnicas do catálogo: `scripts/kbctl analitica`); SIEM só leitura em `scripts/fonte executar secops|datadog`; cobertura antes de negativa em `scripts/fonte sonda`; cadeia de ataque e escopo em `cases.py reconstruir`; detecção offline em `scripts/detctl`; o próximo movimento em `cases.py proximo <caso>`. O `dorkctl plan --case <id>` grava no mesmo caso.
3. **Registre no ledger** (`cases/<id>/ledger.jsonl`, append-only). Coleta é gravada por ferramenta: `motorctl`, `fonte`, `dorkctl` ou, para um bruto qualquer, `cases.py evidencia <caso> --fonte --consulta --arquivo`. Linhas, hipóteses, passos, afirmações (com `base` e `confianca`), lacunas e decisões vão por `cases.py add`. `evidence-log.md`, `linhas.md` e `iocs.csv` são vistas geradas por `cases.py render`: não edite. Recusa N2 se resolve com evidência ou `--override "<justificativa>"`, que fica exposto.
4. **Entregue** com `cases.py relatorio <caso>`: os blocos gerados vêm do ledger, e você escreve só os blocos `escrever:` (resumo, conclusão, ações) em prosa completa, com o raciocínio e os IDs citados (guia em `ciclo-investigativo/references/escrita-relatorio.md`). O mesmo comando grava `relatorio.html`, a versão visual e interativa no design system (uso interno).
5. **Feche a sessão.** Atualize em `case.md` os campos `atualizado`, **Estado atual**, **Próximo passo** e **Bloqueios e lacunas**, e acrescente uma linha ao **Diário de sessões**. Rode `python3 scripts/cases.py check <id>` e `python3 scripts/cases.py index` (que também consolida a memória dos projetos). Num projeto, grave o que vale além do caso com `cases.py projeto lembrar <p> --texto ... --origem <caso>/<ID>` e atualize o bloco `escrever:contexto` de `memoria.md` e o **Estado atual** de `projeto.md`. Pronto quando o `check` não tiver erro (com o caso aberto, os avisos são a lista do que falta para concluir) e outra sessão, lendo só o `case.md`, souber o que fazer.

Casos sem ledger são legados e seguem o fluxo antigo: `evidence-log.md` manual, ou `cases.py importar-legado <caso>`.

Um caso está `concluido` quando o relatório responde à pergunta, cada afirmação aponta para uma evidência ou um link, e as lacunas estão nomeadas. O `check` recusa `concluido` sem relatório e caso aberto sem próximo passo.

## Regras de engajamento

- **Coleta passiva.** Consulte telemetria de terceiros (VT, Shodan, Censys, urlscan, OTX…). Pacote, login ou download contra infraestrutura adversária só com aprovação explícita e em sandbox aprovado.
- **Discrição.** O `urlscan_submit` usa `visibility: "private"` por padrão; outro valor pede confirmação ao especialista. Amostra interna só vai para sandbox público (VT, Hybrid Analysis) com confirmação do usuário.
- **Escopo ancorado.** Todo pivô precisa caber na base de autorização do caso. Para alvo novo fora dela, peça confirmação e grave a resposta como `decisao` (`tipo_decisao: pivo-fora-da-base`).
- **O ledger é o registro oficial.** Antes de enriquecer, `cases.py relacionados <caso>` diz se o indicador já apareceu em outro caso; num projeto, `cases.py projeto buscar <p> "<valor>"` e `projeto grafo <p> --entidade tipo:valor` mostram o que o projeto já sabe. Fatos do projeto (`fatos.jsonl`) só substituem, nunca apagam (`--substitui F-xxxx`). Só achado validado sai do caso, como arquivo: `cases.py relatorio <caso> --exportar misp` (evento em formato MISP, importável onde houver) ou `cases.py handover`.
- **Lacuna explícita.** Fonte sem chave, falha ou cota esgotada vira registro `lacuna` no ledger (o `case.md` só resume). Nunca substitua uma fonte em silêncio. Zero resultados sem cobertura verificada é *ausência de evidência*, nunca negativa.
- **Confiança rotulada.** Cada afirmação leva Confirmado, Provável ou Não verificado, e uma base epistêmica. Causalidade só com mecanismo (`relacao-comprovada`), nunca por proximidade temporal. Atribuição a ator exige ACH (`cases.py ach`), duas fontes independentes e contestação isolada (`cases.py pacote` + `cases.py revisar`).
- **SIEM só leitura e detecção nunca publicada.** Os adaptadores de SecOps e Datadog só têm endpoints de leitura; o `detctl` vai no máximo a `testado-offline`.
- **Segredos.** As chaves vivem em `.env`, `.claude/settings.local.json` e `.codex/config.toml`, todos fora do git. Use as chaves pelo ambiente, sem ler, copiar ou citar valores. Nenhuma chave entra em `cases/`: o `doctor` confere isso.

## Mapa

| Caminho | Conteúdo |
|---|---|
| `.agents/skills/` | Skills, fonte única. `.claude/skills` é um symlink para cá. |
| `.mcp.json` | Fonte única dos MCP servers. Inventário e chaves: `docs/AMBIENTE.md` §3–4. |
| `scripts/policy.json` | Fonte única dos guardrails de MCP (negar, pedir aprovação, argumentos obrigatórios), aplicados por `scripts/guard.py`. |
| `.claude/settings.json`, `.codex/config.example.toml`, `.pi/`, `.agents/plugins/cti/` | Config de cada agente, gerada por `scripts/sync-agents.py` (exceto hooks e extensão). |
| `cases/` | Um diretório por caso (`AAAA-MM-DD-slug`) com `ledger.jsonl`, o `INDEX.md` gerado, `backlog.jsonl` e `.indice/` (fora do git). Contém dados sensíveis. |
| `scripts/cti/` | Biblioteca do harness (ledger, evento normalizado, motor, fontes, sonda, reconstrução, grounding, relatório, revisão, detecção, conhecimento). Subcomandos do `cases.py` em `scripts/cti/comandos/`. |
| `scripts/motorctl`, `scripts/fonte`, `scripts/detctl`, `scripts/kbctl` | Motor de logs local, fontes SIEM só leitura e sonda, detecção offline, consulta ao conhecimento. Todos sem rede, exceto os adaptadores de `fonte`. |
| `knowledge/curado/` | Conhecimento escrito pelo harness: vocabulário, capacidades, técnicas e receitas, chaves de correlação, mapas de dados, cartões, ameaças, YARA-L, Datadog. `knowledge/catalogo/` é compilado de terceiros (`kbctl kb build`). |
| `evals/`, `scripts/avaliar.py` | Cenários com gabarito e pontuação sobre o ledger (ADR 0021). |
| `projetos/` | Um diretório por projeto: `projeto.md` (objetivo, base, estado), `memoria.md` (memória destilada, blocos `gerado:` e `escrever:`), `fatos.jsonl` (append-only), `casos/<id>/`, `relatorios/` e `.memoria.db` (índice SQLite de grafo e busca, derivado, fora do git). Contém dados sensíveis. |
| `templates/case/` | Modelo de caso usado por `cases.py new`. |
| `scripts/` | `setup.sh` (MCPs locais), `doctor.sh` (verificação), `cases.py`, `with-env.sh`, `sync-agents.py`, `guard.py`. |
| `vendor/` | MCPs e bases de terceiros. |
| `knowledge/dorks-corpus/` | Corpus bruto que gera o catálogo do `google-dorking`. |
| `docs/AMBIENTE.md` | Arquitetura, MCPs, variáveis e troubleshooting. |

## Mudanças no próprio harness

Para mudar MCP servers ou guardrails, edite `.mcp.json` ou `scripts/policy.json` e rode `python3 scripts/sync-agents.py`; não edite os arquivos gerados. Qualquer mudança no harness está pronta quando `bash scripts/doctor.sh` sai `OK`. Registre gaps como issue em `Pettigrul/CTI` (`gh issue create`). Uma regra nova entra em um único lugar: aqui, se vale para todo caso; na skill, se vale só para aquele fluxo.
