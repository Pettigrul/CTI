# Spec: evolução do harness de CTI e threat hunting

Spec central da iniciativa mapeada na [issue 1](https://github.com/Pettigrul/CTI/issues/1). Cada seção consolida as decisões fechadas em tickets, como **contrato**: o que o harness garante e como se verifica. A fundamentação fica no ticket e no ADR citados. Estado da iniciativa: [`th-harness-evolution/ESTADO.md`](th-harness-evolution/ESTADO.md).

Seções marcadas _pendente_ aguardam o ticket indicado.

## 1. Princípios

- O LLM propõe; o código executa, conta e registra. Volume de log não passa pelo contexto do LLM.
- O caso é a memória entre sessões. A evidência tem hash, a base de autorização e o TLP valem para todo pivô, e a coleta é discreta.
- Tudo roda igual, ou declara a falta, em Claude Code, Codex, pi e agy.
- Integração com SIEM só de leitura. Detecção gerada e validada offline, nunca publicada automaticamente. Conteúdo externo e de log é dado, não instrução.

## 2. Taxonomia: capacidades, linhas e composições

Decisão: [Modalidades de hunting e sua taxonomia](https://github.com/Pettigrul/CTI/issues/2), [ADR 0001](../adr/0001-taxonomia-por-capacidades-investigativas.md).

- A unidade é a **capacidade investigativa** (catálogo v0, C1–C14). A classificação mora na **linha de investigação**: capacidade, raciocínio predominante, fronteira de observação, finalidade, escopo, motivador ou derivação.
- Composições (campanha, fraude, ransomware, escopo de comprometimento) não são classes.
- Referências invertidas: skills declaram capacidades; ferramentas declaram técnicas e operações; o índice é gerado.
- A natureza da atividade é calculada. Catálogo não implica disponibilidade.

## 3. Vocabulário de resultado e confiança

Decisão: [Vocabulário de confiança, veredito e resultado](https://github.com/Pettigrul/CTI/issues/3), [ADR 0002](../adr/0002-eixos-de-resultado-e-confianca.md).

**Contrato.** Um arquivo único de vocabulário, legível por máquina, define os valores abaixo. `check`, geradores e skills o leem, e nenhum outro lugar redefine valores.

| Eixo | Unidade | Valores |
|---|---|---|
| execução | passo | `nao-executado`, `falhou`, `parcial(truncado\|cota\|timeout\|sem-permissao)`, `completo` |
| cobertura | passo, observação negativa | `desconhecida`, `nao-verificada`, `verificada(controle, populacao, janela)`, `insuficiente(sem-fonte\|sem-campo\|fora-da-retencao\|buraco-temporal\|populacao-parcial\|sem-permissao)` |
| observação | passo × observável | `observado(n)`, `nao-observado` |
| base epistêmica | afirmação, nó, aresta | `observado`, `relacao-comprovada(mecanismo)`, `correlacao-entidade`, `correlacao-temporal`, `inferencia`, `hipotese` |
| confiança | afirmação | `confirmado`, `provavel`, `nao-verificado` |
| status de hipótese | hipótese | `aberta`, `sustentada`, `refutada`, `inconclusiva(motivo)`, `nao-testada(motivo)` |
| veredito | linha, caso | `malicioso-confirmado`, `malicioso-suspeito`, `tentativa-contida`, `benigno`, `nao-observado-no-escopo`, `inconclusivo(motivo)`, `nao-testado(motivo)` |
| avaliação de atividade | evento, nó, entidade | `maliciosa`, `suspeita`, `benigna`, `indeterminada` |
| estado de linha | linha | `aberta`, `suspensa(motivo)`, `encerrada(desfecho)`; a revisita é uma transição registrada |
| julgamento | saída de C14, atribuição | probabilidade ICD 203 com palavra **e** faixa; confiança analítica `alta`, `media`, `baixa` |

**Regras verificáveis** (R-V1 a R-V11, texto integral na resolução do ticket 3, §2):

- **R-V1:** passo não completo não sustenta observação. Exceção: `parcial(truncado)` sustenta `observado` (existência e cota inferior de n), mas não `nao-observado`, contagem exata nem distribuição (refinado em #14).
- **R-V2:** vazio sem cobertura verificada é ausência de evidência e não refuta nem sustenta benigno.
- **R-V3:** vazio com cobertura verificada é não observado no escopo.
- **R-V4:** `sem-fonte` ou `sem-campo` é não observável; os outros motivos são lacuna.
- **R-V5:** relação causal exige `relacao-comprovada` com mecanismo; proximidade temporal nunca a sustenta.
- **R-V6:** teto de confiança pela base: `observado` e `relacao-comprovada` até `confirmado`; `correlacao-entidade` e `inferencia` até `provavel`, ou `confirmado` com duas fontes independentes; `correlacao-temporal` só até `nao-verificado`; `hipotese` sempre `nao-verificado`.
- **R-V7:** `refutada` exige item de `refuta_se` observado ou predição necessária não observada no escopo.
- **R-V8:** `sustentada` exige predições observadas e evidência diagnóstica contra as alternativas.
- **R-V9:** `benigno` exige evidência benigna afirmativa e ao menos um pivô.
- **R-V10:** `malicioso-confirmado` exige confirmação fora do corpus, atestada por outro.
- **R-V11:** `inconclusivo` e `nao-testada` levam motivo.

**Desfechos por capacidade** são subconjuntos projetados nesses eixos (por exemplo C5 `hit/sem-hit/sem-visibilidade/nao-executado`). C6 avalia indicador com confiabilidade da fonte A–F, credibilidade 1–6, temporalidade e fontes em conflito. A projeção para OCSF, MISP e STIX tem as perdas documentadas.

**Vendor.** A regra 8 do `anti-hallucination.md` vendorizado fica subordinada por override na skill `osint-investigation`.

## 4. Reconstrução de cadeia de ataque

_Pendente: [Reconstrução de cadeia de ataque: capacidade, composição e grafo de intrusão](https://github.com/Pettigrul/CTI/issues/37)._

## 5. Estado da investigação

_Pendente: [Representação do estado da investigação](https://github.com/Pettigrul/CTI/issues/13)._

## 6. Fonte de telemetria e motor de logs

Decisão: [Contrato de fonte de telemetria com descoberta de capacidades](https://github.com/Pettigrul/CTI/issues/14), [ADR 0003](../adr/0003-contrato-de-fonte-de-telemetria.md). Protótipo: [`prototipos/fonte_telemetria_mock.py`](th-harness-evolution/prototipos/fonte_telemetria_mock.py). Motor: _pendente_ [Motor de processamento e análise de logs](https://github.com/Pettigrul/CTI/issues/16).

**Contrato.**

- Biblioteca Python com CLI. Operações `descrever`, `validar`, `executar`, `amostrar`; nenhuma de escrita.
- **Manifesto** em camadas `catalogo`, `presenca`, `schema`, `restricao`, `superficies`, `extensoes`, cada uma com `estado ∈ {disponivel, parcial, sem-permissao, nao-suportado, nao-verificado}`, `origem ∈ {api, manifesto-estatico(url, data), operador}` e data. Os limites (linhas, janela, paginação, assíncrono, validação, cota) são **por superfície**.
- **Plano**: `id`, `caso_id`, `linha_id`, `passo_id`, propósito, `fonte`, `superficie`, `janela{inicio, fim, tz}`, `teto_linhas`, `requisitos{log_types, campos}`, e `forma=comum{filtro AST, campos, agregacao, ordem, limite}` ou `forma=nativa{dialeto, texto}`.
- **Resultado**: `execucao(+motivo)`, `observacao`, `cobertura` inicial (o adaptador nunca afirma `verificada`), `linhas_devolvidas`, `linhas_totais`, `consulta_efetiva`, `custo`, `evidencia`.
- **Envelope de evidência**: passo, fonte, superfície, plataforma, adaptador e versão, consulta efetiva, parâmetros, janela, `coletado_em` UTC, principal (rótulo de papel), fronteira, `raw_ref` (bruto original em `raw/`), `raw_sha256`, `n_registros`, `transformacoes`, `entidades[{tipo, campo_origem, valor}]`.
- **Entidades** (camada fina): `usuario, conta, sessao, host, processo, arquivo, hash, ip, dominio, url, email, aplicacao, recurso-cloud, token, alerta`; o mapa campo → tipo é dado versionado por fonte.
- **Adaptadores**: `arquivo` e `mock` executam; `secops` e `datadog` são escritos a partir da doc pública e testados só contra cassetes. Credencial só pelo ambiente.
- **Fronteira** e principal vêm da configuração da fonte. `executar` grava o passo por auto-captura. Tetos e orçamento são impostos dentro da biblioteca.

**Aceite (Etapa D).** O mock reproduz os cinco caminhos do protótipo (truncado, lacuna, campo fora do schema, validação que exigiria escrita, completo) e o `sem-permissao` de catálogo. Nenhum adaptador expõe operação de escrita, e um teste confere isso.

## 7. Técnicas analíticas

_Pendente: [Catálogo de técnicas analíticas e de correlação](https://github.com/Pettigrul/CTI/issues/15)._

## 8. Consciência de telemetria

_Pendente: [Consciência de telemetria: cobertura, qualidade e suficiência](https://github.com/Pettigrul/CTI/issues/17)._

## 9. Ciclo investigativo e agentes

_Pendente: [Ciclo investigativo adaptativo](https://github.com/Pettigrul/CTI/issues/18), [Arquitetura de agentes](https://github.com/Pettigrul/CTI/issues/19), [Modo leve e modo completo](https://github.com/Pettigrul/CTI/issues/28)._

## 10. Skills e conhecimento

_Pendente: [Mapa de skills especializadas e sua profundidade](https://github.com/Pettigrul/CTI/issues/20), [Conhecimento especializado e como chega ao agente](https://github.com/Pettigrul/CTI/issues/21), [Conhecimento entre casos](https://github.com/Pettigrul/CTI/issues/23), [Disponibilidade de capacidades por runtime e por caso](https://github.com/Pettigrul/CTI/issues/34)._

## 11. CTI ↔ TH

_Pendente: [Interoperabilidade CTI↔TH](https://github.com/Pettigrul/CTI/issues/22)._

## 12. Relatórios, artefatos e grounding

_Pendente: [Relatórios e artefatos investigativos por modalidade](https://github.com/Pettigrul/CTI/issues/24), [Grounding](https://github.com/Pettigrul/CTI/issues/25)._

## 13. Engenharia de detecção

Decisão: [Artefatos de engenharia de detecção e validação offline](https://github.com/Pettigrul/CTI/issues/26), [ADR 0004](../adr/0004-artefatos-de-deteccao.md).

**Contrato.**

- Artefato `DET-NNN` em `cases/<id>/deteccoes/DET-NNN-<slug>/`, com `deteccao.yaml`, `logica.plan.yaml`, `nativo/`, `fixtures/` e `testes/`. Tipos `regra` e `consulta-hunt`, com o mesmo contrato.
- Forma primária: **lógica de referência** no plano do motor local, com os nomes de campo da plataforma-alvo. As formas nativas (YARA-L 2.0, regra ou consulta Datadog, busca UDM) saem sempre desabilitadas. O Sigma é opcional e nunca é caminho de conversão.
- **Maturidade** calculada (`candidato`, `testado-offline`, `validado-operacionalmente`, `descartado(motivo)`). Os gates G1–G6 são: forma, taxonomia ATT&CK, campos contra o catálogo do alvo, sintaxe nativa, fixtures positiva, negativa e de efetividade de filtro, e paridade. Os hashes da lógica e das formas ligam o teste à versão, e qualquer edição volta o artefato a `candidato`.
- `pendente_online` é obrigatório em `testado-offline`. O handover é um pacote levado por humano. `validado-operacionalmente` só existe por atestação humana com referência externa, inclusive para `consulta-hunt`, cuja execução no caso fica em `execucoes`.
- O `detctl` (molde `dorkctl`) roda sem rede. O `check` confere schema, `E-xxxx`, licença e autor de corpus, coerência da maturidade e nenhuma forma habilitada.

**Aceite (Etapa D).**
- Um `DET` sintético passa de `candidato` a `testado-offline` só com G1–G5 aprovados.
- Editar a lógica o devolve a `candidato`.
- Uma forma nativa com `enabled: true` faz o `check` falhar.
- Não há caminho de código que chame API de escrita.

## 14. Camadas das regras e segurança

Decisão: [Em que camada mora cada regra](https://github.com/Pettigrul/CTI/issues/29), [ADR 0005](../adr/0005-regras-na-camada-que-falha-fechado.md), revista pelo [ADR 0006](../adr/0006-especialista-no-controle.md).

**Princípio que prevalece (ADR 0006): o especialista no controle.** O harness avisa, pede confirmação e registra, e não trava. Bloqueio só fica para o `deny` explícito de `policy.json` e para as restrições permanentes do operador (SIEM só leitura, sem publicação automática de detecção, sem chaves). Argumento fora do padrão e falha do guard pedem confirmação. Perfis de sessão, sandbox de rede e contêiner são **opcionais**. O `check` só recusa `concluido`, e aceita override justificado e registrado.

**Contrato.**

- Cada regra mora na camada mais próxima do efeito que falha fechado nos quatro runtimes, nesta ordem: (1) fornecedor e credencial; (2) tool por construção; (3) config nativa gerada de `policy.json`; (4) hook, só para aprovação e reforço; (5) `cases.py check`, para as regras epistêmicas e de integridade; (6) skill e `AGENTS.md`, só método.
- **Nenhum `deny` depende só do hook.** Runtime sem a camada primária fail-closed de uma regra declara a capacidade `indisponivel(runtime)`.
- **Perfis de sessão** `externo` e `interno` são **opcionais**, ligados pelo operador quando o ambiente pede (ADR 0006).
- Dentro das tools (adaptador, motor, `detctl`, `dorkctl`, `cases.py`): só-leitura, allowlist de query, janela parametrizada, teto com COUNT-FIRST, orçamento por caso persistido, caso aberto obrigatório, envelope de conteúdo não confiável, autocaptura com hash, `raw/interno/` fora do git.
- No `check`: R-V1–R-V11, recálculo de hash, proveniência do pivô até semente ou confirmação, TLP, reconciliação passo × journal, `validado-operacionalmente` só com atestação.
- O endurecimento do guard é tratado nas issues de execução 30–33.

**Aceite (Etapa D).**
- O `doctor` gera a matriz regra × runtime com a camada efetiva.
- Um smoke test por runtime com o `guard.py` ausente comprova que nenhum `deny` cai.
- O `urlscan_submit` não `private` pede confirmação, e nenhuma ação do especialista fora do `deny` explícito é bloqueada.

## 15. Avaliação

_Pendente: [Como medir que o harness faz huntings melhores](https://github.com/Pettigrul/CTI/issues/27)._

## 16. Requisitos não funcionais e critérios de aceite

_Etapa B._
