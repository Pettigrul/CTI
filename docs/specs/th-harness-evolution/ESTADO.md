# Estado da evolução do harness de threat hunting

Ponto de retomada entre sessões. Uma sessão nova lê este arquivo, depois o mapa ([issue 1](https://github.com/Pettigrul/CTI/issues/1)), e segue o §5 sem pedir contexto ao operador. Atualize este arquivo a cada ticket fechado, entrega feita ou problema encontrado.

## 1. Regras de condução (resumo da diretiva de 2026-11-27)

Diretiva na íntegra: [`diretiva-2026-11-27.md`](diretiva-2026-11-27.md).

- **Autonomia técnica.** O agente resolve os tickets de decisão sem sessão de grilling com o operador, registra as premissas para revisão posterior e avança. Só aciona o operador por decisão impeditiva, contradição insolúvel, ação sensível que exija autorização ou mudança substancial do destino.
- **O mapa vai até a avaliação.** Etapas A (mapa) → B (spec) → C (planejamento) → D (implementação) → E (revisão e validação) → F (avaliação de capacidade). Nada é "entregue" sem evidência de que o harness exerce a capacidade.
- **Limites.** Nenhum ambiente real, nenhuma credencial real sem autorização, nenhuma escrita em SIEM, nenhuma publicação automática de detecção, nenhum dado sensível a serviço externo, nada destrutivo, nenhuma remoção de capacidade sem análise de compatibilidade, nenhum merge em branch protegido (`main`) nem release, nenhuma dependência comercial paga.
- **Paralelismo** só entre atividades independentes; nunca duas decisões paralelas sobre o mesmo contrato.

## 2. Operação do tracker

- O `GITHUB_TOKEN` exportado pelo `with-env.sh` está **inválido** (2026-11-27). Rode `unset GITHUB_TOKEN` antes de `gh`: a conta `Pettigrul` do keyring funciona.
- Tickets de decisão continuam com o rótulo `wayfinder:grilling`, mas são resolvidos de forma autônoma. A resolução é um comentário com as seções **Decisão**, **Alternativas e trade-offs**, **Premissas** e **Consequências para outros tickets**.
- Pesquisas rodam em subagente com worktree isolado e ficam em branches `research/*`, nunca mergeadas.
- Trabalho do harness na branch `reorganiza-harness`. Nada vai para `main` sem autorização.

## 3. Etapa corrente

**Etapa A — resolução do mapa.**

| Ticket | Estado | Observação |
|---|---|---|
| [Modalidades de hunting e sua taxonomia](https://github.com/Pettigrul/CTI/issues/2) | fechado | aprovado pelo operador em 2026-11-27; ADR 0001, `GLOSSARY.md` |
| [Modelos de cadeia de ataque, estados epistêmicos e formatos de artefato de intrusão](https://github.com/Pettigrul/CTI/issues/35) | pesquisa em andamento | branch `research/attack-chain-models` |
| [Chaves de correlação, grafos de proveniência e escopo de comprometimento em telemetria](https://github.com/Pettigrul/CTI/issues/36) | pesquisa em andamento | branch `research/attack-chain-correlation` |
| [Reconstrução de cadeia de ataque: capacidade, composição e grafo de intrusão](https://github.com/Pettigrul/CTI/issues/37) | bloqueado | por 3, 35, 36; bloqueia 13, 15, 17, 18, 20, 21, 24, 25, 27 |
| [Vocabulário de confiança, veredito e resultado](https://github.com/Pettigrul/CTI/issues/3) | próximo | fronteira |

Os demais tickets abertos estão no mapa. A fronteira se consulta com a query de `docs/agents/issue-tracker.md` §"Wayfinding operations".

## 4. Premissas assumidas (revisão em lote pelo operador)

Cada premissa aponta para o ticket que a assumiu.

- **P-01** ([mapa](https://github.com/Pettigrul/CTI/issues/1)): a diretiva de 2026-11-27 redesenha o destino para incluir implementação e avaliação; o item "a implementação" saiu de **Fora de escopo**.
- **P-02** (Reconstrução de cadeia de ataque): a abrangência transversal justifica ticket de decisão próprio, que bloqueia os nove tickets afetados para evitar decisões paralelas conflitantes.

## 5. Próximos passos

1. Resolver **Vocabulário de confiança, veredito e resultado**, incorporando as distinções epistêmicas da diretiva §1.
2. Quando as pesquisas 35 e 36 fecharem, acrescentar as linhas em **Decisões até agora** e resolver **Reconstrução de cadeia de ataque**.
3. Seguir a fronteira: Em que camada mora cada regra, Artefatos de engenharia de detecção, depois os desbloqueados.

## 6. Problemas encontrados

- `GITHUB_TOKEN` inválido no ambiente (ver §2). Não bloqueia.

## 7. Diário

- 2026-11-27 — Diretiva de autonomia recebida. Glossário e ADR 0001 versionados. Mapa atualizado (destino, notas, fora de escopo). Criados os tickets 35, 36 (pesquisa) e 37 (decisão de reconstrução de cadeia de ataque).
