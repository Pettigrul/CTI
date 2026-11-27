---
status: accepted
---

# Conhecimento como dado com procedência, entregue por índice sempre carregado e CLI estreita

Skill não invocada não ajuda, e consulta de SIEM acerta quando o schema certo é escolhido e validado. Por isso o conhecimento especializado passa a ser dado versionado com procedência por registro (fonte, URL, commit, SPDX, autor DRL), compilado de corpora públicos num arquivo por fonte ou curado pelo harness (cartões de fonte, chaves de correlação, fases, ameaças). Ele chega ao agente por um índice gerado e sempre carregado no `AGENTS.md` e pela CLI offline `kbctl`, que o `detctl`, o motor e o grafo também usam. A prosa fica para método e armadilhas no topo da skill. O ambiente do banco entra como sobreposição do operador, fora do git. Decidido em [Conhecimento especializado e como chega ao agente](https://github.com/Pettigrul/CTI/issues/21).

## Opções consideradas

- **Prosa em references:** rejeitada como forma primária: não serve a gate e depende de ativação.
- **MCP de conhecimento:** rejeitado como primário: ativação desigual entre runtimes e ganho baixo sozinho. Pode vir como camada fina sobre o `kbctl`.
- **RAG vetorial:** rejeitado: não é determinístico nem citável.

## Consequências

- Conhecimento é link (`kb:<fonte>:<id>@<versao>`), nunca evidência, e não eleva a base de uma afirmação.
- Atualização só por commit fixado, com build determinístico, diff e testes dourados. Nada atualiza sozinho.
- GPL e ELv2 ficam em arquivos separados, com LICENSES e NOTICE; o repositório pode virar público sem mudar o formato.
- Chave de correlação só fecha aresta causal quando está `ativa`, o que exige prova em fixture.
