---
name: engenharia-deteccao
description: "Engenharia de detecção offline com detctl: de uma afirmação do caso a uma regra DET com testes positivo, negativo e de filtro, gates G1–G6 e formas YARA-L e Datadog sempre desabilitadas. Use para \"vira regra\", \"cria detecção\", estimar falso positivo ou revisar uma DET. Nunca publica. Não use para caçar o comportamento: use hunt-telemetria; para sintaxe de consulta: secops ou datadog."
---

# Engenharia de detecção (C13)

Traduz um achado do caso em detecção testada offline. A forma primária é a lógica de referência do motor local; as formas nativas saem desabilitadas, e o harness nunca habilita nem publica (N0). A passagem para produção é um handover levado por humano, e `validado-operacionalmente` só existe por atestação humana.

## Armadilhas

- **A regra nasce de uma intuição, não do caso** → DET sem afirmação de origem não tem base nem evidência para o teste → crie com `detctl novo --de-afirmacao A-…`; a origem e os `E-` vão para o artefato e para o handover.
- **"Testado" com só o caso positivo** → sem negativo e sem efetividade de filtro, o G5 não aprova e o FP é desconhecido → escreva o positivo (dispara), o negativo próximo (abaixo do limiar, fora da janela) e o de efetividade de cada filtro.
- **A forma nativa diverge da lógica** → editar `nativo/` à mão quebra a paridade e os hashes → edite só `regra.yaml`, rode `detctl traduzir` e `detctl validar`; qualquer edição volta a `candidato`.
- **"FP baixo" a partir do teste** → `detctl testar` conta disparos no corpus informado, que não é a população real → o FP medido só entra por `detctl registrar-validacao` com janela e denominador, por um humano.
- **Apagar a DET que não serve** → o porquê some e o histórico fica órfão no ledger → `detctl descartado <caso> DET-NNN --motivo "<por quê>"`; é terminal, e a ideia retomada vira outra DET.
- **Campo que não existe no alvo** → o nome normalizado não tem caminho UDM ou Datadog → o G3 confere contra o catálogo; confira antes com `kbctl campos udm --validar <campo>` ou `kbctl campos datadog --validar attributes.<atributo>`.

## Comece por

```bash
scripts/detctl listar <caso>                            # DETs do caso e o status calculado
scripts/detctl estado <caso> <DET>                      # gates, o que falta para o próximo status e histórico
python3 scripts/cases.py ledger <caso> --tipo afirmacao  # a afirmação que a regra traduz
scripts/kbctl tecnica <Txxxx>                           # estratégia de detecção e fontes de dados da TTP
scripts/kbctl cartao <cartao>                           # falsos positivos conhecidos e receitas do comportamento
```

## Árvore de decisão

- **Comportamento de evento único** (uma linha de comando, um acesso a processo) → `tipo: regra` com seleção e filtro.
- **Contagem numa janela** (spray, força bruta, fan-out) → `regra` com `agregacao` (por chave, limiar e janela); receita do motor como molde (`kbctl analitica estatistica.stacking`).
- **Sequência** (A depois B na mesma entidade) → lógica de `sequencia.ordenada` com chave de mecanismo.
- **Pergunta de hunt recorrente, não alerta** → `tipo: consulta-hunt`, mesmo contrato e mesmos gates.
- **Regra existente para revisar** → `detctl estado` e `detctl validar`; leia `gates.json` antes de mudar qualquer coisa.
- **Regra que não vale manter** (telemetria inexistente, duplicada, coberta por outra) → `detctl descartado` com motivo.

## Procedimento

1. **Crie da afirmação.** `scripts/detctl novo <caso> --de-afirmacao A-… --tecnica <Txxxx> --titulo "<título>"` gera o esqueleto `deteccoes/DET-NNN-<slug>/`.
   Concluído quando `regra.yaml` tiver `origem` com a afirmação e a técnica ATT&CK.
2. **Escreva a lógica de referência** em `regra.yaml`: `logsource` (classe e ação normalizadas), `deteccao` (seleções, filtros, condição), `agregacao` quando houver, e `falsos_positivos` conhecidos (do cartão, `kbctl cartao <cartao>`).
   Concluído quando cada filtro tiver um motivo de falso positivo escrito ao lado.
3. **Escreva as fixtures** em `testes/positivos/`, `testes/negativos/` e `testes/efetividade/` (JSONL de eventos normalizados, sintéticos, nomes fictícios e IPs de documentação).
   Concluído quando houver ao menos um arquivo em cada pasta e o negativo estiver perto do limiar.
4. **Valide.** Antes, `scripts/detctl lint <caso> DET-NNN` confere forma, ATT&CK, campos, N0, fixtures declaradas e origem sem executar nem gravar. Depois, `scripts/detctl validar <caso> DET-NNN` roda G1 (forma), G2 (taxonomia), G3 (campos no alvo), G4 (sintaxe nativa), G5 (fixtures) e marca G6 (paridade) como `pendente_online`.
   Concluído quando o status for `testado-offline`, ou quando cada gate reprovado tiver a correção feita e a validação repetida.
5. **Traduza e teste.** `scripts/detctl traduzir <caso> DET-NNN --alvo yaral` (ou `datadog`) gera a forma desabilitada; `scripts/detctl testar <caso> DET-NNN --eventos <jsonl>` conta disparos no corpus informado (ou no store do motor do caso).
   Concluído quando o positivo disparar, o negativo e o filtro não dispararem, e a estimativa de volume estiver anotada como estimativa.
6. **Entregue por handover.** `scripts/detctl pacote <caso> DET-NNN --dono <time> --prazo <AAAA-MM-DD> --eventos <jsonl>` monta em `handover/` a regra, as formas desabilitadas, os testes, o FP estimado e a origem, e registra o handover `proposto` (destino `de`). A entrega segue por `python3 scripts/cases.py handover <caso> --alvo <R-…> --para entregue --motivo "<…>"`, e a validação na plataforma volta por `scripts/detctl registrar-validacao <caso> DET-NNN --referencia <ticket> --autor especialista:<id> --fp "<FP com janela e denominador>"`.
   Concluído quando o handover estiver `proposto` com dono e prazo; a promoção a `validado-operacionalmente` é do humano.

## Interpretação

- **Zero disparos no positivo:** a lógica não casa a fixture; leia "N casam a lógica" na saída para separar seleção errada de limiar não atingido.
- **Disparos no negativo:** limiar ou janela largos demais, ou chave de agregação errada; ajuste a lógica, não a fixture.
- **Contagem baixa no corpus real:** sem população conhecida, não é "FP baixo"; a frase é "estimativa no corpus informado".
- **Ruído:** muitos disparos no store do caso pedem filtro com motivo de FP (passo 2) e um teste de efetividade para ele.

Exemplo trabalhado. Pergunta: "a DET-002 de password spray está pronta para entregar à engenharia?"

<!-- exemplo: spray -->
```bash
scripts/detctl validar 2026-11-20-spray-det DET-002
scripts/detctl testar 2026-11-20-spray-det DET-002 --eventos .agents/skills/engenharia-deteccao/evals/fixtures/spray/DET-002-password-spray/testes/positivos/spray-10-usuarios.jsonl
scripts/detctl testar 2026-11-20-spray-det DET-002 --eventos .agents/skills/engenharia-deteccao/evals/fixtures/spray/DET-002-password-spray/testes/efetividade/filtro_senha_expirada.jsonl
```

```text
DET-002-password-spray: testado-offline — G1–G5 aprovados; G6 pendente_online
! catalogo_udm: nao-verificado(sem-udm-proto); caminhos conferidos só quanto à forma
DET-002: 1 disparo(s) em 10 evento(s)
{"grupo": {"src_ip": "203.0.113.50"}, "valor": 10
DET-002: 0 disparo(s) em 12 evento(s)
estimativa de volume/FP no corpus informado; não é FP medido na população real
```

Leitura: está pronta para handover, não para produção. G1–G5 aprovaram, mas o G3 conferiu os caminhos UDM só quanto à forma (sem catálogo UDM compilado) e o G6 depende da plataforma. O positivo dispara uma vez (um IP, dez contas), e o filtro de senha expirada segura doze eventos que casariam sem ele. O FP real continua desconhecido até a validação humana na plataforma.

## Suficiência e parada

- **C13:** `DET` com testes positivo, negativo e de efetividade aprovados (G5), formas nativas desabilitadas e hashes atuais, status `testado-offline` e `pendente_online` declarado. O critério genérico está em `scripts/kbctl capacidade C13`.
- **Pare** no `testado-offline` com o pacote de handover proposto (`detctl estado` não lista mais o pacote no que falta). Gate reprovado por falta de catálogo do alvo vira lacuna nomeada, não regra relaxada.

## Ponteiros

- Esquema de `regra.yaml` e dos gates: docstring de `scripts/cti/deteccao/gates.py`; exemplos completos em `tests/fixtures/deteccao/`.
- Tradução de campos normalizados para o alvo: `knowledge/curado/deteccao/campos.yaml`.
- Sintaxe e armadilhas do alvo: skill `secops` (YARA-L) ou `datadog`.
- Comportamento ainda não confirmado no caso: volte a `hunt-telemetria` antes de escrever a regra.
