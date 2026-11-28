# Revisão de coerência: spec th-harness-evolution × ADRs 0001–0022 × GLOSSARY × AGENTS.md

> Relatório da revisão independente de coerência da Etapa B. As linhas citadas se referem à spec no commit `af18bd8`. O tratamento de cada achado está em [`contratos.md` §6](contratos.md) e nas seções "Emendas" dos ADRs.

**Base revisada:** `docs/specs/th-harness-evolution.md` no commit `af18bd8` (HEAD, 644 linhas). Todo "spec Lnnn" se refere a essa versão . Durante a revisão, a cópia de trabalho ganhou o §16 (NF-01..NF-16) e o arquivo novo `docs/specs/th-harness-evolution/contratos.md`. Esse arquivo ficou fora do escopo, mas indico onde ele já trata um achado ("[contratos §x]"). Não editei nada no repositório.

**Legenda:** **[B]** bloqueia-implementação · **[S]** corrigir-na-spec · **[C]** cosmético.

**Observação de método.** A numeração dos ADRs não segue a ordem em que foram escritos. Pela data de criação no git: 0015 (21:05) → 0018 (21:08) → 0019 → 0014 → 0017 (21:13) → 0020 → 0016 → 0013 (21:16) → 0022 → 0021. Por isso, "prevalece o ADR mais recente" não se resolve pelo número. Nos achados abaixo, "mais recente" quer dizer pela ordem de commit. O `contratos.md` (linha 5) adota a mesma regra sem dizer qual ordem vale: convém escrever "pela ordem de commit" ou listar a precedência.

---

## 1. Contradições

1. **[B] Força das regras epistêmicas: recusa na gravação × aviso em caso aberto.**
   - Recusa na gravação: spec L137 "R-V5, R-V6 e R-G1 recusam salvo `override`"; L255 (negativa) "é recusada em `cases.py add`, salvo `override`"; L291 "`sustentada` sem passo que teste a alternativa é recusada sem override"; L483 (R-X1) "recusado sem override"; ADR 0010 L9 "recusada na gravação".
   - Aviso: ADR 0018 L17 "Em caso aberto, isso aparece como lista do que falta. Ao concluir, é erro"; spec L349–350 "caso aberto → lista do que falta (aviso)"; ADR 0006 L25 "a recusa só para fechar um caso como `concluido`"; spec L210 e L600 "O `check` só recusa `concluido`".
   - A mesma negativa sem cobertura é recusada no `add` pelo §8 e só avisada em caso aberto pelo ADR 0018/§9.
   - Correção mínima: manter a recusa na gravação com `--override` como confirmação (o `contratos.md` §5 já fez isso, chamando de N2). Falta registrar o ajuste nos documentos de decisão: uma nota no ADR 0018 e na spec L349 dizendo que a "lista do que falta" vale para as unidades do relatório (G-\*) e para R-V7..R-V11, e não para o N2; e, no ADR 0006 L25, que a recusa com override no `cases.py add` é confirmação e não trava. Bloqueia porque o ledger é a primeira leva.

2. **[B] R-A1 exige contestação em mais vereditos do que o ADR 0018 e o próprio ADR 0017.**
   - Spec L317: "contestação isolada obrigatória para atribuição, `malicioso-confirmado` e escopo C15".
   - ADR 0018 L13–15 exige contestação só para a atribuição. Para `malicioso-confirmado` exige "confirmação atestada por outro" (R-V10), e para o escopo, "pendências do escopo fechado declaradas" (R-G6).
   - ADR 0017 L18: "com a revisão obrigatória só onde o ADR 0018 a exige". Spec L280: "Obrigatória ao concluir só onde o ADR 0018 exige (R-A1)". A spec contradiz o ADR 0017 e a si mesma.
   - O ESTADO L83 diz "R-A1 restringida ao que o ADR 0018 exige", mas a restrição ficou incompleta. O `contratos.md` §5 (N3/N4) copia a versão larga.
   - Correção: R-A1 obrigatória só para atribuição, aviso nos demais vereditos (prevalece o ADR 0018, ao qual o 0017 se subordina). Se a intenção é que R-V10 seja cumprida por contestação, isso precisa de emenda no ADR 0018.

3. **[S] Onde mora o override: três formas.**
   - ADR 0006 L25: "o especialista pode registrar no `case.md` um override justificado".
   - ADR 0008 L9 e spec L137: campo `override{justificativa, autor}` no próprio registro, "gravado com as regras feridas".
   - ADR 0015 L19 e spec L543: "`--override "<justificativa>"` grava `decisao`".
   - Correção: prevalece o ledger, como `decisao` do tipo `override` com `regras[]` (o `contratos.md` §2 já faz isso). Na spec L137, trocar o campo embutido pela `decisao`, ou dizer que o registro aponta para ela. O ADR 0006 L25 ganha nota "no ledger, não no `case.md`".

4. **[S] `indisponivel(runtime)` além do que o ADR 0022 permite.**
   - Spec L605 (herdado do ADR 0005 L7): "Runtime sem a camada primária fail-closed de uma regra declara a capacidade `indisponivel(runtime)`".
   - Spec L325: "`cases.py revisar` roda nos 4 runtimes ou declara `indisponivel(runtime)`".
   - Spec L450 e ADR 0022 L15: "`indisponivel(runtime)` só para o `deny` explícito e as restrições permanentes. O resto fica `degradada`".
   - A falta de revisão isolada não é `deny`. Prevalece o ADR 0022, o mais recente.
   - Correção: na L325, `degradada(runtime: revisao-isolada)`; na L605, "de um `deny` ou restrição permanente". Na L627 (avaliação), dizer o que `degradada` vira (hoje só `indisponivel`/`nao-verificada` viram NOT-ATTEMPTED).

5. **[S] Que controle a cobertura `verificada` exige.**
   - ADR 0003 L18: "O adaptador nunca afirma cobertura `verificada`. Isso exige controle positivo". O glossário antigo (c0e0e3a, linha 144) dizia o mesmo.
   - ADR 0010 L7 e spec L236–242: "ao menos um controle", entre `positivo`, `positivo-de-classe`, `relaxado` e `declarado`.
   - Correção: prevalece o ADR 0010, mais recente e mais específico. O ADR 0003 L18 ganha nota "qualquer controle do ADR 0010".

6. **[S] Efeito de `formalismo: leve`.**
   - ADR 0018 L17: "só silencia os avisos de caso aberto".
   - Spec L351: "só silencia avisos de caso aberto **e** reduz os gatilhos do `proximo` a parada, escalada e negativa sem cobertura".
   - A spec acrescenta um comportamento que o ADR não tem (ESTADO L83: "frase de modo leve corrigida" no ticket 20).
   - Correção: emendar o ADR 0018 com o efeito no `proximo`, ou retirá-lo da spec. Não pode ficar "só" com dois efeitos.

7. **[S] "Não observável" é ou não é lacuna.**
   - Spec L47 (R-V4): "`sem-fonte` ou `sem-campo` é não observável; os outros motivos são lacuna".
   - ADR 0007 L20 lista `nao-observavel` entre as classes de lacuna, e a L245 da spec trata `nao_observavel` e `lacuna` como saídas separadas.
   - Correção: `nao-observavel` é uma classe do registro `lacuna` (G), separada de `lacuna-telemetria`. Reescrever a R-V4 como "não observável (classe `nao-observavel`) ≠ lacuna de telemetria". O `contratos.md` §2 já põe `nao-observavel` em `lacuna.classe`.

8. **[S] Nós do grafo são "afirmações", mas lacuna e hipótese são tipos próprios.**
   - Spec L70 e L74: os nós são "entidade, evento, ação adversária, lacuna, hipótese", e "nós e arestas são afirmações".
   - Spec L127 e L132: `hipotese` (H) e `lacuna` (G) são tipos de registro próprios. `afirmacao` tem "`relacao` ou `no`".
   - Correção: o nó de lacuna ou de hipótese é o próprio registro G ou H, e `afirmacao.no` vale só para entidade, evento e ação.

9. **[S] Seção IOCs: verificável e isenta ao mesmo tempo; Conclusão e Veredito fora do esqueleto.**
   - Spec L528: unidade verificável é a que está "em Resumo executivo, IOCs, Achados, Conclusão ou Veredito". Mas a L529 isenta "as seções geradas", a L545 lista "IOCs" entre as geradas e a L560 traz `iocs` como bloco gerado.
   - O esqueleto comum da L559 (`cabecalho, escrever:resumo, linhas, consultas, cobertura, escrever:acoes, overrides`) não tem conclusão nem veredito, mas o ADR 0016 L7 diz que o LLM escreve "resumo, achados por linha, conclusão, ações e narrativa".
   - Correção: prevalece o ADR 0016, mais recente. Acrescentar `escrever:conclusao` ao comum. Listar as unidades verificáveis por nome de bloco. `iocs` gerado fica isento (coberto por G-7).

10. **[S] Bloqueios fora da lista do ADR 0006, não declarados como exceção.**
    - Spec L158: "`--caso` aberto obrigatório". L607: "caso aberto obrigatório". L593: "forma nativa com `enabled: true` faz o `check` falhar", em qualquer estado do caso.
    - O ADR 0006 L9–12 só admite `deny` e restrições permanentes.
    - Correção: declarar a forma habilitada como restrição permanente ("sem publicação automática"); o `contratos.md` §5 já a põe em N0. Classificar o caso obrigatório como N1 (sem caso não há onde gravar) ou trocá-lo por `ask`. Hoje não está em nenhum nível.

11. **[S] Handover: destinos e nível.**
    - Spec L509 e ADR 0020 L13: `destino ∈ {ir, de, cti, coleta, vuln, backlog}`.
    - O glossário de 03a4dfc..4015217 ("Nota de handover") listava "SOC, IR, detecção, dono da telemetria, dono do ativo, MISP" e "nível (report, dashboard, código, regra)".
    - Spec L567: "handover por destino com nível PEAK", sem os valores de nível.
    - Correção: prevalece o ADR 0020 para `destino`; definir o enum de `nivel` no vocabulário. Na restauração do glossário (achado 33), alinhar o verbete.

12. **[S] Estado do handover num registro imutável.**
    - Spec L509: o handover é `artefato` com `estado ∈ {proposto, entregue, aceito, recusado}`.
    - Spec L124 e ADR 0008 L7: o registro "nunca é editado". O `transicao` não tem o handover como alvo (`contratos.md` §2: alvo é linha, hipótese ou abstract).
    - Correção: o estado do handover muda por `transicao` com alvo `R-…`.

13. **[S] MISP "sem override" atribuído ao ADR 0020, que não diz isso.**
    - Spec L567: "MISP = … sem override (ADR 0020)".
    - Nem a spec L511 nem o ADR 0020 L13 excluem afirmação com override.
    - Correção: acrescentar "sem override" à L511 e ao ADR 0020, ou tirar a atribuição.

14. **[S] Taxonomia de executores (ADR 0011) × DuckDB/stdlib (ADR 0013).**
    - Spec L199: "`L-D` (local determinístico, a referência); `L-F` (local com dependência opcional; sem ela, `indisponivel`)".
    - Spec L159–160: DuckDB é o núcleo e o "Executor stdlib de referência"; a L458 fala em `fallback(stdlib)`. A L159 ainda põe `L-F` entre os "Opcionais declarados", mas `L-F` é classe de executor, não dependência.
    - Não fica dito se o DuckDB é `L-D` ou `L-F`, nem qual dos dois é "a referência".
    - Correção: prevalece o ADR 0013. `L-D` = {duckdb, stdlib}, com o stdlib como oráculo; `artefato.executor ∈ {duckdb, stdlib, …}`; tirar `L-F` da lista de dependências.

15. **[C] "Sempre" inclui `ledger.jsonl`, mas o caso legado não tem ledger.**
    - Spec L338: "Sempre: … `ledger.jsonl` … G-1 a G-3 ao concluir".
    - Spec L141 ("caso sem ledger = legado") e L544 ("legado: só G-1 e G-2").
    - Correção: "Sempre (exceto legado)".

16. **[C] Erro grave.** O GLOSSARY L10 diz "ataque fechado como benigno **ou não observado**"; o ADR 0021 L7 diz só "ataque fechado como benigno". Alinhar o ADR ao glossário, que é mais preciso.

## 2. Nomes divergentes

17. **[S] Prefixos de ID do ledger colidem com outros identificadores, e o formato do ID não está fixado.**
    - Prefixos da spec L125–133: L, H, P, X, E, A, G, T, D, C, R. Colidem com:
      - `G-1..G-9` (grounding) e `G1–G6` (gates de detecção, L586); a L561 escreve "[G-id]" querendo dizer ID de lacuna;
      - `C1–C15` (capacidades) × `C-` (correção);
      - `R-V`, `R-G`, `R-T`, `R-A`, `R-X` (regras) × `R-` (artefato);
      - `P-20.4` (premissa, L432) × `P-` (passo).
    - Largura do ID: AGENTS L23 e o protótipo usam `E-0001`, a spec L440 usa `L-xx`, `DET-NNN` (L584), `AB-NNNN` (L498).
    - O G-1 precisa reconhecer esses IDs no texto do relatório.
    - Correção: fixar a gramática `^[LHPXEAGTDCR]-\d{4}$` (como no protótipo) e escrever `[G-0001]` na L561. As regras mantêm o nome.

18. **[B] `julgamento` com dois sentidos no mesmo tipo `afirmacao`.**
    - Spec L131 (e §3 L40): ICD 203.
    - Spec L310: revisão `julgamento ∈ {aceita, rebaixa, sem-suporte, objeta(tipo)}`. As L304 e L326 excluem o `julgamento` do pacote.
    - [contratos §6.1 já renomeia para `parecer`.] Falta aplicar na spec L310 e L326 e pôr a nota de emenda no ADR 0017. Bloqueia até isso entrar, porque o schema da `afirmacao` está na leva 1.

19. **[S] Datas e condições de revisão: quatro nomes.**
    - `revisar_em` (PIR L492, abstract L498);
    - `revisar_quando` (L508, L566, ADR 0020 L13);
    - `valido_ate` (hunt negativo no índice, L472);
    - "quando revisitar" (glossário antigo, "Ficha de hunt").
    - O mesmo hunt negativo tem `revisar_quando` na ficha e `valido_ate` no índice.
    - Correção: `revisar_em` só para data (PIR e abstract); `revisar_quando` para condição ou data (linha e ficha); o `valido_ate` do índice derivado do `revisar_quando`. Dizer isso na L472.

20. **[S] "Superfície" com três sentidos, e dois enums quase iguais para "fronteira".**
    - Glossário antigo: "Fronteira de observação: interna, canal do cliente ou externa … _Evite_: superfície".
    - Spec L498: `superficie ∈ {corporativo, canal-digital, externo}` no abstract.
    - Spec L181–182: `superficies` e `superficie` como superfície de API da fonte.
    - Correção: decidir se a `superficie` do abstract é a fronteira; se for, usar os mesmos valores. Manter `superficie` só para a fonte.

21. **[S] Sintaxe de `indisponivel(...)`.**
    - L159 `indisponivel(<dep>)`; L448 exige motivo com classe (`dado|ferramenta|dependencia|…`).
    - Aceites: L458 `indisponivel(sem-duckdb)`, L459 `indisponivel(ferramenta: detctl)`; L325 e L605 `indisponivel(runtime)`.
    - Correção: `<estado>(<classe>: <valor>)`, como manda a L448. Na L458, `indisponivel(dependencia: duckdb)`. Os testes dependem dessa forma.

22. **[S] "Técnica" quer dizer ATT&CK e técnica analítica, e o `kbctl` não separa.**
    - ATT&CK: `kbctl tecnica T1562.001` (L386), "técnica v20.1" (L227), `fases[{…, tecnica}]` (L70).
    - Analítica: `tecnicas.yaml` "servido pelo `kbctl`" (L196), `passo.tecnica: <id>@<versao>` (L128, L202), `motorctl tecnica` (L165).
    - O ESTADO L43 cita a emenda `kbctl analitica`, mas o glossário antigo ("Receita analítica") dizia "_Evite_: analítica (como entrada do catálogo)".
    - Correção: `kbctl tecnica` = ATT&CK e `kbctl analitica` = `tecnicas.yaml` (pôr na L372–373, ver achado 30), e ajustar o _Evite_ do glossário.

23. **[S] `papel` com três sentidos, sendo um sem fonte.**
    - Hipótese `papel ∈ {principal, …}` (L276); papel de subagente (L300, `--papel` L304); `papel` da entidade no índice (L468).
    - A fonte do papel da entidade está no achado 28. Para o nome, sugiro `papel_entidade` no índice.

24. **[C] `nao_observavel` com sublinhado** (spec L245, ADR 0010 L7, protótipo `sonda.py:120`), contra `nao-observavel` (ADR 0007 L20) e todos os outros enums em kebab. Usar `nao-observavel`.

25. **[C] `verificacao` com quatro conjuntos de valores e gênero misto.**
    - `{nao-verificado, doc, fixture}` (L368); `verificacao: humana` (L449); `artefato verificacao.narrativa` (L565); `caminhos…+verificacao` (L375).
    - `nao-verificado` aparece no masculino, e `nao-verificada` no feminino em cobertura e disponibilidade.
    - Correção: acrescentar `humana` ao enum da L368 e usar `tipo_artefato: verificacao` com subtipo.

26. **[C] Marcadores e nomes de seção gerada.**
    - Spec L545 `<!-- gerado:<nome> -->` × L563 `<!-- gerado:<nome> ledger=<head> sha=<8> -->…<!-- /gerado:<nome> -->`. Prevalece a L563 (ADR 0016).
    - Nomes: "ATT&CK, IOCs, parada" (L545) × `attack`, `iocs`, `linhas` (com parada) (L559–560); "Cobertura e lacunas" (L253) × `cobertura`; "Ações recomendadas" (L529) × `escrever:acoes`.

27. **[C] Outros nomes.**
    - `refutada` chamado de veredito (L328); é status de hipótese (L36).
    - `--caso` (motorctl, L158) × `--case` (dorkctl, AGENTS L21) × posicional `<caso>`/`<id>` (L274, L562).
    - "contestação 3" (L284) × `rodadas_contestacao: 3` (L314).
    - Capacidades de runtime: o ADR 0022 L13 lista seis, a spec L449 lista sete (`executor-de-lote` a mais).
    - "catálogo" com seis sentidos (capacidades, técnicas, chaves, `knowledge/catalogo/`, camada `catalogo` do manifesto, catálogo de campos L586). A L444, "catálogo (`requer`…)", fica ambígua.

## 3. Campos, comandos e arquivos usados mas não definidos

28. **[S] O `papel` da entidade no índice não tem origem.** A L468 exige `papel ∈ {adversaria, vitima, ativo-proprio, terceiro, desconhecido}`, e o ADR 0019 L23 o trata como essencial. Mas nenhum registro do ledger carrega papel de entidade (`entidades[{tipo, campo_origem, valor}]`, L184). Correção: `ativo-proprio` vem do inventário da sobreposição de ambiente; os demais vêm de `afirmacao` com `avaliacao` sobre a entidade. Dizer isso na L468.

29. **[B] A §5 não lista campos que as seções seguintes usam.** O `contratos.md` §2 cobre a maior parte. Ainda faltam, tanto na spec quanto no `contratos.md`:
    - `hipotese.linha`: sem ele não se conta "até 3 hipóteses abertas por linha" (L276);
    - `resultado.passo`: o vínculo resultado → passo não aparece na L129; a L183 tem `evidencia` no singular, a L129 tem `evidencias[]`;
    - onde fica a marca `pre_requisito_ausente` (L210);
    - a marcação do PIR `satisfeito|parcial|lacuna-de-coleta` (L496). O PIR mora em `knowledge/ambiente/requisitos.yaml`, fora do git, e o caso não escreve lá;
    - os campos de `transicao` e `decisao`, que a §5 não define (L133); só o `contratos.md` define.

    Já cobertos pelo `contratos.md`, mas ausentes da spec §5:
    - `passo`: `motivado_por`, `pivo`, `refina`, `mudou`;
    - `resultado`: `performer`, `avalia`, `transparencia`, `custo`, `linhas_*`, `consulta_efetiva`;
    - `linha`: `raciocinio`, `fronteiras`, `disponibilidade`;
    - `hipotese`: `papel`, `prioridade`, `indicadores`;
    - `afirmacao`: `avalia_hipoteses`, `provisoria`;
    - `lacuna`: `classe`;
    - `artefato`: `tipo_artefato`, `derivado_de`, `validade`.

    Correção: a §5 passa a apontar para o `contratos.md` §2 como tabela normativa, e os cinco itens acima entram nela.

30. **[S] Comandos do `kbctl` fora da lista.** `kbctl capacidade <Cn>` é usado na L419 e na L429, mas não aparece na lista da L372–373. `kbctl analitica` (ESTADO L43) não aparece em lugar nenhum da spec. [O `contratos.md` §3 já os inclui.]

31. **[S] `pre_requisitos` não existe no catálogo de técnicas.** A L442 lê "técnicas (executor, `pre_requisitos`)", mas a §7 L197 só tem `depende_de`. Correção: usar `depende_de` na L442, ou acrescentar `pre_requisitos` à L197.

32. **[S] "journal" e `tool_calls.jsonl` sem definição.** A L608 fala em "reconciliação passo × journal", e a L622 (fonte da avaliação) em "`tool_calls.jsonl`, transcript". Ninguém diz quem grava esses arquivos, onde ficam nem se vão para o git; também não estão no `contratos.md` §1. Correção: definir na §5 ou na §14 (por exemplo, o journal do hook em `cases/<id>/work/`).

## 4. Lacunas de aceite

33. **[B] Campos obrigatórios por tipo de registro.** A L136 recusa "campo obrigatório ausente", e o aceite da L147 testa "as cinco recusas", mas a spec nunca diz quais campos são obrigatórios. Hoje isso só existe em `prototipos/ledger/ledger.py`, no dicionário `OBRIGATORIOS`. Correção: marcar os obrigatórios na tabela do `contratos.md` §2.

34. **[B] O catálogo de capacidades C1–C14 não está na spec nem no repositório.**
    - A spec usa C1, C5, C6, C8, C12, C13 e C14 (L56, L347, L429, L459, L40), mas só nomeia a C15 (L64). A tabela existe só na resolução da issue 2, que avisa: "Os IDs C1–C14 são rótulos desta decisão. Os IDs estáveis saem na implementação".
    - Os aceites, porém, já usam `Cn` como ID estável (`kbctl capacidade C8`, `--capacidade Cn`).
    - Nenhum arquivo é dono do catálogo, embora a L444 leia `requer` "do catálogo"; o `contratos.md` §1.1 também não tem esse arquivo.
    - A issue 2 (C4) usa disponibilidade `desconhecida`, que não é estado do ADR 0022.
    - Correção: incluir a tabela C1–C15 na §2 com IDs estáveis (manter `Cn`) e um caminho (por exemplo `knowledge/curado/capacidades.yaml`, com desfecho, suficiência e `requer`). Bloqueia porque `linha.capacidade`, o `serve` do `skill.yaml` e o núcleo do relatório dependem dele.

35. **[S] R-V10, "atestada por outro", sem registro nem aceite.** A L53 e o ADR 0018 L13 não dizem quem atesta, nem por qual tipo de registro ou papel. Nenhum aceite testa isso. Correção: definir (por exemplo, `decisao` do especialista ou afirmação de revisão com `performer` diferente) e acrescentar um aceite.

36. **[S] R-A4 não é detectável como está escrita.** A L331 diz "Mudar a confiança sem registro novo gera o aviso R-A4". Num ledger append-only não há como mudar a confiança sem registro novo. O único lugar é o texto do relatório, que o G-3 já cobre. Correção: dizer contra o que se compara (por exemplo, o rótulo no relatório × a afirmação vigente), ou fundir com o G-3.

37. **[S] R-A1 não diz que contexto conta como isolado.** O ADR 0017 L7 diz "Autocrítica no mesmo contexto não fecha veredito", e a L308 define `performer.contexto ∈ {isolado, sequencial-limpo, mesmo-contexto}`. O aceite da L328 ("sem rodada isolada falha") não diz se `sequencial-limpo` satisfaz. Correção: `mesmo-contexto` não satisfaz a R-A1.

38. **[S] Gate G6 (paridade) não entra no aceite de `testado-offline`.** A L586 define G1–G6, e o aceite da L591 pede "só G1–G5". Dizer se o G6 é exigido para `testado-offline`.

39. **[S] Hipóteses por linha sem força definida.** A spec L276 diz "até 3 hipóteses abertas por linha, contando a benigna", e o ADR 0012 L9 exige "ao menos uma alternativa benigna ou nula". Não está dito se é recusa, aviso ou N3, e nenhum aceite testa. O ADR 0018 L16 limita a hipótese-objeto a C1 ou veredito.

40. **[C] Checklist PEAK de `encerrar` (L507) sem força e sem aceite.**

## 5. Desatualizações

41. **[B] GLOSSARY.md truncado.**
    - O commit c0e0e3a (ADR 0020, 21:13) tinha 93 termos em 18 seções. O 63d0d52 (ADR 0017, 21:13) reescreveu o arquivo com 3 termos.
    - Os commits seguintes repetiram a sobrescrita: 03a4dfc (3 termos), b9e0bb9 (7), 4015217 (9) e 3a6c498 (3). Cada um apagou o anterior.
    - Hoje o arquivo começa com duas linhas vazias, sem título, e só tem "Avaliação". Sumiram Caso, Linha, Capacidade, Composição, Base epistêmica, Cobertura, Veredito, Ledger, Override justificado, Pista e outros, além dos verbetes de Agentes, Relatórios, Motor e Disponibilidade.
    - O `CLAUDE.md` aponta o GLOSSARY como doc de domínio, e as sessões das Etapas C e D vão buscar os nomes nele.
    - Correção: restaurar o c0e0e3a e juntar as seções de 63d0d52 (Agentes), 4015217 (Relatórios, Motor, Disponibilidade) e 3a6c498 (Avaliação). Na junção, corrigir os verbetes que os ADRs posteriores mudaram:
      - Cobertura: "controle positivo" → qualquer controle (achado 5);
      - Perfil de sessão: opcional (ADR 0006);
      - Nota de handover: destinos do ADR 0020 (achado 11);
      - Receita analítica: o _Evite_ "analítica" choca com `kbctl analitica` (achado 22);
      - Ficha de hunt: "quando revisitar" → `revisar_quando` (achado 19).

42. **[C] Catálogo v0 sem a C15.** A L18 diz "catálogo v0, C1–C14", mas a C15 entrou na L64 (ADR 0007) e a L409 já diz "C1 a C15".

43. **[C] Issues 30–33.** A L609 diz que o endurecimento do guard é tratado "nas issues de execução 30–33". As 30, 32 e 33 estão fechadas. A 31 está aberta (consultei no `gh`) e virou o teste `hook-pre-tool` do ADR 0022 L26.

44. **[C] Consequências do ADR 0005 desatualizadas.** As linhas L13 ("Contêiner … exigido só para o pi"), L17 ("`urlscan` privado … imposto") e L18 ("o Claude ganha `onFailure: "block"`") foram revogadas pelo ADR 0006 L16–21. O status do ADR diz "revista", mas as linhas continuam afirmativas. Pôr "(revisto: ADR 0006)" em cada uma.

45. **[C] Estrutura da §6.** A L178 abre um segundo bloco "**Contrato.**" (fonte de telemetria, ADR 0003) sem subtítulo, depois do aceite do motor, e a seção fica com dois "Aceite (Etapa D)". Falta um subtítulo "### Fonte de telemetria".

46. **[C] Referências soltas.** O §16 era "_Etapa B._" no HEAD (está sendo preenchido). O Q-05 (L139, ADR 0008 L20) não tem link nem ticket. A L432 cita a premissa "P-20.4" sem link.

## 6. Conflitos com AGENTS.md (precisam de mudança explícita nele)

47. **[S] Registro manual × vistas geradas.**
    - AGENTS L23: "Registre cada coleta em `evidence-log.md` (`E-0001`…), as respostas brutas em `raw/` e os indicadores em `iocs.csv`".
    - Spec L123 e L134: `evidence-log.md` e `iocs.csv` são vistas geradas, e `evidencia` só é gravada por ferramenta.
    - `templates/case/` ainda traz `evidence-log.md` e `iocs.csv` como arquivos para editar.
    - A AGENTS L14 ("Pronto quando `case.md` tiver pergunta ou hipótese, escopo") também mudou: linha e hipótese agora moram no ledger.
    - Correção: reescrever o passo 3 na mesma entrega do ledger e ajustar o template. Caso legado continua como hoje.

48. **[S] O `check` recusa caso aberto.** AGENTS L27: "O `check` recusa `concluido` sem relatório e caso aberto sem próximo passo". O ADR 0006 L25 limita a recusa ao fechamento como `concluido`, e a spec repete nas L210 e L600. Correção: "caso aberto sem próximo passo" vira aviso, ou entra como exceção declarada no ADR 0006.

49. **[S] Pivô fora da base registrado no `case.md`.** AGENTS L33: "peça confirmação e registre a resposta em `case.md`". Spec L277: "Pivô fora da base de autorização → `ask` → `decisao`", no ledger. Correção: "registre a `decisao`", com a prosa opcional no `case.md`.

50. **[S] Lacunas no `case.md`.** AGENTS L35 manda que fonte sem chave, falha ou cota vire linha em **Lacunas**. A spec usa o registro `lacuna` (G) e a seção gerada de cobertura e lacunas (L252–253, L455). Correção: no caso novo, a lacuna é registro do ledger; o `case.md` só resume.

51. **[S] Atribuição sem contestação.** AGENTS L36: "Atribuição a ator exige ACH e duas fontes independentes". O ADR 0018 L14 e a spec L344 exigem também contestação independente. Correção: acrescentar a contestação.

52. **[S] Formato do relatório.** AGENTS L24: "Entregue `relatorio.md`, no formato de `templates/case/relatorio.md`". Spec L558–563: `cases.py relatorio` compõe os blocos, e o ADR 0015 L29 muda o template. Correção: "gere com `cases.py relatorio` e escreva só os blocos `escrever:`".

53. **[S] Roteamento de skills em dois lugares.** A AGENTS L15–22 tem uma lista manual com 5 skills. A spec L419 cria o bloco `skills` gerado no AGENTS para as 14. Ficam duas fontes, contra a AGENTS L56 ("Uma regra nova entra em um único lugar") e o NF-14. Correção: o bloco gerado substitui a lista.

54. **[C] "`check` limpo".** A AGENTS L25 usa "Pronto quando o `check` estiver limpo", mas no novo regime um caso aberto sempre mostra a "lista do que falta". Definir "limpo" como "sem erro".

55. **[C] Mapa da AGENTS L45–52 desatualizado.** Faltam `knowledge/{catalogo,curado,ambiente}/`, `evals/`, `scripts/motor/`, `.cti/`, `cases/.indice/` e `cases/backlog.jsonl`, além do bloco de índice de conhecimento gerado (spec L379).

---

## Contagem

| Classificação | Achados | Total |
|---|---|---|
| bloqueia-implementação | 1, 2, 18, 29, 33, 34, 41 | 7 |
| corrigir-na-spec | 3–14, 17, 19–23, 28, 30–32, 35–39, 47–53 | 34 |
| cosmético | 15, 16, 24–27, 40, 42–46, 54, 55 | 14 |
| **Total** | | **55** |
