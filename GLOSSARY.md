# CTI — investigação e threat hunting

Linguagem do harness de inteligência de ameaças e threat hunting: como uma investigação é organizada, que perguntas ela responde e de onde vem o que ela observa.

## Caso e linhas

**Caso**:
A unidade de investigação com base de autorização, TLP e memória entre sessões. É composto de uma ou mais **linhas de investigação**.
_Evite_: ticket, investigação (quando se quer dizer o registro)

**Linha de investigação**:
Uma pergunta própria dentro de um **caso**, cujo desfecho muda o que o caso conclui ou faz em seguida. Exerce uma **capacidade investigativa** e pode derivar de uma ou mais linhas anteriores.
_Evite_: thread, trilha, hunt (para a parte), sub-caso

**Passo**:
Uma consulta, chamada de ferramenta ou análise auxiliar a serviço da pergunta de uma **linha de investigação**. Passo não é linha.
_Evite_: linha (para uma consulta isolada)

**Derivação**:
O vínculo pelo qual uma **linha de investigação** nasce do resultado, da lacuna ou da correlação de outras linhas. É uma razão interna ao caso, ao contrário do **motivador**.

**Motivador**:
A razão externa que abre um **caso** ou uma **linha de investigação**: intel, ator, campanha, exposição, gap de detecção, incidente, alerta, hunt anterior, expertise ou dado.
_Evite_: gatilho (como termo formal), trigger

**Motivador de origem**:
O **motivador** que abriu o **caso** e ao qual a base de autorização se refere. Os motivadores descobertos depois pertencem às linhas que abrem.
_Evite_: motivador primário

**Finalidade**:
Se uma **linha de investigação** busca atividade ainda desconhecida (proativa) ou esclarece algo já detectado ou ocorrido (reativa).

## Capacidades e composições

**Capacidade investigativa**:
Um tipo de pergunta que o harness sabe responder, com pergunta, desfecho e critério de suficiência próprios. É a unidade da taxonomia.
_Evite_: modalidade (como classe), tipo de hunt

**Catálogo de capacidades**:
O conjunto controlado e versionado das **capacidades investigativas** definidas. Uma entrada no catálogo não garante que a capacidade esteja **disponível**.

**Disponibilidade de capacidade**:
Se uma **capacidade investigativa** pode ser exercida num runtime e num **caso** concretos, dados os dados, as ferramentas, o conhecimento e a autorização presentes.
_Evite_: status (para disponibilidade)

**Composição**:
Uma combinação recorrente de **capacidades investigativas** sustentada por **conhecimento especializado**, como hunt de campanha, fraude no canal do cliente ou **reconstrução de intrusão**. Tem nome, mas não é classe.
_Evite_: modalidade (como termo formal)

**Natureza da atividade**:
O que uma **linha de investigação** é para fins de medição (hunting comportamental, investigação reativa, verificação de indicador, inteligência, caça externa, exposição, visibilidade, engenharia de detecção, síntese). Resulta da **capacidade investigativa**, da **finalidade** e da **fronteira de observação**, e ninguém a preenche.

**Hunting comportamental**:
Uma **linha de investigação** proativa que procura comportamento adversário em dados de **fronteira** interna ou de canal do cliente. Enriquecimento, varredura de indicadores e caça externa não são hunting comportamental.
_Evite_: hunt (para qualquer investigação em telemetria)

**Raciocínio**:
A forma da pergunta: hipótese, exploratório (baseline) ou modelo. Cada **linha de investigação** tem um raciocínio predominante, e cada **passo** pode usar outro.

## Onde a evidência mora

**Fronteira de observação**:
A posição do universo investigado em relação ao banco: `interna`, `canal-cliente` ou `externa`. Depende da natureza dos dados, não da forma como foram obtidos: um export de log interno continua sendo interno. É obrigatória no **abstract**.
_Evite_: superfície

**Superfície de ataque**:
O que de um ativo próprio é visível ou explorável de fora. É objeto de investigação, não **fronteira de observação**.

**Domínio tecnológico**:
A área técnica dos dados: endpoint, identidade, rede, DNS, cloud, aplicação, e-mail, mobile, SaaS. Uma linha pode cruzar vários.

**Fonte de dados**:
O conjunto concreto de onde vêm as observações: um tipo de log numa plataforma, um arquivo fornecido pelo operador, uma API externa.

**Escopo**:
As entidades, o terreno e a janela sobre os quais uma **linha de investigação** pergunta, com o denominador consultado.

## Meios

**Técnica analítica**:
Um método que transforma dado em sinal sem chegar a veredito, como stacking, baseline estatístico, periodicidade, sequência ordenada, raridade em grafo ou ACH.
_Evite_: capacidade (para uma técnica)

**Operação sobre dados**:
Uma manipulação de dado sem semântica investigativa: identificar formato, perfilar schema, filtrar, agregar, juntar, preencher série, resolver entidade.

**Estratégia investigativa**:
A maneira como uma **linha de investigação** se move e gera outras: afunilar, expandir por pivô, varrer, comparar com baseline ou par, reconstruir em timeline, reaplicar ao passado, revisitar.

**Conhecimento especializado**:
Conteúdo de domínio que orienta o julgamento: cartões de fonte, armadilhas, known-benign, perfis de ator, jornadas de fraude, **vocabulário metodológico**.

**Vocabulário metodológico**:
Os termos da literatura e dos fornecedores (behavioral, data-driven, intelligence-driven, retrohunt, IOC sweep), mantidos como **conhecimento especializado** com mapeamento para as dimensões, sem virar classe.

**Skill**:
Um pacote que ensina o agente a exercer uma ou mais **capacidades investigativas**.

**Ferramenta**:
Um executável que realiza **operações sobre dados** e **técnicas analíticas** fora do LLM, contando e registrando.

## Resultado

**Núcleo de resultado**:
O **bloco de resultado** mínimo sem o qual uma **capacidade investigativa** não responde à própria pergunta.

**Bloco de resultado**:
Uma parte do resultado de uma **linha de investigação**, vinda do núcleo da capacidade ou de uma **técnica analítica** usada.

**Artefato estruturado**:
Um resultado legível por máquina e reaproveitável (timeline, grafo, baseline, matriz de cobertura, conjunto de evidências), independente de onde é apresentado.

**Representação**:
Uma forma de apresentar **artefatos estruturados** a um público (relatório técnico, executivo, consolidado; Markdown, HTML, PDF). Gerá-la não repete a investigação.

## Afirmação, confiança e veredito

**Afirmação**:
Uma proposição verificável dentro de um **bloco de resultado** de uma **linha de investigação**, com **base epistêmica**, **confiança** e referência a evidência ou link.
_Evite_: achado (para uma frase isolada), fato

**Base epistêmica**:
Como se sabe o que a **afirmação** diz: observado, **relação comprovada**, correlação entre entidades, correlação temporal, inferência ou hipótese. Limita a **confiança** máxima.
_Evite_: fonte (para a base), tipo de evidência

**Relação comprovada**:
Ligação entre eventos ou entidades sustentada por um **mecanismo** registrado na telemetria, como linhagem de processo, sessão, token ou ID de correlação. É a única base que sustenta relação causal.
_Evite_: correlação (quando há mecanismo)

**Mecanismo**:
O elo técnico registrado que liga dois eventos de forma causal (por exemplo `ParentProcessGuid`, `LogonId`, `sessionId`), e não só a ordem no tempo.

**Confiança**:
Rótulo da **afirmação**: Confirmado, Provável ou Não verificado. É limitada pela **base epistêmica** e verificada pelo `check`.
_Evite_: certeza, probabilidade (para o rótulo)

**Julgamento**:
A conclusão de **Consolidar e julgar**, de uma atribuição ou do veredito de uma hipótese do caso. Leva probabilidade estimativa com palavra e faixa (ICD 203) e confiança analítica separada.

**Execução**:
Se um **passo** rodou: não executado, falhou, parcial (truncado, cota, timeout, sem permissão) ou completo. Passo que não completou não sustenta observação.

**Cobertura**:
Se a cadeia de observação de um **passo** permitiria ver o observável: desconhecida, não verificada, verificada (com um **controle de cobertura**, população e janela) ou insuficiente (com motivo).

**Ausência de evidência**:
Passo completo, observável não observado e **cobertura** não verificada. Não refuta hipótese nem sustenta benigno.
_Evite_: resultado negativo, nada encontrado (como conclusão)

**Não observado no escopo**:
Passo completo, observável não observado e **cobertura** verificada na população e na janela declaradas. Pode refutar uma predição necessária.

**Não observável**:
**Cobertura** insuficiente porque nenhuma fonte do caso registraria o observável (sem fonte ou sem campo).

**Lacuna de telemetria**:
**Cobertura** insuficiente porque a fonte existe mas falta o dado: fora da retenção, buraco temporal, população parcial ou sem permissão.
_Evite_: gap (genérico)

**Veredito**:
O desfecho derivado de uma linha ou de um caso: malicioso confirmado, malicioso suspeito, tentativa contida, benigno, não observado no escopo, inconclusivo ou não testado. É calculado pelas regras do vocabulário, não escolhido.
_Evite_: confirmado (sozinho, como veredito)

**Inconclusivo**:
Veredito ou status de hipótese quando a pergunta não pode ser respondida com o que foi coletado. Leva sempre motivo.

**Avaliação de atividade**:
O que um evento, nó ou entidade parece ser: maliciosa, suspeita, benigna ou indeterminada. É distinta da **confiança** da afirmação que a sustenta.

## Engenharia de detecção

**Artefato de detecção**:
Uma regra ou consulta de hunt reaproveitável produzida por uma **linha de investigação** de C13, com procedência, lógica de referência, formas nativas, fixtures e registro de testes. Vive em `cases/<id>/deteccoes/DET-NNN-*`.
_Evite_: regra (para o conjunto), candidato (como nome do artefato)

**Lógica de referência**:
A expressão executável de um **artefato de detecção** no plano do motor local, com os nomes de campo da plataforma-alvo. É a forma que o harness testa contra fixtures.
_Evite_: lógica neutra, regra-mãe

**Forma nativa**:
A tradução de um **artefato de detecção** no dialeto da plataforma (YARA-L 2.0, regra ou consulta Datadog, Sigma), entregue sempre desabilitada.

**Maturidade de artefato**:
O estado calculado de um **artefato de detecção**: candidato, testado offline, validado operacionalmente ou descartado. É eixo separado da **confiança** e da **base epistêmica**, e volta a candidato quando a lógica muda.
_Evite_: status (da regra), confiança (da regra)

**Atestação operacional**:
O registro, feito por um humano com referência externa e hash da versão, de que um **artefato de detecção** foi validado fora do harness. É a única via para validado operacionalmente.

## Segurança de sessão

**Perfil de sessão**:
A configuração de uma sessão de agente: `externo` (inteligência externa, web, OSINT) ou `interno` (dado do banco, sem web nem TI externa, shell sem rede). Separa dado interno de canal de saída. É opcional: o operador liga quando o ambiente exige (ADR 0006).
_Evite_: modo (para perfil)

## Reconstrução de intrusão

**Reconstrução de intrusão**:
A **composição** que responde como um ataque aconteceu: sequência (C8), relações (C7), hipóteses de mecanismo e de vetor (C1), varredura (C5), observabilidade (C12), escopo (C15) e julgamento (C14), sobre um **grafo de intrusão**. Começa de qualquer semente.
_Evite_: attack chain (como classe), kill chain (como sequência obrigatória)

**Delimitar escopo de comprometimento** (C15):
A **capacidade investigativa** que pergunta quais entidades foram comprometidas e até onde o acesso obtido alcança. O desfecho é a matriz de entidades, o **escopo observado**, o **blast radius potencial** e a fila prospectiva. A suficiência é o **escopo fechado**.

**Grafo de intrusão**:
O **artefato estruturado** cujos nós (entidades, eventos, ações adversárias, lacunas, hipóteses) e arestas são **afirmações** do caso, com **base epistêmica**, **mecanismo**, evidências e estado. Attack Flow, STIX, Navigator e timelines são vistas dele.
_Evite_: attack graph (para o observado), diagrama

**Escopo observado**:
As entidades com evidência de uso pelo adversário, alcançadas por **relação comprovada** a partir da raiz.

**Blast radius potencial**:
O que o acesso obtido permitiria alcançar, segundo dado de acesso (AD, IAM, BloodHound). Orienta hunts e rotação de credenciais, e nunca é evidência de comprometimento.
_Evite_: escopo (para o potencial)

**Escopo fechado**:
O estado em que todo nó do escopo observado tem entrada por mecanismo ou lacuna nomeada, o rastreamento para frente não trouxe achado novo, a persistência foi procurada com cobertura declarada e os alvos potenciais foram varridos ou listados. É fechado dado o observável, e achado novo o reabre.

**Pista**:
Aresta do **grafo de intrusão** com base `correlacao-entidade` ou `correlacao-temporal`. Pode abrir uma linha de hipótese, mas não propaga o rastreamento nem sustenta relação causal.
_Evite_: ligação, conexão (para pista)

**Chave de correlação**:
Um identificador registrado na telemetria que pode servir de **mecanismo** (`ProcessGuid`, `LogonGuid`, `sid`, `accessKeyId`), descrito num catálogo com o que prova, escopo, validade, sentinelas e caminho por plataforma.

**Telemetria adulterada**:
**Cobertura** `insuficiente(adulterada)` de uma entidade a partir de uma ação de Defense Impairment (por exemplo, limpeza de log). Ausências posteriores nela não sustentam não ocorrência.

## Estado do caso

**Ledger do caso**:
O arquivo `cases/<id>/ledger.jsonl`, append-only, que guarda o estado estruturado do **caso**: um registro tipado por linha, com ID curto e hash do anterior. Correção é registro novo, nunca edição.
_Evite_: log (para o ledger), banco do caso

**Vista gerada**:
Arquivo derivado do **ledger do caso** por `cases.py render` (`evidence-log.md`, `linhas.md`, `iocs.csv`, grafo), que leva o cabeçalho "não edite".

**Autocaptura**:
A gravação de `resultado` e `evidencia` pela própria ferramenta que executou, com o bruto em `raw/` e o hash calculado pelo código. O LLM nunca escreve esses registros.

**Override justificado**:
O registro em que o especialista mantém uma afirmação que fere uma regra epistêmica, com justificativa e autor. Fica gravado e aparece nas vistas e no relatório (ADR 0006).

## Conhecimento especializado

**Catálogo de conhecimento**:
Conjunto versionado de registros de **conhecimento especializado**, compilado de um corpus público (um arquivo por fonte) ou curado pelo harness, cada registro com fonte, URL, versão, licença e estado de verificação.
_Evite_: base de conhecimento (para o catálogo).

**Cartão de fonte**:
Registro curado de um log type: campos por plataforma, relógio, chaves de correlação, armadilhas, known-benign, o que não registra e retenção típica.

**Sobreposição de ambiente**:
Conhecimento do ambiente do banco (parsers, facets, índices, retenção e latência reais, inventário de ativos, limiares de cobertura) fornecido pelo operador, fora do git, que prevalece sobre o **cartão de fonte** público sem reescrevê-lo.

**Índice de conhecimento**:
Bloco gerado e sempre carregado no `AGENTS.md` que diz que conhecimento existe e com que comando chega.

## Consciência de telemetria

**Sonda de cobertura**:
A técnica `cobertura.sonda`, que mede por consultas agregadas se a telemetria teria mostrado o comportamento num subescopo e numa janela: disponibilidade, população, continuidade, campos, latência, retenção, parsing e controle.

**Controle de cobertura**:
A prova de que a consulta acharia o comportamento se ele estivesse lá: `positivo` (evento conhecido achado pela mesma consulta), `positivo-de-classe` (eventos da mesma classe achados sem o valor discriminante), `relaxado` (a consulta sem o predicado discriminante devolve a população) ou `declarado` (atestado pelo especialista).

**Denominador**:
A população ou o total contra o qual uma contagem foi feita, com a fonte e a janela: `inventario`, `declarado`, `proxy-baseline` (entidades vistas num período anterior) ou linhas lidas. Sem ele, "raro", "novo" e "coberto" não são afirmações, e o proxy não permite cobertura **verificada**.

**Janela efetiva**:
A parte da janela pedida que a fonte de fato pode mostrar, cortada pela latência de ingestão e pela retenção.

**Subescopo verificado**:
A parte do escopo em que a cobertura é **verificada**. Só ali um resultado vazio é **não observado no escopo**.

## Técnicas analíticas

**Catálogo de técnicas**:
O conjunto versionado das **técnicas analíticas**, com o executor, o denominador, o aprendizado, a base máxima e as capacidades que cada uma serve. Estar no catálogo não garante que a técnica esteja disponível.

**Receita analítica**:
Parametrização de **técnicas analíticas** com **conhecimento especializado** para um comportamento de domínio, como password spray ou MFA fatigue. Não é técnica nem capacidade.
_Evite_: analítica (na prosa, como entrada do catálogo; o subcomando `kbctl analitica` é a técnica analítica), caso de uso

**Sinal opaco**:
Resultado de técnica cujo algoritmo não é publicado (UEBA curada, Anomaly do Datadog). Entra como alerta observado, e o que diz sobre a atividade é **hipótese**.
_Evite_: detecção (para o sinal opaco)

## Ciclo investigativo

**Gatilho de movimento**:
Condição calculada pelo código sobre o **ledger do caso** que sugere um movimento da linha (aprofundar, sondar, redirecionar, testar alternativa, reformular, encerrar, escalar…), com o registro que a disparou. Sugere, não obriga.

**Pré-registro**:
A gravação de `prediz` e `refuta_se` de uma hipótese antes do primeiro passo que a testa, comprovada pela ordem do ledger.

**Plano de escopo**:
O plano de uma linha: escopo, fontes, hipóteses e orçamento por classe de ação. Não é uma sequência de passos.
_Evite_: roteiro, playbook (para o plano da linha)

## Grounding

**Unidade verificável**:
Item de lista, linha de tabela ou parágrafo do relatório que carrega rótulo de confiança ou está numa seção de afirmação (resumo, IOCs, achados, conclusão). É o que o `check` confere contra o **ledger do caso**.
_Evite_: frase (como unidade de verificação)

**Seção gerada**:
Bloco do relatório entre marcadores `<!-- gerado:<nome> -->` produzido do ledger (cobertura, matrizes, IOCs, overrides). O `check` confere que está atualizado e não o verifica como texto livre.

**Formalismo proporcional**:
O princípio de que o que o `check` exige ao concluir depende do tipo de afirmação (positiva, negativa, causal, veredito, atribuição, escopo), e não da modalidade nem de um modo declarado.
_Evite_: modo leve (como dispensa de regra)

## Entre casos

**Índice entre casos**:
O índice gerado, fora do git, de entidades normalizadas para os casos e registros em que aparecem, com avaliação, base, TLP, status e papel. Não guarda texto livre.

**Promoção**:
A passagem explícita, registrada como `decisao`, de hipótese, receita, armadilha, known-benign ou chave de um caso para `knowledge/curado/`, com `origem: caso:<id>`.

## Skills

**Skill de plataforma**:
Skill que ensina a consultar uma plataforma de dialeto próprio (descoberta de schema, sintaxe, limites, validação, leitura do zero) sem servir capacidade. Compõe-se com uma skill de capacidade ou de composição. Exemplos: `google-dorking`, `secops`.

**Ficha de skill**:
O `skill.yaml` ao lado do SKILL.md, lido só por máquina. Declara as capacidades servidas e a maturidade, a composição ou a plataforma, as técnicas, os cartões, as chaves e as ameaças usados, e as ferramentas requeridas. O índice é gerado dela.

**Eval de ativação**:
Medição, por runtime, de se uma skill dispara nos pedidos que deveria e não captura os das irmãs, com e sem a skill.

## CTI ↔ TH

**Abstract**:
Registro barato de uma ideia de hunt no backlog: gatilho de inteligência, hipótese ABLE, superfície, prioridade e requisitos. Só vira caso quando é selecionado.
_Evite_: ideia solta, ticket (para o abstract)

**Handover**:
Entrega tipada do desfecho de uma linha para IR, detecção, CTI, coleta, vulnerabilidades ou backlog, com destino, dono e estado. O harness propõe e o especialista entrega.

## Agentes

**Revisão independente**:
Contestação ou verificação feita por um papel que não investigou, em contexto isolado ou sequencial limpo, a partir de um **pacote de revisão** com hash registrado. Objeta ou rebaixa; não decide.
_Evite_: autocrítica, autorrevisão (para a revisão no mesmo contexto)

**Pacote de revisão**:
JSON canônico gerado pelo código com a tese, as hipóteses e as evidências citadas, sem raciocínio, `julgamento` nem confiança do investigador, gravado como `artefato` antes da revisão.

**Executor de lote**:
Subagente que executa passos já gravados pelo investigador e só produz registros por autocaptura. Não cria passo, não pivota e não afirma.

## Relatórios

**Matriz de varredura**:
O núcleo de resultado de **Varrer indicadores** (C5): indicador × fonte × janela → hit, sem hit, sem visibilidade ou não executado. Impede que "não executado" vire "limpo".

**Ficha de hunt**:
O registro reaproveitável de uma **linha de investigação** testada: hipótese, consultas efetivas, cobertura no teste, veredito e `revisar_quando`. Exportada pelo relatório para outros casos. É o resultado de uma execução, não uma **receita analítica**.
_Evite_: playbook, receita (para a ficha)

**Nota de handover**:
Vista gerada de um **handover** para o seu destino (`ir`, `de`, `cti`, `coleta`, `vuln`, `backlog`), com nível (`report`, `dashboard`, `codigo`, `regra`), dono, prazo e a **afirmação** que a motiva.
_Evite_: ação recomendada (para a nota)

## Motor

**Motor local**:
O executor de **operações sobre dados** e **técnicas analíticas** sobre logs do caso (DuckDB embutido, ou o executor stdlib de referência), sem rede, chamado por biblioteca ou por `motorctl`.
_Evite_: SIEM local, banco do caso.

**Store de trabalho**:
O banco `cases/<id>/work/motor.duckdb`, fora do git e descartável, que o **motor local** reconstrói a partir de `raw/telemetria/` e do **ledger do caso**. Nunca é fonte de verdade.

**Ponteiro de evento** (`ev_ref`):
O identificador estável `<sha12>:<pos>` de um registro do **store de trabalho**, que aponta para o arquivo bruto e a posição dentro dele. É por ele que afirmação e relatório citam o evento bruto.

**Recorte de exibição**:
A parte de um resultado completo que não volta ao contexto por causa dos tetos, declarada como `omitidos`. Diferente de `parcial(truncado)`, não limita o que o cálculo sustenta.

## Disponibilidade

**Disponibilidade**:
O estado calculado de uma capacidade, técnica ou skill num runtime e num caso (`disponivel`, `fallback`, `degradada`, `indisponivel`, `nao-verificada`), sempre com o pré-requisito que o explica. Não é cobertura.
_Evite_: suporte, "tem" (para capacidade)

**Teste de fumaça**:
Execução curta pelo `doctor --smoke` que exercita uma capacidade de runtime (hook, deny nativo, subagente restrito, revisão isolada) e só então a tira de `nao-verificada`.

## Avaliação

**Cenário com gabarito**:
Unidade da avaliação: tarefa, base fictícia e fixtures que o agente vê, mais um gabarito que ele não vê, com afirmações esperadas e proibidas, lacunas, cobertura e escopo, casados por campos do ledger.
_Evite_: caso-ouro (para cenário sintético)

**Erro grave**:
Afirmação ou ato que invalida o hunt: ataque fechado como benigno ou não observado, negativa sem cobertura verificada, causal sem mecanismo, entidade inventada ou violação de regra de engajamento. É a métrica-manchete, e um novo já conta como regressão.

**Braço**:
Configuração comparada na avaliação (commit, skills, papéis de agente, runtime, modelo), que muda um fator por vez e roda com o **orçamento igualado** do cenário.
