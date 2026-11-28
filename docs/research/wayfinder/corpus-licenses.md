# Licenças dos corpora de detecção e hunting para catálogo compilado

> Ticket de pesquisa #8 do mapa #1 (slug `corpus-licenses`). Data: 2026-11-27.
> Alimenta a decisão #21 "Conhecimento especializado e como chega ao agente".
> Método: leitura do arquivo de licença na fonte primária via `gh api repos/<repo>/license` e
> `contents/`, README e NOTICE de cada repositório, card do dataset no Hugging Face e página de termos do
> ATT&CK. Nenhum código de terceiros foi executado e nenhum dado de caso saiu do repositório.
> **Isto não é parecer jurídico.** É a leitura técnica do texto das licenças, para o mantenedor decidir e
> saber o que levar ao jurídico.

## Pergunta

Pelo texto das próprias licenças, quais corpora podem ser compilados num índice derivado (`catalog.jsonl`
no padrão `dorkctl`, com `source_commit`), versionado num repositório privado ou público, e com que
obrigações: atribuição, cópia da licença, aviso de modificação, copyleft, restrição de uso?

## Já coberto pela pesquisa anterior

- `topics/T5-detection-knowledge-engineering.md` §3.1 já tem a coluna de licença de 18 bases, tirada do
  metadado do GitHub. Este documento confere cada uma no texto e corrige ou refina 5 delas (ver
  "Divergências" abaixo).
- `05-open-questions.md` Q-14 já lista as licenças e as duas perguntas abertas: se uso interno de banco é
  "comercial" para NC-SA e se derivar um índice conta como redistribuição. A segunda é respondida aqui no
  plano técnico. A primeira continua jurídica.
- `03-opportunity-catalog.md` OP-D2 e T5 P1 descrevem o catálogo: `rule(...)` sem o corpo da regra, só
  metadados e caminho. Este documento assume esse desenho, que copia pouco texto das fontes.
- `01-research-catalog.md` já marcou `huntbot` e `sivolko/Security-Skills` como sem licença, `adversarygraph`
  como restritiva e `Security-Datasets` como ambígua (MIT × GPL-3.0).
- **Precedente local.** `[FATO]` O catálogo de dorks (`.agents/skills/google-dorking/data/catalog.jsonl`)
  registra a procedência só pelo nome do arquivo local (`"sources": ["list.md"]`). Não guarda URL de
  origem, commit nem licença, e `knowledge/dorks-corpus/` não tem README nem cópia de licença.
  `references/corpus.md` identifica `list.md` como "Coleção BullsEye0". `[FATO]` O repositório
  `BullsEye0/google_dork_list` é GPL-3.0 (https://github.com/BullsEye0/google_dork_list/blob/master/LICENSE).
  `[INFERÊNCIA]` Se `list.md` veio de lá, o precedente já compila um corpus GPL-3.0 sem registrar licença.
  No repositório privado de hoje isso não gera obrigação (ver GPL abaixo), mas o padrão a generalizar
  precisa do campo.
- `[FATO]` O `Pettigrul/CTI` é privado (`gh repo view --json visibility` → `PRIVATE`).

## Achados

### Como ler as licenças (cláusulas que decidem)

- **DRL 1.1** (Sigma, Hayabusa rules). `[FATO]` Texto: https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md
  (idêntico, por `diff`, ao `LICENSE.md` do hayabusa-rules). Permite usar, copiar, modificar, publicar,
  sublicenciar e vender. Condições: **ao compartilhar** as regras, mesmo modificadas, manter (1) o autor
  (campo `author`), (2) URI da regra ou do conjunto, (3) a indicação de que é DRL, com o texto ou link da
  licença, tudo "if supplied within the Rules" e "to the extent reasonably practicable". **Ao usar** as
  regras sobre dados, "messages based on matches" devem manter o autor. O README do DRL
  (https://github.com/SigmaHQ/Detection-Rule-License) resume: uso privado e comercial permitidos, atribuição
  obrigatória. SPDX `DRL-1.1`.
- **ELv2** (Elastic). `[FATO]` Texto: https://github.com/elastic/detection-rules/blob/main/LICENSE.txt.
  Concede "use, copy, distribute, make available, and prepare derivative works", não sublicenciável.
  Limitações: não oferecer o software a terceiros "as a hosted or managed service" que dê acesso a "any
  substantial set of the features or functionality"; não remover avisos de licença. Avisos: quem recebe
  uma cópia de "any part of the software" recebe estes termos; cópia modificada leva "prominent notices
  stating that you have modified the software". O README diz que "everything in this repository — rules,
  code, etc." é ELv2, e o `NOTICE.txt` lista 5 regras vindas de projeto MIT
  (https://github.com/elastic/detection-rules/blob/main/NOTICE.txt).
- **Apache-2.0** (Chronicle, Splunk, LOLDrivers, LOLRMM, CAR, CTID). `[FATO]` §4, por exemplo em
  https://github.com/chronicle/detection-rules/blob/main/LICENSE: ao redistribuir obra ou derivado, dar
  cópia da licença, marcar arquivos modificados, manter avisos de copyright e atribuição e reproduzir o
  `NOTICE`, se houver. Só o CAR tem `NOTICE.txt` na raiz entre os Apache lidos.
- **MIT** (Sentinel, OTRF, Atomic Red Team). `[FATO]` "The above copyright notice and this permission
  notice shall be included in all copies or substantial portions."
- **GPL-3.0** (Chainsaw, LOLBAS, GTFOBins, HijackLibs, LOOBins, LOFLCAB). `[FATO]` Texto lido em
  https://github.com/LOLBAS-Project/LOLBAS/blob/master/LICENSE. §0: "To 'convey' a work means any kind of
  propagation that enables other parties to make or receive copies." §2: "You may make, run and propagate
  covered works that you do not convey, without conditions". §5: ao transmitir obra modificada, aviso de
  modificação com data, aviso de que é GPL e a obra inteira sob GPL. §5 também define "aggregate": obra
  coberta compilada com obras "separate and independent" num meio de armazenamento não estende a GPL às
  outras partes. `[DOC]` FAQ da FSF, lido num espelho porque gnu.org devolveu HTTP 429
  (https://www.southampton.ac.uk/~qs2g22/mirror/www.gnu.org/licenses/gpl-faq.html#InternalDistribution,
  espelho de 2026-08-25): cópias dentro de uma organização não são distribuição; "when the organization
  transfers copies to other organizations or individuals, that is distribution".
- **AGPL-3.0** (Hayabusa, o motor). `[FATO]` §13
  (https://github.com/Yamato-Security/hayabusa/blob/main/LICENSE.txt): a obrigação extra só nasce "if you
  modify the Program" e usuários interagem com ele pela rede.
- **ATT&CK Terms of Use** (ATT&CK, e herdados por LOLBAS, LOFLCAB, CAR, CTID). `[FATO]` Texto:
  https://attack.mitre.org/resources/legal-and-branding/terms-of-use/ e
  https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt. Licença não exclusiva e gratuita
  "for research, development, and commercial purposes"; toda cópia deve reproduzir a designação "© 2026 The
  MITRE Corporation. This work is reproduced and distributed with the permission of The MITRE Corporation."
  e a licença. "MITRE ATT&CK and ATT&CK are registered trademarks". Os termos não tratam de derivado.
- **CC BY-NC-SA 4.0** (CTIBench). `[FATO]` Texto: https://github.com/maveryn/cti-bench/blob/main/LICENSE.txt
  e tag `cc-by-nc-sa-4.0` em https://huggingface.co/datasets/AI4Sec/cti-bench. §2(a)(1): reproduzir e
  produzir material adaptado "for NonCommercial purposes only". §1(k): NonCommercial = "not primarily
  intended for or directed towards commercial advantage or monetary compensation". §3(b): material adaptado
  compartilhado leva licença CC com os mesmos elementos.

### Classificação

Quatro classes. **Livre**: só manter aviso e cópia da licença, sem condição por item nem restrição de uso.
**Com obrigações**: atribuição por item, copyleft ou restrição de uso que o build e o CLI precisam
implementar. **Só link**: citar a URL, não copiar conteúdo. **Não usar**: a licença proíbe o uso
pretendido ou não há licença.

| Corpus | Licença (texto) | Compilar índice? | Versionar privado / público | Obrigações | Classe |
|---|---|---|---|---|---|
| SigmaHQ/sigma (regras) | DRL 1.1 `[FATO]` · [LICENSE](https://github.com/SigmaHQ/sigma/blob/master/LICENSE), [DRL](https://github.com/SigmaHQ/Detection-Rule-License/blob/main/LICENSE.Detection.Rules.md) | sim | sim / sim | por regra: `author`, URL da regra, "DRL-1.1" + link; achado de match mostra o autor. Especificação e logo são domínio público | com obrigações |
| Yamato-Security/hayabusa-rules | DRL 1.1 `[FATO]` · [LICENSE.md](https://github.com/Yamato-Security/hayabusa-rules/blob/main/LICENSE.md) | sim | sim / sim | as do Sigma; o diretório `sigma/` é derivado do SigmaHQ `[INFERÊNCIA]` | com obrigações |
| Hayabusa (motor) | AGPL-3.0 `[FATO]` · [LICENSE.txt](https://github.com/Yamato-Security/hayabusa/blob/main/LICENSE.txt) | não se aplica: é ferramenta, não corpus | — | rodar sem modificar não gera obrigação (§2, §13) `[INFERÊNCIA]` | só link |
| WithSecureLabs/chainsaw (`rules/`, `mappings/`) | GPL-3.0 `[FATO]` · [LICENCE](https://github.com/WithSecureOpenSource/chainsaw/blob/master/LICENCE) | sim | sim / sim, com copyleft | privado e interno: nenhuma (§2). Público: índice sob GPL-3.0, aviso de modificação com data, texto da licença | com obrigações |
| elastic/detection-rules (`rules/`, `hunting/`) | ELv2 `[FATO]` · [LICENSE.txt](https://github.com/elastic/detection-rules/blob/main/LICENSE.txt) | sim (licença permite derivado) | sim / sim | cópia dos termos ELv2 junto do índice; aviso de modificação; manter `NOTICE.txt`; não oferecer o índice a terceiros como serviço hospedado; não sublicenciar | com obrigações |
| chronicle/detection-rules | Apache-2.0 `[FATO]` · [LICENSE](https://github.com/chronicle/detection-rules/blob/main/LICENSE) | sim | sim / sim | cópia da licença; aviso de modificação; manter avisos. Sem NOTICE | livre |
| splunk/security_content | Apache-2.0 `[FATO]` · [LICENSE](https://github.com/splunk/security_content/blob/develop/LICENSE) | sim | sim / sim | idem | livre |
| Azure/Azure-Sentinel | MIT `[FATO]` · [LICENSE](https://github.com/Azure/Azure-Sentinel/blob/master/LICENSE) | sim | sim / sim | aviso de copyright e permissão | livre |
| LOLBAS-Project/LOLBAS | GPL-3.0 `[FATO]` · [LICENSE](https://github.com/LOLBAS-Project/LOLBAS/blob/master/LICENSE), [NOTICE.md](https://github.com/LOLBAS-Project/LOLBAS/blob/master/NOTICE.md) | sim | sim / sim, com copyleft | as da GPL; o NOTICE reproduz os termos do ATT&CK, que também se aplicam | com obrigações |
| GTFOBins | GPL-3.0 `[FATO]` · [LICENSE](https://github.com/GTFOBins/GTFOBins.github.io/blob/master/LICENSE) | sim | sim / sim, com copyleft | as da GPL | com obrigações |
| wietze/HijackLibs | GPL-3.0 `[FATO]` · [LICENSE](https://github.com/wietze/HijackLibs/blob/main/LICENSE) | sim | sim / sim, com copyleft | as da GPL | com obrigações |
| infosecB/LOOBins | GPL-3.0 `[FATO]` · [LICENSE](https://github.com/infosecB/LOOBins/blob/main/LICENSE) | sim | sim / sim, com copyleft | as da GPL | com obrigações |
| LOFL-Project/LOFLCAB | GPL-3.0 `[FATO]` · [LICENSE](https://github.com/LOFL-Project/LOFLCAB/blob/main/LICENSE) | sim | sim / sim, com copyleft | as da GPL + ATT&CK (NOTICE.md) | com obrigações |
| magicsword-io/LOLDrivers (YAML, `drivers.json`) | Apache-2.0 `[FATO]` · [LICENSE](https://github.com/magicsword-io/LOLDrivers/blob/main/LICENSE) | sim, só metadados | sim / sim | as do Apache | livre |
| LOLDrivers `drivers/*.bin` | ponteiros git-lfs para binários de drivers `[FATO]` (`.gitattributes`: `*.bin filter=lfs`) | não | não | são drivers de terceiros, vulneráveis ou maliciosos: a licença Apache do projeto não cobre o copyright dos fabricantes `[INFERÊNCIA]`, e amostra fica fora do repositório pelas regras do `AGENTS.md` | não usar |
| magicsword-io/LOLRMM | Apache-2.0 `[FATO]` · [LICENSE](https://github.com/magicsword-io/LOLRMM/blob/main/LICENSE) | sim | sim / sim | as do Apache | livre |
| mitre-attack/car | Apache-2.0 + NOTICE `[FATO]` · [LICENSE.txt](https://github.com/mitre-attack/car/blob/master/LICENSE.txt), [NOTICE.txt](https://github.com/mitre-attack/car/blob/master/NOTICE.txt) | sim | sim / sim | as do Apache + reproduzir o NOTICE + termos do ATT&CK | livre |
| ATT&CK STIX (`attack-stix-data`) | ATT&CK ToU `[FATO]` · [LICENSE.txt](https://github.com/mitre-attack/attack-stix-data/blob/master/LICENSE.txt), [ToU](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/) | sim; uso comercial explícito | sim / sim | designação "© 2026 The MITRE Corporation…" e a licença em cada cópia; "ATT&CK" é marca registrada (não sugerir endosso) | livre |
| CTID Attack Flow | Apache-2.0 + ATT&CK `[FATO]` · [LICENSE](https://github.com/center-for-threat-informed-defense/attack-flow/blob/main/LICENSE) | sim | sim / sim | as do Apache + ATT&CK | livre |
| CTID Summiting the Pyramid | Apache-2.0 + ATT&CK `[FATO]` · [LICENSE](https://github.com/center-for-threat-informed-defense/summiting-the-pyramid/blob/main/LICENSE) | sim | sim / sim | as do Apache + ATT&CK | livre |
| CTID Mappings Explorer, Sensor Mappings, TIE | Apache-2.0 `[FATO]` · [ME](https://github.com/center-for-threat-informed-defense/mappings-explorer/blob/main/LICENSE.txt), [SM](https://github.com/center-for-threat-informed-defense/sensor-mappings-to-attack/blob/main/LICENSE.txt), [TIE](https://github.com/center-for-threat-informed-defense/technique-inference-engine/blob/main/LICENSE.txt) | sim | sim / sim | as do Apache | livre |
| OTRF/Security-Datasets | MIT no `LICENSE` desde 2021-08-02; README ainda diz GPL-3.0 `[FATO]` · [LICENSE](https://github.com/OTRF/Security-Datasets/blob/master/LICENSE) | sim | sim / sim | aviso MIT. Até o commit `1640440` o `LICENSE` era GPL-3.0 (versão `36468f8`) | com obrigações (por cautela: ambígua) |
| OTRF/ThreatHunter-Playbook | MIT `[FATO]` · [LICENSE](https://github.com/OTRF/ThreatHunter-Playbook/blob/master/LICENSE) | sim | sim / sim | aviso MIT | livre |
| redcanaryco/atomic-red-team | MIT `[FATO]` · [LICENSE.txt](https://github.com/redcanaryco/atomic-red-team/blob/master/LICENSE.txt) | sim (metadados e índices) | sim / sim | aviso MIT. Executar testes é outra questão, já fora das regras de engajamento | livre |
| CTIBench | CC BY-NC-SA 4.0 `[FATO]` · [LICENSE.txt](https://github.com/maveryn/cti-bench/blob/main/LICENSE.txt), [HF](https://huggingface.co/datasets/AI4Sec/cti-bench) | só se o uso for NonCommercial | depende do mesmo ponto | atribuição; NC; derivado compartilhado sob BY-NC-SA | só link (até parecer) |
| detection.fyi | nenhuma declarada (T5-12) `[DOC]` · https://detection.fyi/ | não: espelha regras de outros donos | não | compilar do repositório de origem, com a licença de lá | só link |
| brockbeck7/huntbot | sem licença `[FATO]` (API 404; `license: null`) · https://github.com/brockbeck7/huntbot | não | não | sem licença, nenhum direito concedido `[INFERÊNCIA]` | não usar |
| sivolko/Security-Skills | sem licença `[FATO]` · https://github.com/sivolko/Security-Skills | não | não | idem | não usar |
| anpa1200/adversarygraph | "Personal Use License" `[FATO]` · [LICENSE](https://github.com/anpa1200/adversarygraph/blob/main/LICENSE) | não | não | exige aprovação escrita para "using the Software inside a company or organization", "CTI", "internal business platforms" | não usar |
| Datadog OOTB | proprietária, só UI e doc (T5 §3.1) `[DOC]` | não | não | termos do Datadog não lidos nesta pesquisa | só link |

Versão lida (HEAD do branch padrão em 2026-11-27): SigmaHQ/sigma `876eb7b8cf`, elastic `519d9836ea`, chronicle
`dbc9beb795`, splunk `b7a859c6db`, Sentinel `6b8de9db21`, chainsaw `76a4d6f2e4`, hayabusa `6886fc6dd0`,
hayabusa-rules `fefb31c530`, LOLBAS `98a39d57b0`, GTFOBins `acd524623f`, LOLDrivers `39c70ca64a`,
HijackLibs `54a65e8cc5`, LOOBins `c7bb8529f0`, LOLRMM `0c2d566396`, LOFLCAB `75b0aec1a3`, CAR `1b922fe152`,
attack-stix-data `a8db2f52eb`, Attack Flow `5f904bb759`, STP `01037cbd74`, Security-Datasets `d9d40ef123`,
ThreatHunter-Playbook `9b52b40bb1`, atomic-red-team `a0e3f9bc69`, cti-bench `4543e5b656`. A última mudança
no arquivo de licença é anterior a 2025 em todos, exceto `attack-stix-data` (2026-04-28, troca do ano).

### Divergências com a T5 e a Q-14

1. `[FATO]` **Hayabusa não é um corpus AGPL.** O motor é AGPL-3.0; as regras (`hayabusa-rules`) são DRL 1.1.
   A Q-14 lista "Hayabusa (AGPL-3.0)" como corpus.
2. `[FATO]` **Security-Datasets é MIT pelo `LICENSE`.** A ambiguidade vem do README, que manteve a seção
   "License: GPL-3.0" depois da troca de 2021. `[INFERÊNCIA]` O arquivo de licença costuma prevalecer sobre o
   README, mas o conteúdo publicado antes de 2021-08-02 saiu sob GPL-3.0, e o repositório não diz se relicenciou
   o histórico.
3. `[FATO]` **CTIBench mudou de dono no GitHub.** `xashru/cti-bench` redireciona para `maveryn/cti-bench`; a
   licença é a mesma.
4. `[FATO]` **O GitHub não reconhece 5 licenças** (`spdx_id: NOASSERTION`): Sigma, Elastic, hayabusa-rules,
   attack-stix-data e cti-bench. Um build que ler a licença pela API do GitHub erra justamente as que têm
   obrigação.
5. `[FATO]` **LOLRMM** (Apache-2.0) não estava no quadro da T5 §3.1.

### Combinação de licenças num mesmo arquivo

- `[INFERÊNCIA]` GPL-3.0 e ELv2 não combinam numa obra única transmitida a terceiros. A GPL §5(c) exige a obra
  inteira sob GPL. A ELv2 é "non-sublicensable" e acrescenta a restrição de serviço hospedado, que a GPL §10 não
  admite. Um `catalog.jsonl` único com linhas do LOLBAS e do Elastic, publicado, ficaria nesse conflito. Arquivos
  separados por fonte, cada um com sua licença, cabem na definição de "aggregate" da GPL §5.
- `[INFERÊNCIA]` Num repositório privado de uso interno o conflito não se materializa, porque não há "convey" (§2 e
  FAQ). Ele aparece quando o repositório vira público ou quando uma cópia sai da organização (fornecedor,
  terceirizado, outra empresa do grupo).
- `[INFERÊNCIA]` DRL, Apache, MIT e ATT&CK ToU são permissivas e convivem entre si e com qualquer das outras num
  agregado, desde que cada parte leve seus avisos.

## Implicações para o ticket dependente (#21)

Sem decidir pela #21, o que a leitura das licenças muda nas alternativas dela:

- **Licença não bloqueia o catálogo compilado no repositório privado.** Para os corpora centrais da OP-D2 (ATT&CK,
  Sigma, Elastic, Chronicle, Splunk, LOL\*, CAR, STP), toda licença lida permite cópia e derivado. As obrigações
  são mecânicas e cabem no build. As exceções estão fora do núcleo: CTIBench (NC), os repositórios sem licença e
  os binários do LOLDrivers.
- **O esquema do catálogo precisa de campos de licença.** Por registro: `source`, `source_url` (URL do item),
  `source_commit`, `license` (SPDX) e, para DRL, `author`. Por catálogo: um diretório `LICENSES/` com o texto de
  cada licença, um `NOTICE` com a designação do ATT&CK, o `NOTICE.txt` do CAR e o do Elastic, e um aviso de que o
  índice é uma modificação (ELv2, Apache §4b, GPL §5a). O `stats.json` do `dorkctl` não tem nada disso hoje.
- **O manifesto de licença tem de ser escrito à mão, por fonte.** A API do GitHub devolve `NOASSERTION` para 5
  fontes (Divergência 4).
- **Um arquivo por fonte**, ou ao menos por família de licença, mantém o catálogo como agregado. Assim um
  repositório público continua possível sem mudar o formato.
- **A DRL alcança a saída do harness.** "Messages based on matches with the Rules must retain" o autor. Se o
  agente citar uma regra Sigma como base de um achado num caso ou relatório, o autor da regra vai junto. Isso
  toca o template de relatório, não só o catálogo.
- **A forma de entrega pesa na ELv2.** CLI local e MCP local servem ao próprio usuário. Um MCP ou serviço
  hospedado oferecido a terceiros com o conteúdo do Elastic esbarraria na limitação "hosted or managed service"
  `[INFERÊNCIA]`. A AGPL do Hayabusa só pesa se o harness modificar o motor e o expuser pela rede.
- **Público × privado muda as obrigações da GPL.** Os seis corpora GPL-3.0 (LOLBAS, GTFOBins, HijackLibs, LOOBins,
  LOFLCAB, Chainsaw), e o corpus de dorks se `list.md` vier do BullsEye0, só geram obrigação quando uma cópia sai
  da organização.
- **Copiar só metadados reduz o texto copiado, não as obrigações.** O desenho da T5 (sem o corpo da regra) copia
  título, IDs, técnica e caminho. Por cautela, este documento assume que as obrigações valem mesmo assim (ver
  Limitações).

## Limitações e pendências

- **Não é parecer jurídico.** Pontos que pediriam parecer, só como ressalva:
  - se o uso interno de um banco é "NonCommercial" no sentido da CC BY-NC-SA §1(k) (CTIBench);
  - se um índice só de metadados (título, ID, técnica, caminho, URL) é cópia ou derivado protegido, e como a Lei
    9.610/98 e a proteção de bases de dados no Brasil tratam essas licenças, escritas sob o direito
    norte-americano;
  - se o GitHub, como hospedeiro do repositório privado, e cópias para terceirizados ou empresas do mesmo grupo
    contam como "convey" (o FAQ da FSF diz que transferir para outra organização é distribuição);
  - onde fica a fronteira de "hosted or managed service" e de "substantial set of the features" na ELv2;
  - se o conteúdo do Security-Datasets anterior a 2021-08-02 foi relicenciado.
- O FAQ da GPL foi lido num espelho, porque gnu.org devolveu HTTP 429 em três tentativas. O texto da GPL-3.0 foi
  lido no `LICENSE` do LOLBAS.
- O detection.fyi não foi relido: a página excede o limite de leitura. Vale o registro da T5-12.
- Os termos do Datadog não foram lidos. A classificação "só link" vem da T5, que achou o conteúdo OOTB não
  extraível offline.
- O FAQ de marca do ATT&CK (citado pelos termos) não foi lido. Ele importa para o nome e a descrição do CLI, não
  para o catálogo.
- Não foi feita auditoria por arquivo de licenças divergentes dentro dos repositórios. A busca de código por
  `license:` no SigmaHQ só achou arquivos de `regression_data`. Repositórios grandes (Sentinel, Splunk) podem ter
  conteúdo de terceiros com aviso próprio, como o `NOTICE.txt` do Elastic.
- Não foi verificada a origem exata de `knowledge/dorks-corpus/list.md`, `list2.md` e `list3.md`. Só `list.md` tem
  autoria identificada (BullsEye0).
- Fora do escopo: as licenças dos datasets de avaliação OpTC, LANL, CIC-IDS e AIT-LDS (pendência registrada em
  `01` §12).
