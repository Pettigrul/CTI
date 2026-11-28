# Chaves de correlação, grafos de proveniência e escopo de comprometimento em telemetria

> Ticket de pesquisa #36 do mapa #1 (slug `attack-chain-correlation`). Data: 2026-11-27.
> Alimenta a decisão #37 "Reconstrução de cadeia de ataque: capacidade, composição e grafo de intrusão".
> Método: `WebFetch` de documentação oficial (Microsoft Learn, AWS, Okta, Google SecOps, Datadog, NIST, CISA,
> SpecterOps), `gh api` para licenças e arquivos pequenos de repositórios, e leitura local com `pdftotext` de PDFs
> de artigos (King e Chen 2003, HOLMES, DEPIMPACT, PRISM 2026, "Are we there yet?", NIST SP 800-61r3, playbook da
> CISA), baixados para o scratchpad da sessão. **Nenhum código de terceiros foi executado, nenhum dataset foi baixado
> e nenhum ambiente real foi consultado.** As licenças são leitura técnica, não parecer jurídico.
>
> Rótulos: **[FATO]** li no artigo, código ou arquivo de dados; **[DOC]** afirmado pela documentação oficial do
> fornecedor ou do órgão; **[INFERÊNCIA]** conclusão minha a partir das fontes citadas. Cada afirmação traz o link.

## Pergunta

Que chaves de correlação a telemetria comum oferece para ligar eventos por **mecanismo**, e não só por tempo? Que
técnicas de grafos de proveniência e de análise de movimentação lateral, cadeia de identidade e attack path dá para
operacionalizar com dados de SIEM, sem proveniência de kernel? Como DFIR delimita escopo de comprometimento e blast
radius, observado e potencial? Que datasets com cadeia de ataque e gabarito e que ferramentas abertas servem de
referência ou dependência?

## Já coberto pela pesquisa anterior

Não repito o que segue; cito e uso como base.

- **Grafo, ego-grafo e resolução de entidades.** `docs/research/wayfinder/hunting-analytics.md` (branch
  `research/hunting-analytics`), B9 e B10, já traz: Hopper (grafo de logins, 94,5% de detecção), a API de
  networkx (`weakly_connected_components`, `ancestors`), CTE recursiva com `USING KEY` no DuckDB, DuckPGQ, a regra
  "árvore de processos pela identidade da instância, não pelo PID", o *process aliasing* do SecOps, o Investigator do
  Datadog (grafo de nuvem sem nós e arestas documentados), o *aliasing* com prioridade SID > e-mail > userid, o
  Splink e a tool `ego_graph(seed, hops, edge_types, max_nodes)`. Aqui entra o **mecanismo** de cada aresta e o
  que ele prova.
- **Datasets e licenças.** `docs/research/wayfinder/fixtures-mocks.md` (branch `research/fixtures-mocks`), seção C,
  já fechou: OpTC em domínio público (~1 TB, eCAR + Zeek), LANL 2015 em CC0, `attack_data` em Apache-2.0,
  AIT-LDS em CC BY-NC-SA 4.0, EVTX-ATTACK-SAMPLES em GPL-3.0, Security-Datasets em MIT e o risco de artefato de
  emenda. Aqui entra só o que pesa para **cadeia**: que chave de mecanismo cada dataset preserva e que granularidade
  de gabarito ele tem.
- **Tempo, dedup e consulta sem volume.** `topics/T4-log-analysis-telemetry-awareness.md` §3.2.2 (fuso, skew, os
  três timestamps de UDM, OCSF e ECS) e §3.3 (contrato de consulta, visões materializadas). T4-12 a T4-16 já
  descrevem Chainsaw, Hayabusa, Zircolite, evtx e Plaso/Timesketch. Aqui entram só as licenças conferidas e o que
  cada um faz com chaves de correlação.

## Achados

### A. Chaves de correlação por domínio

A pergunta útil por chave é: **que mecanismo gera o valor**, e portanto que relação ele prova quando dois eventos o
compartilham. Uma chave emitida pelo mesmo componente que criou o objeto (processo, sessão, token, credencial) prova
identidade de objeto. Uma chave fornecida pelo cliente, ou um atributo de rede, só sugere.

#### A.1 Tabela

| Domínio | Chave | O que prova (mecanismo) | O que só sugere | Armadilha principal |
|---|---|---|---|---|
| Endpoint (Sysmon) | `ProcessGuid` / `ParentProcessGuid` | mesma instância de processo, e a relação pai→filho registrada no evento 1 [DOC][sysmon] | — | só existe onde o Sysmon roda; GUID nulo ou ausente quebra a cadeia |
| Endpoint (Sysmon) | `LogonGuid` em cada evento | mesma sessão de logon no host [DOC][sysmon] | — | é GUID de sessão do Sysmon; não é o `LogonGuid` do Kerberos (ver A.2) [INFERÊNCIA] |
| Endpoint (Sysmon) | `SourceProcessGUID`/`TargetProcessGUID` (eventos 8 e 10) | um processo abriu ou injetou em outro [DOC][sysmon] | que houve leitura de credencial (o evento registra o acesso, não o uso) [INFERÊNCIA] | volume alto, exige filtro [DOC][sysmon] |
| Endpoint (Windows) | `NewProcessId` / `ProcessId` do 4688 | pai→filho **dentro de uma janela** em que nenhum dos PIDs foi reutilizado | identidade fora dessa janela | o PID só identifica "an active process" [DOC][4688]; o Sysmon existe porque o Windows reutiliza PID [DOC][sysmon] |
| Endpoint (Windows) | `TargetLogonId` (4624) = `SubjectLogonId`/`TargetLogonId` (4688, 4672) | o processo rodou no token daquela sessão de logon, **no mesmo host** | — | o 4624 é gerado "on the computer that was accessed" [DOC][4624]; o valor só é comparável dentro do host e do boot [INFERÊNCIA] |
| Endpoint (Windows) | `TargetLinkedLogonId` | as duas sessões do token dividido (UAC) [DOC][4624] | — | `0x0` quando não há par [DOC][4624] |
| Identidade (AD) | `LogonGuid` do 4624/4648 = `LogonGuid` do 4769 no DC | o logon no host-alvo usou o ticket de serviço emitido naquele pedido ao KDC [DOC][4624] [DOC][4769] | — | "might not be captured", e aí vale `{00000000-…}` [DOC][4624]; só Kerberos |
| Identidade (AD) | `IpAddress` + `IpPort` do 4769 / `WorkstationName` do 4624 | — | origem do pedido | "network logons with Kerberos likely have no workstation information, and NTLM logons have no TCP/IP details" [DOC][4624] |
| Identidade (Entra) | `sessionId` (claim `sid`) | todos os tokens derivados de **uma** autenticação interativa raiz (PRT, RT, cookie) [DOC][linkable] | — | no Graph o campo só existe em `beta` [DOC][signin-beta] [DOC][signin-v1]; gerado só em autenticação interativa [DOC][linkable] |
| Identidade (Entra) | `uniqueTokenIdentifier` (claim `uti`) | um token específico e as ações feitas com ele [DOC][linkable] | — | um por token; muda a cada emissão [DOC][linkable] |
| Identidade (Entra) | `correlationId` | — | tentativas do mesmo fluxo de sign-in | "based on parameters passed by a client, so Microsoft Entra ID can't guarantee its accuracy" [DOC][signin-details] |
| Identidade (Entra) | `originalRequestId` | primeiro pedido da sequência de autenticação [DOC][signin-beta] | — | só em `beta` [DOC][signin-beta] |
| Identidade (Entra) | DUSI no audit log | operação administrativa feita na sessão autenticada [DOC][linkable] | — | ausente em eventos de serviço e de fundo [DOC][linkable] |
| Identidade (Okta) | `authenticationContext.rootSessionId` | todas as sessões com a mesma raiz, até expirar ou sair [DOC][okta-query] [DOC][okta-root] | — | não cobre Workflows, Privileged Access e Access Requests [DOC][okta-root] |
| Identidade (Okta) | `authenticationContext.externalSessionId` | eventos da mesma sessão do usuário [DOC][okta-query] | — | muda depois de alguns eventos (ex.: ciclo de fator) [DOC][okta-root]; nulo em falha de login [DOC][okta-query] |
| Identidade (Okta) | `transaction.id` | eventos da mesma operação (um pedido aos servidores) [DOC][okta-query] | — | não é muitos-para-um com a sessão [DOC][okta-query] |
| Identidade (Okta) | `transaction.detail.requestApiTokenId` / `rootApiTokenId` | ações feitas com um token de API [DOC][okta-query] [DOC][okta-root] | — | retenção de 90 dias [DOC][okta-root] |
| Cloud (AWS) | `responseElements.credentials.accessKeyId` do `AssumeRole*` = `userIdentity.accessKeyId` das chamadas seguintes | as chamadas usaram as credenciais emitidas naquele `AssumeRole` [DOC][iam-ct] [INFERÊNCIA] | — | `accessKeyId` "might not be present, or might be displayed as an empty string" [DOC][ct-uid]; nas chamadas seguintes o log mostra "Role identity only (no user)" [DOC][iam-ct] |
| Cloud (AWS) | `sessionContext.sourceIdentity` | a identidade original que assumiu o papel, imutável na sessão e propagada no encadeamento [DOC][sourceid] | — | só se o administrador exigir; "AWS doesn't control the value" [DOC][sourceid]; não aparece quando um serviço age pela identidade [DOC][sourceid] |
| Cloud (AWS) | `sessionContext.sessionIssuer.arn` + `attributes.creationDate` | o papel emissor e o instante de emissão da sessão [DOC][ct-uid] | qual humano estava por trás | papéis compartilhados [INFERÊNCIA] |
| Cloud (AWS) | `signInSessionArn` | a sessão de sign-in, "more specifically than the principal ARN" [DOC][ct-uid] | — | opcional [DOC][ct-uid] |
| Cloud (AWS) | `sharedEventID` | o mesmo evento entregue a contas diferentes [DOC][ct-record] | — | só existe entre contas [DOC][ct-record] |
| Cloud (AWS) | `onBehalfOf` / `transactionContext` | o humano ou workload propagado (TIP, Identity Center) [DOC][ct-uid] | — | só com TIP configurado [DOC][ct-uid] |
| Rede | Zeek `uid` | a mesma conexão nos logs de transação do Zeek [DOC][zeek-conn] | — | só dentro do mesmo sensor [INFERÊNCIA] |
| Rede | Community ID | o mesmo 5-tupla em ferramentas diferentes (Zeek, Suricata) [DOC][communityid] | que é o mesmo fluxo em pontos diferentes da rede | colisão "not considered fatal"; a spec não trata NAT nem encapsulamento [DOC][communityid] |
| Rede | Sysmon 3 e 22 (`ProcessGuid` + IP/porta ou `QueryName`) | o processo que abriu a conexão ou fez a consulta DNS [DOC][sysmon] | — | o evento 3 vem desligado por padrão [DOC][sysmon] |
| Rede | IP de origem em logs de proxy, DNS, VPN, IdP | — | o host, que só uma tabela de lease (DHCP) com tempo resolve | "There's no definitive connection between an IP address and where the computer [...] is physically located" [DOC][signin-details]; o Kerberos registra `KRB_AP_ERR_BADADDR` quando NAT ou proxy muda o endereço [DOC][4769] |
| Aplicação | `trace_id` (Datadog) | o mesmo trace em logs e APM [DOC][dd-reserved] | — | depende de instrumentação [INFERÊNCIA] |
| Aplicação | Graph `RequestId`, `OperationId`, `ClientRequestId` | um pedido HTTP; o lote (`OperationId`) [DOC][graph-logs] | — | `ClientRequestId` é opcional e vem do cliente [DOC][graph-logs] |
| Aplicação | CloudTrail `requestID` / `eventID` | o pedido, gerado pelo serviço; o evento, gerado pelo CloudTrail [DOC][ct-record] | — | `requestID` é truncado primeiro em eventos de 1 MB [DOC][ct-record] |

#### A.2 Detalhes que mudam o desenho

1. **[DOC] O `ProcessGuid` existe para resolver o reuso de PID.** A página do Sysmon diz que o GUID permite
   "correlation of events even when Windows reuses process IDs" e que é "a unique value for this process across a
   domain to make event correlation easier". Diz também que cada evento traz "a session GUID [...] to allow
   correlation of events on same logon session". https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
   - [INFERÊNCIA] Sem Sysmon (ou EDR com ID de instância), uma árvore de processos montada só com 4688 é
     **correlação temporal** fora de uma janela curta e tem de ser rotulada como tal.
2. **[DOC] O Logon ID do Windows "can help you correlate this event with recent events that might contain the same
   Logon ID".** O 4624 é gerado "on the computer that was accessed, where the session was created". O 4688 traz
   `SubjectLogonId` (criador) e `TargetLogonId` (alvo) desde a versão 2, porque o principal do criador "is not
   always sufficient if the target context is different".
   https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624 ·
   https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688
   - [INFERÊNCIA] O join `4624.TargetLogonId → 4688.SubjectLogonId` precisa de `Computer` na chave e de uma
     janela que não cruze reboot. `0x3e7` (SYSTEM) é hub e nunca prova nada sozinho.
3. **[DOC] O `LogonGuid` é a única chave documentada que atravessa hosts no AD.** No 4769 (gerado "only on domain
   controllers"), ele serve para "correlate this event (on a domain controller) with other events (on the target
   computer for which the TGS was issued)", isto é, 4624, 4648 e 4964. "This parameter might not be captured", e
   então aparece zerado. https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769
   - [DOC] Desde a atualização de janeiro de 2025, o 4769 ganhou `RequestTicketHash` e `ResponseTicketHash` (mesma
     página).
   - [INFERÊNCIA] A cadeia "4648 no host de origem → 4769 no DC → 4624 tipo 3 no host de destino" fecha por mecanismo
     quando o `LogonGuid` está presente. Sem ele (NTLM, GUID zerado), o elo origem→destino é por IP e horário, o que
     é correlação entre entidades, não relação comprovada.
4. **[DOC] O tipo de logon carrega o mecanismo do acesso.** 3 = rede, 9 = `NewCredentials` ("cloned its current
   token and specified new credentials for outbound connections"), 10 = RDP, 11 = credencial em cache. O
   `Restricted Admin Mode` só é preenchido no tipo 10. `Transited Services` aparece em S4U (delegação). Página do 4624.
5. **[DOC] O Entra separa sessão, token e fluxo do cliente.** A claim `sid` "is generated when a user does
   interactive authentication" e é herdada por "all access tokens issued from these sources" (PRT, RT, cookie).
   A `uti` "is unique for every access token". As duas aparecem nos sign-in logs, no audit log (DUSI), nos logs do
   Exchange Online (`SessionId`/`AADSessionId`, `UniqueTokenId`), do SharePoint, do Teams e do Graph
   (`SessionId`, `SignInActivityId`). Não aparecem "on some aggregated log entries, or logs generated from
   background processes". https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-track-linkable-identifiers
   - [DOC] A doc do Graph traz o join pronto: `MicrosoftGraphActivityLogs` com a união das cinco tabelas de sign-in
     `on $left.SignInActivityId == $right.UniqueTokenIdentifier`, e avisa que "Activity logs from Microsoft
     applications might not all have matching sign-in log entries". A entrega leva até 30 min, às vezes 2 h.
     https://learn.microsoft.com/en-us/graph/microsoft-graph-activity-logs-overview
   - [DOC] O `correlationId` é "the request ID sent from the client" e "Microsoft Entra ID can't guarantee its
     accuracy". Um MFA vira várias linhas no Azure Monitor com o mesmo `correlationId`. O `TimeGenerated` é a
     ingestão, e o `CreatedDateTime` é o evento.
     https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-in-log-activity-details ·
     https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-1.0
   - [INFERÊNCIA] `sid` é a chave de **sessão** (equivale à sessão do usuário), `uti` é a chave de **token** e
     `correlationId` é só agrupamento de tentativas. Roubo de cookie ou de RT aparece como o mesmo `sid` em IP, ASN
     ou dispositivo diferentes, e isso é relação comprovada de sessão com anomalia de contexto.
6. **[DOC] O Okta tem três níveis: operação, sessão e raiz.** `transaction.id` "identifies events that have
   occurred together as part of an operation"; `externalSessionId` identifica a sessão; `rootSessionId` agrupa
   "events from all sessions that share a common root session". Uma falha de login tem `externalSessionId` nulo,
   porque "There's no session granted". https://developer.okta.com/docs/reference/system-log-query/
   - [DOC] O blog de segurança da Okta diz que o `rootSessionId` aparece quando o usuário "successfully validates
     their identity at primary authentication" e é "added to every user action up until the session expires or the
     user signs out", enquanto "some user actions result in creation of a new externalSessionId". Recomenda também
     "a sweep of actions by the IP address or actor in question" e consultar `not(authenticationContext.rootSessionId
     pr)` para não perder eventos sem raiz. https://sec.okta.com/articles/rootsessionidroottokenid/
7. **[DOC] No AWS, o elo entre a pessoa e a ação do papel é o `AssumeRole`, não a chamada seguinte.** A tabela do
   IAM diz que, para `AssumeRole`, `AssumeRoleWithSAML` e `AssumeRoleWithWebIdentity`, as chamadas posteriores
   registram "Role identity only (no user)". O `AssumeRole` registra `responseElements.credentials.accessKeyId`
   (ASIA…) mesmo sendo `readOnly`, "except `secretAccessKey`". https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html
   - [DOC] O `sourceIdentity` "persists when a role is used to assume another role" e "cannot be changed during the
     role session", mas só se o administrador o exigir com `sts:SetSourceIdentity`.
     https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_monitor.html
   - [DOC] O `principalId` de credencial temporária "includes the session name that is passed to the `AssumeRole`
     [...] call", e o `accessKeyId` "might not be present, or might be displayed as an empty string".
     https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html
   - [INFERÊNCIA] A cadeia de identidade no AWS se monta por um join de igualdade:
     `AssumeRole.responseElements.credentials.accessKeyId = evento.userIdentity.accessKeyId`, repetido a cada salto
     do encadeamento. `roleSessionName` e `sourceIdentity` confirmam. Sem `accessKeyId` (vazio), sobra
     `principalId` + `creationDate`, que é mais fraco.

#### A.3 Armadilhas transversais

- **Reuso de identificador.** PID (A.2.1), Logon ID por host e boot (A.2.2) e o `principalId` de papel, que
  repete o nome da sessão [DOC][ct-uid]. [INFERÊNCIA] Toda chave reutilizável entra no join com **escopo**
  (host, boot, conta) e **janela de validade**.
- **Valor nulo ou sentinela.** `LogonGuid` zerado [DOC][4624], `externalSessionId` nulo em falha [DOC][okta-query],
  `accessKeyId` vazio [DOC][ct-uid], PID −1 e GUID zero no eCAR do OpTC [FATO][optc-ecar]. [INFERÊNCIA] Um join que
  casa sentinelas cria arestas falsas em massa; o sentinela tem de virar "não observável" antes do join.
- **Chave fornecida pelo cliente.** `correlationId` do Entra [DOC][signin-details], `ClientRequestId` do Graph
  [DOC][graph-logs], `sourceIdentity` ("AWS doesn't control the value") [DOC][sourceid]. [INFERÊNCIA] Provam
  agrupamento declarado, não mecanismo do servidor.
- **Relógio.** O Sysmon grava em UTC [DOC][sysmon]. O `eventTime` do CloudTrail vem do host do endpoint da API, com
  NTP [DOC][ct-record]. O Okta avisa que "The persistence time may differ from the externally available published
  timestamp" [DOC][okta-query]. O Entra distingue `CreatedDateTime` e `TimeGenerated` [DOC][signin-details]. O
  Kerberos rejeita skew acima da tolerância da política (`KRB_AP_ERR_SKEW`) [DOC][4769]. [INFERÊNCIA] Ordenação entre
  fontes só é confiável dentro da tolerância estimada; dentro dela, "antes/depois" não prova causa.
- **NAT, proxy e VPN.** O IP do Entra não tem "definitive connection" com a localização [DOC][signin-details]; o
  Kerberos documenta `KRB_AP_ERR_BADADDR` por NAT ou proxy [DOC][4769]; a spec do Community ID não fala de NAT
  [DOC][communityid]. [INFERÊNCIA] IP compartilhado é hub, como conta de serviço; ligar dois eventos por IP é
  correlação entre entidades.
- **Tokens renovados.** No Entra, cada token novo tem `uti` novo e herda o `sid` [DOC][linkable]. No AWS, cada
  `AssumeRole` emite um `accessKeyId` novo [DOC][iam-ct]. No Okta, o `externalSessionId` pode mudar e o
  `rootSessionId` não [DOC][okta-root]. [INFERÊNCIA] O nó estável é a sessão raiz; tokens são nós filhos com
  arestas "emitido a partir de".
- **Cobertura parcial.** Sysmon 3 desligado por padrão [DOC][sysmon]; DUSI e linkable identifiers ausentes em
  eventos de fundo [DOC][linkable]; `sourceIdentity` ausente quando um serviço age [DOC][sourceid]. [INFERÊNCIA]
  Ausência da chave é lacuna de telemetria, não ausência de relação.

### B. Correspondência com UDM e com atributos do Datadog

#### B.1 Google SecOps (UDM)

1. **[DOC] O UDM tem lugar para identidade de instância e ancestralidade.** `Process.product_specific_process_id`
   ("A product specific process id"), `parent_process`, `Noun.process_ancestors` ("ordered from immediate ancestor
   (parent process) to root"), `Network.session_id`, `Network.parent_session_id`, `Network.community_id`,
   `Metadata.product_log_id` e os três timestamps (`event_timestamp`, `collected_timestamp`,
   `ingested_timestamp`). `parent_pid` está "Deprecated: use parent_process.pid".
   https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list
2. **[DOC] O tipo de logon do Windows tem enum próprio.** `Authentication.Mechanism` lista `INTERACTIVE`,
   `NETWORK`, `BATCH`, `SERVICE`, `UNLOCK`, `NETWORK_CLEAR_TEXT`, `NEW_CREDENTIALS`, `REMOTE_INTERACTIVE`,
   `CACHED_INTERACTIVE`, `CACHED_REMOTE_INTERACTIVE` e `CACHED_UNLOCK`, que são os tipos do 4624. Mesma página.
3. **[DOC] O parser `WINDOWS_SYSMON` preserva o GUID com prefixo.** `ProcessGuid` vai para
   `target.process.product_specific_process_id` nos eventos 1, 17, 18, 24 e 25 e para `principal.process.…` nos
   demais, com prefixo `SYSMON:`. `ParentProcessGuid` vai para `principal.process.product_specific_process_id` no
   evento 1, porque o principal do evento 1 é o pai. `SourceProcessGUID`/`TargetProcessGUID` (8 e 10) vão para
   `principal`/`target`. `LogonId` vai para `principal.network.session_id`, e `LogonGuid` para
   `additional.fields`. `EventRecordID` vai para `metadata.product_log_id`. A versão suportada é a 13.24.
   https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon
4. **[DOC] O parser `WINEVTLOG` põe o Logon ID em rótulos, não em `session_id`.** No 4624, `TargetLogonId` vai para
   `target.labels` e `additional.fields`, `SubjectLogonId` para `principal.labels`, `LogonType` para
   `extensions.auth.mechanism`, `LogonGuid` para `additional.fields`, `TargetLinkedLogonId` para `about.labels` e
   `IpAddress` para `principal.ip`. No 4688 (versão 0), `NewProcessId` vai para `target.process.pid` e
   `TargetLogonId` para `target.labels`. No 4769, `LogonGuid` vai para `additional.fields`.
   https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/winevtlog
   - [INFERÊNCIA] O mesmo Logon ID mora em `principal.network.session_id` quando vem do Sysmon e em
     `target.labels`/`principal.labels` quando vem do Security log. Um join "por sessão" no UDM tem de normalizar
     os dois caminhos e o prefixo `SYSMON:`, senão perde a aresta e produz um falso "não observado" (o mesmo risco
     de T2 Q5 citado em hunting-analytics B10).
5. **[DOC] O *aliasing* de EDR do SecOps só vem do `CS_EDR`.** "EDR mapping fields are derived exclusively from the
   `CS_EDR` log type", e o DHCP liga hostname, IP e MAC. A página não dá janela de validade.
   https://docs.cloud.google.com/chronicle/docs/event-processing/aliasing-overview
6. **Lacuna.** Não localizei a tabela de mapeamento dos parsers de Entra ID, Okta e CloudTrail para UDM (onde vão
   `sessionId`, `uniqueTokenIdentifier`, `rootSessionId`, `accessKeyId`, `sourceIdentity`). Fica para conferir na
   página de cada parser antes de qualquer regra.

#### B.2 Datadog

1. **[DOC] Os atributos reservados são poucos e não carregam identidade de sessão.** `host`, `source`, `status`,
   `service`, `trace_id` e `message`; o `trace_id` "is used to correlate your traces with other data, including
   logs". https://docs.datadoghq.com/logs/log_configuration/attributes_naming_convention/ ·
   https://docs.datadoghq.com/standard-attributes/
2. **[DOC] Os atributos padrão cobrem rede e usuário, não processo nem sessão de logon.** `network.client.ip`
   ("the client that initiated the inbound connection"), `network.destination.ip`, `usr.id`, `usr.name`,
   `evt.name` ("The shared name across events generated by the same activity"), `evt.outcome`,
   `http.request_id`. Os `session.id` e `view.id` da lista estão ao lado de atributos de RUM (sessão de navegador)
   [INFERÊNCIA: pela posição na página]. https://docs.datadoghq.com/standard-attributes/
3. **[FATO] O pipeline OCSF do Sysmon no Datadog preserva os GUIDs.** O
   `microsoft_sysmon/assets/logs/microsoft-sysmon.yaml` do `DataDog/integrations-core` mapeia `ProcessGuid` para
   `ocsf.process.cpid` e `ocsf.actor.process.cpid`, `ParentProcessGuid` para `ocsf.process.parent_process.cpid`,
   `SourceProcessGUID` para `ocsf.actor.process.cpid`, `TargetProcessGuid` para `ocsf.process.cpid`, `LogonGuid`
   para `ocsf.actor.session.uuid` e `EventRecordID` para `ocsf.metadata.uid`.
   https://github.com/DataDog/integrations-core/blob/master/microsoft_sysmon/assets/logs/microsoft-sysmon.yaml
4. **[DOC] O OCSF é automático só para algumas integrações.** A lista inclui Okta, AWS CloudTrail, Azure Security,
   Microsoft 365, Microsoft Graph, Microsoft Sysmon e Windows Event Logs, e "All OCSF values are contained in the
   dedicated `OCSF` attribute". Entra ID não aparece com esse nome.
   https://docs.datadoghq.com/security/cloud_siem/ingest_and_enrich/open_cybersecurity_schema_framework/
5. **[DOC] As regras OOTB usam os caminhos brutos do fornecedor.** A regra de sequestro de sessão do Okta agrupa
   por e-mail e `@authenticationContext.externalSessionId` e compara o hash do dispositivo; regras de CloudTrail
   usam `@userIdentity.arn` e `@userIdentity.sessionContext.assumedRoot`.
   https://docs.datadoghq.com/security/default_rules/def-000-53o/ ·
   https://docs.datadoghq.com/security/default_rules/aws-cloudtrail-root-account-activity
   - [INFERÊNCIA] No Datadog, a chave de mecanismo existe em dois lugares: o atributo bruto (`@userIdentity.…`,
     `@authenticationContext.…`, `@Event.EventData.Data.ProcessGuid`) e a cópia OCSF. O adaptador precisa saber qual
     está populado por fonte.

#### B.3 Tabela de correspondência

| Chave | UDM (SecOps) | Datadog | Fonte |
|---|---|---|---|
| Sysmon `ProcessGuid` | `principal/target.process.product_specific_process_id` (`SYSMON:` + GUID, lado depende do evento) | `ocsf.process.cpid` / `ocsf.actor.process.cpid` | [DOC][secops-sysmon] [FATO][dd-sysmon] |
| Sysmon `ParentProcessGuid` | `principal.process.product_specific_process_id` (evento 1) | `ocsf.process.parent_process.cpid` | idem |
| Sysmon `LogonGuid` | `additional.fields[LogonGuid]` | `ocsf.actor.session.uuid` | idem |
| Sysmon `LogonId` | `principal.network.session_id` | não localizado | [DOC][secops-sysmon] |
| 4624 `TargetLogonId` | `target.labels` + `additional.fields` | não verificado (pipeline do Windows Event Log não lido) | [DOC][secops-winevt] |
| 4624 `LogonType` | `extensions.auth.mechanism` (enum `Mechanism`) | não verificado | [DOC][secops-winevt] [DOC][udm] |
| 4624/4769 `LogonGuid` | `additional.fields` | não verificado | [DOC][secops-winevt] |
| `EventRecordID` | `metadata.product_log_id` | `ocsf.metadata.uid` | [DOC][secops-sysmon] [FATO][dd-sysmon] |
| Fluxo de rede | `network.community_id`, `network.session_id`, `network.parent_session_id` | `network.client.ip`/`network.destination.ip` (sem ID de fluxo padrão localizado) | [DOC][udm] [DOC][dd-std] |
| Entra `sessionId`/`uti`, Okta `rootSessionId`, AWS `accessKeyId`/`sourceIdentity` | não verificado (lacuna B.1.6) | atributos brutos `@…` do fornecedor; cópia OCSF não verificada | [DOC][dd-okta-rule] |
| Trace de aplicação | — | `trace_id` (reservado) | [DOC][dd-reserved] |

### C. Técnicas de proveniência operacionalizáveis com SIEM e tabelas

#### C.1 Backtracking e forward tracking

1. **[FATO] O BackTracker define a dependência como (origem, destino, intervalo de tempo).** "A dependency
   relationship is specified by three parts: a source object, a sink object, and a time interval", e o tempo corta
   dependências falsas: "a process that reads a file at time 10 does not depend on writes to the file that occur
   after time 10". Os objetos são processos, arquivos e nomes de arquivo, e as arestas são processo/processo,
   processo/arquivo e processo/nome. King e Chen, "Backtracking Intrusions", SOSP 2003.
   https://web.eecs.umich.edu/~pmchen/papers/king03_1.pdf
2. **[FATO] Sem filtro o grafo já é grande demais.** Num ataque real, o log de 24 h tinha 155.344 objetos e
   1.204.166 eventos. O grafo sem filtro ficou com 5.281 objetos e 9.825 eventos, e só esconder arquivos lidos e
   nunca escritos o levou a 575 objetos e 1.014 eventos. O ruído vinha de arquivos compartilhados
   (`/var/run/utmp`, `/etc/mtab`, `.bash_history`) e de processos auxiliares. Os autores avisam que "filtering these
   out may accidentally hide important sequences of events". Mesmo artigo.
3. **[FATO] O forward tracking é mais perigoso que o backtracking.** Os autores dizem que "an intruder can easily
   cause an explosion of the dependency graph to include all files and processes" quando se rastreia para frente.
   Mesmo artigo, seção final.
   - [INFERÊNCIA] O análogo em SIEM é direto. Backtracking: do evento semente, buscar pais por `ParentProcessGuid`,
     a sessão por `LogonId`/`LogonGuid`, o token por `sid`/`uti` ou `accessKeyId`, sempre com `t_aresta ≤ t_filho`.
     Forward tracking: filhos, conexões, logins de saída e chamadas de API **depois** da semente, com orçamento de
     nós, porque é aí que o grafo explode.

#### C.2 Poda e priorização

| Técnica | Ideia central (fonte) | Entrada | Operacionalizável em tabelas? |
|---|---|---|---|
| NoDoze (NDSS 2019) | pontua cada evento "based on the frequency" histórica e propaga a pontuação "along the edges of the graph using a novel network diffusion algorithm"; reduziu falsos alarmes em 86% e o grafo verdadeiro fica "2 orders of magnitude smaller" [FATO][nodoze] | grafo de dependência do alerta + base histórica de frequência por tipo de aresta | **Sim.** Frequência de `(pai_imagem, filho_imagem)`, `(processo, domínio)`, `(usuário, host)` é `GROUP BY` sobre a base; a difusão é iteração sobre o ego-grafo [INFERÊNCIA] |
| DEPIMPACT (USENIX Sec 2022) | pesa cada aresta por tempo, volume de dados e grau, normaliza localmente, propaga o impacto do POI **para trás** até os nós de entrada e faz forward a partir dos mais bem ranqueados; ~1.000.000 arestas viram ~234 [FATO][depimpact] | eventos com volume de dados por aresta | **Parcial.** Tempo e grau existem em qualquer SIEM; volume por aresta existe em rede (bytes) e raramente em arquivo [INFERÊNCIA] |
| HOLMES (IEEE S&P 2019) | casa eventos com especificações de TTP, monta um *high-level scenario graph* (HSG) cujos nós são TTPs e cujas arestas são fluxos de informação, e pesa a dependência pela *ancestral cover* mínima; 10 M de registros viraram um HSG de 16 nós [FATO][holmes] | auditd, DTrace ou ETW; confia no kernel ("non-compromised kernel") [FATO][holmes] | **Parcial.** O HSG sobre detecções (Sigma, regras do SIEM) com arestas por `ProcessGuid`/sessão é factível; a *ancestral cover* exige grafo de fluxo de arquivo completo [INFERÊNCIA] |
| SLEUTH (USENIX Sec 2017) | grafo de dependência em memória com propagação de *tags* para "source identification and impact analysis" [FATO][sleuth] | dados de auditoria COTS (Windows, FreeBSD, Linux) [FATO][sleuth] | **Pouco.** Tags de confiança dependem de ver cada leitura e escrita [INFERÊNCIA] |
| ATLAS (USENIX Sec 2021) | combina "causality analysis, natural language processing, and machine learning" para achar os nós da sequência que contribuem para o ataque; 91,06% de precisão e 97,29% de recall em 10 ataques [FATO][atlas] | logs de auditoria de prateleira + treino por ataque | **Não como dependência.** Exige treino e modelo [INFERÊNCIA] |
| RapSheet (IEEE S&P 2020) | *tactical provenance graph* cujos nós são **alertas do EDR**, ordenados por tática; um *skeleton graph* reduz a retenção em até 87% [DOC][rapsheet] | alertas do EDR (Symantec) + ligação causal entre eles | **Sim**, e é o mais próximo do harness: grafo de detecções ligadas por mecanismo [INFERÊNCIA] |

Fontes da tabela: https://www.ndss-symposium.org/ndss-paper/nodoze-combatting-threat-alert-fatigue-with-automated-provenance-triage/ ·
https://www.usenix.org/conference/usenixsecurity22/presentation/fang · https://arxiv.org/abs/1810.01594 ·
https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/hossain ·
https://www.usenix.org/conference/usenixsecurity21/presentation/alsaheel ·
https://sts.cs.illinois.edu/papers/paper/TacticalProvenanceAn20200518.html

#### C.3 O que muda quando a fonte é EDR ou SIEM, e não o kernel

1. **[FATO] Quase toda a literatura de proveniência parte de syscall.** "Nearly all of the provenance security
   literature builds on system call audit logs", mas "in practice organizations do not directly record, analyze, and
   retain system call (syscall) logs". O RapSheet era, até 2026, "the only provenance application demonstrated to be
   effective on EDR telemetry". Liu et al., "How to Effectively Trace Provenance on Windows Endpoint Detection &
   Response Telemetry", PRISM 2026 (workshop do NDSS). https://dev.ndss-symposium.org/wp-content/uploads/prism2026-12.pdf
2. **[FATO] Em telemetria de EDR, a aresta de acesso a dado vira um intervalo aberto.** Um evento de acesso a
   arquivo no instante *t* implica fluxo possível "at any point in the future so long as the associate process(es)
   is still alive"; o intervalo só fecha em `[t,u]` quando chega o fim do processo em *u*. Com o timestamp
   instantâneo, o forward tracing funcionou, mas o backward tracing "was unsuccessful because the naive tracing
   algorithm was unable to identify true causal dependencies". Mesmo artigo.
3. **[FATO] Windows multiplica a explosão.** No mesmo ataque (CARBANAKv2), o grafo do servidor Linux teve 33 vértices
   e 53 arestas, e o do controlador de domínio Windows 3.173 vértices e 6.360 arestas. Quatro heurísticas de
   conhecimento de domínio (fluxo de serviços e IPC, agrupamento de chaves de registro) reduziram a complexidade em até
   98%. O CrowdStrike tem 58 eventos `*FileWritten` e "does not appear to have a corresponding read event", e os
   autores acham que "analysis may still be possible in Crowdstrike via the process tree". Mesmo artigo.
4. **[FATO] A indústria aponta custo, não precisão, como gargalo.** Entrevistas com gestores de segurança acharam
   três lacunas entre academia e indústria: "overlooking client-side overhead", "imbalanced alarm triage cost and
   interpretation cost" e "excessive server-side memory consumption". Dong et al., "Are we there yet? An Industrial
   Viewpoint on Provenance-based Endpoint Detection and Response Tools", arXiv 2307.08349 (2023).
   https://arxiv.org/abs/2307.08349
5. **[INFERÊNCIA] Divisão prática.**
   - **Operacionalizável com SIEM:** árvore de processos por GUID; sessão por Logon ID e `LogonGuid`; cadeia de
     identidade por `sid`/`uti`, `rootSessionId` e `accessKeyId`; processo→rede por Sysmon 3/22; backtracking e
     forward tracking por janela sobre essas arestas; priorização por raridade (NoDoze); grafo de detecções
     (RapSheet, HSG do HOLMES sem *ancestral cover*).
   - **Exige proveniência de kernel ou EDR de alta fidelidade:** fluxo arquivo→processo (quem leu o que o atacante
     escreveu), IPC, memória compartilhada, *tags* de confiança (SLEUTH), *ancestral cover* do HOLMES e volume de
     dados por aresta de arquivo (DEPIMPACT). Sem leitura de arquivo, "o processo B usou o arquivo que A gravou" é
     correlação por nome de arquivo e tempo, não relação comprovada.

### D. Movimentação lateral, cadeias de identidade e attack path

#### D.1 Sinais e joins típicos

| Salto | Join | Estado epistêmico quando o join fecha | Fonte |
|---|---|---|---|
| credencial explícita na origem → ticket no DC → logon no destino | `4648.LogonGuid = 4769.LogonGuid = 4624.LogonGuid` | relação comprovada | [DOC][4624] [DOC][4769] |
| logon no destino → processos dele | `4624.TargetLogonId = 4688.SubjectLogonId` ou `= Sysmon.LogonId`, mesmo `Computer`, mesmo boot | relação comprovada | [DOC][4624] [DOC][4688] [DOC][sysmon] |
| processo → filho | `Sysmon 1: ParentProcessGuid → ProcessGuid` | relação comprovada | [DOC][sysmon] |
| processo na origem → conexão de saída | `Sysmon 3.ProcessGuid` + IP/porta de destino | relação comprovada no host; o elo com o logon no destino é por IP/porta/tempo | [DOC][sysmon] [INFERÊNCIA] |
| conexão de saída → logon no destino | `Sysmon 3 (DestinationIp, SourcePort) ≈ 4624 (IpAddress, IpPort)` | correlação entre entidades (NTLM não traz TCP/IP no 4624) | [DOC][4624] [INFERÊNCIA] |
| sign-in → ações na nuvem M365 | `SigninLogs.UniqueTokenIdentifier = MicrosoftGraphActivityLogs.SignInActivityId`; `sid` nos logs do EXO/SPO/Teams | relação comprovada | [DOC][graph-logs] [DOC][linkable] |
| sign-in → ação administrativa no Entra | DUSI do sign-in = DUSI do audit log | relação comprovada | [DOC][linkable] |
| sessão Okta → eventos | `rootSessionId`, depois `externalSessionId`, depois `transaction.id` | relação comprovada | [DOC][okta-query] |
| federação/IdP → papel AWS | `AssumeRoleWithSAML/WebIdentity` (SAML `NameID`, `sub`, `sourceIdentity`) → `accessKeyId` emitido | relação comprovada se `sourceIdentity` ou TIP estiverem ligados; senão, sessão do papel sem pessoa | [DOC][iam-ct] [DOC][sourceid] [DOC][ct-uid] |
| papel → papel (encadeamento) | `AssumeRole` feito com o `accessKeyId` anterior; `sourceIdentity` persiste | relação comprovada | [DOC][iam-ct] [DOC][sourceid] |
| conta → conta | `sharedEventID` | relação comprovada (mesmo evento) | [DOC][ct-record] |

- [DOC] O Hopper detecta movimentação lateral "based on commonly available enterprise logs": monta "a graph of login
  activity among internal machines" e infere "the broader path(s) of movement that each login belongs to" e "the
  causal user responsible for performing the logins". https://www.usenix.org/conference/usenixsecurity21/presentation/ho
  - [INFERÊNCIA] É a prova de que um grafo de logins sem kernel já sustenta caminhos de movimentação. O "usuário
    causal" do Hopper é inferido; com `LogonGuid` e Logon ID ele vira relação comprovada em parte dos saltos.

#### D.2 Grafo de sessão [INFERÊNCIA]

O que as fontes sustentam como modelo mínimo de nós e arestas, sem decidir formato:

- **Nós:** host (com boot), sessão de logon Windows (`host, LogonId`), sessão Kerberos (`LogonGuid`), processo
  (`ProcessGuid` ou `host, PID, janela`), sessão de IdP (`sid`, `rootSessionId`), token (`uti`, `accessKeyId`),
  papel/conta de nuvem, fluxo de rede (`community_id` ou `uid` do Zeek).
- **Arestas com mecanismo:** `criou` (pai→filho), `rodou_em` (processo→sessão), `autenticou_via` (sessão→Kerberos),
  `emitiu` (sessão raiz→token), `assumiu` (token→papel→token), `conectou` (processo→fluxo), `mesmo_evento`
  (`sharedEventID`).
- **Arestas sem mecanismo** (correlação temporal ou entre entidades): mesmo IP, mesmo usuário em hosts diferentes,
  proximidade de tempo. As fontes de A.3 mostram por que elas não provam causa.
- **Hubs** a tratar à parte: `SYSTEM`/`0x3e7`, contas de serviço, IP de NAT/proxy, `explorer.exe`, `svchost.exe`,
  serviços Windows de IPC (PRISM 2026, C.3).

#### D.3 Attack path potencial (BloodHound) × caminho observado

1. **[DOC] O BloodHound modela relações possíveis, e a própria documentação marca o limite.** A aresta `HasSession`
   é Computer→User; "A session does not guarantee credential material is present, only possible", e "User sessions
   can be short lived and only represent the sessions that were present at the time of collection". A exploração
   exige "administrative access on the computer" e uma sessão que não seja de rede.
   https://bloodhound.specterops.io/resources/edges/has-session
2. **[DOC] O CE serve para "identify, test, and validate attack path risk"; o Enterprise, para "continuously
   monitor, prioritize, and eliminate".** O OpenGraph (v8.0) estende o grafo "beyond Active Directory and Entra ID".
   https://bloodhound.specterops.io/get-started/introduction
3. **[FATO] Licenças.** BloodHound CE: Apache-2.0. SharpHound (coletor C#): GPL-3.0. BloodHound.py (coletor
   Python): MIT. https://github.com/SpecterOps/BloodHound · https://github.com/SpecterOps/SharpHound ·
   https://github.com/dirkjanm/BloodHound.py
   - [INFERÊNCIA] Os coletores consultam o AD ativamente. Pelo `AGENTS.md`, isso é coleta ativa contra ativo próprio e
     precisa de base de autorização. O harness pode **consumir** um export do BloodHound fornecido pelo operador sem
     coletar.
4. **[INFERÊNCIA] Os dois grafos respondem perguntas diferentes.** O grafo do BloodHound responde "aonde este
   principal **poderia** chegar" (alcance, blast radius potencial). O grafo de sessão de D.2 responde "aonde ele
   **chegou**" (escopo observado). Uma aresta do BloodHound sem evento correspondente é hipótese de pivô para hunt
   prospectivo, não evidência. O `HasSession` é o ponto de contato: é um logon observado num instante, que dá para
   confirmar com o 4624 do mesmo par usuário-host.

### E. Escopo de comprometimento e blast radius em DFIR

1. **[DOC] O NIST SP 800-61r3 (abril de 2025) separa sequência, magnitude e alcance.** Ele substitui a r2 de 2012 e
   se organiza como perfil do CSF 2.0. https://csrc.nist.gov/pubs/sp/800/61/r3/final
   - RS.AN-03: "Determine the sequence of events that have occurred during the incident and which assets and
     resources were involved in each of those events", e "find the underlying or systemic root causes".
   - RS.AN-08: "An incident's magnitude is estimated and validated". A nota diz que isso "is often one of the most
     challenging aspects of incident response" e recomenda "Look for indicators of compromise, evidence of
     persistence, and other signs of an incident on both the assets known to be targeted and other potential
     targets". Fazer isso de forma superficial "may cause underestimation of the incident's magnitude, thus allowing
     the incident to continue indefinitely on other targets".
   - DE.AE-04: "Estimate the impact and scope of adverse events through automated (e.g., SIEM, SOAR) and/or manual
     means, and review and refine the estimates".
   - RS.AN-06 e RS.AN-07 pedem preservar "integrity and provenance" das ações da investigação e dos dados coletados.
   - RC.RP, nota N2: quando "the full scope of their tactics is not revealed", pode ser preciso substituir o hardware
     de todos os sistemas comprometidos.
   https://nvlpubs.nist.gov/nistpubs/specialpublications/nist.sp.800-61r3.pdf
2. **[DOC] O playbook da CISA dá o critério de parada.** "Determine Investigation Scope": identificar "the type of
   access, the extent to which assets have been affected, the level of privilege attained by the adversary, and the
   operational or informational impact". "Validate and Refine Investigation Scope": identificar "additional
   potentially impacted systems, devices, and associated accounts"; "In this way, an incident is scoped over time".
   O passo 4m pede "Assess access (depth & breadth)", incluindo "All compromised systems, users, services, and
   networks". A condição de término da análise técnica (4d) é: "the incident has been verified, the scope has been
   determined, the method(s) of persistent access to the network has/have been identified, the impact has been
   assessed, a hypothesis for the narrative of exploitation has been cultivated (TTPs & IOCs), and all stakeholders
   are proceeding with a common operating picture". Na contenção e na erradicação, achado novo manda "return to
   technical analysis (Step 4) to re-scope the incident" (7m, 8l).
   *Federal Government Cybersecurity Incident and Vulnerability Response Playbooks*, CISA, novembro de 2021.
   https://www.cisa.gov/sites/default/files/2024-08/Federal_Government_Cybersecurity_Incident_and_Vulnerability_Response_Playbooks_508C.pdf
3. **[DOC] O alerta conjunto AA20-245A lista os erros de escopo.** "Mitigating the affected systems before responders
   can protect and recover data", ações que "can tip off the adversary", "Only fixing the symptoms, not the root
   cause", e a recomendação de que "Credential resets need to be done to strategically ensure that all the
   compromised accounts and devices are included". Entre os artefatos de host está "Parent-Child Process Trees".
   https://www.cisa.gov/news-events/cybersecurity-advisories/aa20-245a
4. **[DOC] O SANS FOR508 trata escopo como etapa própria.** "Identification/Scoping: Proper scoping of an incident and
   detecting all compromised systems in the enterprise", "Assess scope and impact, including data accessed, stolen,
   or changed" e "Work backward through the timeline evidence to identify potential root cause".
   https://www.sans.org/cyber-security-courses/advanced-incident-response-threat-hunting-training/
5. **[INFERÊNCIA] Observado × potencial, nos termos das fontes.**
   - **Escopo observado:** o conjunto de hosts, contas, sessões, tokens, papéis e dados com evidência de uso pelo
     adversário (RS.AN-03, "which assets and resources were involved"; CISA 4m). Cresce por forward tracking a partir
     de cada nó confirmado.
   - **Blast radius potencial:** o que as credenciais e acessos obtidos **permitiriam** alcançar (CISA "level of
     privilege attained"; grafo do BloodHound; políticas IAM). Não é evidência de comprometimento, mas define onde
     procurar ("other potential targets", RS.AN-08) e o que rotacionar (AA20-245A).
   - A diferença entre os dois é a fila de hunts prospectivos. Cada nó do potencial sem telemetria vira lacuna
     ("não observável"), não "limpo".
6. **[INFERÊNCIA] Critério de "escopo fechado" que as fontes sustentam.** Adaptando a condição 4d da CISA e o RS.AN-08
   do NIST: (a) cada nó do escopo observado tem a aresta de entrada explicada por mecanismo ou marcada como lacuna;
   (b) o forward tracking de cada nó confirmado foi feito até a janela atual sem achado novo; (c) os mecanismos de
   persistência foram identificados; (d) os alvos potenciais foram varridos com os IOCs e TTPs do caso, e os que não
   têm telemetria estão listados; (e) achado novo reabre o escopo (CISA 7m, 8l). "Fechado" quer dizer "fechado dado
   o que é observável", com as lacunas nomeadas.

### F. Datasets com cadeia de ataque e gabarito (delta sobre `fixtures-mocks`)

| Dataset | Licença | Chaves de mecanismo preservadas | Gabarito | Serve para avaliar |
|---|---|---|---|---|
| DARPA OpTC | domínio público [FATO][optc] | eCAR: `objectID` e `actorID` (UUID do objeto e do ator), `pid`, `ppid`, `tid`, `principal`; `ecar-bro` traz o `bro-id` do fluxo "enabling one to pivot between endpoint and network data" [FATO][optc] [FATO][optc-ecar] | PDF do red team (`OpTCRedTeamGroundTruth.pdf`) [FATO][optc] | reconstrução endpoint↔rede por mecanismo em escala; errata cita "Duplicate Process Objects" [FATO][optc-errata] |
| DARPA TC Engagement 5 | domínio público [FATO][tc] | proveniência de kernel (CDM) por performer TA1 (cadets, clearscope, fivedirections, marple, theia, trace) [FATO][tc] | anotações do TA3 "identifying attack events" [FATO][tc] | o teto (proveniência completa); não representa SIEM [INFERÊNCIA] |
| ATLASv2 | **não encontrada** (só a do artigo, CC BY 4.0) [DOC][atlasv2] | Windows Security Auditing + Sysmon + Carbon Black Cloud, com usuários reais como ruído [DOC][atlasv2] | por `EventRecordID` no Security log (segundo busca, não conferido) | 10 ataques com Sysmon e 4624/4688, o mais próximo de SIEM corporativo; licença a verificar [INFERÊNCIA] |
| CARBANAKv2 | não verificada | Carbon Black, Windows e Linux, 3 semanas [FATO][prism] | rotulagem semiautomática com REAPr adaptado [FATO][prism] | backward tracing em EDR; disponibilidade não confirmada |
| OTRF APT29 day1/day2 | MIT [FATO][secdatasets] | Sysmon (73,4% do day1) + Security + PowerShell + WMI [FATO][apt29] | passos do plano de emulação do ATT&CK Evaluations (Apache-2.0) [FATO][apt29] [FATO][arsenal] | cadeia multi-host Windows com `ProcessGuid` e Logon ID; gabarito por passo, não por evento |
| LANL 2015 | CC0 [FATO][lanl] | `auth.txt`: usuário e computador de origem e destino, tipo de autenticação, tipo de logon, orientação, sucesso [FATO][lanl] | `redteam.txt`: "specific events taken from the authentication data" (tempo, usuário, origem, destino) [FATO][lanl] | movimentação lateral por grafo de logins (o caso Hopper); sem Logon ID nem processo |
| `splunk/attack_data`, EVTX-ATTACK-SAMPLES | Apache-2.0; GPL-3.0 (`fixtures-mocks` C) | Sysmon/Security por técnica | por arquivo ou técnica | elos isolados (um salto), não cadeia |
| AIT-LDS v2.0 | CC BY-NC-SA 4.0 (`fixtures-mocks` C) | logs de servidor Linux e rede | por linha | cadeia multi-etapa em logs de servidor; sem processo Windows |

Fontes: https://github.com/FiveDirections/OpTC-data · https://github.com/darpa-i2o/Transparent-Computing ·
https://arxiv.org/abs/2401.01341 · https://github.com/OTRF/Security-Datasets/tree/master/datasets/compound/apt29 ·
https://github.com/mitre-attack/attack-arsenal · https://csr.lanl.gov/data/cyber1/

- [INFERÊNCIA] Nenhum dataset aberto tem gabarito **por aresta**. OpTC e TC dão a narrativa do red team; ATLASv2 e
  LANL dão eventos maliciosos; APT29 dá passos. Medir reconstrução de cadeia exige derivar o gabarito de arestas a
  partir dessas listas (como o REAPr faz para TC), e o PRISM 2026 mostra que a derivação falha em Windows sem
  heurísticas de domínio (C.3).
- [INFERÊNCIA] Para Entra, Okta e CloudTrail não achei dataset aberto com cadeia de sessão e gabarito. O
  `attack_data` traz amostras brutas por técnica (`fixtures-mocks` C); a cadeia teria de ser montada à mão.

### G. Ferramentas abertas de referência

Licenças pela API do GitHub ou pelo arquivo `LICENSE`, conferidas em 2026-11-27.

| Ferramenta | Licença | Papel para cadeia de ataque | Dependência Python leve? |
|---|---|---|---|
| networkx | BSD-3-Clause [FATO][nx] | grafo em memória, `ancestors`/`descendants`, componentes | **Sim** (Python puro) |
| rustworkx | Apache-2.0 [FATO][rx] | mesmas operações, núcleo em Rust | Sim (wheels binárias) |
| python-igraph | GPL-2.0 [FATO][igraph] | algoritmos de grafo rápidos | Leve, mas copyleft [INFERÊNCIA] |
| DuckDB | MIT [FATO][duckdb] | tabelas de eventos e CTE recursiva para ancestralidade | **Sim** |
| DuckPGQ | MIT [FATO][duckpgq] | SQL/PGQ e algoritmos de grafo dentro do DuckDB | extensão *community* (hunting-analytics B9) |
| Kùzu | MIT, **arquivado** em 2025-10 [FATO][kuzu] | banco de grafo embutido | Não (projeto parado) |
| python-evtx | Apache-2.0 [FATO][pyevtx] | parser de EVTX em Python puro | Sim |
| evtx (Rust) | Apache-2.0 na API [FATO][evtx] | parser rápido de EVTX | binário/CLI |
| pySigma | LGPL-2.1 [FATO][pysigma] | regras como nós de detecção (estilo HSG/RapSheet) | Sim |
| Plaso | Apache-2.0 [FATO][plaso] | super timeline | Não (muitas dependências) [INFERÊNCIA] |
| Timesketch | Apache-2.0 [FATO][ts] | timeline colaborativa; o plugin `WinLogins` liga **usuário→computador** por `logon_type`, sem host de origem nem Logon ID [FATO][ts-winlogins] | Não (servidor) |
| Hayabusa | AGPL-3.0 [FATO][hayabusa] | timeline e caça Sigma em EVTX | Não (binário; AGPL) |
| Chainsaw | GPL-3.0 [FATO][chainsaw] | busca e caça em artefatos Windows | Não (binário) |
| Zircolite | LGPL-3.0 [FATO][zircolite] | Sigma sobre EVTX, auditd e Sysmon Linux | CLI Python |
| Velociraptor | AGPL-3.0 [FATO][velo] | coleta e consulta DFIR em endpoint | Não (agente/servidor; coleta ativa) |
| BloodHound CE | Apache-2.0 [FATO][bh] | grafo de attack path potencial | Não (servidor); dá para ler o export JSON [INFERÊNCIA] |
| ATLAS (código) | Apache-2.0 [FATO][atlas-code] | referência de investigação por sequência | Não (modelo e treino) |
| DepImpact (código) | sem licença [FATO][depimpact-code] | referência do algoritmo | Não redistribuível |
| Attack Flow (CTID) | Apache-2.0 [FATO][attackflow] | formato de fluxo de ataque (insumo para #35) | esquema JSON |

- [INFERÊNCIA] Como dependência Python leve, sobram networkx ou rustworkx, DuckDB, python-evtx e pySigma. O resto é
  referência de comportamento ou ferramenta externa que o operador roda, com licença copyleft forte (AGPL em
  Hayabusa e Velociraptor) que pesa se o harness for distribuído.

## Implicações para o harness

Todas são **[INFERÊNCIA]**. Não decido por #37; listo o que muda no espaço de opções.

1. **A aresta precisa carregar o mecanismo, não só o tipo.** As fontes de A e D permitem rotular cada aresta pelo
   identificador que a fechou (`ProcessGuid`, `LogonGuid`, `sid`, `accessKeyId`, `sharedEventID`) ou pela ausência
   dele (IP, usuário, tempo). Isso mapeia direto nos estados "relação comprovada", "correlação entre entidades" e
   "correlação temporal" que #37 lista.
2. **Toda chave reutilizável entra com escopo e validade.** PID (host + janela), Logon ID (host + boot), IP (lease),
   `principalId` (conta + sessão). Um catálogo de chaves por fonte com `escopo`, `validade`, `sentinelas` e
   `quem_gera` (servidor ou cliente) resolveria isso no código, sem o LLM ter de lembrar.
3. **O join depende da plataforma.** No SecOps, o Logon ID do Sysmon e o do Security log vão para campos UDM
   diferentes (B.1.4), e o parser de Entra, Okta e CloudTrail não foi verificado. No Datadog, a chave existe bruta e
   em OCSF (B.2). O adaptador de cada plataforma precisaria expor o mesmo "join por mecanismo" sobre caminhos
   diferentes, e o teste de fixture é onde isso se prova.
4. **Backtracking é seguro; forward tracking precisa de orçamento.** King e Chen e o PRISM 2026 concordam que o
   forward explode. Um orçamento de nós e saltos, a poda de hubs (D.2) e a priorização por raridade (NoDoze,
   `GROUP BY` sobre a base) cabem em SQL sobre o store do caso, e o LLM só vê o subgrafo podado.
5. **O "grafo de detecções" é o ponto de partida mais barato.** RapSheet e o HSG do HOLMES ligam alertas e TTPs, não
   eventos brutos. Com regras do SIEM ou Sigma como nós e as chaves de A como arestas, o harness teria uma cadeia
   ATT&CK com evidência sem proveniência de kernel.
6. **Fluxo de arquivo e IPC ficam como "não observável" por padrão.** Sem leitura de arquivo e sem IPC na telemetria
   (C.3), essas arestas não existem por mecanismo. O registro de telemetria de T4 §3.4 é o lugar para declarar isso
   por fonte.
7. **Escopo observado e blast radius potencial são dois artefatos.** O primeiro é o fechamento do grafo de sessão com
   evidência; o segundo vem de BloodHound, IAM e regras de acesso e gera hunts prospectivos. O critério de "escopo
   fechado" de E.6 é verificável por código: nós sem aresta de entrada explicada, forward tracking pendente, alvos
   potenciais não varridos.
8. **A avaliação de reconstrução vai precisar de gabarito por aresta derivado.** Nenhum dataset aberto o traz (F).
   APT29 (MIT) e LANL (CC0) são os candidatos sem questão de licença para Windows e para logins; OpTC (domínio
   público) para escala endpoint↔rede; ATLASv2 depende de confirmar a licença.

## Limitações e pendências

- **Nada foi executado.** Os joins de A e D são o que a documentação descreve; nenhum foi testado em dado real ou em
  dataset. O join `AssumeRole.responseElements.credentials.accessKeyId = userIdentity.accessKeyId` é inferência a
  partir dos exemplos da AWS; a doc não o enuncia como regra.
- **Não lido ou não verificado:** a tabela de mapeamento UDM dos parsers de Entra ID, Okta e CloudTrail; o pipeline
  do Windows Event Log no Datadog; `request.ipChain` e `securityContext` do Okta (a referência do objeto `LogEvent`
  não carregou); a licença dos dados do ATLASv2 e a disponibilidade do CARBANAKv2; o texto completo de SLEUTH,
  NoDoze, ATLAS e RapSheet (usei resumo e trechos das páginas oficiais; HOLMES, DEPIMPACT, BackTracker e PRISM 2026
  foram lidos em PDF).
- **Fontes secundárias evitadas:** a explicação "LUID é único só no host até o reboot" não veio de página oficial
  (as duas URLs tentadas da Microsoft deram 404 ou outro assunto). A afirmação de que o Logon ID só é comparável
  dentro do host e do boot está marcada como [INFERÊNCIA], apoiada em "generates on the computer that was accessed".
- **SANS FOR508** foi citado pela página do curso, não pelo material do curso, que é pago.
- **Licenças são leitura técnica.** Não avaliei obrigações de AGPL e GPL em uso interno nem a cláusula de
  redistribuição de dados derivados.

[sysmon]: https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon
[4624]: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4624
[4688]: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4688
[4769]: https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-4769
[linkable]: https://learn.microsoft.com/en-us/entra/identity/authentication/how-to-authentication-track-linkable-identifiers
[signin-details]: https://learn.microsoft.com/en-us/entra/identity/monitoring-health/concept-sign-in-log-activity-details
[signin-v1]: https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-1.0
[signin-beta]: https://learn.microsoft.com/en-us/graph/api/resources/signin?view=graph-rest-beta
[graph-logs]: https://learn.microsoft.com/en-us/graph/microsoft-graph-activity-logs-overview
[okta-query]: https://developer.okta.com/docs/reference/system-log-query/
[okta-root]: https://sec.okta.com/articles/rootsessionidroottokenid/
[ct-uid]: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-user-identity.html
[ct-record]: https://docs.aws.amazon.com/awscloudtrail/latest/userguide/cloudtrail-event-reference-record-contents.html
[iam-ct]: https://docs.aws.amazon.com/IAM/latest/UserGuide/cloudtrail-integration.html
[sourceid]: https://docs.aws.amazon.com/IAM/latest/UserGuide/id_credentials_temp_control-access_monitor.html
[zeek-conn]: https://docs.zeek.org/en/master/logs/conn.html
[communityid]: https://github.com/corelight/community-id-spec
[udm]: https://docs.cloud.google.com/chronicle/docs/reference/udm-field-list
[secops-sysmon]: https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/windows-sysmon
[secops-winevt]: https://docs.cloud.google.com/chronicle/docs/ingestion/default-parsers/winevtlog
[dd-reserved]: https://docs.datadoghq.com/logs/log_configuration/attributes_naming_convention/
[dd-std]: https://docs.datadoghq.com/standard-attributes/
[dd-sysmon]: https://github.com/DataDog/integrations-core/blob/master/microsoft_sysmon/assets/logs/microsoft-sysmon.yaml
[dd-okta-rule]: https://docs.datadoghq.com/security/default_rules/def-000-53o/
[nodoze]: https://www.ndss-symposium.org/ndss-paper/nodoze-combatting-threat-alert-fatigue-with-automated-provenance-triage/
[depimpact]: https://www.usenix.org/conference/usenixsecurity22/presentation/fang
[holmes]: https://arxiv.org/abs/1810.01594
[sleuth]: https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/hossain
[atlas]: https://www.usenix.org/conference/usenixsecurity21/presentation/alsaheel
[rapsheet]: https://sts.cs.illinois.edu/papers/paper/TacticalProvenanceAn20200518.html
[prism]: https://dev.ndss-symposium.org/wp-content/uploads/prism2026-12.pdf
[optc]: https://github.com/FiveDirections/OpTC-data
[optc-ecar]: https://github.com/FiveDirections/OpTC-data/blob/master/ecar.md
[optc-errata]: https://github.com/FiveDirections/OpTC-data/blob/master/errata.md
[tc]: https://github.com/darpa-i2o/Transparent-Computing
[atlasv2]: https://arxiv.org/abs/2401.01341
[secdatasets]: https://github.com/OTRF/Security-Datasets
[apt29]: https://github.com/OTRF/Security-Datasets/tree/master/datasets/compound/apt29
[arsenal]: https://github.com/mitre-attack/attack-arsenal
[lanl]: https://csr.lanl.gov/data/cyber1/
[nx]: https://github.com/networkx/networkx/blob/main/LICENSE.txt
[rx]: https://github.com/Qiskit/rustworkx
[igraph]: https://github.com/igraph/python-igraph
[duckdb]: https://github.com/duckdb/duckdb
[duckpgq]: https://github.com/cwida/duckpgq-extension
[kuzu]: https://github.com/kuzudb/kuzu
[pyevtx]: https://github.com/williballenthin/python-evtx
[evtx]: https://github.com/omerbenamram/evtx
[pysigma]: https://github.com/SigmaHQ/pySigma
[plaso]: https://github.com/log2timeline/plaso
[ts]: https://github.com/google/timesketch
[ts-winlogins]: https://github.com/google/timesketch/blob/master/timesketch/lib/graphs/win_logins.py
[hayabusa]: https://github.com/Yamato-Security/hayabusa
[chainsaw]: https://github.com/WithSecureLabs/chainsaw
[zircolite]: https://github.com/wagga40/Zircolite
[velo]: https://github.com/Velocidex/velociraptor
[bh]: https://github.com/SpecterOps/BloodHound
[atlas-code]: https://github.com/purseclab/ATLAS
[depimpact-code]: https://github.com/usenixsub/DepImpact
[attackflow]: https://github.com/center-for-threat-informed-defense/attack-flow
