# Limites — leia antes de tratar um número do painel como verdade

No mesmo espírito do [`LIMITES.md` do ASM](../../ASM/ASM-pipeline/docs/LIMITES.md): aqui
ficam as coisas que a pipeline **não** faz e os números que **não** significam o que
parecem. Tudo abaixo foi medido, não suposto.

## 1. Sem `config/profile.yaml` preenchido, não existe correlação

A pipeline coleta normalmente e o banco enche — mas `cti.correlations` fica **vazia**, e
com ela todos os PIRs. Marcas, domínios, setor, faixas de IP e stack são as chaves de
junção; sem elas não há o que juntar.

**Isto não é um detalhe de configuração: é o trabalho principal do projeto.** A engenharia
está pronta; a curadoria do perfil e dos PIRs é o que decide se o painel vira sinal ou
decoração.

## 2. A maioria dos casamentos CVE × tecnologia é por PRODUTO, não por versão

O `httpx` detecta versão numa minoria dos hosts (a maior parte dos servidores não anuncia).
Quando não há versão, o `asm_join` casa só o produto — e marca isso explicitamente
(`score` menor, motivo `"versão desconhecida — confirmar"`).

Consequência prática: **esses itens têm taxa alta de falso positivo**. São *lead* para o
analista confirmar, não veredito. Suprimi-los esconderia a maioria dos matches, então eles
aparecem — com a ressalva à vista.

## 3. O inventário tem atraso de até ~2 dias

A correlação enxerga o **último pacote publicado** em `ASM-recon`, cuja cadência é o scan
do ASM (a cada 2 dias). Host que subiu ontem e ainda não entrou num scan não existe para a
correlação.

Para vuln intel e marca isso é irrelevante. Se um dia importar, o caminho certo é **o ASM
publicar um evento**, não o CTI ler o banco dele.

## 4. GreyNoise community subnotifica — o desscoring fica parcial sem chave

Medido em 2026-09-19 contra IPs de varredura notórios:

| IP | Quem é | Community API |
|---|---|---|
| `71.6.135.131` | Shodan | ✅ 200 · `noise: true, benign` |
| `162.142.125.1` | Censys | ❌ 404 · "não observado" |
| `167.94.138.44` | Censys | ❌ 404 · "não observado" |
| `205.210.31.1` | scanner de massa | ❌ 404 · "não observado" |

O tier gratuito serve um **dataset reduzido**. Ou seja: sem `GREYNOISE_API_KEY`, boa parte
do ruído de fundo **não é removida** e continua inflando o volume de "IP malicioso".
Além disso, sem chave o endpoint é 1 IP por chamada — o `community_cap` (padrão 50)
amostra o topo, não a fila toda.

**Detalhe de implementação que parece bug e não é:** o 404 do GreyNoise **carrega JSON
válido** e significa "IP não observado varrendo". É resposta, não erro — por isso
`_req(..., codigos_ok=(404,))`.

## 5. `ransomware.live` sinaliza rate limit com 404

Medido: duas chamadas seguidas do mesmo IP já derrubam o endpoint, que passa a responder
`404 NOT FOUND` — não `429`. Dá para confundir com "fonte morta" e com "setor sem vítimas".
Daí a cadência de 24 h, o retry com espera de 10 s e o log explícito.

Também exige `Accept: application/json`: **sem esse header, o mesmo endpoint responde 404**.

## 6. abuse.ch exige chave desde 2024

`threatfox` e `malwarebazaar` respondem **401** sem `ABUSECH_AUTH_KEY` (medido). A chave é
gratuita, basta cadastro. `urlhaus` (CSV) e `feodo` (JSON) continuam abertos e funcionam
sem nada — foi o que a coleta real confirmou.

## 7. `epss_top` é truncado por `cap`

O EPSS publica score para ~280 mil CVEs. O coletor para em `cap` (padrão 10.000) acima do
limiar `min_epss`. O número no painel é **"as N CVEs de maior probabilidade"**, não "todas".

## 8. O que esta arquitetura NÃO faz

- **Workflow de analista.** Não há workbench, atribuição de caso, RBAC nem edição
  colaborativa do grafo. Se o time de inteligência crescer e precisar disso, o caminho é
  OpenCTI ao lado — não reimplementar aqui.
- **Compartilhamento em comunidade/ISAC.** O export STIX/MISP é de mão única (saída).
- **Detecção.** Isto é inteligência, não SIEM. A pipeline produz blocklist e contexto; quem
  detecta é outra ferramenta.
- **Tempo real.** A menor cadência prática no Actions é ~6 h (o cron é melhor-esforço e
  atrasa 5–20 min). Minutos exigem EventBridge + Lambda, que está previsto mas não feito.
- **Deep/dark web e fóruns.** Fora de escopo por ora; exige infraestrutura e cuidado
  jurídico próprios.

## 9. Volume coletado ≠ cobertura

Uma rodada real (2026-09-19, sem nenhuma chave configurada) trouxe **14.139 eventos**:
1.716 KEV + 10.000 EPSS + 2.423 NVD + 1.425 URLHaus + 5 Feodo. Parece muito. Mas:

- **0** correlações, porque o `profile.yaml` está vazio (§1).
- 4 de 9 fontes vieram vazias por falta de chave.
- Nenhum desses 14 mil eventos é, por si, acionável. Acionável é o punhado que **cruza com
  o seu inventário** — e esse número só aparece depois do §1.

O número grande é métrica de esteira. **Por isso ele fica no rodapé do dashboard, não no
topo.**
