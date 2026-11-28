---
id: beaconing-c2
titulo: "Beaconing de C2"
versao: "1"
capacidades: [C1, C3, C7]
attack: [T1071.001, T1573, T1102.001, T1568.002, T1571]
analiticas: [raridade.prevalencia, raridade.poda-hubs, temporal.periodicidade, raridade.first-seen]
fronteira: [interna]
receitas:
  - id: receita.beacon
    tecnica: temporal.periodicidade
    descricao: "pares host → destino raro com intervalo regular, tamanho constante e presença ao longo das 24 h"
    parametros: {filtro: {classe: [rede, http]}, par: [host, dominio], minimo_timestamps: 4, janela: "24h", antes: [raridade.prevalencia, raridade.poda-hubs]}
    benignos: ["atualização de software e telemetria de SO", "agentes de EDR, antivírus e backup", "NTP e checagem de certificado (OCSP/CRL)"]
verificacao: nao-verificado
ids_conferidos: "ATT&CK em kb:attack-enterprise@2026-11-04"
fontes:
  - {url: "https://attack.mitre.org/techniques/T1071/001/", lido_em: "2026-11-27", via: "kb:attack-enterprise:T1071.001@2026-11-04"}
  - {url: "https://github.com/activecm/rita", lido_em: null}
revisar_em: "2027-05-27"
---
# Beaconing de C2

## Pergunta de hunt
Algum host fala com destino externo raro em intervalos regulares, com tamanho de requisição quase constante, ao longo do dia?

## Hipóteses (ABLE)
- **Principal:** implante (A) consulta o C2 periodicamente (B) a partir de estações ou servidores (L); aparece como série regular de conexões ou requisições HTTP(S) a domínio de baixa prevalência, com jitter baixo (E).
- **Alternativa benigna:** software legítimo com sondagem periódica.
- **Nula:** destinos prevalentes ou sem regularidade.

## Observáveis por fonte (campos normalizados)
- **Proxy/SWG (classe `http`):** `host`, `usuario`, `url`, `dominio`, `user_agent`, `bytes_out`, `bytes_in`, `http.status`.
- **Zeek conn/ssl, firewall (classe `rede`):** `src_ip`, `dst_ip`, `dst_porta`, `bytes_out`, duração, SNI/JA3 no `nativo`.
- **DNS (classe `dns`):** resolução do mesmo `dominio` em intervalos regulares; DGA (muitos NXDOMAIN).
- **EDR (Sysmon 3):** `processo.caminho` que abre a conexão.

## Técnicas e receitas
`receita.beacon`: rodar `raridade.prevalencia` e `raridade.poda-hubs` **antes** de `temporal.periodicidade` (ordem do catálogo). Depois, `raridade.first-seen` do destino.

## Armadilhas e benignos
- Periodicidade sem prevalência → atualizadores dominam o topo → podar destinos prevalentes primeiro.
- NAT ou proxy sem `host` real → vários hosts colapsam num par → usar log do proxy com usuário ou o EDR.
- Beacon lento (horas) ou com jitter alto → invisível em 24 h → declarar a janela e o limite no resultado.

## Lacunas típicas
Proxy sem log de bytes; tráfego direto à internet fora do proxy; DoH contornando o DNS corporativo.

## Referências
ATT&CK T1071.001, T1573, T1568.002 (`kbctl tecnica T1071.001`); RITA (método de beacon).
