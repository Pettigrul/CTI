---
id: exfiltracao-http-cloud
titulo: "Exfiltração por HTTP e armazenamento em nuvem"
versao: "1"
capacidades: [C1, C2, C3]
attack: [T1567.002, T1567, T1041, T1048, T1560.001, T1074]
analiticas: [estatistica.baseline-robusto, raridade.first-seen, comparacao.grupo-pares, raridade.prevalencia]
fronteira: [interna]
receitas:
  - id: receita.upload-anomalo
    tecnica: estatistica.baseline-robusto
    descricao: "bytes enviados por usuário ou host a serviço de armazenamento fora do sancionado, acima do baseline robusto"
    parametros: {filtro: {classe: http, http.metodo: [POST, PUT]}, serie: "sum(bytes_out) por usuario e dominio", bucket: "1h", aprendizado: "21d"}
    benignos: ["backup e sincronização corporativos", "envio legítimo de arquivo grande a cliente", "videoconferência e upload de mídia"]
verificacao: nao-verificado
ids_conferidos: "ATT&CK em kb:attack-enterprise@2026-11-04"
fontes:
  - {url: "https://attack.mitre.org/techniques/T1567/002/", lido_em: "2026-11-27", via: "kb:attack-enterprise:T1567.002@2026-11-04"}
  - {url: "https://attack.mitre.org/techniques/T1041/", lido_em: "2026-11-27", via: "kb:attack-enterprise:T1041@2026-11-04"}
revisar_em: "2027-05-27"
---
# Exfiltração por HTTP e armazenamento em nuvem

## Pergunta de hunt
Algum usuário ou host enviou volume de dados fora do seu padrão para serviço de armazenamento em nuvem não sancionado, site de colagem ou destino raro, possivelmente depois de compactar arquivos?

## Hipóteses (ABLE)
- **Principal:** ator interno ou externo (A) envia dados (B) de estações ou servidores (L) para nuvem pública ou C2; aparece como `bytes_out` muito acima do baseline para `dominio` novo, precedido de 7z/rar/zip em diretório de staging (E).
- **Alternativa benigna:** backup, sincronização ou envio legítimo.
- **Nula:** volume dentro do baseline do usuário e do grupo de pares.

## Observáveis por fonte (campos normalizados)
- **Proxy/SWG/CASB (classe `http`):** `usuario`, `host`, `dominio`, `url`, `http.metodo`, `bytes_out`, categoria do destino (`nativo`), `app.nome`.
- **Firewall/Zeek (classe `rede`):** `bytes_out` por `dst_ip`, duração.
- **EDR (Sysmon 1/11):** `7z.exe`, `rar.exe`, `tar`, `Compress-Archive`, `rclone` na `processo.linha_comando`; arquivos grandes em `Temp` ou `ProgramData`.
- **DLP:** alerta por classificação (dado interno; registre como `evidencia` interna).

## Técnicas e receitas
`receita.upload-anomalo`; `raridade.first-seen` do destino por usuário; grupo de pares por departamento; prevalência do domínio.

## Armadilhas e benignos
- Baseline curto (dias) → todo upload grande parece novo → declarar o aprendizado e usar ≥ 3 semanas.
- TLS sem inspeção → só `dominio` (SNI) e bytes → a hipótese fica no nível de volume, não de conteúdo; registre a limitação.
- Ferramentas como `rclone` usam nomes neutros → olhar parâmetros (`copy`, `--config`) e destino.

## Lacunas típicas
Tráfego fora do proxy (VPN dividida, rede de convidados); CASB só com apps sancionados; proxy sem `bytes_out`.

## Referências
ATT&CK T1567.002, T1041, T1048, T1560.001 (`kbctl tecnica T1567.002`).
