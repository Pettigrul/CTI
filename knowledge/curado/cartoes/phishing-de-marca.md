---
id: phishing-de-marca
titulo: "Phishing de marca (clones, typosquatting, apps falsos)"
versao: "1"
capacidades: [C10, C6, C5, C11]
attack: [T1583.001, T1566.002, T1598.003, T1608.005, T1684.001]
analiticas: [correlacao.indicadores, raridade.first-seen, grafo.ego]
fronteira: [externa, canal-cliente]
receitas:
  - id: receita.dominio-parecido
    tecnica: raridade.first-seen
    descricao: "domínio parecido com a marca, registrado ou com certificado emitido na janela, hospedando página de login"
    parametros: {fontes: [dnstwist, crt.sh, urlscan], valor: dominio, janela: "7d"}
    benignos: ["domínio defensivo registrado pelo próprio banco", "parceiro ou correspondente bancário autorizado", "imprensa e sites de reclamação que citam a marca"]
verificacao: nao-verificado
ids_conferidos: "ATT&CK em kb:attack-enterprise@2026-11-04"
fontes:
  - {url: "https://attack.mitre.org/techniques/T1583/001/", lido_em: "2026-11-27", via: "kb:attack-enterprise:T1583.001@2026-11-04"}
  - {url: "https://github.com/elceef/dnstwist", lido_em: null}
  - {url: "https://crt.sh/", lido_em: null}
revisar_em: "2027-05-27"
---
# Phishing de marca

## Pergunta de hunt
Existe infraestrutura externa imitando a marca (domínio parecido, certificado novo, página clonada, perfil ou app falso) ativa na janela, e há clientes ou funcionários chegando a ela?

## Hipóteses (ABLE)
- **Principal:** fraudador (A) registra e hospeda clone (B) fora do perímetro (L); aparece como domínio parecido recém-registrado, certificado com o nome da marca, página com formulário de login e marca, e acesso de clientes vindo de SMS, e-mail ou anúncio (E).
- **Alternativa benigna:** domínio defensivo do próprio banco, parceiro autorizado, página de notícia.
- **Nula:** permutações sem resolução, sem conteúdo ou estacionadas sem a marca.

## Observáveis por fonte (campos normalizados)
- **Externas (coleta passiva):** permutações (`dnstwist`), Certificate Transparency (`crt.sh`), `urlscan` (privado por padrão), WHOIS/RDAP, VT/GTI; campos `dominio`, `url`, `dst_ip`, ASN, registrador, data de criação.
- **Internas (quando existirem):** proxy e e-mail com o `dominio` suspeito (C5); referrer do site oficial carregando recurso do clone; antifraude com sessão vinda do clone.
- **Ativo próprio:** a lista de domínios oficiais e defensivos (inventário) separa `ativo-proprio` de candidato.

## Técnicas e receitas
`receita.dominio-parecido`; `correlacao.indicadores` para varrer o domínio nas fontes internas (matriz hit/sem-hit/sem-visibilidade); `grafo.ego` por IP, certificado e registrador para achar a infraestrutura irmã. Dorks: skill `dork-threat-hunt`.

## Armadilhas e benignos
- Contar o domínio oficial como "correspondência" → falso cruzamento entre casos → marcar `ativo-proprio` pelo inventário ou pela base do caso.
- `urlscan_submit` público expõe a investigação → manter `visibility: private` (regra de discrição do AGENTS.md).
- Zero resultado de dork é inconclusivo → não vira "não há phishing".

## Lacunas típicas
Sem inventário de domínios defensivos; CT logs sem o curinga; app falso em loja alternativa fora das fontes; WHOIS mascarado.

## Referências
ATT&CK T1583.001, T1566.002, T1598.003 (`kbctl tecnica T1583.001`); dnstwist; crt.sh.
