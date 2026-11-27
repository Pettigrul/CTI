---
name: dork-threat-hunt
description: Threat hunting via Google dorks ancorados em marca, IOC, ator ou família de malware. Use para achar phishing e clones da marca, kits em diretório aberto, fraude bancária em português, apps falsos, menções a vazamento, citações públicas de um IOC, relatórios de ator e ferramentas de adversário em open directories.
---

# Threat hunting com dorks

Aplica `google-dorking` à infraestrutura e à atividade de adversários. Carregue essa skill para o fluxo de execução, triagem e relatório; aqui ficam as hipóteses e os pivôs.

## 1. Formule a hipótese

Escreva uma frase verificável, ex.: "existe kit de phishing da Marca X em diretório aberto desde 2026-09". Concluído quando a hipótese definir o que a confirma e o que a descarta.

## 2. Selecione a âncora e os pacotes

| Hipótese | Âncoras | `--packs` |
|---|---|---|
| Abuso de marca e phishing | `--brand`, `--domain` | `brand-impersonation,phishing-kit,br-banking-fraud` |
| App móvel falso | `--brand`, `--domain` | `fake-apps` |
| Vazamento ou conversa sobre credenciais | `--brand`, `--domain` | `credential-chatter,third-party-exposure` |
| Contexto de um IOC | `--ioc` | `ioc-pivot` |
| Ator ou família | `--actor`, `--malware` | `actor-reporting,adversary-opendir` |

```bash
python3 $D plan --case <id> --mode hunt --scope-note "<caso ou alerta>" \
  --brand "Empresa" --domain empresa.com.br --since 2026-01-01 \
  --packs brand-impersonation,phishing-kit,br-banking-fraud
```

`--domain` aqui identifica o domínio oficial que será excluído das buscas. Marcas genéricas retornam homônimos: ajuste com um termo do setor antes de executar. Execute e trie como em `google-dorking`.

## 3. Valide sem alertar o operador

Siga `references/handling.md`. Para suspeitos, comece por `urlscan_search` e `virustotal.get_url_report`. Em open directories, colete a listagem e os hashes reportados por terceiros; **analise amostras em sandbox aprovado, nunca aqui**. Registre em `pendente` tudo o que exigiria download.

Um kit com arquivos de vítimas é sensível: informe a URL ao usuário como prioridade e proponha takedown e notificação, sem baixar os dados.

## 4. Pivote

Cada candidato validado volta como entrada de `cti-investigation`:

- **Domínio suspeito:** fluxo de domínio, depois `dnstwist.fuzz_domain` para encontrar irmãos.
- **Infraestrutura:** `crt_sh_search`, `censys_certificate` e `shodan_internetdb` para certificado e hospedagem compartilhados.
- **Marca nova em um kit:** amplie o plano com o texto único da página, em aspas. Frases raras do HTML ligam clones do mesmo operador.
- **Ator:** `mitreattack.get_techniques_used_by_group` e `virustotal.get_collection`.
- **Família:** `threatfoxSearch` e `bazaarTag`.

Para cada pivô, registre a origem em `cases/<id>/evidence-log.md`. Cada nova âncora precisa caber na `--scope-note` do caso; do contrário, peça confirmação. Concluído quando a hipótese estiver confirmada ou descartada, ou quando as lacunas estiverem nomeadas.

## 5. Conclua

Entregue o relatório de `references/handling.md`, abrindo pelo veredito da hipótese. Registre no MISP os IOCs validados e proponha takedown para o que estiver ativo. O hit de um dork isolado sustenta no máximo `não verificado`; atribuição a ator exige a análise estruturada citada em `handling.md`.
