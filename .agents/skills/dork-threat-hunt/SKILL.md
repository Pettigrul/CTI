---
name: dork-threat-hunt
description: "Threat hunting via Google dorks ancorados em marca, IOC, ator ou família de malware. Use para achar phishing e clones da marca, kits em diretório aberto, fraude bancária em português, apps falsos, menções a vazamento, citações públicas de um IOC e ferramentas de adversário em open directories. Não use para ativo próprio: use dork-exposure-audit; para enriquecer o candidato: cti-investigation."
---

# Threat hunting com dorks

Aplica `google-dorking` à infraestrutura e à atividade de adversários. Carregue essa skill para o fluxo de execução, triagem e relatório; aqui ficam as hipóteses e os pivôs.

## Armadilhas

- **Um hit vira phishing confirmado** → o Google mostra o que viu no último rastreamento → o hit isolado sustenta no máximo `não verificado`; confirme com `urlscan_search` e `virustotal.get_url_report`.
- **O operador percebe a caça** → abrir a página ou baixar o kit expõe o seu IP → valide da menor para a maior interação (`references/handling.md`); amostra só em sandbox aprovado.
- **A marca devolve homônimos** → nome genérico aparece em contextos sem relação → acrescente um termo do setor e exclua o domínio oficial (`--domain`) antes de executar.
- **"Não há campanha" porque o plano voltou vazio** → zero é inconclusivo → a hipótese fica sem veredito e as consultas vazias viram lacuna.
- **Pivô escapa da base do caso** → âncora nova (outra marca, outro ator) fora da `--scope-note` → peça confirmação e registre a resposta como decisão antes de ampliar o plano.

## Procedimento

### 1. Formule a hipótese

Escreva uma frase verificável, ex.: "existe kit de phishing da Marca X em diretório aberto desde 2026-09". Concluído quando a hipótese definir o que a confirma e o que a descarta.

### 2. Selecione a âncora e os pacotes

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

### 3. Valide sem alertar o operador

Siga `references/handling.md`. Para suspeitos, comece por `urlscan_search` e `virustotal.get_url_report`. Em open directories, colete a listagem e os hashes reportados por terceiros; **analise amostras em sandbox aprovado, nunca aqui**. Registre em `pendente` tudo o que exigiria download.

Um kit com arquivos de vítimas é sensível: informe a URL ao usuário como prioridade e proponha takedown e notificação, sem baixar os dados.

### 4. Pivote

Cada candidato validado volta como entrada de `cti-investigation`:

- **Domínio suspeito:** fluxo de domínio, depois `dnstwist.fuzz_domain` para encontrar irmãos.
- **Infraestrutura:** `crt_sh_search`, `censys_certificate` e `shodan_internetdb` para certificado e hospedagem compartilhados.
- **Marca nova em um kit:** amplie o plano com o texto único da página, em aspas. Frases raras do HTML ligam clones do mesmo operador.
- **Ator:** `mitreattack.get_techniques_used_by_group` e `virustotal.get_collection`.
- **Família:** `threatfoxSearch` e `bazaarTag`.

Cada validação e cada pivô entram no ledger: `python3 scripts/cases.py evidencia <caso> --fonte <fonte> --consulta "<consulta>" --arquivo <resposta> --classe externo` (o `run` e o `ingest` do `dorkctl` já gravam as consultas de dork). Cada nova âncora precisa caber na `--scope-note` do caso; do contrário, peça confirmação. Concluído quando a hipótese estiver confirmada ou descartada, ou quando as lacunas estiverem nomeadas.

### 5. Conclua

Grave cada veredito por candidato como afirmação (`python3 scripts/cases.py add <caso> afirmacao --json …`) e entregue o relatório de `references/handling.md`, abrindo pelo veredito da hipótese. Exporte os IOCs validados (`cases.py relatorio <caso> --exportar misp`) e proponha takedown para o que estiver ativo. O hit de um dork isolado sustenta no máximo `não verificado`; atribuição a ator exige a análise estruturada citada em `handling.md`.

## Ponteiros

- Execução, triagem e manuseio: `google-dorking` e o seu `references/handling.md`.
- Golpe que termina numa transação do cliente: `fraude-canal-cliente`; campanha que pode ter chegado à rede interna: `hunt-campanha`.
