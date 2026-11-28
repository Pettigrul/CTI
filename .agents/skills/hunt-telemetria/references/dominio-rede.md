# Domínio rede

Método de hunt em DNS, proxy web, Zeek e fluxo. Campos e benignos estão nos cartões; padrões numéricos estão nas receitas e no vocabulário.

## Fontes e o que cada uma responde

- **DNS (resolvedor ou Zeek dns)**: quem perguntou por qual nome e o que voltou.
- **Proxy web**: URL, usuário autenticado, user agent e bytes por requisição.
- **Zeek conn ou fluxo**: conexão, duração e bytes, sem conteúdo.

## Cartões do domínio

`beaconing-c2`, `tunelamento-dns`, `exfiltracao-http-cloud`, `phishing-de-marca`. Receitas: `dga`, `tunelamento-dns`, `beaconing-c2`, `exfil-volume`.

## Ordem das perguntas

1. **Quem é a origem real.** O resolvedor interno e o proxy aparecem como um único host; desça até o cliente antes de contar. Chaves: `IP-origem-http`, `DNS-conexao`, `Community-ID`.
2. **O destino é raro?** Prevalência do domínio ou do IP de destino na população de clientes; poda de hubs (CDN, atualizador, SaaS) antes de qualquer periodicidade.
3. **O padrão é de máquina?** Periodicidade e tamanho constante sugerem beacon; volume desviando do baseline do host sugere exfiltração.
4. **Quem no host fez a conexão.** Rede sozinha não dá o processo: pivote para o endpoint pela chave de processo e rede quando houver EDR.

## Armadilhas de método

- Antivírus, CDN e telemetria de fornecedor geram nomes aleatórios e conexões periódicas legítimas.
- NAT e proxy trocam o IP de origem: a correlação entre fontes por IP é `correlacao-entidade` até haver a chave de mecanismo.
- DNS sobre HTTPS e resolução direta escapam do resolvedor: ausência no DNS não é ausência de resolução.
- Proxy com amostragem ou só bloqueios registrados é `populacao-parcial`.

## Pivôs do domínio

Domínio → IP resolvido e outros clientes (correlação), conexão → processo no endpoint (mecanismo, se houver chave), destino → certificado e hospedagem externa (`cti-investigation`), user agent raro → outros hosts (prevalência).
