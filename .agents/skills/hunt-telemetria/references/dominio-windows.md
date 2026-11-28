# Domínio Windows e endpoint

Método de hunt em processo, serviço, tarefa, registro, credencial e PowerShell. Campos, eventos e benignos conhecidos estão nos cartões; leia-os pelo `kbctl` em vez de lembrar.

## Fontes e o que cada uma responde

- **Sysmon ou EDR**: árvore de processos, linha de comando, rede e arquivo por processo. Responde "quem executou o quê".
- **Windows Security**: logon, privilégio, serviço instalado, conta e grupo. Responde "com que identidade e por que tipo de logon".
- **Winlogbeat**: o mesmo conteúdo, com outro envelope; o mapa muda, a pergunta não.

Antes de escolher a consulta: `scripts/kbctl cartao <cartao>` e `scripts/motorctl mapas --caso <caso>` (qual mapa leu o arquivo).

## Cartões do domínio

`lsass-dump`, `powershell-abuso`, `persistencia-servico-tarefa-runkey`, `movimento-lateral`, `trojan-bancario-br`. Receitas típicas: `lolbin-rara`, `parent-child-rara` (`scripts/kbctl exemplos <receita>`).

## Ordem das perguntas

1. **Existe a fonte no host e na janela?** Sonda antes; host sem Sysmon nem EDR não tem árvore, só logon.
2. **Qual processo, por identidade estável.** A árvore se monta por GUID de processo, nunca por PID: o PID é reutilizado e colide entre hosts. As chaves estão em `scripts/kbctl chave ProcessGuid` e nas variantes `ProcessGuid-rede`, `ProcessGuid-arquivo`, `ProcessGuid-registro`, `ProcessGuid-acesso`.
3. **Com que logon.** Processo → sessão de logon pela chave `LogonId@host-processo`; a sessão diz o tipo de logon e a origem.
4. **O comportamento é raro onde?** Prevalência por host com população do inventário; o mesmo binário em toda a frota é ferramenta, em poucos hosts é pista.
5. **Persistiu?** Serviço, tarefa e Run key depois da execução; a ausência só vale com a fonte de registro ou de serviço presente.

## Armadilhas de método

- Linha de comando truncada ou ofuscada: compare pelo hash e pelo pai, não pelo texto.
- Ferramentas de TI (gestão de software, backup, EDR) geram as mesmas cadeias que o adversário; o known-benign do cartão vem antes da triagem.
- Relógio do host: eventos de hosts diferentes só se ordenam com a tolerância de `temporal.relogio`.
- Limpeza de log ou serviço de auditoria parado marca a entidade como adulterada a partir daquele instante: ausências posteriores não valem.

## Pivôs do domínio

Processo → filho e pai (mecanismo), processo → conexão e arquivo (mecanismo), processo → sessão de logon (mecanismo), hash → outros hosts (prevalência), linha de comando rara → mesmo padrão antes da janela (reaplicar ao passado).
