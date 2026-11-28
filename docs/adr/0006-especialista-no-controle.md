---
status: accepted
---

# O especialista no controle: avisar, pedir confirmação e registrar, sem travar

O harness é usado por especialistas de cibersegurança em ambientes controlados. Uma barreira que impede o especialista de agir atrapalha a investigação e não aumenta a segurança, porque quem opera já é responsável pela decisão. Por isso o harness **informa, pede confirmação quando a ação é sensível e registra o que foi feito**. Ele só bloqueia o que a política nega de forma explícita. Isso substitui, em parte, o ADR 0005. Decidido por instrução direta do operador em 2026-11-27, registrada em [Em que camada mora cada regra](https://github.com/Pettigrul/CTI/issues/29).

## O que continua bloqueado

- As restrições permanentes do operador: integração com SIEM só de leitura, nenhuma publicação **automática** de detecção, nenhuma chave lida ou citada.
- O `deny` explícito de `scripts/policy.json` (deleção e gestão de usuário no MISP), aplicado pela config nativa de cada runtime.

## O que passa a pedir confirmação em vez de bloquear

- Argumento fora do padrão do harness, como `urlscan_submit` com `visibility` diferente de `private`. O padrão continua `private`, e o servidor aceita os três valores.
- Falha do próprio `guard.py`: a chamada pede confirmação, sem bloquear por bug do harness e sem passar em silêncio. O Claude Code não usa mais `onFailure: "block"`.

## O que fica opcional

Perfis de sessão `interno`/`externo`, sandbox de rede do shell, contêiner sem rede para o pi e bloqueio de WebFetch para IOC do caso. São ferramentas que o operador liga quando o ambiente exigir, e não comportamento padrão.

## Consequências

- O `cases.py check` aponta incoerência epistêmica (R-V1 a R-V11) e a recusa só para fechar um caso como `concluido`. Mesmo ali, o especialista pode registrar no `case.md` um override justificado, que fica visível no relatório. O `check` nunca impede coleta nem investigação.
- O ADR 0005 continua valendo como mapa de onde cada regra mora. O que muda é a força padrão: entre `deny`, `ask` e aviso, o padrão é o mais leve que preserve rastreabilidade.

## Emendas (Etapa B, 2026-11-27)

- O `cases.py add` também recusa (nível N2: R-V5, R-V6, R-G1, negativa sem cobertura, R-X1, R-V8), mas sempre com override. A recusa vira confirmação, não trava. Ver [`contratos.md` §6.2](../specs/th-harness-evolution/contratos.md).
- O override é `decisao{tipo: override}` no ledger, e não registro no `case.md`. Ver [`contratos.md` §6.3](../specs/th-harness-evolution/contratos.md).
