---
id: 2026-10-13-smartrecruta
titulo: Plataforma de fraude "SmartRecruta"
tipo: incidente
status: legado
tlp: amber
aberto: 2026-10-13
atualizado: 2026-11-28
base_autorizacao: a confirmar (caso anterior ao template)
---

# Plataforma de fraude "SmartRecruta"

Caso migrado em 2026-11-27 para `cases/`. Conteúdo original preservado sem edição: relatorio-cti.md, threat-hunting.md.
Caminhos citados dentro dos relatórios (`incidents/`, `research/dork-cases/`) são os de antes da migração.

## Pergunta / hipótese

_Ver o relatório._

## Escopo

_Ver o relatório. Confirmar `base_autorizacao` e `tlp` ao revisar._

## Estado atual

Relatório entregue antes da padronização. O evento que estava na instância MISP local (12 atributos, não publicado) foi exportado em `misp-evento-exportado.json` antes de o MISP sair do harness; um dos atributos (uma URL) só existia lá.

## Próximo passo

_Revisar e mudar o status para `concluido` ou `arquivado`._

## Bloqueios e lacunas

_Nenhum registrado._

## Diário de sessões

- 2026-11-27 — migrado para `cases/` com status `legado`.
- 2026-11-28 — evento MISP local exportado para `misp-evento-exportado.json` (formato de evento MISP, importável); a instância local foi desligada.
