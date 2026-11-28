# Exposição do servidor 192.0.2.10

## 1. Resumo executivo

O servidor 192.0.2.10 indexa ao menos um documento da MARCA-X. **Confirmado** [A-0002].

## 2. IOCs analisados

| IOC | Tipo | Fontes consultadas | Veredito | Confiança | Evidência |
|---|---|---|---|---|---|
| 192.0.2.10 | ip | serper | exposição | Confirmado | E-0004 |
| 192.0.2.11 | ip | serper | exposição | Provável | |

## 3. Achados relevantes

- **Confirmado:** um documento da MARCA-X está indexado no servidor [A-0002].
- **Confirmado:** o servidor expõe planilhas financeiras (E-0009).
- **Provável:** o servidor causou o vazamento de dados da MARCA-X [A-0002].
- **Confirmado:** a MARCA-X usa o servidor para publicar balancetes.
- **Confirmado:** o documento está indexado [A-0001].
- Não foi observado nenhum arquivo .xls no servidor (E-0009).
- **Confirmado:** o padrão corresponde a busca em sites da vítima, `kb:attack:T1593@20.1`.
- **Provável:** o servidor pertence a um fornecedor [A-0099].

## 4. Lacunas

- O índice do Google não mostra o que não foi indexado [G-01].

## 5. Ações recomendadas

- Pedir ao dono do ativo a listagem do servidor.
