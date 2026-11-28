"""Contestação (C14; ADR 0017): prepara o pacote de revisão para o contestador isolado.

Não decide nada e não grava: monta o pacote canônico (tese, hipóteses, evidências citadas, trechos de bruto como
dado não confiável), sem raciocínio, `julgamento` nem a confiança do investigador, e devolve o lint dele.
Quem grava o pacote como `artefato` é `cases.py pacote`. params: {alvo: A-…|H-…, papel: contestador}.
ctx: {caso_dir} (opcional, para os trechos de bruto).
"""
ID = "julgamento.contestacao"
VERSAO = "1.0"
EXECUTORES = ("stdlib",)


def executar(eventos, params, ctx):
    from cti import revisao  # noqa: PLC0415

    pacote = revisao.montar_pacote(list(eventos), params.get("papel", "contestador"), params.get("alvo"),
                                   caso_dir=(ctx or {}).get("caso_dir"))
    problemas = revisao.lint_pacote(pacote)
    tese = [t["id"] for t in pacote["tese"]]
    return {"tecnica": f"{ID}@{VERSAO}", "itens": [{"chave": t, "escore": 1, "subescores": {}, "ev_refs": []}
                                                   for t in tese],
            "n_total": len(tese), "denominador": None, "aprendizado": None, "corte": None, "podados": {},
            "observacao": "observado" if tese else "nao-observado", "notas": [], "insuficiente": None if tese else
            "sem-tese", "avisos": problemas, "detalhe": {"pacote": pacote}}
