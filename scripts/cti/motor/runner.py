"""Runner de técnicas analíticas (ADR 0011, ADR 0013 §9; spec §7). Contrato dos módulos em `tecnicas/__init__`.

Para `motorctl tecnica <id>[@versao] --passo P-…`:
  1. o `passo` precisa existir no ledger; a técnica precisa estar registrada (e na versão pedida);
  2. `depende_de` (de `knowledge/curado/tecnicas.yaml`, se existir) sem artefato no caso vira o aviso
     `pre_requisito_ausente(<id>)` em `resultado.avisos` — não bloqueia (ADR 0006);
  3. COUNT-FIRST: conta a entrada; acima do teto do stdlib sem DuckDB, `nao-executado(volume-acima-do-fallback)`;
  4. executa (stdlib; com DuckDB e `sql()`, os dois, conferindo a paridade pelo hash dos itens);
  5. grava `artefatos/<R-id>-<tecnica>.json` (JSON canônico; o hash não depende do executor nem da hora,
     NF-04), o `artefato` e o `resultado` com autor `ferramenta:motorctl`;
  6. devolve só o resumo, dentro dos tetos, com os itens no envelope `dado_nao_confiavel`.
"""
import time
from pathlib import Path

from .. import curado, forma_estado, knowledge_dir, vocab
from ..ledger import Ledger
from . import AUTOR, canon, duckdb_modulo, envelope, sha256, tetos, versao_nucleo
from . import store as _store
from . import tecnicas as _tecnicas

CHAVES_RUNNER = ("cobertura", "cobertura_de", "semente")
OPS_IMPLICITAS = {"op.normalizar-chave", "op.serie"}  # feitas na ingestão ou dentro da técnica


class ErroRunner(ValueError):
    def __init__(self, msg, motivo="erro", **info):
        super().__init__(msg)
        self.motivo, self.info = motivo, info


def _catalogo(tid):
    if not (knowledge_dir() / "curado" / "tecnicas.yaml").exists():
        return None, None
    try:
        cat = curado("tecnicas.yaml")
    except Exception as e:  # noqa: BLE001  (catálogo de outra frente ilegível não bloqueia)
        return None, f"catalogo_tecnicas_ilegivel({type(e).__name__})"
    lista = cat.get("tecnicas") if isinstance(cat, dict) else cat
    if isinstance(lista, dict):
        lista = [{"id": k, **(v or {})} for k, v in lista.items()]
    for t in lista or []:
        if isinstance(t, dict) and t.get("id") == tid:
            return t, None
    return None, None


def _pre_requisitos(caso_dir, entrada, led_regs):
    avisos = []
    tem_ingestao = bool(_store.ingestoes(caso_dir))
    feitos = {str(r.get("tecnica", "")).split("@")[0] for r in led_regs if r["tipo"] == "artefato"}
    for dep in (entrada or {}).get("depende_de") or []:
        d = str(dep).split("@")[0]
        if d == "op.perfil":
            ok = (Path(caso_dir) / "work" / "perfil.json").exists() or d in feitos
        elif d in OPS_IMPLICITAS:
            ok = tem_ingestao
        else:
            ok = d in feitos
        if not ok:
            avisos.append(f"pre_requisito_ausente({d})")
    return avisos


def _proximo_id(regs, prefixo):
    return f"{prefixo}-{1 + max([int(r['id'].split('-')[1]) for r in regs if r['id'].startswith(prefixo + '-')] or [0]):04d}"


def _itens_sql(caso_dir, mod, params, filtro, t):
    from . import consulta, duck  # noqa: PLC0415
    _store.sincronizar_duckdb(caso_dir)
    con = duck.conectar(_store.work(caso_dir))
    try:
        # A TEMP VIEW sombreia a vista persistente `eventos`; por isso parte da tabela (sem duplicatas).
        con.execute(f"CREATE OR REPLACE TEMP VIEW eventos AS SELECT * FROM eventos_todos "
                    f"WHERE dup_de IS NULL AND {consulta.filtro_sql(filtro)}")
        cols, linhas = duck.executar(con, mod.sql(params), timeout_s=t["timeout_s"])
    finally:
        con.close()
    return [{c: consulta._py(v) for c, v in zip(cols, ln)} for ln in linhas]


def _execucao_entrada(regs, shas):
    """Pior `execucao` de origem das ingestões usadas (ex.: bruto de um adaptador que veio `parcial(truncado)`)."""
    ordem = vocab("eixos.execucao") or ["nao-executado", "falhou", "parcial", "completo"]
    pior = "completo"
    for r in regs:
        if r["tipo"] == "evidencia" and r.get("raw_sha256") in shas:
            e = str(r.get("execucao_origem") or r.get("execucao") or "completo")
            base = e.split("(")[0]
            if base in ordem and ordem.index(base) < ordem.index(pior.split("(")[0]):
                pior = e
    return pior


def executar_tecnica(caso_dir, tecnica, passo, params=None, executor=None, limite=None, receita=None):
    """Executa `tecnica` (ou a `receita`, resolvida com `params` por cima) no `passo`. Devolve o resumo."""
    t0 = time.monotonic()
    caso_dir = Path(caso_dir)
    t = tetos()
    if (params or {}).get("filtro"):
        from cti.evento import FiltroInvalido, validar_filtro
        try:
            validar_filtro(params["filtro"])
        except FiltroInvalido as e:
            raise ErroRunner(str(e)) from None
    led = Ledger(caso_dir)
    regs = led.ler()
    por_id = {r["id"]: r for r in regs}
    if por_id.get(passo, {}).get("tipo") != "passo":
        raise ErroRunner(f"passo inexistente no ledger: {passo}", motivo="passo-inexistente")
    if receita:
        from . import receitas as _receitas  # noqa: PLC0415
        try:
            tid_r, params = _receitas.resolver(receita, sobrepor=params)
        except _receitas.ReceitaDesconhecida as e:
            raise ErroRunner(str(e).strip("'\""), motivo="receita-desconhecida") from None
        if tecnica and str(tecnica).split("@")[0] != tid_r:
            raise ErroRunner(f"receita {receita} é de {tid_r}, não de {tecnica}", motivo="receita-incompativel")
        tecnica = tecnica or tid_r
    if not tecnica:
        raise ErroRunner("informe a técnica ou --receita", motivo="parametro-invalido")
    tid, _, ver = str(tecnica).partition("@")
    mod = _tecnicas.obter(tid)
    if mod is None:
        reg, erros = _tecnicas.descobrir()
        raise ErroRunner(f"técnica não registrada: {tid}", motivo="tecnica-desconhecida",
                         registradas=list(reg), com_erro=sorted(erros))
    if ver and ver != mod.VERSAO:
        raise ErroRunner(f"{tid}@{ver} indisponível (registrada: {mod.VERSAO})", motivo="versao-indisponivel")
    params = dict(params or {})
    cobertura = params.pop("cobertura", None)
    cobertura_de = params.pop("cobertura_de", None)
    semente = params.pop("semente", 0)
    filtro = params.get("filtro")
    avisos = []
    if cobertura and forma_estado(cobertura)[0] == "verificada":
        # Cobertura verificada só vale apontando a sonda que a mediu (ADR 0010): declarar não basta.
        sonda = next((r for r in regs if r["id"] == cobertura_de), None)
        valida = bool(sonda) and sonda["tipo"] == "resultado" \
            and forma_estado(sonda.get("cobertura"))[0] == "verificada" \
            and (str(sonda.get("tecnica", "")).startswith("cobertura.sonda") or bool(sonda.get("avalia")))
        if not valida:
            avisos.append(f"cobertura declarada sem sonda verificada (cobertura_de={cobertura_de!r}): "
                          "rebaixada a nao-verificada")
            cobertura, cobertura_de = "nao-verificada", None
    entrada_cat, aviso_cat = _catalogo(tid)
    if aviso_cat:
        avisos.append(aviso_cat)
    avisos += _pre_requisitos(caso_dir, entrada_cat, regs)

    # executor
    tem_sql = callable(getattr(mod, "sql", None)) and "duckdb" in mod.EXECUTORES
    tem_duck = duckdb_modulo() is not None
    if executor == "duckdb" and not tem_duck:
        avisos.append("fallback(dependencia: duckdb)")
        exe = "stdlib"
    elif executor == "duckdb" and not tem_sql:
        avisos.append("fallback(tecnica-sem-sql)")
        exe = "stdlib"
    elif executor in (None, "auto"):
        exe = "duckdb" if (tem_duck and tem_sql) else "stdlib"
        if not tem_duck and "duckdb" in mod.EXECUTORES:
            avisos.append("fallback(dependencia: duckdb)")
    elif executor == "duckdb":
        exe = "duckdb"
    elif executor == "stdlib":
        exe = "stdlib"
    else:
        raise ErroRunner(f"executor desconhecido: {executor}", motivo="executor-desconhecido")

    # COUNT-FIRST e teto do oráculo
    n_store = _store.indice(caso_dir)["n_eventos"]
    if n_store > int(t["eventos_stdlib"]):
        raise ErroRunner(f"{n_store} eventos no caso, acima do teto do executor stdlib ({t['eventos_stdlib']})",
                         motivo="volume-acima-do-fallback", setup="bash scripts/setup.sh (seção motor)")
    eventos = list(_store.eventos(caso_dir, filtro, "stdlib"))
    exe_entrada = _execucao_entrada(regs, {e["raw_sha256"] for e in eventos})
    truncado = exe_entrada.startswith("parcial(truncado")
    if truncado:
        avisos.append("entrada_truncada(R-T2)")
    ctx = {"caso_dir": str(caso_dir), "executor": exe, "semente": semente, "tetos": t, "truncado": truncado,
           "execucao_entrada": exe_entrada}
    try:
        res = mod.executar(eventos, params, ctx)
    except ValueError as e:
        raise ErroRunner(str(e), motivo="parametro-invalido") from None
    if not isinstance(res, dict) or not isinstance(res.get("itens"), list) or not isinstance(res.get("n_total"), int):
        raise ErroRunner(f"{tid} devolveu saída fora do contrato (itens: lista, n_total: int)", motivo="saida-invalida")
    paridade = None
    if exe == "duckdb":
        try:
            itens_sql = _itens_sql(caso_dir, mod, params, filtro, t)
        except Exception as e:  # noqa: BLE001  (erro do SQL da técnica: cai no oráculo e declara)
            avisos.append(f"fallback(sql-falhou: {type(e).__name__})")
            exe = "stdlib"
        else:
            h_std, h_sql = sha256(canon(res["itens"])), sha256(canon(itens_sql))
            paridade = {"igual": h_std == h_sql, "stdlib": h_std[:16], "duckdb": h_sql[:16]}
            if not paridade["igual"]:
                avisos.append(f"paridade_divergente(stdlib={h_std[:12]}, duckdb={h_sql[:12]})")
            res = {**res, "itens": itens_sql}

    # conteúdo canônico do artefato (independe do executor e da hora: NF-04)
    teto_art = int(t["artefato_itens"])
    itens = res["itens"]
    podados = dict(res.get("podados") or {})
    if len(itens) > teto_art:
        podados["teto_artefato"] = podados.get("teto_artefato", 0) + len(itens) - teto_art
        itens = itens[:teto_art]
    shas = sorted({e["raw_sha256"] for e in eventos})
    conteudo = {**res, "itens": itens, "podados": dict(sorted(podados.items())),
                "tecnica": tid, "versao": mod.VERSAO, "versao_nucleo": versao_nucleo(), "parametros": params,
                "semente": semente,
                "entrada": {"filtro": filtro, "n_eventos": len(eventos), "ingestoes": [s[:12] for s in shas],
                            "ordem_entrada": "seq", "execucao": exe_entrada}}
    if receita:
        conteudo["receita"] = receita
    try:
        texto = canon(conteudo)
    except (TypeError, ValueError) as e:
        raise ErroRunner(f"{tid}: saída não serializável ({e})", motivo="saida-invalida") from None
    sha = sha256(texto)
    ings = {i["raw_sha256"]: i.get("evidencia") for i in _store.ingestoes(caso_dir)}
    evidencias = sorted({ings[s] for s in shas if ings.get(s)})
    observacao = res.get("observacao") if res.get("observacao") in (vocab("eixos.observacao") or []) else (
        "observado" if res["n_total"] else "nao-observado")
    for a in res.get("avisos") or []:
        if a not in avisos:
            avisos.append(a)
    if res.get("insuficiente"):
        avisos.append(f"insuficiente({res['insuficiente']})")

    with _store.trava(caso_dir):
        regs = led.ler()
        rid = _proximo_id(regs, "R")
        nome = f"{rid}-{tid}.json"
        destino = caso_dir / "artefatos" / nome
        destino.parent.mkdir(parents=True, exist_ok=True)
        destino.write_text(texto, encoding="utf-8")
        corpo_r = {"tipo_artefato": "tecnica", "caminho": f"artefatos/{nome}", "sha256": sha,
                   "tecnica": f"{tid}@{mod.VERSAO}", "executor": exe, "parametros": params, "semente": semente,
                   "versao_nucleo": versao_nucleo(), "ordem_entrada": "seq", "threads": 1,
                   "n_total": res["n_total"], "n_itens": len(itens), "corte": res.get("corte"),
                   "podados": conteudo["podados"], "denominador": res.get("denominador"),
                   "aprendizado": res.get("aprendizado"), "passo": passo}
        if evidencias:
            corpo_r["derivado_de"] = evidencias
        if paridade is not None:
            corpo_r["paridade"] = paridade
        if receita:
            corpo_r["receita"] = receita
        art = led.acrescentar("artefato", corpo_r, autor=AUTOR)
        if art["id"] != rid:  # corrida com outro gravador: o arquivo também ganha o nome do ID real
            (caso_dir / "artefatos" / f"{art['id']}-{tid}.json").write_text(texto, encoding="utf-8")

        meta = {"execucao": "completo", "tecnica": f"{tid}@{mod.VERSAO}", "executor": exe, "passo": passo,
                "resultado": "X-0000", "artefato": art["id"], "caminho": corpo_r["caminho"], "sha256": sha,
                "n_entrada": len(eventos), "n_total": res["n_total"], "observacao": observacao,
                "cobertura": cobertura or res.get("cobertura") or "nao-verificada"}
        for k in ("denominador", "aprendizado", "corte"):
            if res.get(k) is not None:
                meta[k] = envelope.limpar(res[k], t["valor"])[0]
        if conteudo["podados"]:
            meta["podados"] = conteudo["podados"]
        if res.get("notas"):
            meta["notas"] = envelope.limpar(res["notas"], t["valor"])[0]
        if paridade is not None:
            meta["paridade"] = paridade["igual"]
        if avisos:
            meta["avisos"] = avisos
        saida = envelope.resposta(meta, itens, limite=limite, total=res["n_total"],
                                  criterio="ordem do artefato", t=t)
        mostrados = len((saida.get("dado_nao_confiavel") or {}).get("itens") or [])
        bytes_ctx = len(envelope.para_texto(saida).encode("utf-8"))
        corpo_x = {"passo": passo, "execucao": "completo", "observacao": observacao, "cobertura": meta["cobertura"],
                   "evidencias": evidencias, "artefato": art["id"], "tecnica": f"{tid}@{mod.VERSAO}",
                   "transparencia": "transparente", "executor": exe,
                   "consulta_efetiva": f"motorctl tecnica {tid}@{mod.VERSAO} {canon(params)}",
                   "linhas_devolvidas": mostrados, "linhas_totais": res["n_total"],
                   "custo": {"bytes_contexto": bytes_ctx, "chamadas": 1, "tempo_s": round(time.monotonic() - t0, 3)}}
        if cobertura_de:
            corpo_x["cobertura_de"] = cobertura_de
        if avisos:
            corpo_x["avisos"] = avisos
        if receita:
            corpo_x["receita"] = receita
            meta["receita"] = receita
        x = led.acrescentar("resultado", corpo_x, autor=AUTOR)
    saida["resultado"] = x["id"]
    return saida


def gravar_resultado_consulta(caso_dir, passo, meta, mostrados, bytes_ctx, tempo_s):
    """`resultado` de uma `motorctl consulta --passo` (autocaptura; COUNT-FIRST no `linhas_totais`)."""
    led = Ledger(caso_dir)
    if led.por_id().get(passo, {}).get("tipo") != "passo":
        raise ErroRunner(f"passo inexistente no ledger: {passo}", motivo="passo-inexistente")
    exe = str(meta.get("execucao") or "completo")
    total = meta.get("linhas_totais", meta.get("n_total", meta.get("n", 0))) or 0
    shas = {i["raw_sha256"]: i.get("evidencia") for i in _store.ingestoes(caso_dir)}
    corpo = {"passo": passo, "execucao": exe, "observacao": "observado" if meta.get("n_eventos", total) else
             "nao-observado", "cobertura": "nao-verificada", "evidencias": sorted(e for e in shas.values() if e),
             "consulta_efetiva": meta.get("consulta_efetiva"), "linhas_devolvidas": mostrados, "linhas_totais": total,
             "executor": meta.get("executor"), "transparencia": "transparente",
             "custo": {"bytes_contexto": bytes_ctx, "chamadas": 1, "tempo_s": tempo_s}}
    return led.acrescentar("resultado", corpo, autor=AUTOR)
