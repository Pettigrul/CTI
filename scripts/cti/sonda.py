"""Sonda de cobertura `cobertura.sonda` (ADR 0010; spec §8, R-V2..R-V4; contratos.md §6.6, §6.8).

Mede, sobre eventos normalizados (`cti.evento`), se um "não encontrado" valeria como negativa:
  disponibilidade   eventos da fonte por entidade na janela efetiva
  população         entidades com a fonte sobre um denominador real (inventário ou declarado; proxy não verifica)
  continuidade      maior buraco por entidade (bordas incluídas) contra max(buraco_horas, buraco_fator × típico)
  campos            presença dos campos do requisito nos eventos do requisito (≥ limiar `campos`)
  latência/retenção janela efetiva = [max(início, retido mais antigo), min(fim, agora − latência)], declarada
                    no manifesto ou medida pela ingestão (borda sem dado acima do limiar de buraco)
  parsing           rejeitados/lidos, quando informado
  adulteração       marcador de limpeza de log (ex.: SYSTEM_AUDIT_LOG_WIPE → `log_limpo`) ou salto de sequência
  permissão         entidades que o principal não lê (`sem_permissao` do manifesto: lista ou "*") → `sem-permissao`
e exige um **controle** (`positivo`, `positivo-de-classe`, `relaxado`, `declarado`) para `verificada`.

Saída por subescopo: `verificada` (o único onde o zero é negativa), `nao-observavel`, `lacuna` e, à parte,
`nao-verificada` (entidades saudáveis sem controle ou sem denominador real). R-V4 na classe das lacunas:
`sem-fonte`/`sem-campo` → `nao-observavel`; `adulterada` → `telemetria-adulterada`; o resto → `lacuna-telemetria`.

`sondar(...)` é pura (sem ledger, sem disco); `registrar(...)` grava `artefato` (tipo `sonda`), `resultado` (com
`avalia: P-…`) e uma `lacuna` por subescopo não verificado.
"""
import hashlib
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from . import agora as agora_iso, vocab
from .evento import caminho, casa_filtro, normalizar_valor
from .ledger import Ledger

ID = "cobertura.sonda"
VERSAO = "1.0"
CONTROLES = ("positivo", "positivo-de-classe", "relaxado", "declarado")
PAPEIS_PADRAO = {"host": ["observador", "principal"], "usuario": ["principal"], "ip": ["origem", "principal"]}
MARCADORES_PADRAO = [{"acao": ["log_limpo", "auditoria_desativada"]}]
NAO_OBSERVAVEL = ("sem-fonte", "sem-campo")
FECHARIA = {
    "sem-fonte": "coleta da fonte nessas entidades (agente ou encaminhamento) ou outra fonte que registre o requisito",
    "sem-campo": "fonte que registre o campo exigido (ver cartão de fonte) ou requisito reformulado sem ele",
    "buraco-temporal": "telemetria do intervalo sem dados (reingestão, outra fonte) ou janela que exclua o buraco",
    "populacao-parcial": "campo do requisito preenchido pelo parser (ou eventos do requisito) nessas entidades",
    "fora-da-retencao": "dado do intervalo fora da retenção (archive, backup ou outra fonte)",
    "adulterada": "fonte independente da entidade (EDR, rede, coletor central) a partir do momento da adulteração",
    "sem-permissao": "principal com leitura sobre a fonte",
}


def _t(iso):
    return datetime.fromisoformat(str(iso).replace("Z", "+00:00"))


def _iso(d):
    return d.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _janela(j):
    if isinstance(j, str):
        de, ate = j.split("/", 1)
    else:
        de, ate = j.get("de", j.get("inicio")), j.get("ate", j.get("fim"))
    return _t(de), _t(ate)


def limiares_efetivos(sobre=None):
    base = dict(vocab("cobertura.limiares") or {})
    base.update(sobre or {})
    return {"populacao": float(base.get("populacao", 0.9)), "buraco_horas": float(base.get("buraco_horas", 2)),
            "buraco_fator": float(base.get("buraco_fator", 2)), "campos": float(base.get("campos", 0.95))}


def _entidade_spec(escopo):
    e = escopo.get("entidade", "host")
    if isinstance(e, str):
        return e, PAPEIS_PADRAO.get(e)
    return e["tipo"], e.get("papeis") or PAPEIS_PADRAO.get(e["tipo"])


def _chaves(ev, tipo, papeis):
    vals = [x["valor"] for x in ev.get("entidades", []) if x["tipo"] == tipo and (not papeis or x["papel"] in papeis)]
    if not vals and tipo in ev.get("campos", {}):
        v = normalizar_valor(tipo, ev["campos"][tipo])
        vals = [v] if v else []
    return sorted(set(vals))


def _controles(controle):
    if not controle:
        return []
    lst = controle if isinstance(controle, list) else [controle]
    out = []
    for c in lst:
        c = {"tipo": c} if isinstance(c, str) else dict(c)
        if c.get("tipo") not in CONTROLES:
            raise ValueError(f"controle fora de {list(CONTROLES)}: {c.get('tipo')!r}")
        out.append(c)
    return out


def _denominador(escopo, manifesto, tipo, vistos):
    d = escopo.get("denominador")
    if d is None and manifesto and manifesto.get("populacao_esperada"):
        pop = manifesto["populacao_esperada"]
        if pop.get("valores") is None and pop.get("ref"):
            from .fonte.caso import populacao
            pop = populacao(manifesto)
        d = {"tipo": pop.get("denominador", "inventario"), "valores": pop.get("valores") or [], "ref": pop.get("ref"),
             "decisao": pop.get("decisao")}
    if isinstance(d, list):
        d = {"tipo": "inventario", "valores": d}
    if not d or d.get("tipo") == "proxy-baseline" or not d.get("valores"):
        return {"tipo": "proxy-baseline", "valores": sorted(vistos), "real": False,
                **({"ref": d.get("ref")} if d and d.get("ref") else {})}
    vals = sorted({normalizar_valor(tipo, v) or str(v) for v in d["valores"]})
    return {"tipo": d.get("tipo", "inventario"), "valores": vals, "real": True,
            **{k: d[k] for k in ("ref", "decisao") if d.get(k)}}


def sondar(eventos, escopo, manifesto=None, controle=None, limiares=None, agora=None):
    """Função pura. `eventos`: normalizados da fonte. Devolve o dicionário da sonda (ver docstring do módulo)."""
    manifesto = manifesto or {}
    lim = limiares_efetivos(limiares)
    agora_d = _t(agora) if agora else datetime.now(timezone.utc)
    medido_em = _iso(agora_d)
    tipo, papeis = _entidade_spec(escopo)
    req = escopo.get("requisito") or {}
    filtro_req = req.get("filtro", escopo.get("filtro")) or {}
    campos_req = list(req.get("campos", escopo.get("campos")) or [])
    filtro_fonte = escopo.get("filtro_fonte") or {}
    de, ate = _janela(escopo["janela"])
    avisos = []

    # ---- janela efetiva (declarada e medida)
    cortes = []
    de_ef, ate_ef = de, ate
    if manifesto.get("retencao_dias") is not None:
        retido = agora_d - timedelta(days=float(manifesto["retencao_dias"]))
        if retido > de_ef:
            cortes.append({"janela": f"{_iso(de_ef)}/{_iso(min(retido, ate))}", "motivo": "fora-da-retencao",
                           "metodo": "retenção declarada", "detalhe": f"retenção de {manifesto['retencao_dias']} d"})
            de_ef = min(retido, ate)
    if manifesto.get("latencia_horas") is not None:
        pronto = agora_d - timedelta(hours=float(manifesto["latencia_horas"]))
        if pronto < ate_ef:
            cortes.append({"janela": f"{_iso(max(pronto, de_ef))}/{_iso(ate_ef)}", "motivo": "buraco-temporal",
                           "metodo": "latência declarada", "detalhe": f"latência de {manifesto['latencia_horas']} h"})
            ate_ef = max(pronto, de_ef)
    da_fonte = [e for e in eventos if e.get("ts") and casa_filtro(e, filtro_fonte)]
    na_janela = [e for e in da_fonte if de_ef <= _t(e["ts"]) < ate_ef]
    limiar_borda = timedelta(hours=lim["buraco_horas"])
    if na_janela:
        ts_all = sorted(_t(e["ts"]) for e in na_janela)
        if ts_all[-1] < ate_ef - limiar_borda:
            cortes.append({"janela": f"{_iso(ts_all[-1])}/{_iso(ate_ef)}", "motivo": "buraco-temporal",
                           "metodo": "latência medida (nenhuma entidade com dado no fim da janela)",
                           "detalhe": f"{(ate_ef - ts_all[-1]).total_seconds() / 3600:.1f} h sem ingestão"})
            ate_ef = ts_all[-1] + timedelta(milliseconds=1)
        if ts_all[0] > de_ef + limiar_borda:
            cortes.append({"janela": f"{_iso(de_ef)}/{_iso(ts_all[0])}", "motivo": "fora-da-retencao",
                           "metodo": "retenção medida (nenhuma entidade com dado no início da janela)",
                           "detalhe": f"{(ts_all[0] - de_ef).total_seconds() / 3600:.1f} h sem dado retido"})
            de_ef = ts_all[0]
    janela_ef = f"{_iso(de_ef)}/{_iso(ate_ef)}"

    # ---- disponibilidade por entidade
    por_ent = {}
    for e in na_janela:
        for k in _chaves(e, tipo, papeis):
            por_ent.setdefault(k, []).append(e)
    den = _denominador(escopo, manifesto, tipo, por_ent)
    esperados = den["valores"]
    fora = sorted(set(por_ent) - set(esperados)) if den["real"] else []

    # ---- campos não registrados pela fonte (declarado: R-V4 sem-campo)
    registrados = manifesto.get("campos")
    nao_reg = set(manifesto.get("nao_registra") or [])
    sem_campo = [c for c in campos_req if c in nao_reg or (registrados is not None and c not in registrados)]

    # ---- entidades que o principal não lê (restrição de leitura declarada pela fonte)
    sem_perm = manifesto.get("sem_permissao")
    sem_perm = "*" if sem_perm == "*" else {normalizar_valor(tipo, x) or str(x) for x in (sem_perm or [])}

    # ---- intervalo típico declarado
    tipico_s = float(manifesto["intervalo_tipico_min"]) * 60 if manifesto.get("intervalo_tipico_min") else None
    seq = manifesto.get("campo_sequencial")
    marcadores = (manifesto.get("marcadores_adulteracao") or []) + MARCADORES_PADRAO

    # ---- parsing
    parsing = manifesto.get("parsing") or escopo.get("parsing")
    parsing_ok = True
    med_parsing = {"estado": "nao-medido", "metodo": "não informado pela fonte"}
    if parsing and parsing.get("lidos"):
        frac_rej = float(parsing.get("rejeitados", 0)) / float(parsing["lidos"])
        parsing_ok = frac_rej <= 1 - lim["campos"]
        med_parsing = {"lidos": parsing["lidos"], "rejeitados": parsing.get("rejeitados", 0),
                       "fracao_rejeitada": round(frac_rej, 4), "ok": parsing_ok,
                       "metodo": "rejeitados/lidos da ingestão", "medido_em": medido_em}

    # ---- por entidade
    estado_ent, buracos, campos_ruins, adult = {}, {}, {}, {}
    for k in esperados:
        evs = sorted(por_ent.get(k, []), key=lambda e: e["ts"])
        motivos = []
        if sem_perm == "*" or k in sem_perm:
            estado_ent[k] = ("lacuna", [("sem-permissao", {"metodo": "restrição de leitura declarada pela fonte"})])
            continue
        if sem_campo:
            estado_ent[k] = ("nao-observavel", [("sem-campo", {"campos": sem_campo})])
            continue
        if not evs:
            estado_ent[k] = ("nao-observavel", [("sem-fonte", {"eventos": 0})])
            continue
        ts = [_t(e["ts"]) for e in evs]
        internos = [(b - a).total_seconds() for a, b in zip(ts, ts[1:])]
        tip = tipico_s if tipico_s else (sorted(internos)[len(internos) // 2] if len(internos) >= 2 else 0)
        lim_s = max(lim["buraco_horas"] * 3600, lim["buraco_fator"] * tip)
        pontos = [de_ef] + ts + [ate_ef]
        gaps = [(pontos[i + 1] - pontos[i], pontos[i], pontos[i + 1]) for i in range(len(pontos) - 1)]
        maior = max(gaps, key=lambda g: g[0])
        if maior[0].total_seconds() > lim_s:
            det = {"maior_h": round(maior[0].total_seconds() / 3600, 1), "de": _iso(maior[1]), "ate": _iso(maior[2]),
                   "limiar_h": round(lim_s / 3600, 2)}
            buracos[k] = det
            motivos.append(("buraco-temporal", det))
        reqs = [e for e in evs if casa_filtro(e, filtro_req)]
        if not reqs:
            campos_ruins[k] = {"eventos_do_requisito": 0}
            motivos.append(("populacao-parcial", {"eventos_do_requisito": 0}))
        else:
            fr = {c: round(sum(1 for e in reqs if e.get("campos", {}).get(c) not in (None, "")) / len(reqs), 4)
                  for c in campos_req}
            ruins = {c: f for c, f in fr.items() if f < lim["campos"]}
            if ruins:
                campos_ruins[k] = ruins
                motivos.append(("populacao-parcial", {"campos": ruins}))
        marc = [e for e in evs if any(casa_filtro(e, m) for m in marcadores)]
        if seq:
            vals = [caminho(e, seq) for e in evs]
            nums = [(int(v), e) for v, e in zip(vals, evs) if str(v).isdigit()]
            for (a, _), (b, eb) in zip(nums, nums[1:]):
                if b - a > 1:
                    marc.append(eb)
                    break
        if marc:
            desde = min(e["ts"] for e in marc)
            adult[k] = desde
            motivos.append(("adulterada", {"desde": desde, "marcadores": len(marc)}))
        if not parsing_ok:
            motivos.append(("populacao-parcial", {"parsing": med_parsing.get("fracao_rejeitada")}))
        estado_ent[k] = ("lacuna", motivos) if motivos else ("saudavel", [])

    # ---- controles
    ctrls = _controles(controle)
    resultado_ctrl = []
    for c in ctrls:
        if c["tipo"] in ("positivo", "positivo-de-classe"):
            if not c.get("filtro"):
                raise ValueError(f"controle {c['tipo']} exige `filtro` (a mesma consulta, ou a da classe)")
            n = sum(1 for e in na_janela if casa_filtro(e, c["filtro"]))
            resultado_ctrl.append({"tipo": c["tipo"], "ok": n > 0, "n": n, "metodo": "consulta sobre a janela efetiva"})
        elif c["tipo"] == "relaxado":
            n = sum(1 for k, (st, _) in estado_ent.items() if st == "saudavel")
            resultado_ctrl.append({"tipo": "relaxado", "ok": n > 0, "entidades": n,
                                   "metodo": "requisito sem o predicado discriminante devolve eventos com os campos"})
        else:
            resultado_ctrl.append({"tipo": "declarado", "ok": bool(c.get("decisao")), "decisao": c.get("decisao"),
                                   "metodo": "atestado pelo especialista (registro decisao)"})
            if not c.get("decisao"):
                avisos.append("controle declarado sem `decisao` (D-…): não vale como controle")
    for r in resultado_ctrl:
        if not r["ok"] and r["tipo"] in ("positivo", "positivo-de-classe"):
            avisos.append(f"controle {r['tipo']} falhou: a consulta não achou o evento conhecido; a cobertura do "
                          "requisito não está demonstrada")
    rotulo = "+".join(r["tipo"] for r in resultado_ctrl if r["ok"]) or None
    falhou_ctrl = any(not r["ok"] and r["tipo"] in ("positivo", "positivo-de-classe") for r in resultado_ctrl)
    pode_verificar = den["real"] and rotulo is not None and not falhou_ctrl
    if not den["real"]:
        avisos.append("sem denominador real (inventário ou declarado): população não se mede; cobertura nao-verificada")
    if not ctrls:
        avisos.append("sem controle: nenhum subescopo pode ser verificada (ADR 0010)")

    # ---- partição
    verificadas, nao_obs, lacunas, nao_ver = [], [], [], []
    for k in esperados:
        st, motivos = estado_ent[k]
        if st == "saudavel":
            (verificadas if pode_verificar else nao_ver).append(k)
        elif st == "nao-observavel":
            nao_obs.append({"entidade": k, "motivo": motivos[0][0], "detalhe": motivos[0][1]})
        else:
            for m, det in motivos:
                lacunas.append({"entidade": k, "motivo": m, "detalhe": det})
    for c in cortes:
        lacunas.append({"entidade": None, "janela": c["janela"], "motivo": c["motivo"], "detalhe": c})
    if not parsing_ok:
        avisos.append(f"parsing com {med_parsing['fracao_rejeitada']:.1%} de rejeitados: nenhuma entidade verificada")
    motivos_glob = sorted({x["motivo"] for x in nao_obs} | {x["motivo"] for x in lacunas})
    n_esp = len(esperados)
    frac = len(verificadas) / n_esp if n_esp else 0.0
    if not pode_verificar:
        cobertura = "nao-verificada"
    elif not motivos_glob and frac >= lim["populacao"]:
        cobertura = f"verificada(controle={rotulo}, populacao={len(verificadas)}/{n_esp}, janela={janela_ef})"
    else:
        ms = set(motivos_glob) | ({"populacao-parcial"} if frac < lim["populacao"] else set())
        cobertura = "insuficiente(" + "|".join(sorted(ms)) + ")"
    sub_ver = {"entidades": verificadas, "janela": janela_ef,
               "cobertura": f"verificada(controle={rotulo}, populacao={len(verificadas)}/{len(verificadas)}, "
                            f"janela={janela_ef})" if verificadas else None}
    frases = vocab("cobertura.frases") or {}
    if verificadas:
        escopo_txt = f"{len(verificadas)} de {n_esp} {tipo}(s)"
        frase = frases.get("negativa", "não observado em {escopo} na janela {janela}, com cobertura verificada "
                                       "({controle})").format(escopo=escopo_txt, janela=janela_ef, controle=rotulo)
        if len(verificadas) < n_esp:
            frase += "; nos demais, " + frases.get("ausencia", "ausência de evidência")
    else:
        frase = frases.get("ausencia", "ausência de evidência: a cobertura não foi verificada")
    req_obs = sum(1 for e in na_janela if casa_filtro(e, filtro_req))
    itens = []
    for k in esperados:
        st, motivos = estado_ent[k]
        base = "verificada" if k in verificadas else ("nao-verificada" if st == "saudavel" else st)
        itens.append({"chave": f"{tipo}:{k}", "escore": 1.0 if base == "verificada" else 0.0, "base": base,
                      "subescores": {"eventos": len(por_ent.get(k, [])),
                                     "maior_buraco_h": (buracos.get(k) or {}).get("maior_h"),
                                     "campos": campos_ruins.get(k), "adulterada_desde": adult.get(k)},
                      "motivos": [m for m, _ in motivos]})
    itens.sort(key=lambda i: (-i["escore"], i["chave"]))
    return {
        "tecnica": f"{ID}@{VERSAO}", "executor": "stdlib",
        "requisito": {"descricao": req.get("descricao"), "attack": req.get("attack"), "filtro": filtro_req,
                      "campos": campos_req},
        "entidade": {"tipo": tipo, "papeis": papeis},
        "janela_pedida": f"{_iso(de)}/{_iso(ate)}", "janela_efetiva": janela_ef,
        "denominador": {k: v for k, v in den.items() if k != "valores"} | {"n": n_esp},
        "limiares": lim,
        "medidas": {
            "disponibilidade": {"eventos": len(na_janela), "entidades_com_fonte": len(set(por_ent) & set(esperados)),
                                "fora_do_denominador": fora[:50], "eventos_do_requisito": req_obs,
                                "metodo": "contagem de eventos da fonte por entidade na janela efetiva",
                                "medido_em": medido_em},
            "populacao": {"denominador": den["tipo"], "esperados": n_esp, "com_fonte": len(set(por_ent) & set(esperados)),
                          "verificadas": len(verificadas), "fracao": round(frac, 4),
                          "metodo": "entidades com a fonte / denominador", "medido_em": medido_em},
            "continuidade": {"buracos": buracos, "intervalo_tipico_min": manifesto.get("intervalo_tipico_min"),
                             "origem_intervalo": "declarado" if tipico_s else "medido (mediana por entidade)",
                             "metodo": "maior intervalo sem evento por entidade, bordas da janela incluídas",
                             "medido_em": medido_em},
            "campos": {"exigidos": campos_req, "abaixo_do_limiar": campos_ruins, "nao_registrados": sem_campo,
                       "metodo": "fração de eventos do requisito com o campo preenchido", "medido_em": medido_em},
            "latencia_retencao": {"cortes": cortes, "metodo": "declarado no manifesto e medido pela ingestão",
                                  "medido_em": medido_em},
            "parsing": med_parsing,
            "adulteracao": {"entidades": adult, "metodo": "marcadores de limpeza/desativação e salto de sequência",
                            "medido_em": medido_em},
        },
        "controle": {"pedido": [c["tipo"] for c in ctrls], "resultado": resultado_ctrl, "rotulo": rotulo},
        "subescopos": {"verificada": sub_ver, "nao-observavel": nao_obs, "lacuna": lacunas,
                       "nao-verificada": nao_ver},
        "cobertura": cobertura, "motivos": motivos_glob,
        "observacao": "observado" if na_janela else "nao-observado",
        "frase": frase, "avisos": avisos, "itens": itens, "n_total": n_esp,
    }


def classe_lacuna(motivo):
    """R-V4."""
    if motivo in NAO_OBSERVAVEL:
        return "nao-observavel"
    if motivo == "adulterada":
        return "telemetria-adulterada"
    return "lacuna-telemetria"


def registrar(caso_dir, passo, sonda, avalia=None, evidencias=None, autor="ferramenta:sonda-cobertura",
              parametros=None):
    """Grava artefato (tipo sonda) + resultado (avalia: P-…) + uma lacuna por subescopo (motivo) não verificado."""
    caso_dir = Path(caso_dir)
    led = Ledger(caso_dir)
    vig = led.por_id()
    if vig.get(passo, {}).get("tipo") != "passo":
        raise ValueError(f"N1: passo inexistente no ledger do caso: {passo}")
    linha = vig[passo].get("linha")
    regs = led.ler()
    prox = 1 + max([int(r["id"].split("-")[1]) for r in regs if r["id"].startswith("R-")] or [0])
    conteudo = json.dumps(sonda, ensure_ascii=False, sort_keys=True, indent=1).encode("utf-8")
    sha = hashlib.sha256(conteudo).hexdigest()
    rel = Path("artefatos") / f"R-{prox:04d}-{ID}.json"
    (caso_dir / rel).parent.mkdir(parents=True, exist_ok=True)
    (caso_dir / rel).write_bytes(conteudo)
    r = led.acrescentar("artefato", {
        "tipo_artefato": "sonda", "caminho": str(rel), "sha256": sha, "executor": "stdlib",
        "tecnica": f"{ID}@{VERSAO}", "parametros": parametros or {"requisito": sonda["requisito"],
                                                                  "controle": sonda["controle"]["pedido"]},
        "denominador": sonda["denominador"], "n_total": sonda["n_total"], "versao_nucleo": vocab("motor.versao_nucleo"),
        **({"derivado_de": list(evidencias)} if evidencias else {})}, autor=autor)
    sub = sonda["subescopos"]
    x = led.acrescentar("resultado", {
        "passo": passo, "execucao": "completo", "observacao": sonda["observacao"], "cobertura": sonda["cobertura"],
        "avalia": avalia or passo, "tecnica": f"{ID}@{VERSAO}", "artefato": r["id"],
        "janela_efetiva": sonda["janela_efetiva"], "evidencias": list(evidencias or []),
        "subescopos": {"verificada": len(sub["verificada"]["entidades"]), "nao-observavel": len(sub["nao-observavel"]),
                       "lacuna": len({(x["entidade"], x.get("janela")) for x in sub["lacuna"]}),
                       "nao-verificada": len(sub["nao-verificada"])},
        "frase": sonda["frase"], **({"avisos": sonda["avisos"][:20]} if sonda["avisos"] else {})}, autor=autor)
    grupos = {}
    for item in sub["nao-observavel"] + sub["lacuna"]:
        grupos.setdefault(item["motivo"], []).append(item)
    lac = []
    tipo = sonda["entidade"]["tipo"]
    req = sonda["requisito"].get("descricao") or json.dumps(sonda["requisito"]["filtro"], ensure_ascii=False)
    for motivo in sorted(grupos):
        itens = grupos[motivo]
        ents = sorted({i["entidade"] for i in itens if i["entidade"]})
        jan = sorted({i["janela"] for i in itens if i.get("janela")})
        alvo = f"{len(ents)} {tipo}(s)" if ents else f"janela {', '.join(jan)}"
        g = led.acrescentar("lacuna", {
            "classe": classe_lacuna(motivo), "motivo": f"insuficiente({motivo})",
            "texto": f"{alvo} com {motivo} para {req[:200]}", "dados_que_fechariam": FECHARIA.get(motivo, "?"),
            "subescopo": {"tipo": tipo, "entidades": ents[:200], "n": len(ents), **({"janelas": jan} if jan else {})},
            "janela": jan[0] if jan and not ents else sonda["janela_efetiva"], "resultado": x["id"],
            **({"linha": linha} if linha else {})}, autor=autor)
        lac.append(g["id"])
    return {"artefato": r["id"], "resultado": x["id"], "lacunas": lac, "caminho": str(rel), "sha256": sha,
            "registrado_em": agora_iso()}
