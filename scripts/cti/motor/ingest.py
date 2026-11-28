"""Ingestão de logs fornecidos (ADR 0013 §4–§5; spec §6).

1. O bruto vai intacto para `raw/telemetria/<sha256>.<ext>` (`gravar_bruto`, classe telemetria).
2. Formato detectado por assinatura (ou `--formato`); ambíguo sai `nao-executado(formato-ambiguo)` com candidatos.
3. Mapa por nome (`--mapa`) ou por assinatura dos registros; sem mapa reconhecido, `generico` com aviso.
4. Cada registro vira evento normalizado com o `nativo` intacto; erro de parse vai para `work/rejeitados.jsonl`
   (posição, classe, hash; nunca o conteúdo); duplicata (mesmo hash do bruto na mesma fonte) é marcada `dup_de`,
   nunca apagada; fuso ausente é assumido UTC, contado, e gera uma `lacuna`.
5. UM registro `evidencia` (autor `ferramenta:motorctl`) com `n_lidos, n_ok, n_rejeitados, n_dup, tz_assumida,
   ts_min, ts_max` e os parâmetros de reprodução em `motor{}` (usados pelo `reconstruir`).
"""
import hashlib
import os
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from .. import evento
from ..ledger import Ledger, registrar_evidencia
from . import AUTOR, SCHEMA_MOTOR, canon, formatos, mapas
from . import store as _store


class NaoExecutado(Exception):
    def __init__(self, motivo, **info):
        super().__init__(motivo)
        self.motivo, self.info = motivo, info


def _amostra(dados, formato, opcoes, n=mapas.AMOSTRA):
    out = []
    for _pos, reg, erro, _h in formatos.ler(dados, formato, opcoes):
        if erro is None:
            out.append(reg)
            if len(out) >= n:
                break
    return out


def preparar(caso_dir, dados_brutos, nome, mapa=None, formato=None, opcoes=None, ano=None):
    """Detecta formato e mapa sem gravar nada. Devolve (dados, formato, opcoes, mapa_dict, info)."""
    try:
        dados, compressao = formatos.abrir(dados_brutos)
        if formato:
            if formato not in formatos.FORMATOS:
                raise formatos.ErroFormato(f"formato desconhecido: {formato}", motivo="formato-desconhecido",
                                           candidatos=formatos.FORMATOS)
            opcoes = dict(opcoes or {})
        else:
            formato, op = formatos.detectar(dados, nome)
            opcoes = {**op, **(opcoes or {})}
    except formatos.ErroFormato as e:
        raise NaoExecutado(e.motivo, candidatos=e.candidatos, detalhe=str(e)) from None
    if formato == "syslog" and "ano" not in opcoes:
        opcoes["ano"] = int(ano or datetime.now(timezone.utc).year)
    info = {"compressao": compressao, "avisos": []}
    try:
        if mapa:
            m = mapas.carregar(mapa, caso_dir)
            info["deteccao_mapa"] = "declarado"
        else:
            nome_mapa, det = mapas.detectar(_amostra(dados, formato, opcoes), caso_dir)
            m = mapas.carregar(nome_mapa, caso_dir)
            info["deteccao_mapa"] = {"fracao": det.get("fracao"), "candidatos": det.get("candidatos", [])}
            info["avisos"] += det.get("avisos", [])
    except mapas.ErroMapa as e:
        raise NaoExecutado(e.motivo, candidatos=e.candidatos, detalhe=str(e)) from None
    return dados, formato, opcoes, m, info


def processar(caso_dir, dados, sha, formato, opcoes, aplic, rotulo, vistos, seq0, tmp):
    """Lê, normaliza e grava os eventos canônicos em `tmp`. Devolve (resumo, rejeitados, novos_dedup)."""
    r = {"n_lidos": 0, "n_ok": 0, "n_rejeitados": 0, "n_dup": 0, "tz_assumida": 0, "n_ts_nulo": 0,
         "ts_min": None, "ts_max": None, "por_fonte": {}, "por_classe": {}, "rejeitados_por_erro": {}}
    rejeit, novos = [], []
    seq = seq0
    hasher = hashlib.sha256()
    with open(tmp, "w", encoding="utf-8") as out:
        for pos, reg, erro, hb in formatos.ler(dados, formato, opcoes):
            r["n_lidos"] += 1
            if erro is not None:
                r["n_rejeitados"] += 1
                r["rejeitados_por_erro"][erro] = r["rejeitados_por_erro"].get(erro, 0) + 1
                rejeit.append({"raw_sha256": sha, "pos": pos, "erro": erro, "h_bruto": hb})
                continue
            ref = evento.ev_ref(rotulo, sha, pos)
            ev = aplic.aplicar(reg, ref)
            h = hashlib.sha256(f"{ev['fonte']}\x00{hb}".encode()).hexdigest()[:32]
            dup = vistos.get(h)
            if dup is None:
                vistos[h] = ref
                novos.append((h, ref))
            seq += 1
            ev.update({"seq": seq, "pos": pos, "raw_sha256": sha, "h": h, "dup_de": dup})
            linha = canon(ev) + "\n"
            out.write(linha)
            hasher.update(linha.encode("utf-8"))
            if dup is not None:
                r["n_dup"] += 1
                continue
            r["n_ok"] += 1
            if ev.get("ts_assumido"):
                r["tz_assumida"] += 1
            ts = ev.get("ts")
            if ts is None:
                r["n_ts_nulo"] += 1
            else:
                r["ts_min"] = ts if r["ts_min"] is None or ts < r["ts_min"] else r["ts_min"]
                r["ts_max"] = ts if r["ts_max"] is None or ts > r["ts_max"] else r["ts_max"]
            pf = r["por_fonte"].setdefault(ev["fonte"], {"n": 0, "ts_min": None, "ts_max": None})
            pf["n"] += 1
            if ts:
                pf["ts_min"] = ts if pf["ts_min"] is None or ts < pf["ts_min"] else pf["ts_min"]
                pf["ts_max"] = ts if pf["ts_max"] is None or ts > pf["ts_max"] else pf["ts_max"]
            r["por_classe"][ev["classe"]] = r["por_classe"].get(ev["classe"], 0) + 1
    r["seq_ini"], r["seq_fim"] = seq0 + 1, seq
    r["eventos_sha256"] = hasher.hexdigest()
    r["rejeitados_por_erro"] = dict(sorted(r["rejeitados_por_erro"].items()))
    return r, rejeit, novos


def ingerir(caso_dir, arquivo, mapa=None, fonte=None, formato=None, tz=None, ano=None, opcoes=None,
            execucao_origem=None):
    """Ingere um arquivo no caso. Devolve o resumo (sem valores de log)."""
    caso_dir = Path(caso_dir)
    arquivo = Path(arquivo)
    if not arquivo.is_file():
        raise NaoExecutado("arquivo-inexistente", detalhe=str(arquivo.name))
    dados_brutos = arquivo.read_bytes()
    sha = hashlib.sha256(dados_brutos).hexdigest()
    with _store.trava(caso_dir):
        ja = [i for i in _store.ingestoes(caso_dir) if i["raw_sha256"] == sha]
        if ja:
            raise NaoExecutado("ja-ingerido", evidencia=ja[0].get("evidencia"),
                               detalhe="mesmo sha256 já está no store; para outro mapa, use um mapa do caso e "
                                       "`motorctl reconstruir`")
        dados, formato, opcoes, m, info = preparar(caso_dir, dados_brutos, arquivo.name, mapa, formato, opcoes, ano)
        aplic = mapas.Aplicador(m, caso_dir, tz=tz, fonte=fonte)
        rotulo = fonte or m["fonte"]
        idx = _store.indice(caso_dir)
        fd, tmp = tempfile.mkstemp(prefix="ingestao-", suffix=".jsonl", dir=_store.work(caso_dir))
        os.close(fd)
        try:
            r, rejeit, novos = processar(caso_dir, dados, sha, formato, opcoes, aplic, rotulo,
                                         _store.dedup(caso_dir), int(idx.get("seq", 0)), tmp)
            if r["n_lidos"] == 0:
                raise NaoExecutado("vazio", detalhe="nenhum registro lido")
            motor = {"schema_motor": SCHEMA_MOTOR, "formato": formato, "opcoes": opcoes,
                     "parser": f"{formato}@{formatos.VERSAO_PARSER}", "mapa": m["_nome"], "mapa_versao": aplic.versao,
                     "mapa_origem": m["_origem"], "mapa_sha256": aplic.sha256, "rotulo": rotulo, "fonte": fonte,
                     "tz": tz, "eventos_sha256": r["eventos_sha256"], "n_eventos": r["n_ok"] + r["n_dup"],
                     "compressao": info["compressao"]}
            resumo_txt = (f"ingestão {formato}/{m['_nome']}: {r['n_lidos']} lidos, {r['n_ok']} ok, "
                          f"{r['n_rejeitados']} rejeitados, {r['n_dup']} duplicatas, {r['tz_assumida']} com fuso "
                          "assumido")
            transform = [f"parser:{motor['parser']}", f"mapa:{aplic.versao}",
                         f"tz:{tz or 'assumida-UTC-quando-ausente'}"]
            if info["compressao"]:
                transform.insert(0, f"descompressao:{info['compressao']}")
            consulta = f"motorctl ingerir {arquivo.name} --formato {formato} --mapa {m['_nome']}" + (
                f" --fonte {fonte}" if fonte else "") + (f" --tz {tz}" if tz else "")
            ev_reg = registrar_evidencia(
                caso_dir, fonte=rotulo, consulta=consulta, arquivo=arquivo, classe="telemetria", resumo=resumo_txt,
                ferramenta=AUTOR, n_registros=r["n_ok"], n_lidos=r["n_lidos"], n_ok=r["n_ok"],
                n_rejeitados=r["n_rejeitados"], n_dup=r["n_dup"], tz_assumida=r["tz_assumida"],
                n_ts_nulo=r["n_ts_nulo"], ts_min=r["ts_min"], ts_max=r["ts_max"], transformacoes=transform,
                rejeitados_por_erro=r["rejeitados_por_erro"], arquivo_original=arquivo.name, motor=motor,
                plataforma="arquivo", superficie="motor-local",
                **({"execucao_origem": execucao_origem} if execucao_origem else {}))
            lacuna = None
            if r["tz_assumida"]:
                lacuna = Ledger(caso_dir).acrescentar("lacuna", {
                    "classe": "lacuna-telemetria", "motivo": "insuficiente(fuso-assumido)", "evidencia": ev_reg["id"],
                    "texto": f"{r['tz_assumida']} registros de {rotulo} sem fuso explícito; assumido UTC na ingestão",
                    "dados_que_fechariam": f"fuso de origem de {rotulo} (reingerir com --tz)"}, autor=AUTOR)
            ingestao = {"raw_sha256": sha, "raw_ref": ev_reg["raw_ref"], "evidencia": ev_reg["id"],
                        "rotulo": rotulo, "mapa": m["_nome"], "mapa_versao": aplic.versao, "formato": formato,
                        "opcoes": opcoes, "fonte": fonte, "tz": tz,
                        **{k: r[k] for k in ("n_lidos", "n_ok", "n_rejeitados", "n_dup", "tz_assumida", "n_ts_nulo",
                                             "ts_min", "ts_max", "seq_ini", "seq_fim", "eventos_sha256")},
                        "referenciados": sorted(aplic.referenciados())}
            rejeit = [{**x, "evidencia": ev_reg["id"]} for x in rejeit]
            _store.acrescentar(caso_dir, ingestao, tmp, rejeit, novos, r)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)
    out = {"execucao": "completo", "evidencia": ev_reg["id"], "raw_ref": ev_reg["raw_ref"], "formato": formato,
           "mapa": aplic.versao, "rotulo": rotulo,
           **{k: r[k] for k in ("n_lidos", "n_ok", "n_rejeitados", "n_dup", "tz_assumida", "n_ts_nulo", "ts_min",
                                "ts_max", "rejeitados_por_erro")},
           "por_fonte": {k: v["n"] for k, v in sorted(r["por_fonte"].items())},
           "por_classe": dict(sorted(r["por_classe"].items()))}
    if lacuna:
        out["lacuna"] = lacuna["id"]
    if info["avisos"]:
        out["avisos"] = info["avisos"]
    if info["deteccao_mapa"] != "declarado":
        out["deteccao_mapa"] = info["deteccao_mapa"]
    return out


def reconstruir(caso_dir):
    """Refaz `work/` a partir de `raw/telemetria/` e das `evidencia` de ingestão do ledger, na ordem do ledger.

    Confere, por ingestão, o hash dos eventos (`eventos_sha256`), e portanto os mesmos `ev_ref` (NF-04)."""
    caso_dir = Path(caso_dir)
    regs = [r for r in Ledger(caso_dir).ler() if r["tipo"] == "evidencia" and isinstance(r.get("motor"), dict)]
    relatorio = {"execucao": "completo", "ingestoes": 0, "iguais": 0, "divergentes": [], "avisos": []}
    with _store.trava(caso_dir):
        _store.limpar(caso_dir)
        for ev in regs:
            mt = ev["motor"]
            p = caso_dir / ev["raw_ref"]
            if not p.exists():
                relatorio["avisos"].append(f"bruto_ausente({ev['id']})")
                relatorio["execucao"] = "parcial"
                continue
            dados_brutos = p.read_bytes()
            sha = hashlib.sha256(dados_brutos).hexdigest()
            if sha != ev["raw_sha256"]:
                relatorio["avisos"].append(f"bruto_alterado({ev['id']})")
                relatorio["execucao"] = "parcial"
                continue
            try:
                m = mapas.carregar(mt["mapa"], caso_dir)
            except mapas.ErroMapa:
                relatorio["avisos"].append(f"mapa_ausente({ev['id']}: {mt['mapa']})")
                relatorio["execucao"] = "parcial"
                continue
            aplic = mapas.Aplicador(m, caso_dir, tz=mt.get("tz"), fonte=mt.get("fonte"))
            if aplic.sha256 != mt.get("mapa_sha256"):
                relatorio["avisos"].append(f"mapa_mudou({ev['id']}: {mt['mapa']})")
            dados, _ = formatos.abrir(dados_brutos)
            idx = _store.indice(caso_dir)
            fd, tmp = tempfile.mkstemp(prefix="reconstrucao-", suffix=".jsonl", dir=_store.work(caso_dir))
            os.close(fd)
            try:
                r, rejeit, novos = processar(caso_dir, dados, sha, mt["formato"], mt.get("opcoes") or {}, aplic,
                                             mt["rotulo"], _store.dedup(caso_dir), int(idx.get("seq", 0)), tmp)
                ingestao = {"raw_sha256": sha, "raw_ref": ev["raw_ref"], "evidencia": ev["id"], "rotulo": mt["rotulo"],
                            "mapa": mt["mapa"], "mapa_versao": aplic.versao, "formato": mt["formato"],
                            "opcoes": mt.get("opcoes") or {}, "fonte": mt.get("fonte"), "tz": mt.get("tz"),
                            **{k: r[k] for k in ("n_lidos", "n_ok", "n_rejeitados", "n_dup", "tz_assumida",
                                                 "n_ts_nulo", "ts_min", "ts_max", "seq_ini", "seq_fim",
                                                 "eventos_sha256")},
                            "referenciados": sorted(aplic.referenciados())}
                _store.acrescentar(caso_dir, ingestao, tmp, [{**x, "evidencia": ev["id"]} for x in rejeit], novos, r)
            finally:
                if os.path.exists(tmp):
                    os.unlink(tmp)
            relatorio["ingestoes"] += 1
            if r["eventos_sha256"] == mt.get("eventos_sha256"):
                relatorio["iguais"] += 1
            else:
                relatorio["divergentes"].append(ev["id"])
    if relatorio["divergentes"]:
        relatorio["execucao"] = "parcial"
    relatorio["store"] = {k: v for k, v in _store.estado(caso_dir).items() if k in ("versao_store", "n_eventos",
                                                                                     "n_dup", "n_rejeitados")}
    return relatorio
