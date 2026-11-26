#!/usr/bin/env python3
"""Orquestrador da pipeline de CTI — TODAS as fases, em Python.

Espelha o run_scan.py do ASM: lê o catálogo (config/feeds.yaml), roda as fases, escreve
JSONL no diretório de saída, e opcionalmente empurra para S3 / RDS.

    # coleta de 6h, só arquivos (nada de banco)
    python3 src/orchestrator/run_intel.py --cadence 6h --out ./out

    # uma fase só
    python3 src/orchestrator/run_intel.py --phase brand --out ./out

    # ponta a ponta (coleta -> banco -> correlação -> IA)
    python3 src/orchestrator/run_intel.py --cadence 6h --out ./out --ingest --correlate --ai

PRINCÍPIO (herdado do ASM): cada etapa é ADITIVA e isolada. Fonte que quebra não derruba
a fase; fase que quebra não derruba a rodada; IA que quebra não impede o banco de receber.
O que NÃO pode acontecer é falhar em silêncio — por isso todo erro vira linha no resumo
final e é gravado em cti.sources.ultimo_erro (view cti.v_saude_fontes).
"""
import os
import sys
import json
import time
import argparse
import traceback
from datetime import datetime, timezone

RAIZ = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
sys.path.insert(0, os.path.join(RAIZ, "src", "orchestrator"))
sys.path.insert(0, os.path.join(RAIZ, "src", "collect"))
sys.path.insert(0, os.path.join(RAIZ, "src", "normalize"))
sys.path.insert(0, os.path.join(RAIZ, "src", "ingester"))
sys.path.insert(0, os.path.join(RAIZ, "src", "correlate"))
sys.path.insert(0, os.path.join(RAIZ, "src", "enrich"))

from manifest import M                       # noqa: E402
import harmonize as H                        # noqa: E402

# Fases de coleta de IOC/intel (as que produzem evento canônico).
FASES_COLETA = ("ioc_reputation", "vuln_intel", "brand", "adversary")


def _log(m):
    print(f"[run_intel] {m}", flush=True)


def _novo_run_id():
    return datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")


def coletar_fase(fase, outdir, resumo):
    """Roda todas as fontes ativas de uma fase e escreve <fase>.jsonl harmonizado."""
    if not M.enabled(fase):
        _log(f"{fase}: desligado no feeds.yaml — pulando")
        return []
    fontes = M.sources(fase)
    if not fontes:
        _log(f"{fase}: nenhuma fonte ativa")
        return []

    eventos = []
    for nome, fn, cfg in fontes:
        t0 = time.time()
        try:
            registros = fn(cfg) or []
        except Exception as e:
            # Traceback vai pro log, não pro resumo: o resumo precisa caber na tela.
            traceback.print_exc()
            resumo["erros"].append(f"{fase}/{nome}: {type(e).__name__}: {e}")
            _log(f"  ✗ {nome}: {type(e).__name__}")
            continue
        harmonizados = H.harmonize_many(registros, nome,
                                        {"trust": cfg.get("trust"),
                                         "taxonomy": cfg.get("taxonomy"),
                                         "tlp": cfg.get("tlp")})
        eventos.extend(harmonizados)
        dt = time.time() - t0
        resumo["fontes"].append({"fase": fase, "fonte": nome, "n": len(harmonizados),
                                 "seg": round(dt, 1)})
        _log(f"  ✓ {nome}: {len(harmonizados)} evento(s) em {dt:.1f}s")
        if not harmonizados:
            # "0" é ambíguo entre "nada novo" e "quebrou". Registra para a v_saude_fontes.
            resumo["vazias"].append(f"{fase}/{nome}")

    caminho = os.path.join(outdir, f"{fase}.jsonl")
    with open(caminho, "w", encoding="utf-8") as f:
        for ev in eventos:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")
    _log(f"{fase}: {len(eventos)} evento(s) -> {os.path.basename(caminho)}")
    return eventos


def desscoring(eventos, outdir, resumo):
    """Passa os IPs novos pelo GreyNoise para marcar fundo-de-internet.

    Roda DEPOIS da coleta porque precisa da lista de IPs da rodada. É o único coletor
    que consome a saída dos outros — por isso não está no laço de fases.
    """
    cfg_fase = M.get("ioc_reputation") or {}
    alvo = next((s for s in (cfg_fase.get("sources") or [])
                 if s.get("role") == "DESSCORING" and s.get("enabled", True)), None)
    if not alvo:
        return []
    ips = sorted({ev["obs_value"] for ev in eventos if ev.get("obs_type") == "ip"})
    if not ips:
        return []
    import sources as S
    fn = getattr(S, alvo.get("fn") or "", None)
    if not callable(fn):
        return []
    cfg = dict(alvo)
    cfg["ips"] = ips
    try:
        registros = fn(cfg) or []
    except Exception as e:
        resumo["erros"].append(f"desscoring/{alvo.get('name')}: {type(e).__name__}: {e}")
        return []
    evs = H.harmonize_many(registros, alvo.get("name") or "greynoise", {"trust": alvo.get("trust")})
    # o payload de desscoring precisa sobreviver ao harmonize (vai em raw)
    with open(os.path.join(outdir, "desscoring.jsonl"), "w", encoding="utf-8") as f:
        for ev in evs:
            f.write(json.dumps(ev, ensure_ascii=False) + "\n")
    n_benignos = sum(1 for e in evs if (e.get("raw") or {}).get("benigno"))
    _log(f"desscoring: {len(evs)} IP(s) avaliado(s), {n_benignos} marcado(s) como ruído de fundo")
    resumo["fontes"].append({"fase": "desscoring", "fonte": alvo.get("name"),
                             "n": len(evs), "benignos": n_benignos})
    return evs


def importar_inventario(outdir, resumo):
    """Importa o inventário do ASM-recon -> inventario.json."""
    cfg = M.get("asm_inventory") or {}
    if not cfg.get("enabled", True):
        return None
    import asm_inventory
    try:
        inv = asm_inventory.coletar(cfg)
    except Exception as e:
        traceback.print_exc()
        resumo["erros"].append(f"asm_inventory: {type(e).__name__}: {e}")
        inv = None
    if inv is None:
        msg = "inventário do ASM indisponível — a correlação com ativos fica DESLIGADA nesta rodada"
        if cfg.get("required"):
            raise SystemExit(f"[run_intel] FATAL: {msg} (required: true)")
        _log(f"⚠️  {msg}")
        resumo["avisos"].append(msg)
        return None
    with open(os.path.join(outdir, "inventario.json"), "w", encoding="utf-8") as f:
        json.dump(inv, f, ensure_ascii=False)
    resumo["inventario"] = {k: len(v) for k, v in inv.items()}
    return inv


def ingerir(outdir, run_id, resumo):
    os.environ["INPUT_DIR"] = outdir
    os.environ["RUN_ID"] = run_id
    import ingester
    try:
        ingester.main()
        return True
    except Exception as e:
        traceback.print_exc()
        resumo["erros"].append(f"ingester: {type(e).__name__}: {e}")
        return False


def correlacionar(resumo):
    import db as dbmod
    import asm_join
    conn = None
    try:
        conn = dbmod.conectar()
        cur = conn.cursor()
        limiares = (M.get("vuln_intel", "alert_when") or {})
        n = asm_join.correlacionar(cur, M.profile, limiares)
        conn.commit()
        resumo["correlacoes"] = n
        return n
    except Exception as e:
        traceback.print_exc()
        resumo["erros"].append(f"correlate: {type(e).__name__}: {e}")
        return {}
    finally:
        if conn:
            conn.close()


def rodar_ia(resumo):
    """Camada de IA — ADITIVA. Falhar aqui NUNCA invalida a rodada."""
    if not M.enabled("ai_relevance"):
        return
    try:
        import ai_relevance
        n = ai_relevance.anotar(M.get("ai_relevance") or {}, M.profile)
        resumo["ia"] = n
    except Exception as e:
        traceback.print_exc()
        resumo["avisos"].append(f"IA pulada ({type(e).__name__}) — os dados estão no banco "
                                "sem anotação; a próxima rodada tenta de novo")


def subir_s3(outdir, run_id, resumo):
    bucket = os.environ.get("S3_BUCKET")
    if not bucket:
        return
    prefixo = f"s3://{bucket}/runs/{run_id}/"
    rc = os.system(f"aws s3 sync {outdir} {prefixo} --only-show-errors")
    if rc != 0:
        resumo["erros"].append(f"s3 sync falhou (rc={rc})")
    else:
        _log(f"buffer no S3: {prefixo}")


def imprimir_resumo(resumo, run_id, t0):
    print("\n" + "=" * 72)
    print(f"RESUMO · run {run_id} · {time.time() - t0:.1f}s")
    print("=" * 72)
    for f in resumo["fontes"]:
        extra = f" · {f['benignos']} benignos" if "benignos" in f else ""
        print(f"  {f['fase']:>16} / {f['fonte']:<20} {f['n']:>7} evento(s)"
              f" · {f.get('seg', 0)}s{extra}")
    if resumo.get("inventario"):
        print(f"  {'inventário ASM':>16}   " +
              " · ".join(f"{k}={v}" for k, v in resumo["inventario"].items()))
    if resumo.get("correlacoes"):
        print(f"  {'correlações':>16}   " +
              " · ".join(f"{k}={v}" for k, v in resumo["correlacoes"].items()))
    if resumo.get("ia"):
        print(f"  {'IA':>16}   {resumo['ia']}")
    if resumo["vazias"]:
        # Fonte que volta vazia várias rodadas seguidas está morta, não calma.
        print(f"\n  ⚠️  fontes com 0 resultados: {', '.join(resumo['vazias'])}")
    for a in resumo["avisos"]:
        print(f"  ⚠️  {a}")
    for e in resumo["erros"]:
        print(f"  ✗  {e}")
    print("=" * 72)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Orquestrador da pipeline de CTI")
    ap.add_argument("--cadence", help="roda as fases com esta cadência (15m|1h|6h|24h|7d)")
    ap.add_argument("--phase", action="append", help="roda fase(s) específica(s)")
    ap.add_argument("--out", default="./out", help="diretório de saída")
    ap.add_argument("--run-id", default=None)
    ap.add_argument("--ingest", action="store_true", help="grava no RDS")
    ap.add_argument("--correlate", action="store_true", help="roda a correlação (exige banco)")
    ap.add_argument("--ai", action="store_true", help="roda a camada de IA (aditiva)")
    ap.add_argument("--skip-inventory", action="store_true")
    a = ap.parse_args(argv)

    t0 = time.time()
    run_id = a.run_id or _novo_run_id()
    os.makedirs(a.out, exist_ok=True)
    resumo = {"fontes": [], "erros": [], "avisos": [], "vazias": []}

    if a.phase:
        fases = [f for f in a.phase if f in FASES_COLETA]
    elif a.cadence:
        fases = [f for f in M.fases_da_cadencia(a.cadence) if f in FASES_COLETA]
    else:
        fases = list(FASES_COLETA)
    _log(f"run {run_id} · fases: {', '.join(fases) or '(nenhuma)'}")

    eventos = []
    for fase in fases:
        eventos.extend(coletar_fase(fase, a.out, resumo))
    if eventos:
        desscoring(eventos, a.out, resumo)

    quer_inventario = not a.skip_inventory and (
        a.phase is None or "asm_inventory" in (a.phase or []) or a.correlate
        or (a.cadence and "asm_inventory" in M.fases_da_cadencia(a.cadence)))
    if quer_inventario:
        importar_inventario(a.out, resumo)

    subir_s3(a.out, run_id, resumo)
    if a.ingest:
        ingerir(a.out, run_id, resumo)
    if a.correlate:
        correlacionar(resumo)
    if a.ai:
        rodar_ia(resumo)

    with open(os.path.join(a.out, "resumo.json"), "w", encoding="utf-8") as f:
        json.dump({"run_id": run_id, "segundos": round(time.time() - t0, 1), **resumo},
                  f, ensure_ascii=False, indent=2)
    imprimir_resumo(resumo, run_id, t0)
    # Erro de fonte NÃO falha o workflow (é o esperado, fonte cai). Erro de banco sim.
    fatal = [e for e in resumo["erros"] if e.startswith(("ingester", "correlate"))]
    return 1 if fatal else 0


if __name__ == "__main__":
    sys.exit(main())
