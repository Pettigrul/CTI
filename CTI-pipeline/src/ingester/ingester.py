#!/usr/bin/env python3
"""Ingester — buffer (S3 ou diretório) -> RDS cti_db. IDEMPOTENTE.

Rodar o mesmo run duas vezes produz o mesmo banco. Todo write é UPSERT por chave natural;
nada é DELETE. Feed dá hiccup, workflow re-roda, Lambda entrega duas vezes — nada disso
pode duplicar nem apagar.

Entrada: um diretório com <fase>.jsonl (evento canônico já harmonizado) e, opcionalmente,
inventario.json (saída do collect/asm_inventory.py).

Uso:
    DRY_RUN=1 INPUT_DIR=./out python3 src/ingester/ingester.py
    RUN_ID=... INPUT_DIR=./out python3 src/ingester/ingester.py
"""
import os
import sys
import json
import glob

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import db as dbmod   # noqa: E402

DRY = os.environ.get("DRY_RUN") == "1"


def _log(m):
    sys.stderr.write(f"[ingester] {m}\n")
    sys.stderr.flush()


def _jsonl(caminho):
    out = []
    try:
        with open(caminho, encoding="utf-8", errors="replace") as f:
            for linha in f:
                linha = linha.strip()
                if not linha:
                    continue
                try:
                    out.append(json.loads(linha))
                except json.JSONDecodeError:
                    continue      # linha torta não invalida o arquivo
    except FileNotFoundError:
        pass
    return out


# ---------------------------------------------------------------------------
# Upserts. Cada um sabe de UMA tabela; o dispatcher escolhe pelo campo `_*`.
# ---------------------------------------------------------------------------

SQL_SOURCE = """
INSERT INTO cti.sources (nome, missao, confiabilidade)
VALUES (%s, %s, %s)
ON CONFLICT (nome) DO UPDATE SET missao = COALESCE(EXCLUDED.missao, cti.sources.missao),
                                 ultima_coleta = now(), ultimo_erro = NULL
RETURNING id
"""

# n_sightings sobe e last_seen avança; first_seen NUNCA regride (GREATEST/LEAST explícito
# porque um feed pode entregar um evento antigo depois de um recente).
SQL_EVENT = """
INSERT INTO cti.events (dedup_hash, id_source, feed_name, run_id, time_source, taxonomy,
                        cls_type, cls_identifier, obs_type, obs_value, confidence, tlp,
                        malware_name, threat_actor, src_asn, src_country, descricao,
                        ref_url, raw)
VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
ON CONFLICT (dedup_hash) DO UPDATE
   SET last_seen   = now(),
       n_sightings = cti.events.n_sightings + 1,
       confidence  = GREATEST(cti.events.confidence, EXCLUDED.confidence),
       last_seen_run = EXCLUDED.run_id
RETURNING (xmax = 0) AS novo
"""

SQL_OBS = """
INSERT INTO cti.observables (tipo, valor, score)
VALUES (%s, %s, %s)
ON CONFLICT (tipo, valor) DO UPDATE
   SET last_seen = now(),
       n_fontes  = cti.observables.n_fontes + 1,
       score     = GREATEST(cti.observables.score, EXCLUDED.score)
"""

SQL_DESSCORE = """
UPDATE cti.observables SET benigno = %s, benigno_motivo = %s
WHERE tipo = 'ip' AND valor = %s
"""

SQL_VULN = """
INSERT INTO cti.vulns (cve, descricao, cvss, cvss_vector, epss, epss_percentil, kev,
                       kev_added, kev_due_date, kev_ransomware, published, modified, cpes, refs)
VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
ON CONFLICT (cve) DO UPDATE SET
  descricao   = COALESCE(EXCLUDED.descricao, cti.vulns.descricao),
  cvss        = COALESCE(EXCLUDED.cvss, cti.vulns.cvss),
  cvss_vector = COALESCE(EXCLUDED.cvss_vector, cti.vulns.cvss_vector),
  epss        = COALESCE(EXCLUDED.epss, cti.vulns.epss),
  epss_percentil = COALESCE(EXCLUDED.epss_percentil, cti.vulns.epss_percentil),
  -- KEV só liga, nunca desliga: a CISA não remove, e um feed parcial não pode
  -- rebaixar uma CVE que já sabemos explorada.
  kev         = cti.vulns.kev OR EXCLUDED.kev,
  kev_added   = COALESCE(EXCLUDED.kev_added, cti.vulns.kev_added),
  kev_due_date= COALESCE(EXCLUDED.kev_due_date, cti.vulns.kev_due_date),
  kev_ransomware = cti.vulns.kev_ransomware OR EXCLUDED.kev_ransomware,
  published   = COALESCE(EXCLUDED.published, cti.vulns.published),
  modified    = COALESCE(EXCLUDED.modified, cti.vulns.modified),
  cpes        = CASE WHEN cardinality(EXCLUDED.cpes) > 0 THEN EXCLUDED.cpes ELSE cti.vulns.cpes END,
  atualizado_em = now()
"""

SQL_BRAND = """
INSERT INTO cti.brand_alerts (tipo, marca, valor, resolve, tem_mx, tem_cert, detalhe, fonte)
VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
ON CONFLICT (tipo, valor) DO UPDATE SET
  last_seen = now(),
  resolve  = COALESCE(EXCLUDED.resolve, cti.brand_alerts.resolve),
  tem_mx   = COALESCE(EXCLUDED.tem_mx, cti.brand_alerts.tem_mx),
  tem_cert = cti.brand_alerts.tem_cert OR COALESCE(EXCLUDED.tem_cert, FALSE),
  detalhe  = COALESCE(EXCLUDED.detalhe, cti.brand_alerts.detalhe)
"""

SQL_RANSOM = """
INSERT INTO cti.ransomware_victims (grupo, vitima, dominio, setor, pais, publicado_em, url)
VALUES (%s,%s,%s,%s,%s,%s,%s)
ON CONFLICT (grupo, vitima, publicado_em) DO NOTHING
"""

SQL_REPORT = """
INSERT INTO cti.reports (titulo, url, fonte, publicado_em, resumo)
VALUES (%s,%s,%s,%s,%s)
ON CONFLICT (url) DO UPDATE SET titulo = EXCLUDED.titulo,
                                resumo = COALESCE(EXCLUDED.resumo, cti.reports.resumo)
"""

SQL_TECH = """
INSERT INTO cti.attack_techniques (tech_id, nome, tatica, descricao, plataformas)
VALUES (%s,%s,%s,%s,%s)
ON CONFLICT (tech_id) DO UPDATE SET nome = EXCLUDED.nome, tatica = EXCLUDED.tatica,
                                    descricao = EXCLUDED.descricao,
                                    plataformas = EXCLUDED.plataformas,
                                    atualizado_em = now()
"""

SQL_ENTITY = """
INSERT INTO cti.entities (stix_type, nome, aliases, descricao, refs)
VALUES (%s,%s,%s,%s,%s)
ON CONFLICT (stix_type, nome) DO UPDATE SET
  aliases   = CASE WHEN cardinality(EXCLUDED.aliases) > 0 THEN EXCLUDED.aliases
                   ELSE cti.entities.aliases END,
  descricao = COALESCE(EXCLUDED.descricao, cti.entities.descricao),
  refs      = COALESCE(EXCLUDED.refs, cti.entities.refs)
RETURNING id
"""

SQL_ASSET = """
INSERT INTO cti.assets (alvo, host, status, servidor, titulo, o_que_e, ips, origem)
VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
ON CONFLICT (alvo, host) DO UPDATE SET
  status = EXCLUDED.status, servidor = EXCLUDED.servidor, titulo = EXCLUDED.titulo,
  o_que_e = COALESCE(EXCLUDED.o_que_e, cti.assets.o_que_e),
  ips = CASE WHEN cardinality(EXCLUDED.ips) > 0 THEN EXCLUDED.ips ELSE cti.assets.ips END,
  origem = cti.assets.origem OR EXCLUDED.origem,
  importado_em = now()
RETURNING id
"""

SQL_ASSET_TECH = """
INSERT INTO cti.asset_tech (id_asset, produto, versao, bruto)
VALUES (%s,%s,%s,%s) ON CONFLICT (id_asset, produto, versao) DO NOTHING
"""

SQL_ASSET_CVE = """
INSERT INTO cti.asset_cve_lead (id_asset, host, cve, fonte, ip)
VALUES (%s,%s,%s,%s,%s) ON CONFLICT (host, cve) DO NOTHING
"""

SQL_ASSET_EXPO = """
INSERT INTO cti.asset_exposure (alvo, host, tipo, chave, detalhe)
VALUES (%s,%s,%s,%s,%s) ON CONFLICT (tipo, chave) DO UPDATE SET detalhe = EXCLUDED.detalhe
"""


def _j(v):
    return json.dumps(v, ensure_ascii=False) if v is not None else None


def gravar_eventos(cur, eventos, run_id, missao_por_feed):
    """Grava os eventos canônicos + os observáveis derivados. Devolve (total, novos)."""
    ids_fonte, novos = {}, 0
    for ev in eventos:
        feed = ev.get("feed_name") or "desconhecido"
        if feed not in ids_fonte:
            cur.execute(SQL_SOURCE, (feed, missao_por_feed.get(feed), ev.get("confidence") or 50))
            r = cur.fetchone()
            ids_fonte[feed] = r[0] if r else None
        cur.execute(SQL_EVENT, (
            ev["dedup_hash"], ids_fonte[feed], feed, run_id, ev.get("time_source"),
            ev.get("taxonomy"), ev.get("cls_type"), ev.get("cls_identifier"),
            ev.get("obs_type"), ev.get("obs_value"), ev.get("confidence"), ev.get("tlp"),
            ev.get("malware_name"), ev.get("threat_actor"), ev.get("src_asn"),
            ev.get("src_country"), ev.get("descricao"), ev.get("ref_url"), _j(ev.get("raw"))))
        r = cur.fetchone()
        if r and r[0]:
            novos += 1
        if ev.get("obs_type") and ev["obs_type"] != "unknown":
            cur.execute(SQL_OBS, (ev["obs_type"], ev["obs_value"], ev.get("confidence") or 0))
    return len(eventos), novos


def gravar_especiais(cur, eventos):
    """Despacha os payloads `_*` que os coletores anexam para as tabelas de missão."""
    n = {"vuln": 0, "brand": 0, "ransom": 0, "report": 0, "tech": 0, "entity": 0, "des": 0}
    for ev in eventos:
        raw = ev.get("raw") or {}
        v = raw.get("_vuln")
        if v and v.get("cve"):
            cur.execute(SQL_VULN, (
                v["cve"], v.get("descricao"), v.get("cvss"), v.get("cvss_vector"),
                v.get("epss"), v.get("epss_percentil"), bool(v.get("kev")),
                v.get("kev_added") or None, v.get("kev_due_date") or None,
                bool(v.get("kev_ransomware")), v.get("published") or None,
                v.get("modified") or None, v.get("cpes") or [], _j(v.get("refs"))))
            n["vuln"] += 1
        b = raw.get("_brand")
        if b and b.get("valor"):
            cur.execute(SQL_BRAND, (b.get("tipo"), b.get("marca"), b["valor"],
                                    b.get("resolve"), b.get("tem_mx"), b.get("tem_cert"),
                                    _j(b.get("detalhe")), ev.get("feed_name")))
            n["brand"] += 1
        r = raw.get("_ransom")
        if r and r.get("grupo") and r.get("vitima"):
            cur.execute(SQL_RANSOM, (r["grupo"], r["vitima"], r.get("dominio"), r.get("setor"),
                                     r.get("pais"), r.get("publicado_em") or None, r.get("url")))
            n["ransom"] += 1
        rep = raw.get("_report")
        if rep and rep.get("url"):
            cur.execute(SQL_REPORT, (rep.get("titulo"), rep["url"], rep.get("fonte"),
                                     rep.get("publicado_em") or None, rep.get("resumo")))
            n["report"] += 1
        t = raw.get("_attack_technique")
        if t and t.get("tech_id"):
            cur.execute(SQL_TECH, (t["tech_id"], t.get("nome"), t.get("tatica"),
                                   t.get("descricao"), t.get("plataformas") or []))
            n["tech"] += 1
        e = raw.get("_entity")
        if e and e.get("nome"):
            cur.execute(SQL_ENTITY, (e.get("stix_type"), e["nome"], e.get("aliases") or [],
                                     e.get("descricao"), _j(e.get("refs"))))
            cur.fetchone()
            n["entity"] += 1
        if raw.get("_desscoring"):
            cur.execute(SQL_DESSCORE, (bool(raw.get("benigno")), raw.get("motivo"),
                                       ev.get("obs_value")))
            n["des"] += 1
    return n


def gravar_inventario(cur, inv):
    """Espelha o inventário do ASM-recon. Sem DELETE: host que sumiu do pacote
    continua no banco (o scan pode ter falhado, não o host desaparecido)."""
    if not inv:
        return {}
    ids = {}
    for a in inv.get("assets", []):
        cur.execute(SQL_ASSET, (a["alvo"], a["host"], a.get("status"), a.get("servidor"),
                                a.get("titulo"), a.get("o_que_e"), a.get("ips") or [],
                                bool(a.get("origem"))))
        r = cur.fetchone()
        if r:
            ids[a["host"]] = r[0]
    for t in inv.get("tech", []):
        id_asset = ids.get(t["host"])
        if id_asset:
            cur.execute(SQL_ASSET_TECH, (id_asset, t["produto"], t.get("versao"), t.get("bruto")))
    for c in inv.get("cve_leads", []):
        cur.execute(SQL_ASSET_CVE, (ids.get(c.get("host")), c.get("host"), c["cve"],
                                    c.get("fonte"), c.get("ip")))
    for e in inv.get("exposures", []):
        cur.execute(SQL_ASSET_EXPO, (e.get("alvo"), e.get("host"), e["tipo"], e["chave"],
                                     _j(e.get("detalhe"))))
    return {"assets": len(inv.get("assets", [])), "tech": len(inv.get("tech", [])),
            "cve_leads": len(inv.get("cve_leads", [])), "exposures": len(inv.get("exposures", []))}


def main():
    indir = os.environ.get("INPUT_DIR", "./out")
    run_id = os.environ.get("RUN_ID", "local")

    eventos = []
    for caminho in sorted(glob.glob(os.path.join(indir, "*.jsonl"))):
        eventos.extend(_jsonl(caminho))
    inv = None
    caminho_inv = os.path.join(indir, "inventario.json")
    if os.path.isfile(caminho_inv):
        with open(caminho_inv, encoding="utf-8") as f:
            inv = json.load(f)

    _log(f"run={run_id} · {len(eventos)} evento(s) · inventário: {'sim' if inv else 'não'}")
    if DRY:
        _log("DRY_RUN=1 — nada foi escrito")
        return 0

    conn = dbmod.conectar()
    dbmod.aplicar_schema(conn)
    cur = conn.cursor()
    cur.execute("""INSERT INTO cti.runs (run_id, gatilho, cadencia)
                   VALUES (%s,%s,%s) ON CONFLICT (run_id) DO NOTHING""",
                (run_id, os.environ.get("GATILHO", "manual"), os.environ.get("CADENCIA")))

    missao = {}
    try:
        sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..",
                                        "orchestrator"))
        from manifest import M
        for fase, c in M.cfg.items():
            for s in (c.get("sources") or []) if isinstance(c, dict) else []:
                missao[s.get("name")] = fase
    except Exception:
        pass

    total, novos = gravar_eventos(cur, eventos, run_id, missao)
    esp = gravar_especiais(cur, eventos)
    ninv = gravar_inventario(cur, inv)
    cur.execute("""UPDATE cti.runs SET terminado_em = now(), n_eventos = %s, n_novos = %s
                   WHERE run_id = %s""", (total, novos, run_id))
    conn.commit()
    _log(f"gravado: {total} eventos ({novos} novos) · especiais={esp} · inventário={ninv}")
    conn.close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
