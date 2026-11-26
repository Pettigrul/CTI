#!/usr/bin/env python3
"""Relevância por IA — a camada de julgamento.

Pega as CORRELAÇÕES já produzidas (determinísticas, com motivo auditável) e devolve,
por item, um julgamento cético: score de relevância PARA ESTA EMPRESA, justificativa em
uma frase e ação sugerida.

INVARIANTE (a mesma do ASM): a IA só ACRESCENTA — nunca remove, filtra ou esconde.
A anotação mora em cti.relevance, numa tabela SEPARADA, e as views do PIR usam LEFT JOIN
de propósito: linha ausente significa "a IA não rodou", jamais "não é relevante". Nenhum
consumidor (Grafana, digest, export) pode usar o score para sumir com item — só ordenar.

POR QUE A IA ENTRA DEPOIS E NÃO NO LUGAR DA CORRELAÇÃO: a correlação responde "isto toca
um ativo meu?" — pergunta de fato, que SQL responde melhor e de forma auditável. A IA
responde "e daí?" — pergunta de julgamento, onde ela ajuda de verdade: ela sabe que
Confluence exposto com KEV é emergência e que um typosquat sem MX pode esperar.

SÓ METADADO vai para o modelo: CVE, produto, host, motivo. Nunca corpo de página, nunca
credencial de vazamento, nunca conteúdo de paste.

Auth: OPENCODE_GO_KEY. Sem chave, a etapa é pulada e a rodada segue idêntica.
"""
import os
import sys
import json
import time
import random
import urllib.request
import urllib.error
from concurrent.futures import ThreadPoolExecutor, as_completed

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "ingester"))
import ai_models                                   # noqa: E402

ENDPOINT = os.environ.get("OPENCODE_GO_ENDPOINT",
                          "https://opencode.ai/zen/go/v1/chat/completions")
MODEL = os.environ.get("AI_RELEVANCE_MODEL") or None
WORKERS = int(os.environ.get("AI_RELEVANCE_WORKERS", "6"))
RETRIES = int(os.environ.get("AI_RELEVANCE_RETRIES", "2"))

SISTEMA = """Você é analista sênior de threat intelligence. Recebe UMA correlação já
confirmada entre uma ameaça externa e um ativo da empresa, e julga a relevância REAL dela
para esta empresa específica.

Seja cético e concreto. Um CVE crítico em software que a empresa não expõe à internet é
menos urgente que um typosquat com MX ativo. Credencial em stealer log é sempre urgente.

Responda APENAS com JSON válido, sem markdown:
{"score": 0-100, "justificativa": "uma frase", "acao": "próximo passo concreto"}

score: 90-100 agir hoje · 70-89 esta semana · 40-69 acompanhar · 0-39 registrar e seguir."""


def _log(m):
    sys.stderr.write(f"[ai_relevance] {m}\n")
    sys.stderr.flush()


def _key():
    k = os.environ.get("OPENCODE_GO_KEY")
    if k:
        return k
    for caminho in (os.environ.get("OPENCODE_GO_KEYFILE"),
                    os.path.expanduser("~/.opencode-go.key"), "/root/.opencode-go.key"):
        if caminho and os.path.isfile(caminho):
            try:
                with open(caminho, encoding="utf-8") as f:
                    return f.read().strip()
            except OSError:
                pass
    return None


def _chamar(key, modelo, payload_usuario):
    """Uma chamada ao gateway, com backoff+jitter em 429/5xx. Devolve dict ou None."""
    corpo = json.dumps({
        "model": modelo,
        "messages": [{"role": "system", "content": SISTEMA},
                     {"role": "user", "content": json.dumps(payload_usuario, ensure_ascii=False)}],
        "temperature": 0.1, "max_tokens": 400,
    }).encode()
    req = urllib.request.Request(ENDPOINT, data=corpo, headers={
        "Authorization": f"Bearer {key}", "Content-Type": "application/json",
        # UA próprio: sem ele o Cloudflare do gateway barra com erro 1010 (lição do ASM).
        "User-Agent": "cti-pipeline",
    })
    for tentativa in range(RETRIES + 1):
        try:
            with urllib.request.urlopen(req, timeout=90) as r:
                d = json.loads(r.read().decode())
            txt = (d.get("choices") or [{}])[0].get("message", {}).get("content", "")
            txt = txt.strip().removeprefix("```json").removeprefix("```").removesuffix("```")
            return json.loads(txt)
        except urllib.error.HTTPError as e:
            if e.code in (429, 500, 502, 503, 504) and tentativa < RETRIES:
                espera = min(20, 2 ** tentativa) + random.uniform(0, 1.5)
                ra = e.headers.get("Retry-After")
                if ra and ra.isdigit():
                    espera = max(espera, min(30, int(ra)))
                time.sleep(espera)
                continue
            return None
        except Exception:
            if tentativa < RETRIES:
                time.sleep(1 + random.uniform(0, 1))
                continue
            return None
    return None


Q_PENDENTES = """
SELECT c.id, c.tipo, c.cti_ref, c.asset_ref, c.motivo, c.score, c.id_pir,
       v.cvss, v.epss, v.kev, v.descricao
FROM cti.correlations c
LEFT JOIN cti.vulns v ON v.cve = c.cti_ref
LEFT JOIN cti.relevance r ON r.ref_tipo = 'correlation' AND r.ref_id = c.id::text
WHERE r.id IS NULL
ORDER BY c.score DESC
LIMIT %s
"""

SQL_GRAVA = """
INSERT INTO cti.relevance (ref_tipo, ref_id, score, justificativa, acao_sugerida,
                           modelo, via_fallback)
VALUES ('correlation', %s, %s, %s, %s, %s, %s)
ON CONFLICT (ref_tipo, ref_id) DO UPDATE SET
  score = EXCLUDED.score, justificativa = EXCLUDED.justificativa,
  acao_sugerida = EXCLUDED.acao_sugerida, modelo = EXCLUDED.modelo,
  criado_em = now()
"""


def anotar(cfg, profile):
    """Anota as correlações ainda sem relevância. Devolve um dict com o que rodou."""
    key = _key()
    if not key:
        _log("sem OPENCODE_GO_KEY — etapa pulada (os dados seguem no banco sem anotação)")
        return {"pulado": "sem key"}

    import db as dbmod
    conn = dbmod.conectar()
    cur = conn.cursor()
    # Orçamento por rodada: gasta nos de MAIOR score determinístico primeiro. O que sobrar
    # passa sem anotação e é tentado na rodada seguinte — o item nunca some (invariante).
    budget = int(cfg.get("budget") or 400)
    cur.execute(Q_PENDENTES, (budget,))
    pendentes = cur.fetchall()
    if not pendentes:
        conn.close()
        return {"pendentes": 0}

    cadeia = ai_models.resolver(key, configurado=cfg.get("model") or MODEL, log=_log)
    if not cadeia:
        conn.close()
        _log("nenhum modelo disponível no gateway — etapa pulada")
        return {"pulado": "sem modelo"}
    primario, fallbacks = cadeia[0], cadeia[1:]

    org = profile.get("org") or {}
    contexto = {"setor": org.get("sector"), "pais": org.get("country"),
                "porte": org.get("size")}

    def julgar(linha):
        (cid, tipo, cti_ref, asset_ref, motivo, score_det, pir,
         cvss, epss, kev, descricao) = linha
        payload = {"empresa": contexto, "tipo_correlacao": tipo, "ameaca": cti_ref,
                   "ativo_afetado": asset_ref, "motivo_do_casamento": motivo,
                   "score_deterministico": score_det, "pir": pir,
                   "cvss": float(cvss) if cvss else None,
                   "epss": float(epss) if epss else None, "kev": bool(kev),
                   "descricao": (descricao or "")[:600]}
        for i, modelo in enumerate([primario] + fallbacks):
            r = _chamar(key, modelo, payload)
            if r and isinstance(r.get("score"), (int, float)):
                return (cid, r, modelo, i > 0)
        return (cid, None, None, False)

    ok = via_fb = falhou = 0
    with ThreadPoolExecutor(max_workers=int(cfg.get("workers") or WORKERS)) as ex:
        futuros = [ex.submit(julgar, l) for l in pendentes]
        for fut in as_completed(futuros):
            cid, r, modelo, fb = fut.result()
            if not r:
                falhou += 1
                continue
            cur.execute(SQL_GRAVA, (str(cid), max(0, min(100, int(r["score"]))),
                                    (r.get("justificativa") or "")[:1000],
                                    (r.get("acao") or "")[:1000], modelo, fb))
            ok += 1
            via_fb += 1 if fb else 0
    conn.commit()
    conn.close()

    # Primário degradado era invisível no ASM até virar incidente (#57). Grita.
    if ok and via_fb / ok > 0.3:
        _log(f"⚠️  PRIMÁRIO DEGRADADO — {via_fb}/{ok} vieram do fallback")
    _log(f"anotadas {ok}/{len(pendentes)} correlações ({via_fb} via fallback, {falhou} sem veredito)")
    return {"pendentes": len(pendentes), "anotadas": ok, "fallback": via_fb, "falhas": falhou}


if __name__ == "__main__":
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "orchestrator"))
    from manifest import M
    print(json.dumps(anotar(M.get("ai_relevance") or {}, M.profile), ensure_ascii=False, indent=2))
