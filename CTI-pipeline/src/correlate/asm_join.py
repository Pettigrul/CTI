#!/usr/bin/env python3
"""Correlação — ameaça × inventário. É o produto final da pipeline.

Tudo aqui é SQL DETERMINÍSTICO e auditável: cada linha de cti.correlations carrega um
`motivo` em português que explica por que casou. Nenhum LLM participa desta etapa — de
propósito. Se o analista não puder conferir o porquê à mão, o alerta não é confiável, e
alerta não confiável é ignorado em duas semanas. A IA entra DEPOIS (ai_relevance), só
para ordenar e sugerir ação, como camada aditiva.

As seis regras respondem aos seis PIRs de config/pirs.yaml:

  R1 cve_x_tech         CVE (KEV/EPSS) × tecnologia+versão que o ASM viu exposta   -> PIR-1
  R2 cve_x_lead         CVE × lead que o próprio ASM já levantou (corroboração)    -> PIR-1
  R3 ioc_x_meu_ip       IOC apontando pra IP/domínio meu (isto é INCIDENTE)        -> PIR-5
  R4 typosquat_x_marca  domínio parecido, vivo, com MX ou cert                     -> PIR-2
  R5 leak_x_dominio     credencial/stealer no meu domínio                          -> PIR-3
  R6 ransomware_x_setor grupo ativo no meu setor/país                              -> PIR-4
  R7 ator_x_setor       ator cujo alvo histórico é o meu setor                     -> PIR-6

SCORE (0-100) é uma soma de sinais explicáveis, não um modelo. Ver `SCORES`.
"""
import os
import sys
import json

def _log(m):
    sys.stderr.write(f"[correlate] {m}\n")
    sys.stderr.flush()


# Pesos. Ficam aqui, num lugar só, porque score espalhado pelo SQL vira folclore:
# ninguém lembra por que aquele alerta deu 84.
SCORES = {
    "kev": 40,              # explorado na prática — o sinal mais forte que existe de graça
    "epss_alto": 20,        # EPSS >= 0.5
    "cvss_critico": 15,     # CVSS >= 9.0
    "versao_exata": 25,     # a versão do CPE bate com a versão detectada (não só o produto)
    "produto_apenas": 8,    # só o produto bate — pode ser falso positivo de versão
    "host_vivo": 10,        # o host respondeu HTTP no último scan
    "origem_confirmada": 10,# é origem atrás do CDN, verificada — o alvo real
    "corroborado_asm": 15,  # o ASM já tinha levantado esse CVE passivamente
    "ioc_meu": 100,         # IOC apontando pra mim não é intel, é incidente. Teto direto.
    "typo_vivo_mx": 70,     # typosquat que resolve e tem MX = infra de phishing pronta
    "typo_vivo": 50,
    "stealer": 90,          # credencial em stealer log — acionável hoje
    "leak": 75,
    "ransom_setor_pais": 60,
    "ransom_setor": 45,
    "ator_setor": 40,
}

UPSERT = """
INSERT INTO cti.correlations (tipo, cti_ref, asset_ref, motivo, score, id_pir)
VALUES (%s, %s, %s, %s, %s, %s)
ON CONFLICT (tipo, cti_ref, asset_ref) DO UPDATE
   SET motivo = EXCLUDED.motivo,
       score  = EXCLUDED.score,
       last_seen = now()
"""

# --- R1: CVE × tecnologia exposta -------------------------------------------
# O casamento é pelo CPE do NVD contra produto+versão que o httpx detectou.
# O LIKE sobre o CPE é proposital: cpe:2.3:a:nginx:nginx:1.18.0:*:*... — comparar o
# campo inteiro exigiria parsear CPE em SQL, e o ganho não paga a complexidade.
# LIMITAÇÃO CONHECIDA: o httpx detecta versão em minoria dos casos. Quando não há versão,
# casa-se só o produto e marca-se como tal (score menor, motivo explícito) — é lead para
# o analista conferir, não veredito. Suprimir esses casos esconderia a maioria dos matches.
Q_CVE_TECH = """
SELECT v.cve, v.kev, v.epss, v.cvss, a.host, t.produto, t.versao, a.status, a.origem
FROM cti.vulns v
JOIN cti.asset_tech t
  ON EXISTS (SELECT 1 FROM unnest(v.cpes) c
             WHERE c LIKE '%%:' || t.produto || ':%%')
JOIN cti.assets a ON a.id = t.id_asset
WHERE (v.kev OR v.epss >= %s OR v.cvss >= %s)
"""

# O lead do ASM entra mesmo sem a CVE existir em cti.vulns (LEFT JOIN): o NVD leva dias
# para publicar CVE nova, e "o ASM viu, o NVD ainda não descreveu" é exatamente o caso
# em que chegar cedo importa. Sem enriquecimento o score fica baixo, mas o item existe.
Q_CVE_LEAD = """
SELECT l.cve, l.host, v.kev, v.epss, v.cvss, a.status, a.origem
FROM cti.asset_cve_lead l
LEFT JOIN cti.vulns v ON v.cve = l.cve
LEFT JOIN cti.assets a ON a.host = l.host
"""

# --- R3: IOC apontando pra infraestrutura minha ------------------------------
# Duas formas: o valor do IOC é um IP/domínio que consta no meu inventário, OU
# o IP cai numa das minhas faixas declaradas no profile.yaml.
Q_IOC_ASSET = """
SELECT o.tipo, o.valor, o.n_fontes, o.benigno, a.host
FROM cti.observables o
JOIN cti.assets a
  ON (o.tipo = 'domain' AND a.host = o.valor)
  OR (o.tipo = 'ip' AND o.valor = ANY (a.ips))
WHERE NOT o.benigno
"""

Q_IOC_RANGE = """
SELECT o.tipo, o.valor, o.n_fontes
FROM cti.observables o
WHERE o.tipo = 'ip' AND NOT o.benigno
  AND EXISTS (SELECT 1 FROM unnest(%s::text[]) r WHERE o.valor::inet <<= r::inet)
"""

Q_TYPOSQUAT = """
SELECT id, marca, valor, resolve, tem_mx, tem_cert
FROM cti.brand_alerts
WHERE tipo IN ('typosquat', 'cert') AND resolve
"""

Q_LEAK = """
SELECT id, tipo, marca, valor, detalhe
FROM cti.brand_alerts
WHERE tipo IN ('stealer', 'leak', 'paste')
"""

Q_RANSOM = """
SELECT DISTINCT grupo, setor, pais, count(*) OVER (PARTITION BY grupo) AS n
FROM cti.ransomware_victims
WHERE publicado_em > now() - interval '90 days'
"""

Q_ATOR = """
SELECT id, nome, setores_alvo, paises_alvo
FROM cti.entities
WHERE stix_type = 'threat-actor'
  AND (setores_alvo && %s::text[] OR paises_alvo && %s::text[])
"""


def _cap(n):
    return max(0, min(100, int(n)))


def correlacionar(cur, profile, cfg=None):
    """Roda as sete regras e faz upsert em cti.correlations. Devolve contagem por tipo."""
    cfg = cfg or {}
    setor = (profile.get("org") or {}).get("sector") or ""
    pais = (profile.get("org") or {}).get("country") or ""
    ip_ranges = profile.get("ip_ranges") or []
    meus_dominios = [d.lower() for d in (profile.get("domains") or [])]
    epss_min = float(cfg.get("epss_gte", 0.5))
    cvss_min = float(cfg.get("cvss_gte", 9.0))
    n = {}

    def grava(tipo, cti_ref, asset_ref, motivo, score, pir):
        cur.execute(UPSERT, (tipo, cti_ref, asset_ref, motivo, _cap(score), pir))
        n[tipo] = n.get(tipo, 0) + 1

    # ---- R1: CVE × tech exposta ----
    cur.execute(Q_CVE_TECH, (epss_min, cvss_min))
    for cve, kev, epss, cvss, host, produto, versao, status, origem in cur.fetchall():
        s, motivos = 0, []
        if kev:
            s += SCORES["kev"]; motivos.append("está no CISA KEV (explorado na prática)")
        if epss and float(epss) >= 0.5:
            s += SCORES["epss_alto"]; motivos.append(f"EPSS {float(epss):.2f}")
        if cvss and float(cvss) >= 9.0:
            s += SCORES["cvss_critico"]; motivos.append(f"CVSS {cvss}")
        if versao:
            s += SCORES["versao_exata"]
            motivos.append(f"{produto} {versao} detectado em {host}")
        else:
            s += SCORES["produto_apenas"]
            motivos.append(f"{produto} detectado em {host} (versão desconhecida — confirmar)")
        if status and 200 <= int(status) < 500:
            s += SCORES["host_vivo"]; motivos.append("host respondendo")
        if origem:
            s += SCORES["origem_confirmada"]; motivos.append("é origem confirmada atrás do CDN")
        grava("cve_x_tech", cve, host, "; ".join(motivos), s, "PIR-1")

    # ---- R2: CVE × lead do próprio ASM (corroboração independente) ----
    cur.execute(Q_CVE_LEAD)
    for cve, host, kev, epss, cvss, status, origem in cur.fetchall():
        if not host:
            continue
        s = SCORES["corroborado_asm"]
        motivos = ["o ASM já levantou esta CVE passivamente neste host"]
        if kev:
            s += SCORES["kev"]; motivos.append("está no CISA KEV")
        if epss and float(epss) >= 0.5:
            s += SCORES["epss_alto"]; motivos.append(f"EPSS {float(epss):.2f}")
        if cvss and float(cvss) >= 9.0:
            s += SCORES["cvss_critico"]; motivos.append(f"CVSS {cvss}")
        if status and 200 <= int(status) < 500:
            s += SCORES["host_vivo"]; motivos.append("host respondendo")
        if origem:
            s += SCORES["origem_confirmada"]; motivos.append("origem confirmada atrás do CDN")
        grava("cve_x_tech", cve, host, "; ".join(motivos), s, "PIR-1")

    # ---- R3: IOC apontando pra mim ----
    cur.execute(Q_IOC_ASSET)
    for tipo, valor, n_fontes, _benigno, host in cur.fetchall():
        grava("ioc_x_meu_ip", valor, host,
              f"IOC ({tipo}) reportado por {n_fontes} fonte(s) aponta para ativo nosso ({host}). "
              "Isto é indício de INCIDENTE, não de inteligência externa.",
              SCORES["ioc_meu"], "PIR-5")
    if ip_ranges:
        try:
            cur.execute(Q_IOC_RANGE, (ip_ranges,))
            for tipo, valor, n_fontes in cur.fetchall():
                grava("ioc_x_meu_ip", valor, "faixa própria",
                      f"IP em faixa declarada nossa aparece em feed de ameaça "
                      f"({n_fontes} fonte(s)).", SCORES["ioc_meu"], "PIR-5")
        except Exception as e:
            # Faixa mal formatada no profile.yaml não pode derrubar as outras regras.
            _log(f"R3 (faixas) pulada: {type(e).__name__} — confira ip_ranges no profile.yaml")

    # ---- R4: typosquat ----
    cur.execute(Q_TYPOSQUAT)
    for _id, marca, valor, resolve, tem_mx, tem_cert in cur.fetchall():
        if tem_mx:
            s, m = SCORES["typo_vivo_mx"], ("resolve e tem MX configurado — infraestrutura de "
                                            "phishing por e-mail pronta para uso")
        elif tem_cert:
            s, m = SCORES["typo_vivo_mx"] - 10, "resolve e tem certificado emitido"
        else:
            s, m = SCORES["typo_vivo"], "resolve (sem MX/cert ainda)"
        grava("typosquat_x_marca", valor, marca,
              f"domínio semelhante à marca '{marca}': {m}", s, "PIR-2")

    # ---- R5: vazamento ----
    cur.execute(Q_LEAK)
    for _id, tipo, marca, valor, detalhe in cur.fetchall():
        d = detalhe if isinstance(detalhe, dict) else (json.loads(detalhe) if detalhe else {})
        if tipo == "stealer":
            funcionarios = d.get("employees") or 0
            clientes = d.get("users") or 0
            terceiros = d.get("third_parties") or 0
            total = d.get("total") or 0
            # Credencial de FUNCIONÁRIO é invasão em potencial; de CLIENTE é fraude no
            # canal. Tratar as duas com o mesmo peso faria o volume de clientes (sempre
            # maior) enterrar o punhado de funcionários, que é o que exige resposta hoje.
            if funcionarios:
                s_leak = SCORES["stealer"]
                m = (f"{funcionarios} máquina(s) de FUNCIONÁRIO com credencial de "
                     f"'{marca}' em log de infostealer — senha e cookie de sessão "
                     "expostos; contorna MFA por roubo de sessão. Invalidar sessões, "
                     "não só trocar senha.")
            elif terceiros:
                s_leak = SCORES["stealer"] - 15
                m = (f"{terceiros} terceiro(s) com acesso a '{marca}' comprometido(s) "
                     "por infostealer — risco de cadeia de suprimentos.")
            else:
                s_leak = SCORES["leak"]
                m = (f"{clientes or total} máquina(s) de CLIENTE com credencial de "
                     f"'{marca}' em log de infostealer — risco de fraude no canal.")
            grava("leak_x_dominio", valor, marca, m, s_leak, "PIR-3")
        else:
            grava("leak_x_dominio", valor, marca,
                  f"dado de '{marca}' encontrado em vazamento/paste ({tipo})",
                  SCORES["leak"], "PIR-3")

    # ---- R6: ransomware no setor ----
    if setor:
        cur.execute(Q_RANSOM)
        for grupo, v_setor, v_pais, qtd in cur.fetchall():
            if not grupo:
                continue
            casa_setor = v_setor and setor.lower() in str(v_setor).lower()
            casa_pais = v_pais and pais and str(v_pais).upper() == pais.upper()
            if not (casa_setor or casa_pais):
                continue
            if casa_setor and casa_pais:
                s, m = SCORES["ransom_setor_pais"], f"vítimas no setor '{setor}' E no país {pais}"
            elif casa_setor:
                s, m = SCORES["ransom_setor"], f"vítimas no setor '{setor}'"
            else:
                s, m = SCORES["ransom_setor"] - 10, f"vítimas no país {pais}"
            grava("ransomware_x_setor", grupo, setor or pais,
                  f"grupo '{grupo}' com {qtd} vítima(s) nos últimos 90 dias: {m}", s, "PIR-4")

    # ---- R7: ator cujo alvo histórico é o meu setor ----
    if setor or pais:
        cur.execute(Q_ATOR, ([setor] if setor else [], [pais] if pais else []))
        for _id, nome, setores, paises in cur.fetchall():
            grava("ator_x_setor", nome, setor or pais,
                  f"ator '{nome}' tem histórico de atacar "
                  f"{'setor ' + setor if setores else ''}"
                  f"{' e ' if setores and paises else ''}"
                  f"{'país ' + pais if paises else ''}".strip(),
                  SCORES["ator_setor"], "PIR-6")

    # Domínio meu citado como IOC (phishing hospedado em subdomínio nosso, por exemplo).
    if meus_dominios:
        cur.execute("""
            SELECT o.tipo, o.valor, o.n_fontes FROM cti.observables o
            WHERE o.tipo IN ('domain','url') AND NOT o.benigno
              AND EXISTS (SELECT 1 FROM unnest(%s::text[]) d
                          WHERE o.valor = d OR o.valor LIKE '%%.' || d
                             OR o.valor LIKE '%%://' || d || '%%'
                             OR o.valor LIKE '%%.' || d || '/%%')
        """, (meus_dominios,))
        for tipo, valor, n_fontes in cur.fetchall():
            grava("ioc_x_meu_ip", valor, "domínio próprio",
                  f"{tipo} sob domínio nosso aparece em feed de ameaça "
                  f"({n_fontes} fonte(s)) — possível comprometimento ou abuso de subdomínio.",
                  SCORES["ioc_meu"], "PIR-5")

    _log("correlações: " + (", ".join(f"{k}={v}" for k, v in sorted(n.items())) or "nenhuma"))
    return n
