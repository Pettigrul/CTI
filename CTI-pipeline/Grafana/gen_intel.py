#!/usr/bin/env python3
"""Gera o dashboard 'Cockpit de CTI' (Grafana JSON), no padrão do gen_dashboard.py do ASM.

Dashboard-as-code de propósito: painel editado na interface do Grafana não tem revisão,
não tem histórico e se perde quando alguém recria o datasource.

    python3 Grafana/gen_intel.py > Grafana/dashboards/Cockpit-Intel.json

ORDEM DOS PAINÉIS = ordem de urgência, não de volume. O painel de cima é o que faz alguém
largar o que está fazendo. Contagem de IOC coletado fica no rodapé: é métrica de esteira,
não de risco — e pôr volume no topo é como um dashboard de CTI vira decoração.
"""
import json

UID = "cti-pipeline-rds"
DS = {"type": "postgres", "uid": UID}
_id = [0]


def nid():
    _id[0] += 1
    return _id[0]


def gp(x, y, w, h):
    return {"x": x, "y": y, "w": w, "h": h}


def alvo(sql, fmt="table"):
    return {"datasource": DS, "format": fmt, "rawSql": sql, "refId": "A"}


def stat(titulo, sql, x, y, w=4, h=4, limiares=None, unidade="short"):
    passos = limiares or [{"color": "green", "value": None}]
    return {"id": nid(), "type": "stat", "title": titulo, "datasource": DS,
            "gridPos": gp(x, y, w, h), "targets": [alvo(sql)],
            "options": {"reduceOptions": {"calcs": ["lastNotNull"], "fields": "", "values": False},
                        "colorMode": "background", "graphMode": "none", "textMode": "auto"},
            "fieldConfig": {"defaults": {"unit": unidade,
                                         "thresholds": {"mode": "absolute", "steps": passos}},
                            "overrides": []}}


def tabela(titulo, sql, x, y, w=24, h=9, descricao=None):
    p = {"id": nid(), "type": "table", "title": titulo, "datasource": DS,
         "gridPos": gp(x, y, w, h), "targets": [alvo(sql)],
         "options": {"showHeader": True, "sortBy": [], "cellHeight": "sm"},
         "fieldConfig": {"defaults": {"custom": {"align": "auto", "filterable": True}},
                         "overrides": []}}
    if descricao:
        p["description"] = descricao
    return p


def serie(titulo, sql, x, y, w=12, h=7):
    return {"id": nid(), "type": "timeseries", "title": titulo, "datasource": DS,
            "gridPos": gp(x, y, w, h), "targets": [alvo(sql, "time_series")],
            "fieldConfig": {"defaults": {"custom": {"drawStyle": "bars", "fillOpacity": 60}},
                            "overrides": []}}


def texto(titulo, md, x, y, w=24, h=3):
    return {"id": nid(), "type": "text", "title": titulo, "gridPos": gp(x, y, w, h),
            "options": {"mode": "markdown", "content": md}}


CRITICO = [{"color": "green", "value": None}, {"color": "orange", "value": 1},
           {"color": "red", "value": 3}]
ATENCAO = [{"color": "green", "value": None}, {"color": "yellow", "value": 1},
           {"color": "orange", "value": 10}]


def paineis():
    p, y = [], 0

    # --- Linha 1: os números que decidem o dia ------------------------------
    p += [
        stat("🔥 CVE explorada em ativo nosso",
             "SELECT count(*) FROM cti.v_pir_vuln_exposta WHERE kev", 0, y, 5, 4, CRITICO),
        stat("🎣 Typosquat vivo",
             "SELECT count(*) FROM cti.v_pir_typosquat_vivo", 5, y, 5, 4, CRITICO),
        stat("🔑 Vazamento / stealer",
             "SELECT count(*) FROM cti.v_pir_credencial_vazada "
             "WHERE first_seen > now() - interval '30 days'", 10, y, 5, 4, CRITICO),
        stat("🚨 IOC apontando pra nós",
             "SELECT count(*) FROM cti.v_pir_ioc_proprio", 15, y, 5, 4, CRITICO),
        stat("🧊 Fontes sem coletar há 48h",
             "SELECT count(*) FROM cti.v_saude_fontes "
             "WHERE ativo AND (ultima_coleta IS NULL OR atraso > interval '48 hours')",
             20, y, 4, 4, ATENCAO),
    ]
    y += 4

    # --- PIR-1 --------------------------------------------------------------
    p.append(tabela(
        "PIR-1 · Vulnerabilidade explorada ativamente em tecnologia exposta nossa",
        """
SELECT cve AS "CVE", host AS "Host", kev AS "KEV", kev_due_date AS "Prazo CISA",
       round(epss::numeric, 3) AS "EPSS", cvss AS "CVSS",
       score AS "Score", score_ia AS "IA", motivo AS "Por que casou",
       acao_sugerida AS "Ação sugerida", last_seen AS "Visto em"
FROM cti.v_pir_vuln_exposta
ORDER BY kev DESC, coalesce(score_ia, score) DESC
LIMIT 100
""", 0, y, 24, 10,
        "O cruzamento CVE × inventário do ASM. `Score` é determinístico e auditável "
        "(ver correlate/asm_join.py); `IA` é anotação aditiva — ausente significa que a "
        "IA não rodou, nunca que o item é irrelevante."))
    y += 10

    # --- PIR-2 e PIR-3 lado a lado ------------------------------------------
    p.append(tabela(
        "PIR-2 · Typosquat vivo (resolve + MX/cert)",
        """
SELECT dominio AS "Domínio", marca AS "Marca", tem_mx AS "MX", tem_cert AS "Cert",
       first_seen AS "Detectado"
FROM cti.v_pir_typosquat_vivo ORDER BY first_seen DESC LIMIT 50
""", 0, y, 12, 9,
        "Só domínio que RESOLVE e tem MX ou certificado. Permutação registrada e parada "
        "fica no banco (histórico) mas fora do painel — senão vira lista de milhares."))
    p.append(tabela(
        "PIR-3 · Credencial / dado nosso vazado",
        """
SELECT tipo AS "Tipo", valor AS "Onde", fonte AS "Fonte",
       detalhe->>'total' AS "Máquinas", first_seen AS "Detectado"
FROM cti.v_pir_credencial_vazada ORDER BY first_seen DESC LIMIT 50
""", 12, y, 12, 9,
        "Infostealer entrega cookie de sessão além de senha — contorna MFA por roubo de "
        "sessão. Resposta é invalidar sessão, não só trocar senha."))
    y += 9

    # --- PIR-4 e PIR-5 ------------------------------------------------------
    p.append(tabela(
        "PIR-4 · Ransomware ativo no nosso setor",
        """
SELECT grupo AS "Grupo", vitima AS "Vítima", setor AS "Setor", pais AS "País",
       publicado_em AS "Publicado", url AS "Post"
FROM cti.v_pir_ransomware_setor
WHERE publicado_em > now() - interval '90 days'
ORDER BY publicado_em DESC LIMIT 50
""", 0, y, 12, 9))
    p.append(tabela(
        "PIR-5 · IOC apontando para infraestrutura nossa",
        """
SELECT ioc AS "IOC", tipo AS "Tipo", ativo AS "Ativo nosso", n_fontes AS "Fontes",
       motivo AS "Contexto", last_seen AS "Visto em"
FROM cti.v_pir_ioc_proprio ORDER BY last_seen DESC LIMIT 50
""", 12, y, 12, 9,
        "Isto não é inteligência externa: é indício de INCIDENTE. Escalar, não só anotar."))
    y += 9

    # --- PIR-6 --------------------------------------------------------------
    p.append(tabela(
        "PIR-6 · TTPs emergentes entre atores do nosso setor",
        """
SELECT tech_id AS "Técnica", nome AS "Nome", tatica AS "Tática",
       n_atores AS "Atores", array_to_string(atores, ', ') AS "Quem", visto_em AS "Visto em"
FROM cti.v_pir_ttp_emergente ORDER BY visto_em DESC LIMIT 40
""", 0, y, 24, 8))
    y += 8

    # --- Esteira (volume) — no rodapé, de propósito -------------------------
    p.append(serie(
        "Eventos coletados por dia",
        """
SELECT date_trunc('day', time_observed) AS time, count(*) AS "eventos"
FROM cti.events WHERE time_observed > now() - interval '30 days'
GROUP BY 1 ORDER BY 1
""", 0, y, 12, 7))
    p.append(tabela(
        "Saúde das fontes",
        """
SELECT nome AS "Fonte", missao AS "Missão", eventos_7d AS "Eventos 7d",
       ultima_coleta AS "Última coleta", atraso AS "Atraso", ultimo_erro AS "Erro"
FROM cti.v_saude_fontes
""", 12, y, 12, 7,
        "Feed morto é o modo de falha silencioso do CTI: ninguém nota que parou de "
        "chegar dado, só que 'anda calmo'. Fonte com 0 eventos por vários dias é suspeita."))
    y += 7

    p.append(texto("", (
        "Gerado por `Grafana/gen_intel.py`. Edite o script, não o painel — "
        "alteração feita na interface se perde na próxima geração. "
        "Os PIRs vêm de `config/pirs.yaml`; as views, de `src/ingester/schema.sql`."
    ), 0, y))
    return p


def dashboard():
    return {
        "uid": "cti-pipeline-cockpit",
        "title": "Cockpit de CTI",
        "tags": ["cti", "threat-intel"],
        "timezone": "America/Sao_Paulo",
        "schemaVersion": 39,
        "version": 1,
        "refresh": "15m",
        "time": {"from": "now-30d", "to": "now"},
        "editable": True,
        "panels": paineis(),
    }


if __name__ == "__main__":
    print(json.dumps(dashboard(), ensure_ascii=False, indent=2))
