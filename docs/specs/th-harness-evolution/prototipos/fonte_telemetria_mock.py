#!/usr/bin/env python3
"""Protótipo descartável do contrato de fonte de telemetria (ticket 14).

Só stdlib. Exercita:
  - manifesto de capacidades em camadas, com estado por camada (inclusive `sem-permissao`);
  - plano de consulta tipado: forma comum (filtro/janela/agregação) ou extensão nativa com dialeto;
  - resultado tipado com os eixos do vocabulário (execução, cobertura, observação);
  - envelope de evidência com o bruto preservado e SHA-256;
  - camada fina de entidades extraída com ponteiro ao campo de origem.

Não é a implementação: serve para provar que o contrato cabe em código simples e que o mock
consegue simular os caminhos de zero inconclusivo, truncamento, cota e falta de permissão.
"""
import datetime as dt
import hashlib
import json
import sys
from pathlib import Path

CONTRATO_VERSAO = "0.1"

# ---------------------------------------------------------------- manifesto


def manifesto_mock(perfil):
    """Perfil simula plataformas e principais diferentes (ex.: viewer do SecOps sem logTypes.list)."""
    sem_catalogo = perfil == "secops-viewer"
    return {
        "contrato": CONTRATO_VERSAO,
        "fonte": f"mock:{perfil}",
        "plataforma_simulada": perfil.split("-")[0],
        "fronteira": "interna",  # declarada na config da fonte, nunca inferida do adaptador
        "camadas": {
            "catalogo": {"estado": "sem-permissao" if sem_catalogo else "disponivel",
                         "origem": "api", "valor": None if sem_catalogo else ["WINDOWS_SYSMON", "OKTA"]},
            "presenca": {"estado": "disponivel", "origem": "api",
                         "valor": {"WINDOWS_SYSMON": {"ultimo_evento": "2026-11-20T23:59:00Z"}}},
            "schema": {"estado": "parcial", "origem": "manifesto-estatico",
                       "ref": "udm.proto@2026-10 (doc pública)", "valor": ["metadata.event_type",
                       "principal.hostname", "principal.user.userid", "principal.process.pid",
                       "target.process.command_line", "target.ip", "metadata.log_type"]},
            "restricao": {"estado": "nao-verificado", "origem": "api", "valor": None},
        },
        "superficies": [{
            "id": "busca", "dialetos": ["comum"], "max_linhas": 5, "janela_max_dias": 30,
            "paginacao": False, "validacao": "disponivel",
        }, {
            "id": "regras", "dialetos": ["YL2"], "max_linhas": 0, "janela_max_dias": 0,
            "paginacao": False, "validacao": "nao-suportado-somente-leitura",
        }],
        "cota": {"consultas_por_hora": 3},
    }

# ---------------------------------------------------------------- plano


OPS = {"eq": lambda a, b: a == b, "ne": lambda a, b: a != b, "in": lambda a, b: a in b,
       "contem": lambda a, b: a is not None and str(b).lower() in str(a).lower()}


def campo(evento, caminho):
    for parte in caminho.split("."):
        if not isinstance(evento, dict):
            return None
        evento = evento.get(parte)
    return evento


def avaliar(filtro, evento):
    if "e" in filtro:
        return all(avaliar(f, evento) for f in filtro["e"])
    if "ou" in filtro:
        return any(avaliar(f, evento) for f in filtro["ou"])
    if "nao" in filtro:
        return not avaliar(filtro["nao"], evento)
    return OPS[filtro["op"]](campo(evento, filtro["campo"]), filtro["valor"])


def validar(plano, man):
    erros = []
    sup = next((s for s in man["superficies"] if s["id"] == plano["superficie"]), None)
    if sup is None:
        return ["superficie inexistente"]
    if plano["forma"] not in sup["dialetos"] and plano.get("nativa", {}).get("dialeto") not in sup["dialetos"]:
        erros.append(f"dialeto não suportado na superfície {sup['id']}")
    if sup["validacao"] != "disponivel":
        erros.append(f"validação {sup['validacao']}")
    schema = man["camadas"]["schema"]["valor"] or []
    for c in campos_do_filtro(plano.get("comum", {}).get("filtro", {})):
        if c not in schema:
            erros.append(f"campo fora do schema conhecido: {c}")
    return erros


def campos_do_filtro(f):
    if not f:
        return []
    for k in ("e", "ou"):
        if k in f:
            return [c for sub in f[k] for c in campos_do_filtro(sub)]
    if "nao" in f:
        return campos_do_filtro(f["nao"])
    return [f["campo"]]

# ---------------------------------------------------------------- execução


ENTIDADES = {  # camada fina: tipo -> campos de origem (mapa por fonte, dado e não código)
    "host": ["principal.hostname"], "usuario": ["principal.user.userid"],
    "processo": ["principal.process.pid"], "ip": ["target.ip"],
}


def executar(plano, man, fixture, estado_cota, raw_dir):
    agora = dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    base = {"plano_id": plano["id"], "fonte": man["fonte"], "superficie": plano["superficie"],
            "janela": plano["janela"], "coletado_em": agora, "consulta_efetiva": json.dumps(plano.get("comum"))}
    if estado_cota["usadas"] >= man["cota"]["consultas_por_hora"]:
        return {**base, "execucao": "parcial", "motivo": "cota", "observacao": None,
                "cobertura": "desconhecida", "evidencia": None}
    erros = validar(plano, man)
    if erros:
        return {**base, "execucao": "nao-executado", "motivo": "; ".join(erros), "observacao": None,
                "cobertura": "desconhecida", "evidencia": None}
    estado_cota["usadas"] += 1
    eventos = [json.loads(ln) for ln in Path(fixture).read_text().splitlines() if ln.strip()]
    ini, fim = plano["janela"]["inicio"], plano["janela"]["fim"]
    na_janela = [e for e in eventos if ini <= e["metadata"]["event_timestamp"] < fim]
    hits = [e for e in na_janela if avaliar(plano["comum"]["filtro"], e)]
    sup = next(s for s in man["superficies"] if s["id"] == plano["superficie"])
    teto = min(sup["max_linhas"], plano.get("teto_linhas", sup["max_linhas"]))
    devolvidos = hits[:teto]
    # cobertura: o adaptador só sabe dizer se a fonte existe na janela; verificar exige controle positivo
    log_types = {e["metadata"]["log_type"] for e in na_janela}
    exigido = plano.get("log_type_exigido")
    if exigido and exigido not in log_types:
        cobertura = {"estado": "insuficiente", "motivo": "sem-fonte" if not any(
            e["metadata"]["log_type"] == exigido for e in eventos) else "buraco-temporal"}
    else:
        cobertura = {"estado": "nao-verificada"}
    raw = "\n".join(json.dumps(e, sort_keys=True) for e in devolvidos).encode()
    sha = hashlib.sha256(raw).hexdigest()
    raw_dir.mkdir(parents=True, exist_ok=True)
    raw_path = raw_dir / f"{plano['id']}.jsonl"
    raw_path.write_bytes(raw)
    entidades = sorted({(t, c, campo(e, c)) for e in devolvidos for t, cs in ENTIDADES.items()
                        for c in cs if campo(e, c) is not None})
    return {**base,
            "execucao": "parcial" if len(hits) > teto else "completo",
            "motivo": "truncado" if len(hits) > teto else None,
            "linhas_devolvidas": len(devolvidos), "linhas_totais": len(hits),
            "observacao": {"estado": "observado", "n": len(hits)} if hits else {"estado": "nao-observado"},
            "cobertura": cobertura,
            "evidencia": {"raw_ref": str(raw_path), "raw_sha256": sha, "n_registros": len(devolvidos),
                          "fronteira": man["fronteira"], "transformacoes": [],
                          "entidades": [{"tipo": t, "campo_origem": c, "valor": v} for t, c, v in entidades]}}

# ---------------------------------------------------------------- demonstração


def main(fixture, saida):
    man = manifesto_mock("secops-viewer")
    cota = {"usadas": 0}
    janela = {"inicio": "2026-11-20T00:00:00Z", "fim": "2026-11-21T00:00:00Z", "tz": "UTC"}
    filtro_rundll = {"e": [{"campo": "metadata.event_type", "op": "eq", "valor": "PROCESS_LAUNCH"},
                           {"campo": "target.process.command_line", "op": "contem", "valor": "rundll32"}]}
    planos = [
        {"id": "P-0001", "superficie": "busca", "forma": "comum", "janela": janela, "teto_linhas": 2,
         "comum": {"filtro": filtro_rundll}, "log_type_exigido": "WINDOWS_SYSMON"},
        {"id": "P-0002", "superficie": "busca", "forma": "comum", "janela": janela,
         "comum": {"filtro": {"campo": "metadata.event_type", "op": "eq", "valor": "USER_LOGIN"}},
         "log_type_exigido": "OKTA"},
        {"id": "P-0003", "superficie": "busca", "forma": "comum", "janela": janela,
         "comum": {"filtro": {"campo": "principal.registry.key", "op": "contem", "valor": "Run"}}},
        {"id": "P-0004", "superficie": "regras", "forma": "nativa", "janela": janela,
         "nativa": {"dialeto": "YL2", "texto": "rule x { ... }"}},
        {"id": "P-0005", "superficie": "busca", "forma": "comum", "janela": janela,
         "comum": {"filtro": filtro_rundll}},
    ]
    resultados = [executar(p, man, fixture, cota, Path(saida) / "raw") for p in planos]
    json.dump({"manifesto": man, "resultados": resultados}, sys.stdout, ensure_ascii=False, indent=1)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])
