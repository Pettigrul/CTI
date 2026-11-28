"""Ingestão do motor: formatos, rejeitados, duplicatas, fuso, detecção de mapa e reconstrução (ADR 0013 §4–§7)."""
import json
from pathlib import Path

import pytest

from cti.ledger import Ledger
from cti.motor import formatos, ingest, mapas, store

FIX = Path(__file__).parent / "fixtures" / "motor"


def _ing(caso, nome, **kw):
    return ingest.ingerir(caso, FIX / nome, **kw)


@pytest.mark.parametrize("nome,formato,mapa,n_ok,n_rej,n_dup,tz", [
    ("winlogbeat.jsonl", "jsonl", "winlogbeat", 18, 1, 1, 1),
    ("auth.log", "syslog", "linux-auth", 5, 1, 0, 5),
    ("syslog5424.log", "syslog", "linux-auth", 2, 0, 0, 0),
    ("conn.log", "zeek", "zeek-conn", 3, 1, 0, 0),
    ("dns.jsonl", "jsonl", "zeek-dns", 2, 0, 0, 0),
    ("squid.log", "squid", "proxy", 2, 1, 0, 0),
    ("proxy.csv", "csv", "proxy", 2, 1, 0, 0),
    ("cloudtrail.json", "json", "cloudtrail", 3, 0, 0, 0),
    ("entra.json", "json", "entra-signin", 3, 0, 0, 0),
    ("okta.jsonl", "jsonl", "okta", 3, 0, 0, 0),
    ("app.log", "kv", "generico", 2, 1, 0, 0),
])
def test_cada_formato(caso, nome, formato, mapa, n_ok, n_rej, n_dup, tz):
    r = _ing(caso, nome)
    assert (r["formato"], r["mapa"].split("@")[0]) == (formato, mapa)
    assert (r["n_ok"], r["n_rejeitados"], r["n_dup"], r["tz_assumida"]) == (n_ok, n_rej, n_dup, tz)
    assert r["n_lidos"] == n_ok + n_rej + n_dup
    ev = Ledger(caso).por_id()[r["evidencia"]]
    assert ev["autor"] == "ferramenta:motorctl" and ev["gravado_por"] == "ferramenta"
    for k in ("n_lidos", "n_ok", "n_rejeitados", "n_dup", "tz_assumida", "ts_min", "ts_max"):
        assert ev[k] == r[k]
    assert (caso / ev["raw_ref"]).read_bytes() == (FIX / nome).read_bytes()  # bruto intacto
    assert ev["raw_ref"].startswith("raw/telemetria/")
    assert Ledger(caso).verificar_cadeia()[0]


def test_rejeitado_sem_conteudo_duplicata_marcada_e_fuso(caso):
    r = _ing(caso, "winlogbeat.jsonl")
    rej = store.rejeitados(caso)
    assert len(rej) == 1 and set(rej[0]) == {"raw_sha256", "pos", "erro", "h_bruto", "evidencia"}
    assert rej[0]["pos"] == 7 and rej[0]["erro"] == "json-invalido"
    todos = list(store.eventos(caso, incluir_dup=True))
    dups = [e for e in todos if e["dup_de"]]
    assert len(dups) == 1 and dups[0]["dup_de"] == "winlogbeat:bf3e3273:4"  # marcada, nunca apagada
    assert len(list(store.eventos(caso))) == r["n_ok"]
    sem_tz = [e for e in todos if e.get("tz_origem") == "assumida"]
    assert len(sem_tz) == 1 and sem_tz[0]["ts"] == "2026-11-20T10:08:00.000Z"
    lac = Ledger(caso).por_id()[r["lacuna"]]
    assert lac["classe"] == "lacuna-telemetria" and lac["evidencia"] == r["evidencia"]


def test_tz_declarada_nao_conta_como_assumida(caso):
    r = _ing(caso, "auth.log", tz="-03:00")
    assert r["tz_assumida"] == 0 and "lacuna" not in r
    ev = next(store.eventos(caso))
    assert ev["tz_origem"] == "declarada" and ev["ts"] == "2026-11-20T13:00:01.000Z"


def test_mapa_composto_e_campos_por_regra(caso):
    _ing(caso, "winlogbeat.jsonl")
    evs = {e["ev_ref"].rsplit(":", 1)[1]: e for e in store.eventos(caso)}
    assert {e["fonte"] for e in evs.values()} == {"sysmon", "windows-security"}
    logon, explicito, proc = evs["16"], evs["15"], evs["17"]
    assert logon["acao"] == "logon" and logon["campos"]["usuario"] == "svc-backup"
    assert logon["campos"]["src_ip"] == "192.0.2.13"  # ::ffff: removido
    assert explicito["campos"]["usuario"] == "usr-2" and explicito["campos"]["usuario.alvo"] == "svc-backup"
    assert proc["campos"]["usuario"] == "svc-backup" and proc["campos"]["sessao"] == "0x3e7a1"
    assert proc["campos"]["processo.pid"] == "0x1f4" and proc["campos"]["processo.pai_pid"] == "0x100"
    assert evs["2"]["campos"]["processo.hash"] == "ab" * 32
    assert evs["1"]["nativo"]["winlog"]["event_data"]["Image"].endswith("explorer.exe")  # nativo intacto


def test_mapa_declarado_e_fonte_rotulada(caso):
    r = _ing(caso, "dns.jsonl", mapa="zeek-dns", fonte="zeek-dc01")
    assert r["rotulo"] == "zeek-dc01" and "deteccao_mapa" not in r
    assert all(e["fonte"] == "zeek-dc01" and e["ev_ref"].startswith("zeek-dc01:") for e in store.eventos(caso))


def test_sem_mapa_reconhecido_usa_generico_e_avisa(caso):
    r = _ing(caso, "app.log")
    assert r["mapa"].startswith("generico@") and any(a.startswith("mapa_generico") for a in r["avisos"])


def test_mapa_do_caso_vence_o_curado(caso):
    (caso / "mapas").mkdir()
    (caso / "mapas" / "okta.yaml").write_text('fonte: okta-caso\nversao: "9"\nrelogio: {campos: [published]}\n'
                                              'deteccao:\n  requer: [eventType, published, actor.alternateId]\n')
    r = _ing(caso, "okta.jsonl")
    assert r["mapa"] == "okta@9" and r["por_fonte"] == {"okta-caso": 3}


def test_formato_ambiguo_e_pergunta(caso):
    with pytest.raises(ingest.NaoExecutado) as e:
        _ing(caso, "ambiguo.txt")
    assert e.value.motivo == "formato-ambiguo" and e.value.info["candidatos"] == ["csv", "kv"]
    assert not Ledger(caso).do_tipo("evidencia")
    r = _ing(caso, "ambiguo.txt", formato="kv")
    assert r["n_ok"] == 3


def test_mapa_ambiguo_e_especificidade(caso):
    (caso / "mapas").mkdir()
    (caso / "mapas" / "frouxo.yaml").write_text("fonte: frouxo\ndeteccao:\n  requer: [eventType]\n")
    assert _ing(caso, "okta.jsonl")["mapa"].startswith("okta@")  # a assinatura mais específica vence
    (caso / "mapas" / "gemeo.yaml").write_text("fonte: gemeo\ndeteccao:\n  requer: [eventType, published, "
                                               "actor.alternateId]\n")
    with pytest.raises(ingest.NaoExecutado) as e:
        ingest.ingerir(caso, _copia(caso, "okta.jsonl"))
    assert e.value.motivo == "mapa-ambiguo" and set(e.value.info["candidatos"]) == {"gemeo", "okta"}


def _copia(caso, nome):
    p = caso.parent / f"copia-{nome}"
    p.write_bytes((FIX / nome).read_bytes() + b"\n")
    return p


def test_ja_ingerido_nao_duplica(caso):
    _ing(caso, "okta.jsonl")
    with pytest.raises(ingest.NaoExecutado) as e:
        _ing(caso, "okta.jsonl")
    assert e.value.motivo == "ja-ingerido" and e.value.info["evidencia"] == "E-0001"
    assert len(Ledger(caso).do_tipo("evidencia")) == 1


def test_duplicata_entre_ingestoes(caso, tmp_path):
    _ing(caso, "okta.jsonl")
    outro = tmp_path / "okta2.jsonl"
    linhas = (FIX / "okta.jsonl").read_text().splitlines()
    outro.write_text(linhas[0] + "\n" + '{"uuid":"u9","published":"2026-11-20T11:00:00Z","eventType":"x",'
                     '"actor":{"alternateId":"c@empresa.example"}}\n')
    r = ingest.ingerir(caso, outro)
    assert r["n_dup"] == 1 and r["n_ok"] == 1


def test_gzip(caso, tmp_path):
    import gzip
    p = tmp_path / "okta.jsonl.gz"
    p.write_bytes(gzip.compress((FIX / "okta.jsonl").read_bytes()))
    r = ingest.ingerir(caso, p)
    assert r["n_ok"] == 3 and r["formato"] == "jsonl"


def test_reconstruir_reproduz_hash_e_ev_refs(caso):
    for n in ("winlogbeat.jsonl", "auth.log", "cloudtrail.json", "proxy.csv"):
        _ing(caso, n)
    antes = [e["ev_ref"] for e in store.eventos(caso, incluir_dup=True)]
    ing_antes = [i["eventos_sha256"] for i in store.ingestoes(caso)]
    (caso / "work" / "eventos.jsonl").write_text("lixo\n")
    r = ingest.reconstruir(caso)
    assert r["execucao"] == "completo" and r["iguais"] == 4 and not r["divergentes"]
    assert [e["ev_ref"] for e in store.eventos(caso, incluir_dup=True)] == antes
    assert [i["eventos_sha256"] for i in store.ingestoes(caso)] == ing_antes
    assert len(Ledger(caso).do_tipo("evidencia")) == 4  # reconstruir não grava evidência


def test_detectar_formatos_direto():
    assert formatos.detectar(b'{"a": 1}\n{"a": 2}\n')[0] == "jsonl"
    assert formatos.detectar(b'[{"a": 1}]')[0] == "json"
    assert formatos.detectar(b'{"Records": [{"a": 1}]}') == ("json", {"lista": "Records"})
    with pytest.raises(formatos.ErroFormato):
        formatos.detectar(b"texto livre sem estrutura\noutra linha\n")
    with pytest.raises(formatos.ErroFormato) as e:
        formatos.abrir(b"ElfFile\x00resto")
    assert "python-evtx" in e.value.motivo


def test_mapas_curados_carregam_e_tem_deteccao():
    nomes = mapas.listar()
    exigidos = {"sysmon", "windows-security", "linux-auth", "zeek-conn", "zeek-dns", "proxy", "cloudtrail",
                "entra-signin", "okta", "generico", "winlogbeat"}
    assert exigidos <= set(nomes)
    for n in exigidos - {"generico"}:
        m = mapas.carregar(n)
        assert m["fonte"] and m.get("versao") and mapas.assinaturas(m), n
    assert json.dumps(mapas.carregar("sysmon"))  # serializável
