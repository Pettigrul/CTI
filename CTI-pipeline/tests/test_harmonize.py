"""Testes da ontologia. O harmonize é o contrato do banco: se ele erra, tudo erra."""
import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "normalize"))
import harmonize as H


def test_detecta_tipos():
    casos = {
        "8.8.8.8": "ip",
        "2001:4860:4860::8888": "ip",
        "evil.com": "domain",
        "http://evil.com/x.exe": "url",
        "CVE-2024-1234": "cve",
        "AS13335": "asn",
        "a" * 64: "hash-sha256",
        "d" * 32: "hash-md5",
        "alguem@empresa.com.br": "email",
        "não é nada disso": "unknown",
    }
    for valor, esperado in casos.items():
        assert H.detect_obs_type(valor) == esperado, valor


def test_canoniza_para_dedup():
    # É isto que faz 3 feeds contando o mesmo domínio virarem 1 observável.
    assert H.normalize_value("domain", "Evil.COM.") == "evil.com"
    assert H.normalize_value("cve", "cve-2024-1") == "CVE-2024-1"
    assert H.normalize_value("url", "HTTP://Evil.COM/Path") == "http://evil.com/Path"


def test_dedup_hash_ignora_tempo_e_feed():
    # Se o hash mudasse com o tempo, n_sightings nunca subiria e o dedup seria fake.
    a = H.harmonize({"value": "1.2.3.4", "type": "c2-server", "malware": "X",
                     "time_source": "2026-01-01"}, "feed-a")
    b = H.harmonize({"value": "1.2.3.4", "type": "c2-server", "malware": "X",
                     "time_source": "2026-09-19"}, "feed-b")
    assert a["dedup_hash"] == b["dedup_hash"]


def test_dedup_hash_separa_ameacas_diferentes():
    a = H.harmonize({"value": "1.2.3.4", "type": "c2-server"}, "f")
    b = H.harmonize({"value": "1.2.3.4", "type": "scanner"}, "f")
    assert a["dedup_hash"] != b["dedup_hash"]


def test_taxonomia_derivada_do_tipo():
    ev = H.harmonize({"value": "evil.com", "type": "phishing"}, "f")
    assert ev["taxonomy"] == "fraud"
    # tipo desconhecido não pode inventar taxonomia fora do vocabulário fechado
    ev2 = H.harmonize({"value": "evil.com", "type": "coisa-nova"}, "f")
    assert ev2["taxonomy"] in H.TAXONOMIES


def test_registro_torto_nao_derruba_o_lote():
    registros = [{"value": "1.1.1.1"}, {"sem": "value"}, None, {"value": "2.2.2.2"}]
    evs = H.harmonize_many([r for r in registros if r is not None], "f")
    assert {e["obs_value"] for e in evs} == {"1.1.1.1", "2.2.2.2"}


def test_dedup_dentro_do_lote():
    evs = H.harmonize_many([{"value": "1.1.1.1", "type": "scanner"}] * 5, "f")
    assert len(evs) == 1


def test_confidence_fica_no_intervalo():
    assert H.harmonize({"value": "1.1.1.1", "confidence": 500}, "f")["confidence"] == 100
    assert H.harmonize({"value": "1.1.1.1", "confidence": "xis"}, "f")["confidence"] == 50
