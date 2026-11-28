"""Técnicas `estatistica.*` stdlib: controle positivo e negativo, insuficiente declarado e determinismo."""
import importlib
import random
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).parent / "fixtures" / "tecnicas"))
import sinteticos as S  # noqa: E402

baseline = importlib.import_module("cti.motor.tecnicas.estatistica_baseline_robusto")
sazonal = importlib.import_module("cti.motor.tecnicas.estatistica_anomalia_sazonal")
multi = importlib.import_module("cti.motor.tecnicas.estatistica_anomalia_multivariada")
from cti.motor.tecnicas._comum import ErroParametro  # noqa: E402

APR = {"de": S.iso(S.T0), "ate": S.iso(S.T0 + 3 * S.D)}
AVAL = {"de": S.iso(S.T0 + 3 * S.D), "ate": S.iso(S.T0 + 4 * S.D)}


def _serie_hosts(pico=None, constante=False, horas=96, buraco=()):
    g, rng, evs = S.Gerador(), S.Rng(3), []
    for h in range(horas):
        if h in buraco:
            continue
        for host in ("ws01", "ws02"):
            n = 10 if constante else rng.inteiro(8, 12)
            if pico and host == "ws01" and h == pico[0]:
                n = pico[1]
            evs += [g.ev(S.T0 + h * S.H + i, host=host, classe="processo") for i in range(n)]
    return evs


def _base(evs, ctx=None, **p):
    return S.contrato(baseline.executar(evs, {"aprendizado": APR, "avaliacao": AVAL, **p}, ctx or {}))


def test_baseline_positivo_detecta_pico():
    out = _base(_serie_hosts(pico=(80, 200)))
    assert [i["chave"] for i in out["itens"]] == ["ws01"]
    it = out["itens"][0]
    assert it["escore"] > 20 and it["subescores"]["bucket"] == S.iso(S.T0 + 80 * S.H)
    assert out["observacao"] == "observado"
    assert out["aprendizado"]["escala_mad"] == 1.4826 and out["denominador"]["buckets_baseline"] == 72


def test_baseline_negativo_sem_pico():
    out = _base(_serie_hosts())
    assert out["itens"] == [] and out["observacao"] == "nao-observado" and out["insuficiente"] is None


def test_baseline_mad_zero_e_insuficiente_nunca_zero():
    out = _base(_serie_hosts(pico=(80, 50), constante=True))
    assert out["itens"] == []
    assert out["insuficiente"] == "mad-zero"
    assert [i["chave"] for i in out["detalhe"]["insuficientes"]] == ["ws01"]


def test_baseline_cold_start():
    out = _base(_serie_hosts(), aprendizado={"de": S.iso(S.T0 + 62 * S.H), "ate": S.iso(S.T0 + 72 * S.H)})
    assert out["insuficiente"] == "cold-start" and out["itens"] == []


def test_baseline_truncado():
    out = _base(_serie_hosts(pico=(80, 200)), ctx={"execucao_entrada": "parcial(truncado)"})
    assert out["insuficiente"] == "entrada-truncada" and out["itens"] == []


def test_baseline_buraco_nao_vira_zero():
    out = _base(_serie_hosts(buraco=range(10, 15)))
    assert out["denominador"]["buckets_sem_cobertura"] == 5
    assert out["denominador"]["buckets_baseline"] == 67


def test_baseline_determinismo_e_ordem_de_entrada():
    evs = _serie_hosts(pico=(80, 200))
    a = _base(evs)
    embaralhado = list(evs)
    random.Random(1).shuffle(embaralhado)
    assert a == _base(list(evs)) == _base(embaralhado)


def test_baseline_parametro_fora_da_faixa():
    with pytest.raises(ErroParametro):
        baseline.executar([], {"limiar_z": 0.5}, {})
    with pytest.raises(ErroParametro):
        baseline.executar([], {"inventado": 1}, {})


# --- sazonal --------------------------------------------------------------------------------------------------

def _ciclo(dias=8, anomalia_hora=None):
    g, rng, evs = S.Gerador(), S.Rng(11), []
    for d in range(dias):
        for h in range(24):
            n = (50 if 8 <= h <= 18 else 5) + rng.inteiro(-3, 3)
            if anomalia_hora is not None and d == dias - 1 and h == anomalia_hora:
                n = 50
            t = S.T0 + d * S.D + h * S.H
            evs += [g.ev(t + i, host="srv01", classe="rede") for i in range(n)]
    return evs


def _saz(evs, ctx=None, **p):
    apr = {"de": S.iso(S.T0), "ate": S.iso(S.T0 + 7 * S.D)}
    return S.contrato(sazonal.executar(evs, {"aprendizado": apr, **p}, ctx or {}))


def test_sazonal_positivo_pico_fora_de_hora():
    out = _saz(_ciclo(anomalia_hora=3))
    assert len(out["itens"]) == 1 and out["itens"][0]["subescores"]["slot"] == 3
    assert out["aprendizado"]["ciclos"] == 7.0


def test_sazonal_negativo_segue_o_ciclo():
    out = _saz(_ciclo())
    assert out["itens"] == [] and out["observacao"] == "nao-observado"


def test_sazonal_cold_start_e_truncado():
    evs = _ciclo(dias=2)
    out = S.contrato(sazonal.executar(evs, {"aprendizado": {"de": S.iso(S.T0), "ate": S.iso(S.T0 + S.D)}}, {}))
    assert out["insuficiente"] == "cold-start"
    assert _saz(_ciclo(anomalia_hora=3), ctx={"truncado": True})["insuficiente"] == "entrada-truncada"


def test_sazonal_determinismo():
    evs = _ciclo(anomalia_hora=3)
    assert _saz(evs) == _saz(list(reversed(evs)))


# --- multivariada ---------------------------------------------------------------------------------------------

def _pop(outlier=True, iguais=False):
    g, rng, evs = S.Gerador(), S.Rng(5), []
    for k in range(20):
        host = f"ws{k:02d}"
        n_dst = 3 if iguais else rng.inteiro(2, 5)
        for j in range(n_dst):
            evs.append(g.ev(S.T0 + k * 60 + j, host=host, classe="rede", dst_ip=f"198.51.100.{j + 1}",
                            bytes_out=1000 + rng.inteiro(0, 400)))
    if outlier:
        for j in range(40):
            evs.append(g.ev(S.T0 + 5000 + j, host="ws99", classe="rede", dst_ip=f"203.0.113.{j + 1}",
                            bytes_out=500000))
    return evs


FEAT = ["distintos:dst_ip", "soma:bytes_out"]


def test_multivariada_positivo_explica_features():
    out = S.contrato(multi.executar(_pop(), {"features": FEAT}, {"semente": 42}))
    assert [i["chave"] for i in out["itens"]] == ["ws99"]
    it = out["itens"][0]
    assert it["base"] == "inferencia" and {f["feature"] for f in it["features_peso"]} == set(FEAT)
    assert out["denominador"]["entidades"] == 21 and out["denominador"]["features"] == 2


def test_multivariada_negativo_populacao_homogenea():
    out = S.contrato(multi.executar(_pop(outlier=False), {"features": FEAT}, {}))
    assert out["itens"] == []


def test_multivariada_mad_zero_usa_desvio_medio_declarado():
    out = S.contrato(multi.executar(_pop(iguais=True), {"features": ["distintos:dst_ip"]}, {}))
    assert [i["chave"] for i in out["itens"]] == ["ws99"]
    assert out["detalhe"]["escalas"][0]["tipo"] == "desvio-medio"


def test_multivariada_populacao_pequena_e_determinismo():
    evs = _pop()
    poucos = [e for e in evs if e["campos"]["host"] in ("ws01", "ws02", "ws99")]
    assert multi.executar(poucos, {"features": FEAT}, {})["insuficiente"] == "populacao-pequena"
    assert multi.executar(evs, {"features": FEAT}, {}) == multi.executar(list(reversed(evs)), {"features": FEAT}, {})
