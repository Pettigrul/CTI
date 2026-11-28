"""Técnicas `temporal.*` stdlib: periodicidade, perfil de horário, mudança de regime, relógio e timeline (R-T3)."""
import importlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "fixtures" / "tecnicas"))
import sinteticos as S  # noqa: E402

per = importlib.import_module("cti.motor.tecnicas.temporal_periodicidade")
perfil = importlib.import_module("cti.motor.tecnicas.temporal_perfil_horario")
regime = importlib.import_module("cti.motor.tecnicas.temporal_mudanca_regime")
relogio = importlib.import_module("cti.motor.tecnicas.temporal_relogio")
timeline = importlib.import_module("cti.motor.tecnicas.temporal_timeline")

BEACON = "192.0.2.10->203.0.113.5"


def _trafego():
    g, rng, evs = S.Gerador(), S.Rng(9), []
    t = S.T0
    while t < S.T0 + S.D:  # beacon: 60 s ± 3 s, tamanho constante
        evs.append(g.ev(t, fonte="proxy", classe="rede", src_ip="192.0.2.10", dst_ip="203.0.113.5", bytes_out=512))
        t += 60 + rng.inteiro(-3, 3)
    t = S.T0
    while t < S.T0 + S.D:  # navegação humana: intervalos exponenciais, tamanhos variados
        evs.append(g.ev(t, fonte="proxy", classe="rede", src_ip="192.0.2.11", dst_ip="198.51.100.7",
                        bytes_out=rng.inteiro(100, 5000)))
        t += rng.expo(600)
    for k in range(3):  # par com poucas conexões
        evs.append(g.ev(S.T0 + k * 3600, fonte="proxy", classe="rede", src_ip="192.0.2.12", dst_ip="198.51.100.8",
                        bytes_out=300))
    return evs


def test_periodicidade_positivo_e_negativo():
    out = S.contrato(per.executar(_trafego(), {}, {}))
    assert [i["chave"] for i in out["itens"]] == [BEACON]
    sub = out["itens"][0]["subescores"]
    assert out["itens"][0]["escore"] >= 0.9 and sub["cv"] < 0.1 and 55 <= sub["intervalo_mediano_s"] <= 65
    assert out["denominador"]["pares_abaixo_minimo"] == 1
    assert "pre_requisito_ausente(raridade.poda-hubs)" in out["avisos"]


def test_periodicidade_negativo_escore_baixo_para_poisson():
    out = per.executar(_trafego(), {"limiar": 0.0}, {})
    humano = {i["chave"]: i["escore"] for i in out["itens"]}["192.0.2.11->198.51.100.7"]
    assert humano < 0.8


def test_periodicidade_poda_previa_conta_e_tira_aviso():
    out = S.contrato(per.executar(_trafego(), {"excluir_destinos": ["203.0.113.5"]}, {}))
    assert out["itens"] == [] and out["podados"] == {"hub-excluido": 1} and out["avisos"] == []


def test_periodicidade_determinismo():
    evs = _trafego()
    assert per.executar(evs, {}, {}) == per.executar(list(reversed(evs)), {}, {})


# --- perfil de horário ----------------------------------------------------------------------------------------

def _logons(hora_aval=3):
    g, evs = S.Gerador(), []
    for d in range(21):
        for h in range(9, 18):
            evs.append(g.ev(S.T0 + d * S.D + h * S.H, fonte="ad", classe="autenticacao", acao="logon",
                            usuario="ana.teste"))
    for d in range(19, 21):
        evs.append(g.ev(S.T0 + d * S.D + 10 * S.H, fonte="ad", classe="autenticacao", acao="logon",
                        usuario="bruno.teste"))
    evs.append(g.ev(S.T0 + 21 * S.D + hora_aval * S.H, fonte="ad", classe="autenticacao", acao="logon",
                    usuario="ana.teste"))
    evs.append(g.ev(S.T0 + 21 * S.D + 4 * S.H, fonte="ad", classe="autenticacao", acao="logon",
                    usuario="bruno.teste"))
    return evs


P_PERFIL = {"aprendizado": {"de": S.iso(S.T0), "ate": S.iso(S.T0 + 21 * S.D)},
            "avaliacao": {"de": S.iso(S.T0 + 21 * S.D), "ate": S.iso(S.T0 + 22 * S.D)}}


def test_perfil_horario_positivo_logon_de_madrugada():
    out = S.contrato(perfil.executar(_logons(3), P_PERFIL, {}))
    assert [i["chave"] for i in out["itens"]] == ["ana.teste"]
    assert out["itens"][0]["subescores"]["slots_incomuns"] == [3]
    assert [i["chave"] for i in out["detalhe"]["insuficientes"]] == ["bruno.teste"]  # cold start, não "normal"
    assert any("UTC" in n for n in out["notas"])


def test_perfil_horario_negativo_horario_comercial():
    out = S.contrato(perfil.executar(_logons(10), P_PERFIL, {}))
    assert out["itens"] == []


def test_perfil_horario_fuso_desloca_slots_e_determinismo():
    out = perfil.executar(_logons(3), {**P_PERFIL, "fuso_h": -3}, {})
    assert out["itens"][0]["subescores"]["slots_incomuns"] == [0]
    assert out == perfil.executar(list(reversed(_logons(3))), {**P_PERFIL, "fuso_h": -3}, {})


# --- mudança de regime ----------------------------------------------------------------------------------------

def _fontes(silencia=True):
    g, rng, evs = S.Gerador(), S.Rng(21), []
    for h in range(60):
        n_proxy = 0 if (silencia and h >= 48) else 50 + rng.inteiro(-5, 5)
        evs += [g.ev(S.T0 + h * S.H + i, fonte="proxy", classe="http") for i in range(n_proxy)]
        evs += [g.ev(S.T0 + h * S.H + i, fonte="edr", classe="processo") for i in range(30 + rng.inteiro(-5, 5))]
    return evs


def test_mudanca_regime_detecta_fonte_silenciosa():
    out = S.contrato(regime.executar(_fontes(), {}, {}))
    assert [i["subescores"]["entidade"] for i in out["itens"]] == ["proxy"]
    sub = out["itens"][0]["subescores"]
    assert sub["direcao"] == "queda" and sub["silencio"] is True and sub["inicio"] == S.iso(S.T0 + 48 * S.H)
    assert any("silenciosa" in n for n in out["notas"])


def test_mudanca_regime_negativo_fontes_estaveis():
    out = S.contrato(regime.executar(_fontes(silencia=False), {}, {}))
    assert out["itens"] == []


def test_mudanca_regime_cold_start_truncado_determinismo():
    evs = _fontes()
    curto = [e for e in evs if e["ts"] < S.iso(S.T0 + 10 * S.H)]
    assert regime.executar(curto, {}, {})["insuficiente"] == "cold-start"
    assert regime.executar(evs, {}, {"truncado": True})["insuficiente"] == "entrada-truncada"
    assert regime.executar(evs, {}, {}) == regime.executar(list(reversed(evs)), {}, {})


# --- relógio --------------------------------------------------------------------------------------------------

def _ancoras(n=5, skew=30):
    g, evs = S.Gerador(), []
    for k in range(n):
        t = S.T0 + k * 600
        guid = f"{{guid-{k}}}"
        evs.append(g.ev(t, fonte="sysmon", classe="processo", host="ws01", processo__guid=guid))
        evs.append(g.ev(t + skew + (k % 2), fonte="edr", classe="processo", host="ws01", processo__guid=guid))
    evs.append(g.ev(S.T0 + 50, fonte="proxy", classe="http", host="ws01"))
    return evs


def test_relogio_positivo_mede_skew_e_tolerancia():
    out = S.contrato(relogio.executar(_ancoras(), {"chave_ancora": "processo.guid"}, {}))
    por = {i["chave"]: i for i in out["itens"]}
    med = por["edr|sysmon"]
    assert med["estado"] == "medida" and med["subescores"]["ancoras"] == 5
    assert med["subescores"]["skew_s"] == -30.0  # edr < sysmon na ordem do par: Δ = sysmon − edr
    assert out["detalhe"]["tolerancias"]["edr|sysmon"] == 32.0
    assert out["detalhe"]["tolerancias"]["edr|proxy"] == "desconhecida"


def test_relogio_sem_ancora_e_desconhecida_nunca_zero():
    out = S.contrato(relogio.executar(_ancoras(n=2), {"chave_ancora": "processo.guid"}, {}))
    assert set(out["detalhe"]["tolerancias"].values()) == {"desconhecida"}
    assert {i["estado"] for i in out["itens"]} == {"insuficiente(poucas-ancoras)", "sem-ancora"}
    sem = relogio.executar(_ancoras(), {}, {})
    assert "pre_requisito_ausente(ancoras)" in sem["avisos"] and sem["observacao"] == "nao-observado"


def test_relogio_ancoras_explicitas_e_determinismo():
    evs = _ancoras()
    pares = [{"a": evs[2 * k]["ev_ref"], "b": evs[2 * k + 1]["ev_ref"]} for k in range(3)]
    out = relogio.executar(evs, {"ancoras": pares}, {})
    assert out["detalhe"]["tolerancias"]["edr|sysmon"] == 32.0
    p = {"chave_ancora": "processo.guid"}
    assert relogio.executar(evs, p, {}) == relogio.executar(list(reversed(evs)), p, {})


# --- timeline -------------------------------------------------------------------------------------------------

def _linha():
    g = S.Gerador()
    t = S.T0 + 10 * S.H
    return [g.ev(t, fonte="sysmon", classe="processo", acao="process_start", host="ws01"),
            g.ev(t + 1, fonte="edr", classe="processo", acao="process_start", host="ws01"),
            g.ev(t + 60, fonte="sysmon", classe="rede", acao="conexao", host="ws01"),
            g.ev(t + 120, fonte="edr", classe="arquivo", acao="criado", host="ws01"),
            g.ev(t + 4 * S.H, fonte="sysmon", classe="processo", acao="process_start", host="ws01")]


def _relacoes(out):
    return [r["relacao"] for r in out["itens"][0]["relacoes"]]


def test_timeline_precede_so_acima_da_tolerancia():
    out = S.contrato(timeline.executar(_linha(), {"tolerancias": {"edr|sysmon": 2.0}}, {}))
    assert _relacoes(out) == ["indeterminada", "precede", "precede", "precede"]
    assert len(out["itens"][0]["lacunas"]) == 1 and out["avisos"] == []
    for r in out["itens"][0]["relacoes"]:  # zero relação causal (R-T3)
        assert r["base"] in (None, "correlacao-temporal")


def test_timeline_sem_tolerancia_ordem_entre_fontes_indeterminada():
    out = S.contrato(timeline.executar(_linha(), {}, {}))
    assert _relacoes(out) == ["indeterminada", "indeterminada", "indeterminada", "indeterminada"]
    assert "pre_requisito_ausente(temporal.relogio)" in out["avisos"]


def test_timeline_com_relogio_medido_e_determinismo():
    tol = relogio.executar(_ancoras(), {"chave_ancora": "processo.guid"}, {})["detalhe"]["tolerancias"]
    out = timeline.executar(_linha(), {"tolerancias": tol}, {})
    assert _relacoes(out) == ["indeterminada", "precede", "precede", "precede"]
    assert out == timeline.executar(list(reversed(_linha())), {"tolerancias": tol}, {})
    assert out["detalhe"]["buracos_por_fonte"]["sysmon"][0]["duracao_s"] > 3 * S.H
