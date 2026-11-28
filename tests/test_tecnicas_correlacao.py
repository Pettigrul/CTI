"""`correlacao.indicadores` (matriz C5) e `correlacao.tolerante` (correlacao-entidade, nunca causal)."""
import importlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "fixtures" / "tecnicas"))
import sinteticos as S  # noqa: E402

ind = importlib.import_module("cti.motor.tecnicas.correlacao_indicadores")
tol = importlib.import_module("cti.motor.tecnicas.correlacao_tolerante")

T = S.T0 + 10 * S.H


def _telemetria():
    g = S.Gerador()
    return [g.ev(T, fonte="proxy", classe="http", host="ws01", dst_ip="203.0.113.66", url="http://x.example/a"),
            g.ev(T + 10, fonte="proxy", classe="http", host="ws02", dst_ip="198.51.100.99"),
            g.ev(T + 20, fonte="dns", classe="dns", host="ws01", dominio="cdn.evil.example"),
            g.ev(T + 30, fonte="dns", classe="dns", host="ws03", dominio="ok.example"),
            g.ev(T + 40, fonte="edr", classe="processo", host="ws01", processo__nome="a.exe",
                 processo__hash="aaaa1111")]


INDICADORES = [
    {"id": "i1", "tipo": "ip", "valor": "203.0.113.66"},
    {"id": "i2", "tipo": "dominio", "valor": "evil.example"},
    {"id": "i3", "tipo": "hash", "valor": "BBBB2222"},
    {"id": "i4", "tipo": "ip", "valor": "198.51.100.99", "valido_ate": S.iso(T - S.D)},
]


def _matriz(out):
    return out["detalhe"]["matriz"]


def test_indicadores_matriz_quatro_estados():
    out = S.contrato(ind.executar(_telemetria(), {"indicadores": INDICADORES,
                                                  "fontes": ["proxy", "dns", "edr", "firewall"]}, {}))
    m = _matriz(out)
    assert m["i1"] == {"dns": "sem-visibilidade", "edr": "sem-visibilidade", "firewall": "nao-executado",
                       "proxy": "hit"}
    assert m["i2"]["dns"] == "hit"  # subdomínio casa
    assert m["i3"] == {"dns": "sem-visibilidade", "edr": "sem-hit", "firewall": "nao-executado",
                       "proxy": "sem-visibilidade"}
    i4 = next(i for i in out["itens"] if i["id"] == "i4")
    assert m["i4"]["proxy"] == "sem-visibilidade" and i4["subescores"]["por_fonte"]["proxy"]["fora_da_validade"] == 1
    assert out["observacao"] == "observado" and out["denominador"]["celulas"] == 16
    assert "pre_requisito_ausente(cobertura.sonda)" in out["avisos"]
    assert [i["id"] for i in out["itens"]][:2] == ["i2", "i1"]  # escore (hits) e depois chave


def test_indicadores_negativo_sem_hit_com_cobertura_declarada():
    out = S.contrato(ind.executar(_telemetria(), {"indicadores": [{"id": "x", "tipo": "ip", "valor": "192.0.2.200"}],
                                                  "cobertura_fontes": {"proxy": "verificada(positivo)"}}, {}))
    cel = out["itens"][0]["subescores"]["por_fonte"]["proxy"]
    assert cel == {"cobertura": "verificada(positivo)", "n": 0, "fora_da_validade": 0, "estado": "sem-hit"}
    assert out["observacao"] == "nao-observado" and out["avisos"] == []


def test_indicadores_truncado_nao_sustenta_sem_hit_e_determinismo():
    p = {"indicadores": INDICADORES}
    out = ind.executar(_telemetria(), p, {"truncado": True})
    assert _matriz(out)["i1"]["proxy"] == "hit" and _matriz(out)["i3"]["edr"] == "nao-executado"
    assert ind.executar(_telemetria(), p, {}) == ind.executar(list(reversed(_telemetria())), p, {})


# --- tolerante ------------------------------------------------------------------------------------------------

def _acessos():
    g = S.Gerador()
    return [g.ev(T, fonte="vpn", classe="autenticacao", acao="logon", usuario="ana.teste"),
            g.ev(T + 120, fonte="app", classe="app", acao="acesso", usuario="ana.teste"),
            g.ev(T, fonte="vpn", classe="autenticacao", acao="logon", usuario="bruno.teste"),
            g.ev(T + 2 * S.H, fonte="app", classe="app", acao="acesso", usuario="bruno.teste"),
            g.ev(T + 50, fonte="app", classe="app", acao="acesso", usuario="carla.teste")]


VPN, APP = {"fonte": "vpn"}, {"fonte": "app"}


def test_tolerante_positivo_par_por_entidade():
    out = S.contrato(tol.executar(_acessos(), {"a": VPN, "b": APP, "chave": "usuario",
                                               "tolerancias": {"app|vpn": 5}}, {}))
    assert len(out["itens"]) == 1
    it = out["itens"][0]
    assert it["base"] == "correlacao-entidade" and it["subescores"]["entidade"] == "ana.teste"
    assert it["subescores"]["relacao_temporal"] == "precede"
    assert out["denominador"]["a_sem_par"] == 1 and out["denominador"]["b_sem_par"] == 2


def test_tolerante_negativo_e_sem_relogio_indeterminada():
    out = S.contrato(tol.executar(_acessos(), {"a": VPN, "b": APP, "chave": "usuario", "janela_s": 30}, {}))
    assert out["itens"] == []
    out = tol.executar(_acessos(), {"a": VPN, "b": APP, "chave": "usuario"}, {})
    assert out["itens"][0]["subescores"]["relacao_temporal"] == "indeterminada"
    assert "pre_requisito_ausente(temporal.relogio)" in out["avisos"]


def test_tolerante_impossible_travel_diferente_em():
    g = S.Gerador()
    evs = [g.ev(T, fonte="idp", classe="autenticacao", acao="logon", usuario="ana.teste", geo__pais="BR"),
           g.ev(T + 1800, fonte="idp", classe="autenticacao", acao="logon", usuario="ana.teste", geo__pais="RU"),
           g.ev(T, fonte="idp", classe="autenticacao", acao="logon", usuario="bruno.teste", geo__pais="BR"),
           g.ev(T + 900, fonte="idp", classe="autenticacao", acao="logon", usuario="bruno.teste", geo__pais="BR")]
    out = tol.executar(evs, {"a": {"acao": "logon"}, "chave": "usuario", "diferente_em": "geo.pais",
                             "janela_s": 3600}, {})
    assert [i["subescores"]["entidade"] for i in out["itens"]] == ["ana.teste"]
    assert out["itens"][0]["subescores"]["diferente"] == {"geo.pais": ["BR", "RU"]}
    assert out["itens"][0]["subescores"]["relacao_temporal"] == "precede"  # mesma fonte, tolerância 0


def test_tolerante_hub_podado_e_alias_com_validade():
    g = S.Gerador()
    nat = [g.ev(T + k, fonte="fw", classe="rede", src_ip="192.0.2.1") for k in range(12)]
    out = tol.executar(nat, {"a": {"fonte": "fw"}, "chave": "src_ip", "max_pares_por_chave": 10}, {})
    assert out["itens"] == [] and out["podados"] == {"hub": 66} and out["detalhe"]["hubs"][0]["chave"] == "192.0.2.1"
    evs = [g.ev(T, fonte="fw", classe="rede", src_ip="192.0.2.50"),
           g.ev(T + 60, fonte="edr", classe="processo", host="ws01")]
    lease = [{"de": "192.0.2.50", "para": "ws01", "valido_de": S.iso(T - S.H), "valido_ate": S.iso(T + S.H)}]
    p = {"a": {"fonte": "fw"}, "b": {"fonte": "edr"}, "chave": "src_ip", "chave_b": "host", "aliases": lease}
    out = tol.executar(evs, p, {})
    assert len(out["itens"]) == 1 and out["denominador"]["alias_aplicados"] == 1
    vencido = [{**lease[0], "valido_ate": S.iso(T - 1)}]
    assert tol.executar(evs, {**p, "aliases": vencido}, {})["itens"] == []


def test_tolerante_determinismo():
    p = {"a": VPN, "b": APP, "chave": "usuario"}
    assert tol.executar(_acessos(), p, {}) == tol.executar(list(reversed(_acessos())), p, {})
