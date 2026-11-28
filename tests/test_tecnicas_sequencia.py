"""`sequencia.ausencia`: ausência só é negativa com controle positivo da fonte de B (R-V2, R-V3, R-T2)."""
import importlib
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).parent / "fixtures" / "tecnicas"))
import sinteticos as S  # noqa: E402

aus = importlib.import_module("cti.motor.tecnicas.sequencia_ausencia")

T = S.T0 + 10 * S.H
A = {"fonte": "vpn", "acao": "logon"}
B = {"fonte": "mfa", "acao": "mfa_push", "resultado": "sucesso"}
CONTROLE = {"fonte": "mfa", "campos": {"usuario": "controle.teste"}}


def _eventos(carla_sem_mfa=True):
    g = S.Gerador()

    def logon(t, u):
        return g.ev(t, fonte="vpn", classe="autenticacao", acao="logon", resultado="sucesso", usuario=u)

    def mfa(t, u):
        return g.ev(t, fonte="mfa", classe="autenticacao", acao="mfa_push", resultado="sucesso", usuario=u)

    evs = [logon(T, "ana.teste"), mfa(T + 20, "ana.teste"), mfa(T + 100, "controle.teste"),
           logon(T + 600, "carla.teste")]
    if not carla_sem_mfa:
        evs.append(mfa(T + 640, "carla.teste"))
    evs += [mfa(T + k * 600, "eva.teste") for k in range(18)]  # fonte de MFA ativa até T+3h
    evs.append(logon(T + 5 * S.H, "diego.teste"))  # MFA sem nenhum evento nessa janela: buraco
    evs.append(logon(T + 8 * S.H - 600, "gina.teste"))  # janela passa do fim dos dados
    evs.append(g.ev(T + 8 * S.H, fonte="vpn", classe="autenticacao", acao="logoff", usuario="ana.teste"))
    return evs


def _estados(out):
    return {i["subescores"]["chave"]: i["estado"] for i in out["itens"]}


def test_ausencia_positivo_com_controle_da_fonte():
    out = S.contrato(aus.executar(_eventos(), {"a": A, "b": B, "chave": "usuario", "controle_positivo_b": CONTROLE},
                                  {}))
    assert _estados(out) == {"carla.teste": "b-ausente", "diego.teste": "sem-cobertura(buraco-temporal)",
                             "gina.teste": "janela-incompleta"}
    assert out["observacao"] == "observado" and out["denominador"]["cobertura_b"] == "verificada(positivo)"
    assert out["itens"][0]["subescores"]["chave"] == "carla.teste" and out["itens"][0]["base"] == "observado"


def test_ausencia_negativo_b_presente():
    out = S.contrato(aus.executar(_eventos(carla_sem_mfa=False),
                                  {"a": A, "b": B, "chave": "usuario", "controle_positivo_b": CONTROLE}, {}))
    assert "carla.teste" not in _estados(out) and out["denominador"]["com_b"] == 2
    assert all(i["estado"] != "b-ausente" for i in out["itens"]) and out["observacao"] == "nao-observado"


def test_ausencia_sem_controle_nunca_e_negativa():
    out = S.contrato(aus.executar(_eventos(), {"a": A, "b": B, "chave": "usuario"}, {}))
    assert _estados(out)["carla.teste"] == "sem-cobertura"
    assert "b-ausente" not in _estados(out).values()
    assert out["insuficiente"] == "sem-cobertura" and out["observacao"] == "nao-observado"
    assert "pre_requisito_ausente(cobertura.sonda)" in out["avisos"]


def test_ausencia_cobertura_declarada_pela_sonda():
    cob = {"estado": "verificada", "controle": "positivo-de-classe", "ref": "R-0007"}
    out = aus.executar(_eventos(), {"a": A, "b": B, "chave": "usuario", "cobertura_b": cob}, {})
    assert _estados(out)["carla.teste"] == "b-ausente" and out["detalhe"]["cobertura_ref"] == "R-0007"


def test_ausencia_truncada_e_determinismo():
    p = {"a": A, "b": B, "chave": "usuario", "controle_positivo_b": CONTROLE}
    assert aus.executar(_eventos(), p, {"truncado": True})["insuficiente"] == "entrada-truncada"
    assert aus.executar(_eventos(), p, {}) == aus.executar(list(reversed(_eventos())), p, {})
