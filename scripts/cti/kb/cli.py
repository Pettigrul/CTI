"""CLI `kbctl`: consulta ao conhecimento (só leitura, sem rede) e `kb build|diff|fetch` (ADR 0009; contratos §3).

  kbctl tecnica <Txxxx> [--completo]   ATT&CK: nome, tática, descrição, detecção, fontes de dados (revogada → canônica)
  kbctl fase <tatica>                  técnicas de uma tática (TA0006, credential-access)
  kbctl regras [R-xx|N2]               regras do harness com o nível N0–N4 (contratos §5)
  kbctl exemplos <analitica|receita>   exemplos de técnica analítica e receitas dos cartões
  kbctl campos <fonte> [--validar c]   campos conhecidos de uma fonte; --validar diz se o campo existe
  kbctl cartao <nome> [--completo]     cartão de hunting
  kbctl chave <id>                     chave de correlação (R-G1 só aceita `ativa`)
  kbctl lol <binário>                  LOLBAS/GTFOBins, se compilados
  kbctl termo <termo>                  GLOSSARY.md
  kbctl ameaca <nome>                  perfil curado e entrada ATT&CK (grupo, software, campanha)
  kbctl capacidade <Cn>                capacidade, skills que servem a ela e técnicas de `serve_a`
  kbctl analitica <id>                 técnica analítica de tecnicas.yaml
  kbctl estado                         o que há compilado e curado, versões, contagens, divergências
  kbctl kb build [--origem f=caminho] | kb diff | kb fetch [--sim]
Só `kb fetch --sim` usa rede.
"""
import argparse
import sys

from . import build as kbbuild
from . import consulta


def _origens(lista):
    out = {}
    for item in lista or []:
        k, _, v = item.partition("=")
        if not v:
            raise SystemExit(f"--origem espera fonte=caminho: {item}")
        out[k] = v
    return out


def main(argv=None):
    ap = argparse.ArgumentParser(prog="kbctl", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    for nome, arg in (("tecnica", "id"), ("fase", "tatica"), ("exemplos", "alvo"), ("cartao", "nome"), ("chave", "id"),
                      ("lol", "binario"), ("termo", "termo"), ("ameaca", "nome"), ("capacidade", "id"),
                      ("analitica", "id")):
        p = sub.add_parser(nome)
        p.add_argument(arg, nargs="+" if nome in ("termo", "ameaca", "fase") else None)
        if nome in ("tecnica", "cartao"):
            p.add_argument("--completo", action="store_true")
    p = sub.add_parser("regras")
    p.add_argument("id", nargs="?")
    p = sub.add_parser("campos")
    p.add_argument("fonte")
    p.add_argument("--validar")
    sub.add_parser("estado")
    p = sub.add_parser("kb")
    p.add_argument("acao", choices=["build", "diff", "fetch"])
    p.add_argument("--origem", action="append", help="fonte=caminho local (repetível)")
    p.add_argument("--so", action="append", help="só esta fonte (repetível)")
    p.add_argument("--sim", action="store_true", help="fetch: baixa de fato (rede)")
    a = ap.parse_args(argv)

    if a.cmd == "kb":
        if a.acao == "build":
            kbbuild.build(_origens(a.origem), so=a.so)
        elif a.acao == "diff":
            r = kbbuild.diff(_origens(a.origem))
            return 1 if any(e == "divergente" for _, e, _ in r) else 0
        else:
            kbbuild.fetch(sim=a.sim, so=a.so)
        return 0
    junta = lambda v: " ".join(v) if isinstance(v, list) else v  # noqa: E731
    if a.cmd == "tecnica":
        linhas, rc = consulta.tecnica(a.id, a.completo)
    elif a.cmd == "fase":
        linhas, rc = consulta.fase(junta(a.tatica))
    elif a.cmd == "regras":
        linhas, rc = consulta.regras(a.id)
    elif a.cmd == "exemplos":
        linhas, rc = consulta.exemplos(a.alvo)
    elif a.cmd == "campos":
        linhas, rc = consulta.campos(a.fonte, a.validar)
    elif a.cmd == "cartao":
        linhas, rc = consulta.cartao(a.nome, a.completo)
    elif a.cmd == "chave":
        linhas, rc = consulta.chave(a.id)
    elif a.cmd == "lol":
        linhas, rc = consulta.lol(a.binario)
    elif a.cmd == "termo":
        linhas, rc = consulta.termo(junta(a.termo))
    elif a.cmd == "ameaca":
        linhas, rc = consulta.ameaca(junta(a.nome))
    elif a.cmd == "capacidade":
        linhas, rc = consulta.capacidade(a.id)
    elif a.cmd == "analitica":
        linhas, rc = consulta.analitica(a.id)
    else:
        linhas, rc = consulta.estado()
    print("\n".join(linhas))
    return rc


if __name__ == "__main__":
    sys.exit(main())
