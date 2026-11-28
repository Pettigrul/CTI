"""CLI do `detctl`: engenharia de detecção offline (C13). Nunca abre socket (NF-03) e nunca publica (N0).

  novo <caso> <slug> [--de-afirmacao A-xxxx] [--tecnica Txxxx]   esqueleto com o próximo DET-NNN do caso
  validar <caso> <DET>                                           G1–G6, gates.json, status, artefato no ledger
  traduzir <caso> <DET> --alvo yaral|datadog                     gera e mostra a forma nativa (desabilitada)
  testar <caso> <DET> [--eventos arquivo.jsonl]                  disparos sobre eventos (ou o store do motor)
  listar <caso>                                                  DETs do caso com status declarado e calculado
  registrar-validacao <caso> <DET> --referencia R --autor especialista:<id>
                                                                 única via para `validado-operacionalmente`
  lint <caso> <DET>                                              checagens estáticas, sem eventos e sem gravar nada
  estado <caso> <DET>                                            status calculado, gates, o que falta e histórico
  pacote <caso> <DET> [--dono D] [--prazo AAAA-MM-DD] [--eventos arquivo.jsonl] [--override J]
                                                                 pacote de handover em handover/ (nunca publica)
  descartado <caso> <DET> --motivo M [--autor agente:investigador|especialista:<id>]
                                                                 transição terminal, gravada no ledger

O caso pode vir como primeiro argumento posicional ou em `--caso` (id em $CTI_CASES/cases/ ou caminho).
"""
import argparse
import importlib
import json
import re
import sys
from pathlib import Path

from .. import agora, caso_path
from ..ledger import Ledger, Recusado
from . import (DET_RX, DIR_RX, FERRAMENTA, SLUG_RX, achar_dir, deteccoes_dir, listar_dirs)
from . import gates as G
from .attack import TECNICA_RX
from .ciclo import ErroCiclo, descartar, estado
from .lint import lint
from .pacote import ErroPacote, montar
from .avaliador import ErroFixture, casa_evento, executar, ler_eventos
from .regra import ErroRegra, carregar, compilar, gravar_status


class ErroCli(Exception):
    pass


def _caso(args, pos, n_resto):
    """Resolve o caso de `--caso` ou do primeiro posicional. Devolve (caso_dir, resto)."""
    pos = list(pos or [])
    if args.caso:
        alvo = args.caso
    elif len(pos) > n_resto:
        alvo = pos.pop(0)
    else:
        raise ErroCli("informe o caso (posicional ou --caso)")
    if len(pos) != n_resto:
        raise ErroCli(f"argumentos esperados: {n_resto} depois do caso, recebidos {pos}")
    d = caso_path(alvo)
    if not d.is_dir() or not ((d / "case.md").exists() or (d / "ledger.jsonl").exists()):
        raise ErroCli(f"caso não encontrado: {alvo} (comando de caso exige caso aberto)")
    return d, pos


def _proximo_det(caso_dir):
    usados = [int(DIR_RX.match(p.name).group(1)[4:]) for p in listar_dirs(caso_dir)]
    led = Ledger(caso_dir)
    for r in led.ler() if led.existe() else []:
        if r.get("tipo") == "artefato" and r.get("tipo_artefato") == "deteccao" and DET_RX.match(str(r.get("det"))):
            usados.append(int(r["det"][4:]))
    return f"DET-{max(usados or [0]) + 1:03d}"


def _q(s):
    return json.dumps(str(s), ensure_ascii=False)


def esqueleto(det, caso_id, afirmacoes, tecnicas, autor, titulo=None):
    tecs = ", ".join(tecnicas) if tecnicas else _q("escrever: T1234.001")
    return f"""# {det} — esqueleto gerado por `detctl novo` em {agora()}.
# Preencha os campos 'escrever:', escreva as fixtures em testes/ e rode `detctl validar`.
# O status é calculado pelo detctl (candidato -> testado-offline); validado-operacionalmente só por
# `detctl registrar-validacao` com referência externa.
id: {det}
titulo: {_q(titulo) if titulo else _q('escrever: o que a regra detecta, numa frase')}
tipo: regra
status: candidato
nivel: medio
autor: {autor}
origem: {{caso: {caso_id}, afirmacoes: [{', '.join(afirmacoes)}], evidencias: []}}
attack: {{tatica: {_q('escrever: tática enterprise (ex.: execution)')}, tecnicas: [{tecs}]}}
logsource: {{classe: {_q('escrever: classe de evento.CLASSES')}}}
alvos: [yaral, datadog]
deteccao:
  selecoes:
    sel_principal:
      processo.nome: {_q('escrever: valor')}
  condicao: sel_principal
falsos_positivos:
  - {_q('escrever: falso positivo esperado')}
nativo: {{yaral: {{enabled: false}}, datadog: {{enabled: false}}}}
"""


def cmd_novo(args):
    caso_dir, (slug,) = _caso(args, args.pos, 1)
    if not SLUG_RX.match(slug):
        raise ErroCli(f"slug inválido: {slug!r} (minúsculas, dígitos e hífen)")
    led = Ledger(caso_dir)
    afirmacoes = []
    if args.de_afirmacao:
        if not re.match(r"^A-\d{4}$", args.de_afirmacao):
            raise ErroCli(f"--de-afirmacao deve ser A-NNNN: {args.de_afirmacao!r}")
        reg = led.por_id().get(args.de_afirmacao) if led.existe() else None
        if not reg or reg.get("tipo") != "afirmacao":
            raise ErroCli(f"{args.de_afirmacao} não existe no ledger do caso")
        afirmacoes.append(args.de_afirmacao)
    for t in args.tecnica or []:
        if not TECNICA_RX.match(t):
            raise ErroCli(f"--tecnica inválida: {t!r} (T1234 ou T1234.001)")
    det = _proximo_det(caso_dir)
    d = deteccoes_dir(caso_dir) / f"{det}-{slug}"
    d.mkdir(parents=True)
    for sub in ("testes/positivos", "testes/negativos", "testes/efetividade", "nativo"):
        (d / sub).mkdir(parents=True, exist_ok=True)
    (d / "regra.yaml").write_text(esqueleto(det, caso_dir.name, afirmacoes, args.tecnica or [], args.autor,
                                            args.titulo), encoding="utf-8")
    print(f"{det} criado em {d}")
    print("próximo: preencha regra.yaml e as fixtures, depois `detctl validar "
          f"{caso_dir.name} {det}`")
    return 0


def _resumo_gates(doc):
    linhas = []
    for k in ("G1", "G2", "G3", "G4", "G5", "G6"):
        g = doc["gates"][k]
        linhas.append(f"  {k}: {g['resultado']}")
        if g["resultado"] not in ("aprovado", "pendente_online"):
            linhas += [f"      - {x}" for x in g.get("detalhes", [])]
        linhas += [f"      ! {x}" for x in g.get("avisos", [])]
    return "\n".join(linhas)


def cmd_validar(args):
    caso_dir, (det,) = _caso(args, args.pos, 1)
    d = achar_dir(caso_dir, det)
    doc = G.validar(caso_dir, d)
    if args.json:
        print(json.dumps(doc, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(f"{d.name}: {doc['status']} — {doc['motivo_status']}")
        print(_resumo_gates(doc))
        print(f"  gates.json gravado; artefato {doc.get('registro')} no ledger")
    if doc["status"] == "descartado":
        print(f"  aviso: {d.name[:7]} está descartado (terminal); os gates foram registrados só como histórico",
              file=sys.stderr)
    return 0 if doc["status"] in ("testado-offline", "validado-operacionalmente") else 1


def _compilado(d):
    try:
        regra, _ = carregar(d)
        return regra, compilar(regra)
    except ErroRegra as e:
        raise ErroCli(f"regra inválida (rode detctl validar): {e}") from e


def cmd_traduzir(args):
    caso_dir, (det,) = _caso(args, args.pos, 1)
    d = achar_dir(caso_dir, det)
    regra, comp = _compilado(d)
    if args.alvo not in (regra.get("alvos") or ["yaral", "datadog"]):
        raise ErroCli(f"{args.alvo} não está em `alvos` da regra")
    if G._habilitadas(regra, d):
        raise ErroCli("N0: a regra declara forma nativa habilitada; corrija regra.yaml (nativo.*.enabled: false)")
    try:
        texto, extra = G.traduzir(regra, comp, d, args.alvo)
    except (G.yaral.ErroTraducao, G.datadog.ErroTraducao) as e:
        raise ErroCli(f"tradução impossível: {e}") from e
    print(texto, end="")
    if args.alvo == "datadog":
        print("--- nativo/datadog-regra.json (isEnabled: false) ---")
        print(extra, end="")
    status, motivo = G.status_calculado(d, regra)
    gravar_status(d, status)
    print(f"# status: {status} ({motivo})", file=sys.stderr)
    return 0


def _eventos_do_store(caso_dir):
    """Eventos normalizados do store do motor, se `cti.motor.store` existir. Devolve None sem store."""
    try:
        mod = importlib.import_module("cti.motor.store")
    except ImportError:
        return None
    for nome in ("eventos", "iterar_eventos", "ler_eventos"):
        f = getattr(mod, nome, None)
        if callable(f):
            return list(f(caso_dir))
    classe = getattr(mod, "Store", None)
    if classe is not None:
        s = classe(caso_dir)
        for nome in ("eventos", "iterar", "ler"):
            f = getattr(s, nome, None)
            if callable(f):
                return list(f())
    return None


def cmd_testar(args):
    caso_dir, (det,) = _caso(args, args.pos, 1)
    d = achar_dir(caso_dir, det)
    regra, comp = _compilado(d)
    if args.eventos:
        try:
            eventos, _meta = ler_eventos(Path(args.eventos), d)
        except (ErroFixture, OSError) as e:
            raise ErroCli(str(e)) from e
        fonte = args.eventos
    else:
        eventos = _eventos_do_store(caso_dir)
        if eventos is None:
            raise ErroCli("sem store do motor (cti.motor.store) neste ambiente: use --eventos arquivo.jsonl")
        fonte = "store do motor"
        if not eventos:
            raise ErroCli("store do motor vazio neste caso (ingira com motorctl) ou use --eventos arquivo.jsonl")
    disparos = executar(regra, comp, eventos)
    casados = sum(1 for ev in eventos if casa_evento(ev, regra, comp))
    out = {"det": regra.get("id"), "fonte": fonte, "eventos": len(eventos), "eventos_casados": casados,
           "disparos": len(disparos), "amostra": disparos[:5],
           "nota": "estimativa de volume/FP no corpus informado; não é FP medido na população real"}
    if args.json:
        print(json.dumps(out, ensure_ascii=False, indent=2))
    else:
        print(f"{regra.get('id')}: {len(disparos)} disparo(s) em {len(eventos)} evento(s) de {fonte} "
              f"({casados} casam a lógica)")
        for a in disparos[:5]:
            print(f"  - {json.dumps(a, ensure_ascii=False)}")
        print(f"  {out['nota']}")
    return 0


def cmd_listar(args):
    caso_dir, _ = _caso(args, args.pos, 0)
    linhas = []
    for d in listar_dirs(caso_dir):
        try:
            regra, _ = carregar(d)
        except ErroRegra:
            regra = None
        status, motivo = G.status_calculado(d, regra)
        declarado = (regra or {}).get("status", "?")
        linhas.append({"det": d.name[:7], "dir": d.name, "titulo": (regra or {}).get("titulo"),
                       "status": status, "declarado": declarado, "motivo": motivo})
    if args.json:
        print(json.dumps(linhas, ensure_ascii=False, indent=2))
    elif not linhas:
        print("nenhuma detecção neste caso")
    else:
        for l in linhas:
            div = "" if l["declarado"] == l["status"] else f"  [declarado: {l['declarado']}]"
            print(f"{l['det']}  {l['status']:<26} {l['titulo']}{div}\n         {l['motivo']}")
    return 0


def cmd_registrar_validacao(args):
    caso_dir, (det,) = _caso(args, args.pos, 1)
    d = achar_dir(caso_dir, det)
    ref = (args.referencia or "").strip()
    if len(ref) < 3:
        raise ErroCli("--referencia é obrigatória (ticket, PR, ID da regra no SIEM ou URL): sem ela não há "
                      "validação operacional")
    if not re.match(r"^especialista:[\w.@-]+$", args.autor or ""):
        raise ErroCli("--autor deve ser especialista:<id>: a validação operacional é atestação humana, nunca do "
                      "agente nem da ferramenta")
    regra, _ = _compilado(d)
    status, motivo = G.status_calculado(d, regra)
    if status == "candidato":
        raise ErroCli(f"{d.name} está candidato ({motivo}); rode `detctl validar` até testado-offline antes")
    if status == "descartado":
        raise ErroCli(f"{d.name} está descartado ({motivo}): não se valida operacionalmente uma DET descartada")
    h = G.hashes(d, regra)
    try:
        dec = Ledger(caso_dir).acrescentar("decisao", {
            "tipo_decisao": "atestacao", "alvo": d.name[:7], "referencia": ref,
            "plataforma": args.plataforma, "fp_medido": args.fp,
            "logica_sha256": h["logica_sha256"],
            "texto": f"validação operacional de {d.name[:7]} registrada pelo especialista: {ref}"},
            autor=args.autor, por="cli")
    except Recusado as e:
        raise ErroCli(f"ledger recusou: {e}") from e
    val = {"det": d.name[:7], "referencia": ref, "autor": args.autor, "data": agora(),
           "plataforma": args.plataforma, "fp_medido": args.fp, "decisao": dec["id"], **h}
    (d / G.ARQ_VALIDACAO).write_text(json.dumps(val, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
                                     encoding="utf-8")
    status, motivo = G.status_calculado(d, regra)
    gravar_status(d, status)
    doc = json.loads((d / G.ARQ_GATES).read_text(encoding="utf-8"))
    G.escrever_readme(d, regra, doc, status, motivo)
    r = G.registrar_artefato(caso_dir, d, status, doc)
    print(f"{d.name[:7]}: {status} — decisão {dec['id']}, artefato {r['id']}")
    return 0


def cmd_lint(args):
    caso_dir, (det,) = _caso(args, args.pos, 1)
    d = achar_dir(caso_dir, det)
    r = lint(caso_dir, d)
    if args.json:
        print(json.dumps(r, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(f"{d.name}: lint {'ok' if r['ok'] else 'com erros'} "
              f"({', '.join(f'{k} {v}' for k, v in r['verificacoes'].items())})")
        print("\n".join([f"  - {x}" for x in r["erros"]] + [f"  ! {x}" for x in r["avisos"]]) or "  sem achados")
        print(f"  {r['nota']}")
    return 0 if r["ok"] else 1


def cmd_estado(args):
    caso_dir, (det,) = _caso(args, args.pos, 1)
    d = achar_dir(caso_dir, det)
    e = estado(caso_dir, d)
    if args.json:
        print(json.dumps(e, ensure_ascii=False, indent=2, sort_keys=True))
        return 0
    div = "" if e["declarado"] in (e["status"], None) else f"  [declarado: {e['declarado']}]"
    print(f"{e['dir']}: {e['status']} — {e['motivo']}{div}")
    if e["gates"]:
        atual = "atuais" if e["validacao_atual"] else f"desatualizados ({', '.join(e['mudou'])})"
        print(f"  gates de {e['gates_em']} ({atual}): " + ", ".join(f"{k} {v}" for k, v in e["gates"].items()))
    print(f"  próximo: {e['proximo'] or '-'}")
    for f in e["falta"]:
        print(f"    - {f}")
    for h in e["handovers"]:
        print(f"  handover {h['id']} {h['estado']} {h['caminho']}{'' if h['atual'] else ' (lógica antiga)'}")
    if e["historico"]:
        print("  histórico:")
        for r in e["historico"]:
            print(f"    {r['id']}  {r['ts']}  {r['autor']}  {r['resumo']}")
    return 0


def cmd_pacote(args):
    caso_dir, (det,) = _caso(args, args.pos, 1)
    d = achar_dir(caso_dir, det)
    try:
        r = montar(caso_dir, d, dono=args.dono, prazo=args.prazo, eventos=args.eventos, override=args.override,
                   autor=args.autor)
    except ErroPacote as e:
        raise ErroCli(str(e)) from e
    except Recusado as e:
        raise ErroCli(f"ledger recusou: {e}") from e
    if args.json:
        print(json.dumps(r, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        novo = "já registrado" if r["ja_registrado"] else "registrado"
        print(f"{d.name[:7]} ({r['status']}): pacote em {r['caminho']}; artefato {r['artefato']} {novo}"
              + (f"; override {r['decisao']}" if r["decisao"] else ""))
        print("  nada foi publicado nem habilitado: um humano leva o pacote; a entrega muda por "
              f"`cases.py handover {caso_dir.name} --alvo {r['artefato']} --para entregue --motivo …`")
    return 0


def cmd_descartado(args):
    caso_dir, (det,) = _caso(args, args.pos, 1)
    d = achar_dir(caso_dir, det)
    try:
        r = descartar(caso_dir, d, args.motivo, args.autor)
    except ErroCiclo as e:
        raise ErroCli(str(e)) from e
    except Recusado as e:
        raise ErroCli(f"ledger recusou: {e}") from e
    if args.json:
        print(json.dumps(r, ensure_ascii=False, indent=2, sort_keys=True))
    else:
        print(f"{d.name[:7]}: {r['de']} → descartado — transição {r['transicao']} sobre {r['alvo']}, "
              f"artefato {r['artefato']}; histórico preservado")
        for h in r["handovers_abertos"]:
            print(f"  aviso: o handover {h} continua aberto; feche com `cases.py handover {caso_dir.name} --alvo {h} "
                  "--para recusado --motivo …`", file=sys.stderr)
    return 0


def parser():
    p = argparse.ArgumentParser(prog="detctl", description="Engenharia de detecção offline (C13). Sem rede; "
                                "nunca publica nem habilita detecção.")
    sub = p.add_subparsers(dest="cmd", required=True)

    def novo_sub(nome, func, ajuda):
        s = sub.add_parser(nome, help=ajuda)
        s.add_argument("pos", nargs="*")
        s.add_argument("--caso")
        s.add_argument("--json", action="store_true")
        s.set_defaults(func=func)
        return s

    s = novo_sub("novo", cmd_novo, "esqueleto DET-NNN no caso")
    s.add_argument("--de-afirmacao", dest="de_afirmacao")
    s.add_argument("--tecnica", action="append")
    s.add_argument("--titulo")
    s.add_argument("--autor", default="agente:investigador")
    novo_sub("validar", cmd_validar, "roda G1–G6 e calcula o status")
    s = novo_sub("traduzir", cmd_traduzir, "gera a forma nativa (desabilitada)")
    s.add_argument("--alvo", required=True, choices=["yaral", "datadog"])
    s = novo_sub("testar", cmd_testar, "conta disparos sobre eventos")
    s.add_argument("--eventos")
    novo_sub("listar", cmd_listar, "lista as detecções do caso")
    s = novo_sub("registrar-validacao", cmd_registrar_validacao, "registra a validação operacional (humana)")
    s.add_argument("--referencia", required=True)
    s.add_argument("--autor", required=True)
    s.add_argument("--plataforma")
    s.add_argument("--fp", help="FP medido com janela e denominador (texto)")
    novo_sub("lint", cmd_lint, "checagens estáticas da DET, sem eventos e sem gravar")
    novo_sub("estado", cmd_estado, "status calculado, gates, o que falta para o próximo e histórico")
    s = novo_sub("pacote", cmd_pacote, "pacote de handover para revisão humana (nunca publica)")
    s.add_argument("--dono", help="time ou pessoa que recebe o handover")
    s.add_argument("--prazo", help="AAAA-MM-DD")
    s.add_argument("--eventos", help="corpus JSONL para a estimativa de volume no manifesto")
    s.add_argument("--override", help="justificativa para empacotar DET candidata (grava decisao override)")
    s.add_argument("--autor", default="agente:investigador", help="autor do override")
    s = novo_sub("descartado", cmd_descartado, "descarta a DET com motivo (terminal, gravado no ledger)")
    s.add_argument("--motivo", required=True)
    s.add_argument("--autor", default="agente:investigador")
    return p


def main(argv=None):
    args = parser().parse_args(argv)
    try:
        return args.func(args)
    except (ErroCli, LookupError) as e:
        print(f"erro: {e}", file=sys.stderr)
        return 2
