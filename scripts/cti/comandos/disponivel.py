"""`cases.py disponivel [<caso>] [--capacidade Cn] [--linha L-xxxx] [--runtime R]` e a linha por runtime do
`status` (ADR 0022; spec §10). Calcula; nada grava, nada bloqueia. `--medir` grava a camada de runtime (sem LLM)."""
import json
import sys

from .. import caso_path, disponibilidade as D


def _linhas(r, detalhe):
    out = [f"runtime {r['runtime']} ({'medido ' + r['medido_em'][:10] if r['medido_em'] else 'não medido'})"
           + (f"; caso {r['caso']}" if r["caso"] else "; camada do caso não avaliada (passe o caso)")]
    out.append("  dependências: " + ", ".join(f"{k} {'ok' if v else 'ausente'}" for k, v in r["dependencias"].items())
               + "; ferramentas: " + ", ".join(f"{k} {'ok' if v else 'ausente'}" for k, v in r["ferramentas"].items()))
    for c in r["capacidades"]:
        mot = f" — {'; '.join(c['motivos'])}" if c["motivos"] else ""
        out.append(f"{c['id']} {c['nome']}: {c['estado']}{mot}")
        if c.get("pendente_caso"):
            out.append(f"    pendente do caso: {', '.join(c['pendente_caso'])}")
        if c.get("alternativa"):
            out.append(f"    alternativa: {c['alternativa']}")
        if detalhe:
            for t in c["tecnicas"]:
                out.append(f"    técnica {t['id']}: {t['estado']}")
            for s in c["skills"]:
                out.append(f"    skill {s['skill']} ({s.get('maturidade')}): {s['estado']}")
    out.append("capacidades de runtime:")
    for k, v in r["runtime_capacidades"].items():
        out.append(f"  {k}: {v['estado']}" + (f" — {'; '.join(v['motivos'])}" if v["motivos"] else ""))
    return out


def cmd_disponivel(args):
    if args.medir:
        d = D.medir(args.runtime or D.runtime_atual())
        print(f".cti/disponibilidade/{d['runtime']}.json gravado ({d['medido_em']})")
        return 0
    caso = None
    if args.caso:
        caso = caso_path(args.caso)
        if not (caso / "case.md").exists():
            raise SystemExit(f"caso não encontrado: {args.caso}")
    try:
        r = D.calcular(caso, args.capacidade, args.linha, args.runtime)
    except ValueError as e:
        print(str(e), file=sys.stderr)
        return 1
    if args.json:
        print(json.dumps(r, ensure_ascii=False, indent=1))
    else:
        print("\n".join(_linhas(r, bool(args.capacidade or args.linha or args.detalhe))))
    return 0


def status_linhas():
    out = []
    for rt in D.RUNTIMES:
        try:
            out.append(D.resumo(rt))
        except Exception as e:  # o status nunca quebra por disponibilidade
            out.append(f"Disponibilidade {rt}: não calculada ({type(e).__name__})")
    return out


def registrar(sub):
    p = sub.add_parser("disponivel", help="disponibilidade calculada (runtime e caso)")
    p.add_argument("caso", nargs="?")
    p.add_argument("--capacidade")
    p.add_argument("--linha")
    p.add_argument("--runtime", choices=list(D.RUNTIMES))
    p.add_argument("--detalhe", action="store_true", help="lista técnicas e skills por capacidade")
    p.add_argument("--json", action="store_true")
    p.add_argument("--medir", action="store_true", help="grava .cti/disponibilidade/<runtime>.json (testes sem LLM)")
    p.set_defaults(func=cmd_disponivel)
