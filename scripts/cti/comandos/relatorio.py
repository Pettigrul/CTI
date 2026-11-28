"""`cases.py relatorio`: compõe o relatório por blocos (ADR 0016). Não há gancho `render`: o relatório só muda por
este comando, nunca pelo `cases.py render`."""
from cti import caso_path
from cti import relatorio as R


def cmd_relatorio(args):
    caso = caso_path(args.caso)
    if not (caso / "case.md").exists():
        raise SystemExit(f"caso não encontrado: {args.caso}")
    try:
        escritos, avisos = R.compor(caso, publico=args.publico, entidade=args.entidade, exportar_fmt=args.exportar,
                                    sobrescrever=args.sobrescrever)
    except ValueError as e:
        print(f"RECUSADO: {e}")
        return 2
    for a in avisos:
        print(f"AVISO {a}")
    print("gerados: " + (", ".join(escritos) or "nada"))
    return 0


def registrar(sub):
    p = sub.add_parser("relatorio", help="compõe relatorio.md por blocos (preserva os blocos escrever:)")
    p.add_argument("caso")
    p.add_argument("--publico", nargs="?", const="tecnico", choices=["tecnico", "gestao", "misp"],
                   help="representação para fora: aplica TLP e omite internos (padrão: tecnico)")
    p.add_argument("--entidade", help="recorte por entidade, tipo:valor")
    p.add_argument("--exportar", choices=["evidencias", "navigator", "misp"])
    p.add_argument("--sobrescrever", action="store_true", help="regenera blocos gerados editados à mão")
    p.set_defaults(func=cmd_relatorio)
