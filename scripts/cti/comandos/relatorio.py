"""`cases.py relatorio`: compõe o relatório por blocos (ADR 0016). Não há gancho `render`: o relatório só muda por
este comando, nunca pelo `cases.py render`."""
from cti import caso_path
from cti import relatorio as R


def cmd_relatorio(args):
    if args.html:
        from pathlib import Path
        from cti import relatorio_html
        md = Path(args.caso)
        if not md.is_file():
            raise SystemExit(f"markdown não encontrado: {md}")
        destino = relatorio_html.de_markdown(md)
        print(f"gerado: {destino}")
        return 0
    caso = caso_path(args.caso)
    if not (caso / "case.md").exists():
        raise SystemExit(f"caso não encontrado: {args.caso}")
    try:
        escritos, avisos = R.compor(caso, publico=args.publico, entidade=args.entidade, exportar_fmt=args.exportar,
                                    sobrescrever=args.sobrescrever, html=not args.sem_html)
    except ValueError as e:
        print(f"RECUSADO: {e}")
        return 2
    for a in avisos:
        print(f"AVISO {a}")
    print("gerados: " + (", ".join(escritos) or "nada"))
    return 0


def registrar(sub):
    p = sub.add_parser("relatorio", help="compõe relatorio.md por blocos (preserva os blocos escrever:)")
    p.add_argument("caso", help="id do caso; com --html, o caminho de um relatório .md qualquer")
    p.add_argument("--html", action="store_true",
                   help="só converte o .md dado em HTML ao lado dele (relatórios legados, sem ledger)")
    p.add_argument("--sem-html", action="store_true", help="não gera a versão HTML")
    p.add_argument("--publico", nargs="?", const="tecnico", choices=["tecnico", "gestao", "misp"],
                   help="representação para fora: aplica TLP e omite internos (padrão: tecnico)")
    p.add_argument("--entidade", help="recorte por entidade, tipo:valor")
    p.add_argument("--exportar", choices=["evidencias", "navigator", "misp"])
    p.add_argument("--sobrescrever", action="store_true", help="regenera blocos gerados editados à mão")
    p.set_defaults(func=cmd_relatorio)
