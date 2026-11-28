"""`cases.py pacote` e `cases.py revisar` (revisão isolada, ADR 0017)."""
import json

from cti import caso_path
from cti import revisao as RV


def cmd_pacote(args):
    try:
        art, pacote = RV.gravar_pacote(caso_path(args.caso), args.papel, args.alvo)
    except ValueError as e:
        print(f"RECUSADO: {e}")
        return 2
    print(f"{art['id']} {art['caminho']} sha256={art['sha256'][:12]} tese={len(pacote['tese'])} "
          f"evidencias={len(pacote['evidencias'])}")
    return 0


def cmd_revisar(args):
    try:
        r = RV.revisar(caso_path(args.caso), args.papel, runtime=args.runtime, rodada=args.rodada, saida=args.saida,
                       modelo=args.modelo, familia=args.familia, contexto=args.contexto, alvo=args.alvo,
                       executar=not args.seco)
    except (ValueError, RuntimeError) as e:
        print(f"RECUSADO: {e}")
        return 2
    if args.seco:
        print(json.dumps(r["comando"]))
        return 0
    print(f"pacote {r['pacote']} → saída {r['saida']}; revisões: {', '.join(r['revisoes']) or 'nenhuma válida'}")
    for d in r["descartes"]:
        print(f"descartado: {d}")
    if r.get("alerta"):
        print(f"ALERTA {r['alerta']}")
    return 0 if r["revisoes"] else 1


def registrar(sub):
    p = sub.add_parser("pacote", help="gera o pacote de revisão (sem raciocínio nem confiança) como artefato")
    p.add_argument("caso")
    p.add_argument("--papel", required=True, choices=RV.PAPEIS)
    p.add_argument("--alvo")
    p.set_defaults(func=cmd_pacote)
    p = sub.add_parser("revisar", help="revisão em processo isolado sem tools de coleta; grava a revisão")
    p.add_argument("caso")
    p.add_argument("--papel", required=True, choices=RV.PAPEIS)
    p.add_argument("--runtime", default="claude", choices=RV.RUNTIMES)
    p.add_argument("--rodada", type=int)
    p.add_argument("--alvo")
    p.add_argument("--saida", help="arquivo com a saída do revisor (runtime manual)")
    p.add_argument("--modelo")
    p.add_argument("--familia")
    p.add_argument("--contexto", choices=RV.CONTEXTOS, help="padrão: isolado (headless) ou mesmo-contexto (manual)")
    p.add_argument("--seco", action="store_true", help="só mostra o comando, sem abrir o runtime")
    p.set_defaults(func=cmd_revisar)
