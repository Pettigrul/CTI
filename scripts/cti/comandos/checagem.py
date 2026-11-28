"""Gancho do `cases.py check`: grounding do relatório e regras de conclusão (ADR 0015, 0016, 0017, 0018).

N3 = aviso em caso aberto e erro ao concluir, salvo `decisao{tipo_decisao: override}` que cite a regra ou a chave;
N4 = sempre aviso. `cases.py override <caso> --justificativa` grava o override das violações N3 atuais (o mesmo
efeito do `check --override` da spec, enquanto o `check` não recebe a opção).
"""
from cti import caso_path, grounding


def checar(caso_dir, meta, led, concluir):
    return grounding.checar_caso(caso_dir, meta, led, concluir)


def cmd_override(args):
    d = grounding.registrar_override(caso_path(args.caso), args.justificativa, autor=args.autor)
    if d is None:
        print("nenhuma violação N3 pendente: nada a sobrepor")
        return 0
    print(f"{d['id']} override de {len(d['regras'])} violação(ões); regenere o relatório (`cases.py relatorio`) para "
          "o apêndice")
    for r in d["regras"]:
        print(f"- {r}")
    return 0


def registrar(sub):
    p = sub.add_parser("override", help="grava decisao de override das violações N3 atuais do check")
    p.add_argument("caso")
    p.add_argument("--justificativa", required=True)
    p.add_argument("--autor", default="especialista:operador")
    p.set_defaults(func=cmd_override)
