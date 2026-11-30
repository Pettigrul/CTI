"""Projetos e memória entre casos (`cases.py projeto ...`).

  projeto novo <slug> --titulo T --base B [--tlp amber] [--objetivo O]   cria projetos/<slug>/
  projeto listar                                                          projetos, status e número de casos
  projeto contexto <p>                                                    o que ler antes de analisar no projeto
  projeto lembrar <p> --texto T [--tipo fato|licao|decisao|pergunta] [--entidade tipo:valor ...]
                      [--relacao de rel para] [--origem caso/ID] [--confianca ...] [--valido-ate D] [--substitui F-x]
  projeto buscar <p> "texto"                                              busca textual (FTS5, bm25) no projeto
  projeto grafo <p> [--entidade tipo:valor] [--saltos N] [--formato texto|json|mermaid]
  projeto consolidar <p>                                                  reindexa e regenera memoria.md
  projeto mover <caso> <p>                                                traz um caso para dentro do projeto

Um caso nasce no projeto com `cases.py new <slug> --projeto <p>`.
"""
import json
import sys

from .. import caso_path, projeto as P


def _imprimir_grafo(g, formato):
    if formato == "json":
        print(json.dumps(g, ensure_ascii=False, indent=2))
        return
    if formato == "mermaid":
        print(P.mermaid(g))
        return
    if not g["nos"]:
        print("(nada no grafo para essa consulta)")
        return
    nome = {n["id"]: f"{n['tipo']}:{n['valor']}" for n in g["nos"]}
    print(f"{len(g['nos'])} nós, {len(g['arestas'])} arestas")
    for a in sorted(g["arestas"], key=lambda a: (nome[a["de"]], a["rel"], nome[a["para"]])):
        prov = ", ".join(x for x in (a.get("registros"), a.get("confianca")) if x)
        print(f"  {nome[a['de']]} —{a['rel']}→ {nome[a['para']]}" + (f"  [{prov}]" if prov else "") +
              (f" ×{a['peso']}" if a["peso"] > 1 else ""))


def cmd_projeto(args):
    acao = args.acao
    try:
        if acao == "novo":
            dest = P.novo(args.alvo, args.titulo, args.base, args.tlp, args.objetivo)
            print(f"Projeto criado: {dest}\nNovo caso no projeto: python3 scripts/cases.py new <slug> --projeto "
                  f"{args.alvo} --tipo ... --base \"...\"")
        elif acao == "listar":
            nomes = P.listar()
            if not nomes:
                print("Nenhum projeto. Crie com: cases.py projeto novo <slug> --titulo ... --base ...")
            for s in nomes:
                m = P.meta(s)
                st = dict(P.resumo_casos_por_status(s))
                print(f"{s} [{m.get('status')}; TLP:{m.get('tlp', '').upper()}] {m.get('titulo', '')} — "
                      f"{sum(st.values())} casos {st or ''}")
        elif acao == "contexto":
            print(P.contexto(args.alvo), end="")
        elif acao == "lembrar":
            reg = P.lembrar(args.alvo, args.texto, args.tipo, args.entidade, args.relacao, args.origem,
                            args.confianca, args.valido_ate, args.substitui)
            print(f"{reg['id']} gravado em projetos/{args.alvo}/fatos.jsonl")
        elif acao == "buscar":
            texto = " ".join(args.termos)
            res = P.buscar(args.alvo, texto, args.limite)
            if not res:
                print(f"Nada encontrado para {texto!r} no projeto {args.alvo}.")
            for r in res:
                print(f"{r['caso']}/{r['ref']} [{r['tipo']}] {r['trecho']}")
        elif acao == "grafo":
            _imprimir_grafo(P.grafo(args.alvo, args.entidade, args.saltos, args.limite), args.formato)
        elif acao == "consolidar":
            n = P.consolidar(args.alvo)
            print(f"projetos/{args.alvo}/memoria.md regenerado; índice: {n['casos']} casos, {n['nos']} nós, "
                  f"{n['arestas']} arestas, {n['docs']} trechos")
            for k in P.conflitos(args.alvo):
                print(f"AVISO: conflito de avaliação em {k['entidade']}: {'; '.join(k['ocorrencias'])}")
        elif acao == "mover":
            origem = caso_path(args.alvo)
            if not (origem / "case.md").exists():
                raise SystemExit(f"caso não encontrado: {args.alvo}")
            destino = P.mover_caso(origem, args.projeto_destino)
            P.consolidar(args.projeto_destino)
            print(f"{args.alvo} → {destino}. Rode `cases.py index` para atualizar o INDEX.md.")
    except ValueError as e:
        print(f"ERRO: {e}", file=sys.stderr)
        return 2
    return 0


def registrar(sub):
    p = sub.add_parser("projeto", help="projetos: casos agrupados com memória e grafo de entidades")
    p.add_argument("acao", choices=["novo", "listar", "contexto", "lembrar", "buscar", "grafo", "consolidar", "mover"])
    p.add_argument("alvo", nargs="?", help="slug do projeto (ou o caso, em `mover`)")
    p.add_argument("termos", nargs="*", help="texto da busca (buscar) ou projeto de destino (mover)")
    p.add_argument("--titulo")
    p.add_argument("--base", help="base de autorização do projeto (ticket, incidente, ativo próprio)")
    p.add_argument("--tlp", default="amber")
    p.add_argument("--objetivo")
    p.add_argument("--texto")
    p.add_argument("--tipo", default="fato", choices=P.FATO_TIPOS)
    p.add_argument("--entidade", action="append", help="tipo:valor (repetível em lembrar; uma em grafo)")
    p.add_argument("--relacao", nargs=3, metavar=("DE", "REL", "PARA"))
    p.add_argument("--origem", help="caso/ID de onde vem o fato (ex.: 2026-11-30-x/A-0003)")
    p.add_argument("--confianca", default="provavel", choices=P.CONFIANCAS)
    p.add_argument("--valido-ate", dest="valido_ate")
    p.add_argument("--substitui")
    p.add_argument("--saltos", type=int, default=1)
    p.add_argument("--limite", type=int, default=15)
    p.add_argument("--formato", default="texto", choices=["texto", "json", "mermaid"])
    p.set_defaults(func=_despachar)


def _despachar(args):
    precisa_alvo = args.acao != "listar"
    if precisa_alvo and not args.alvo:
        raise SystemExit(f"projeto {args.acao}: informe o projeto")
    if args.acao in ("novo",) and not (args.titulo and args.base):
        raise SystemExit("projeto novo: --titulo e --base são obrigatórios (base = autorização do projeto)")
    if args.acao == "lembrar" and not args.texto:
        raise SystemExit("projeto lembrar: --texto é obrigatório")
    if args.acao == "buscar" and not args.termos:
        raise SystemExit("projeto buscar: informe o texto")
    if args.acao == "grafo":
        args.entidade = (args.entidade or [None])[0]
        if args.limite == 15:
            args.limite = 200
    if args.acao == "mover":
        if len(args.termos) != 1:
            raise SystemExit("projeto mover <caso> <projeto>")
        args.projeto_destino = args.termos[0]
    return cmd_projeto(args)


def status_linhas():
    try:
        linhas = P.status_linhas()
    except Exception as e:  # o status nunca quebra por projeto
        return [f"Projetos: não listados ({type(e).__name__})"]
    if not linhas:
        return ["Projetos: nenhum aberto. Antes de uma análise nova, pergunte se ela entra num projeto existente ou "
                "num novo (`cases.py projeto novo`)."]
    return ["Projetos abertos (antes de analisar, leia `cases.py projeto contexto <p>`):"] + linhas


def ao_indexar(case_dirs):
    for s in P.listar():
        try:
            P.consolidar(s)
        except Exception as e:
            print(f"AVISO: projeto {s} não consolidado ({type(e).__name__}: {e})", file=sys.stderr)
