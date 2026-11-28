"""`cases.py reconstruir`: reconstrução de cadeia de ataque (spec §4, ADR 0007) e o gancho `render` do grafo.

    cases.py reconstruir <caso> [--entidade tipo:valor] [--de ISO] [--ate ISO] [--profundidade N]
                                [--eventos ARQ.jsonl ...] [--contexto ARQ.json] [--gravar] [--propor]

Eventos: os arquivos `--eventos` (JSONL de eventos normalizados) ou o store do motor (`cti.motor.store`), e sempre
as afirmações, lacunas e hipóteses do ledger. Escreve `vistas/reconstrucao/*.json|md|mmd`. Com `--gravar`, registra
um `artefato` (tipo vista, sha256, `derivado_de`) por arquivo, como `ferramenta:reconstrucao`; nunca grava
afirmação. Com `--propor`, imprime em JSON as afirmações e lacunas propostas, para o agente ou o especialista
gravar com `cases.py add`. Sem rede (NF-03).
"""
import json
from pathlib import Path

from cti import vocab, caso_path
from cti import reconstrucao as R
from cti.ledger import Ledger

AUTOR = "ferramenta:reconstrucao"


def _eventos(caso, arquivos, de, ate):
    evs = []
    if arquivos:
        for a in arquivos:
            for ln in Path(a).read_text(encoding="utf-8").splitlines():
                if ln.strip():
                    evs.append(json.loads(ln))
        return evs, "arquivo"
    try:
        from cti.motor import store
    except ImportError:
        return [], "sem-motor"
    filtro = {k: v for k, v in (("ts_de", de), ("ts_ate", ate)) if v}
    try:
        return list(store.eventos(caso, filtro or None)), "motor"
    except Exception as e:  # noqa: BLE001  (store ausente ou corrompido vira lacuna declarada, não falha silenciosa)
        return [], f"motor-indisponivel({type(e).__name__})"


def cmd_reconstruir(args):
    caso = caso_path(args.caso)
    if not (caso / "case.md").exists():
        raise SystemExit(f"caso não encontrado: {args.caso}")
    led = Ledger(caso)
    regs = led.ler()
    evs, origem = _eventos(caso, args.eventos, args.de, args.ate)
    contexto = json.loads(Path(args.contexto).read_text(encoding="utf-8")) if args.contexto else None
    res = R.reconstruir(evs, regs, contexto, semente=args.entidade, de=args.de, ate=args.ate,
                        profundidade=args.profundidade, nome=caso.name, ledger_head=led.head())
    if args.propor:
        evmap = res["_evmap"]
        afs, pend = R.propor_afirmacoes(res["_grafo_obj"], evmap, linha=args.linha, nos=res.get("_nos_rastreio"))
        lacs = R.propor_lacunas(res["grafo"]["lacunas"], evmap, linha=args.linha)
        teto = args.limite or (vocab("motor.tetos") or {}).get("itens_max", 100)
        omitidas = max(0, len(afs) - teto)
        if omitidas:
            # causais primeiro: são as que o agente mais precisa gravar; o resto sai por --limite ou --entidade
            afs = sorted(afs, key=lambda x: (x["base"] != "relacao-comprovada",))[:teto]
            pend["omitidas-pelo-teto"] = omitidas
        print(json.dumps({"afirmacoes": afs, "lacunas": lacs, "pendentes": pend,
                          "nota": "propostas: grave com `cases.py add <caso> afirmacao --json ...`; a ferramenta "
                                  "não grava afirmação"}, ensure_ascii=False, indent=1, sort_keys=True))
        return 0
    escritos = R.escrever(caso, res)
    c = res["grafo"]["contadores"]
    esc = res["escopo"]
    print(f"eventos: {res['parametros']['n_eventos']} ({origem}); nós {c['nos']}, arestas {c['arestas']} "
          f"(causais {c['causais']}, pistas {c['pistas']}), lacunas {c['lacunas']}, hipóteses {c['hipoteses']}")
    if res["rastreio"]["semente_nao_resolvida"]:
        print(f"AVISO semente {args.entidade} não está no grafo")
    print(f"escopo: {', '.join(f'{k}={v}' for k, v in esc['contagem'].items())}; fechado: "
          f"{'sim' if esc['escopo_fechado'] else 'não'}")
    for p in esc["pendencias"]:
        print(f"  pendência {p}")
    mm = res["mermaid"]
    print(f"mermaid: {mm['nos']} nós, {mm['arestas']} arestas; recorte {mm['recorte']}")
    if args.gravar:
        derivado = sorted(set(res["_evmap"].values())) or None
        ids = []
        for caminho, sha in escritos:
            corpo = {"tipo_artefato": "vista", "caminho": caminho, "sha256": sha, "executor": "stdlib",
                     "parametros": res["parametros"]}
            if derivado:
                corpo["derivado_de"] = derivado
            ids.append(led.acrescentar("artefato", corpo, autor=AUTOR)["id"])
        print(f"artefatos: {ids[0]}..{ids[-1]} ({len(ids)})" if ids else "artefatos: nenhum")
    print("gerados: " + ", ".join(c for c, _ in escritos))
    return 0


def registrar(sub):
    p = sub.add_parser("reconstruir", help="reconstrói a cadeia de ataque e o escopo (vistas/reconstrucao/)")
    p.add_argument("caso")
    p.add_argument("--entidade", help="semente tipo:valor (p.ex. ip:198.51.100.23 ou processo:<host>:<guid>)")
    p.add_argument("--de", help="início da janela (ISO, inclusivo)")
    p.add_argument("--ate", help="fim da janela (ISO, exclusivo)")
    p.add_argument("--profundidade", type=int, default=6, help="saltos máximos dos rastreios (padrão 6)")
    p.add_argument("--eventos", nargs="*", help="JSONL de eventos normalizados (padrão: store do motor)")
    p.add_argument("--contexto", help="JSON com telemetria por host, inventário, export de acesso e varreduras")
    p.add_argument("--linha", help="L-xxxx para as propostas de --propor")
    p.add_argument("--gravar", action="store_true", help="registra um artefato por arquivo escrito")
    p.add_argument("--propor", action="store_true", help="imprime as afirmações e lacunas propostas (JSON)")
    p.add_argument("--limite", type=int, help="máximo de afirmações propostas (padrão: motor.tetos.itens_max)")
    p.set_defaults(func=cmd_reconstruir)


def render(caso_dir):
    """`cases.py render`: `grafo.json` e `vistas/grafo.mmd` só do ledger. Sem nó nem aresta no ledger, nada."""
    led = Ledger(caso_dir)
    if not led.existe():
        return []
    return R.render_ledger(caso_dir, led.ler(), ledger_head=led.head())


def checar(caso_dir, meta, led, concluir):
    """Avisa quando `grafo.json` está atrás do ledger (vista desatualizada)."""
    g = Path(caso_dir) / "grafo.json"
    if not g.exists():
        return [], []
    try:
        head = json.loads(g.read_text(encoding="utf-8")).get("ledger_head")
    except ValueError:
        return [], ["grafo.json ilegível: rode `cases.py render`"]
    if head != led.head():
        return [], [f"grafo.json desatualizado (ledger {head} != {led.head()}): rode `cases.py render`"]
    return [], []
