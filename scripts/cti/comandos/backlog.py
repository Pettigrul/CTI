"""CTI ↔ TH no `cases.py` (ADR 0020; spec §11; contratos §6.11, §6.12).

  backlog [listar|vencidos|add|selecionar|adiar|descartar|derivar]   backlog de abstracts (cases/backlog.jsonl)
  new <slug> --de-abstract AB-xxxx                                   cria a linha com motivador e as hipóteses (ao_criar)
  handover <caso> --destino D --afirmacao A-… --nivel N --dono X --prazo AAAA-MM-DD
  handover <caso> --alvo R-xxxx --para entregue|aceito|recusado --motivo "…"   muda o estado por `transicao`

O harness propõe o handover e o especialista entrega. Para `--destino misp` só se gera o rascunho do evento (JSON) em
`vistas/`: nada é enviado (a gravação no MISP exige aprovação humana e o MCP, com `get_event_by_id` para confirmar).
"""
import hashlib
import json
import re
import sys

from .. import caso_path, forma_estado, vistas, vocab
from ..backlog import Backlog, derivar
from ..ledger import Ledger, Recusado
from .entre_casos import (CITACAO_RX, e_proprio, inventario, mais_restrito, meta_caso, entidade_de, proprios_da_base,
                          tlp_de)

DATA_RX = re.compile(r"^\d{4}-\d{2}-\d{2}$")
ESTADOS_HANDOVER = {"proposto": {"entregue", "recusado"}, "entregue": {"aceito", "recusado"}, "aceito": set(),
                    "recusado": set()}
MISP_TIPO = {"ip": "ip-dst", "dominio": "domain", "url": "url", "email": "email-src"}
MISP_CATEGORIA = {"ip-dst": "Network activity", "domain": "Network activity", "url": "Network activity",
                  "email-src": "Payload delivery", "md5": "Payload delivery", "sha1": "Payload delivery",
                  "sha256": "Payload delivery"}
ATRIBUICAO = {"atribuido-a", "atribuicao", "atribui-se-a", "operado-por"}


def _erro(e):
    print(f"RECUSADO ({e.nivel}): {e}", file=sys.stderr)
    return 2


# ---------- backlog ----------
def _fatores(lista):
    out = {}
    for item in lista or []:
        k, _, resto = item.partition("=")
        v, _, just = resto.partition(":")
        try:
            out[k] = {"valor": int(v), "justificativa": just.strip()}
        except ValueError:
            raise SystemExit(f"--fator espera fator=valor:justificativa (valor 1–5): {item}")
    return out


def _linha_abstract(a):
    g, h = a["gatilho"], a["hipotese_abstrata"]
    return (f"{a['id']} [{a['status']}] escore {a['prioridade'].get('escore')} revisar_em {a['revisar_em']} "
            f"fronteira {a['fronteira']} {g['tipo_objeto']}:{g['ref']} — {h['comportamento']} em {h['local']}")


def cmd_backlog(args):
    bl = Backlog()
    acao = args.acao or "listar"
    try:
        if acao == "add":
            corpo = json.loads(args.json) if args.json else {}
            if args.tipo_objeto:
                corpo.setdefault("gatilho", {"tipo_objeto": args.tipo_objeto, "ref": args.ref})
            if args.comportamento:
                corpo.setdefault("hipotese_abstrata", {k: v for k, v in {
                    "comportamento": args.comportamento, "local": args.local, "evidencia": args.evidencia,
                    "ator": args.ator}.items() if v})
            for k, v in (("fronteira", args.fronteira), ("revisar_em", args.revisar_em), ("janela", args.janela)):
                if v:
                    corpo.setdefault(k, v)
            if args.fator:
                corpo.setdefault("prioridade", {"fatores": _fatores(args.fator)})
            if args.requisito:
                corpo.setdefault("requisitos", args.requisito)
            r = bl.acrescentar("abstract", corpo, autor=args.autor)
            print(f"{r['id']} (escore {r['prioridade']['escore']})")
        elif acao in ("selecionar", "adiar", "descartar"):
            para = {"selecionar": "selecionado", "adiar": "adiado", "descartar": f"descartado({args.motivo or ''})"}[acao]
            if acao == "descartar" and not args.motivo:
                raise SystemExit("descartar exige --motivo")
            r = bl.transicionar(args.ab, para, args.motivo or f"{acao} pelo especialista", autor=args.autor)
            print(f"{r['id']}: {args.ab} → {para}")
        elif acao == "derivar":
            a = bl.estado().get(args.ab)
            if not a or a["tipo"] != "abstract":
                raise SystemExit(f"{args.ab}: abstract inexistente")
            regra, hips = derivar(a)
            print(f"{args.ab}: forma {regra['forma']}, capacidade {regra['capacidade']}, {len(hips)} hipótese(s)")
            for h in hips:
                print(f"  {h.get('ttp', '-')}: {h['texto']}")
        else:
            lista = bl.vencidos() if acao == "vencidos" else bl.ordem(incluir_fechados=args.todos)
            ok, msg = bl.verificar_cadeia() if bl.existe() else (True, "backlog vazio")
            print(f"backlog: {msg}" + ("" if ok else " ⚠"))
            venc = {a["id"] for a in bl.vencidos()}
            if acao != "vencidos":
                print(f"{len(lista)} abstract(s) na ordem; {len(venc)} vencido(s) para revisão")
            for a in lista:
                print(("VENCIDO " if acao != "vencidos" and a["id"] in venc else "")
                      + _linha_abstract(a))
    except Recusado as e:
        return _erro(e)
    return 0


def status_linhas():
    bl = Backlog()
    if not bl.existe():
        return []
    try:
        abertos, venc = bl.ordem(), bl.vencidos()
    except (KeyError, ValueError):
        return ["Backlog: ilegível (cases.py backlog)"]
    return [f"Backlog: {len(abertos)} abstract(s) aberto(s), {len(venc)} vencido(s) (`cases.py backlog vencidos`)"] \
        if abertos else []


def ao_criar(dest, args):
    ab = getattr(args, "de_abstract", None)
    if not ab:
        return
    bl = Backlog()
    a = bl.estado().get(ab)
    if not a or a["tipo"] != "abstract":
        print(f"AVISO: {ab} não existe no backlog; caso criado sem linha derivada", file=sys.stderr)
        return
    status = forma_estado(a.get("status", "novo"))[0]
    if status == "descartado":
        print(f"AVISO: {ab} está descartado; a linha é criada mesmo assim (ADR 0006)", file=sys.stderr)
    regra, hips = derivar(a)
    h, g = a["hipotese_abstrata"], a["gatilho"]
    entidades = []
    if regra["forma"] == "varredura":
        for x in g.get("indicadores") or []:
            if entidade_de(x):
                entidades.append(x if isinstance(x, str) else f"{x['tipo']}:{x['valor']}")
    led = Ledger(dest)
    linha = led.acrescentar("linha", {
        "titulo": h["comportamento"][:160], "capacidade": regra["capacidade"],
        "finalidade": f"derivada do abstract {ab} ({g['tipo_objeto']} {g['ref']}), forma {regra['forma']}",
        "escopo": {"entidades": entidades, "terreno": h["local"], "janela": a.get("janela") or "a definir",
                   "denominador": "a definir"},
        "motivadores": [ab] + list(a.get("requisitos") or []), "fronteira": a["fronteira"],
        "evidencia_esperada": h["evidencia"]}, autor="agente:investigador")
    n = 0
    teto = int(vocab("ciclo.hipoteses_abertas_max", 3))
    adiadas = hips[teto:] if regra["forma"] != "varredura" else []
    if adiadas:  # o resto fica no artefato da derivação: o ciclo abre conforme as primeiras fecham
        _grava_artefato(dest, f"derivacao-{ab}", {"abstract": ab, "hipoteses_adiadas": adiadas},
                        {"descricao": f"{len(adiadas)} hipótese(s) de {ab} acima do teto de {teto} abertas"},
                        "agente:investigador", tipo="ficha-hunt")
    if regra["forma"] != "varredura":
        for hip in hips[:teto]:
            corpo = {k: v for k, v in hip.items() if k in ("texto", "prediz", "refuta_se", "papel", "ttp",
                                                           "requisito_telemetria")}
            led.acrescentar("hipotese", {"linha": linha["id"], "origem_abstract": ab, **corpo}, autor="agente:investigador")
            n += 1
    if status in ("novo", "adiado"):
        bl.transicionar(ab, "selecionado", f"caso {dest.name} aberto por cases.py new --de-abstract",
                        autor="agente:investigador")
    vistas.render(dest)
    extra = f" (+{len(adiadas)} em vistas/derivacao-{ab}-*.json)" if adiadas else ""
    print(f"{linha['id']} ({regra['capacidade']}, motivador {ab}); {n} hipótese(s){extra}; {ab} selecionado",
          file=sys.stderr)


# ---------- handover ----------
def _grava_artefato(caso, nome, conteudo, corpo, autor, tipo="handover"):
    texto = json.dumps(conteudo, sort_keys=True, ensure_ascii=False, indent=1) + "\n"
    sha = hashlib.sha256(texto.encode()).hexdigest()
    rel = f"vistas/{nome}-{sha[:8]}.json"
    (caso / "vistas").mkdir(exist_ok=True)
    (caso / rel).write_text(texto, encoding="utf-8")
    return Ledger(caso).acrescentar("artefato", {"tipo_artefato": tipo, "caminho": rel, "sha256": sha, **corpo},
                                    autor=autor)


def elegivel_misp(rid, vig, caso, proprios):
    """(ok, motivo). Só afirmação observado/relacao-comprovada, confirmado/provável, sem override, G-1 a G-3."""
    a = vig.get(rid)
    if not a:
        return False, "registro inexistente"
    if a["tipo"] != "afirmacao":
        return False, f"{a['tipo']} não entra no MISP (só afirmação validada; hipótese e pista não)"
    if "revisa" in a:
        return False, "afirmação de revisão não entra no MISP"
    if a.get("override"):
        return False, "afirmação gravada com override não entra no MISP (contratos §6.11)"
    base = forma_estado(a.get("base"))[0]
    if base not in ("observado", "relacao-comprovada"):
        return False, f"base {base} não entra (só observado ou relacao-comprovada)"
    if a.get("confianca") not in ("confirmado", "provavel"):
        return False, f"confiança {a.get('confianca')} não entra (só confirmado ou provavel)"
    linha = vig.get(a.get("linha"), {})
    if a.get("observacao") == "nao-observado" or str(a.get("veredito", "")).startswith("nao-observado") or \
            forma_estado(((linha.get("desfecho") or {}).get("veredito")))[0] == "nao-observado-no-escopo" or \
            forma_estado(linha.get("status"))[0] == "encerrada" and any(
                r["tipo"] == "transicao" and r["alvo"] == linha.get("id") and forma_estado(
                    (r.get("desfecho") or {}).get("veredito"))[0] == "nao-observado-no-escopo" for r in vig.values()):
        return False, "hunt negativo não entra no MISP (muda o sentido do registro oficial)"
    if (a.get("relacao") or {}).get("rel") in ATRIBUICAO or a.get("atribuicao"):
        return False, "atribuição não entra no rascunho sem G-6 (ACH e duas fontes) verificado pelo check"
    refs = a.get("sustentada_por") or []
    if not refs:
        return False, "G-1: sem referência"
    for r in refs:
        if r in vig and vig[r].get("_corrigido_por"):
            return False, f"G-2: {r} substituído por {vig[r]['_corrigido_por']}"
        if not (r in vig or CITACAO_RX.match(str(r)) or str(r).startswith(("kb:", "http", "raw/"))):
            return False, f"G-2: {r} inexistente"
    if all(str(r).startswith("kb:") for r in refs):
        return False, "G-3: kb: não sustenta sozinho"
    teto = (vocab("ledger.teto_confianca") or {}).get(base)
    ordem = vocab("eixos.confianca") or []
    if teto and ordem.index(a["confianca"]) > ordem.index(teto):
        return False, f"G-3: confiança acima do teto de {base}"
    ents = [entidade_de(a.get("no"))] + [entidade_de((a.get("relacao") or {}).get(k)) for k in ("de", "para")]
    ents += [entidade_de(x) for x in a.get("entidades", []) or []]
    ents = [e for e in dict.fromkeys(ents) if e]
    externos = [e for e in ents if e[0] in MISP_TIPO or e[0] == "hash"]
    if not externos:
        return False, "sem entidade externa (ip, domínio, url, e-mail, hash) para virar atributo"
    externos = [e for e in externos if not e_proprio(e, proprios)]
    if not externos:
        return False, "entidade é ativo próprio: não vai ao MISP como indicador"
    return True, externos


def rascunho_misp(caso, ids):
    led = Ledger(caso)
    vig = led.estado()
    meta = meta_caso(caso)
    proprios = inventario() | proprios_da_base(meta.get("base_autorizacao"))
    candidatos = ids or [r["id"] for r in vig.values() if r["tipo"] == "afirmacao"]
    incluidos, recusados, atributos, tlps = [], [], [], [tlp_de(meta)]
    for rid in candidatos:
        ok, info = elegivel_misp(rid, vig, caso, proprios)
        if not ok:
            recusados.append({"id": rid, "motivo": info})
            continue
        a = vig[rid]
        incluidos.append(rid)
        for ref in a.get("sustentada_por") or []:
            m = CITACAO_RX.match(str(ref))
            if m:
                tlps.append(tlp_de(meta_caso(caso.parent / m.group(1))))
        for tipo, valor in info:
            mt = MISP_TIPO.get(tipo) or {32: "md5", 40: "sha1", 64: "sha256"}[len(valor)]
            atributos.append({"type": mt, "category": MISP_CATEGORIA[mt], "value": valor, "to_ids": False,
                              "comment": f"{caso.name}/{rid} ({forma_estado(a['base'])[0]}, {a['confianca']})"})
    tlp = mais_restrito(*tlps)
    evento = {"Event": {"info": f"{meta.get('titulo') or caso.name} [{caso.name}]", "distribution": "0",
                        "threat_level_id": "4", "analysis": "1", "published": False,
                        "Tag": [{"name": f"tlp:{tlp}"}], "Attribute": atributos},
              "_rascunho": {"nao_enviado": True, "caso": caso.name, "ledger_head": led.head(), "tlp": tlp,
                            "incluidos": incluidos, "recusados": recusados,
                            "envio": "só com aprovação humana: MCP misp create_event/add_attribute e confirmação por "
                                     "get_event_by_id; registre o event_id no caso como evidencia"}}
    return evento, incluidos, recusados, tlp


def cmd_handover(args):
    caso = caso_path(args.caso)
    if not (caso / "case.md").exists():
        raise SystemExit(f"caso não encontrado: {args.caso}")
    led = Ledger(caso)
    try:
        if args.alvo:
            vig = led.estado()
            r = vig.get(args.alvo)
            if not r or r["tipo"] != "artefato" or r.get("tipo_artefato") != "handover":
                raise SystemExit(f"{args.alvo}: não é artefato de handover")
            atual = r.get("status") or r.get("estado") or "proposto"
            if args.para not in ESTADOS_HANDOVER.get(atual, set()):
                raise SystemExit(f"{atual} → {args.para} não é transição de handover prevista")
            if not args.motivo:
                raise SystemExit("--motivo obrigatório na transição")
            t = led.acrescentar("transicao", {"alvo": args.alvo, "de": atual, "para": args.para, "motivo": args.motivo},
                                autor=args.autor)
            print(f"{t['id']}: {args.alvo} {atual} → {args.para}")
            return 0
        destinos = vocab("handover.destino") or []
        niveis = vocab("handover.nivel") or []
        if args.destino not in destinos:
            raise SystemExit(f"--destino ∈ {destinos}")
        if args.nivel not in niveis:
            raise SystemExit(f"--nivel ∈ {niveis}")
        if not args.dono or not args.prazo or not DATA_RX.match(args.prazo):
            raise SystemExit("--dono e --prazo AAAA-MM-DD obrigatórios")
        vig = led.estado()
        for rid in args.afirmacao or []:
            if rid not in vig:
                raise SystemExit(f"{rid}: registro inexistente no caso")
        corpo = {"destino": args.destino, "dono": args.dono, "nivel": args.nivel, "prazo": args.prazo,
                 "estado": "proposto", "motivo": args.motivo or f"handover para {args.destino}"}
        if args.destino == "misp":
            evento, incl, rec, tlp = rascunho_misp(caso, args.afirmacao)
            for x in rec:
                print(f"fora do MISP: {x['id']}: {x['motivo']}", file=sys.stderr)
            if not incl:
                print("nenhuma afirmação elegível; rascunho não gerado", file=sys.stderr)
                return 2
            r = _grava_artefato(caso, "misp-rascunho", evento, {**corpo, "conteudo": incl, "tlp": tlp,
                                                                "enviado": False}, args.autor)
            print(f"{r['id']}: rascunho MISP em {r['caminho']} (TLP:{tlp.upper()}, {len(incl)} afirmação(ões)); "
                  "NÃO enviado: exige aprovação humana e o MCP do MISP")
            return 0
        if not args.afirmacao:
            raise SystemExit("--afirmacao A-xxxx (repetível) obrigatório")
        conteudo = {"caso": caso.name, "destino": args.destino, "dono": args.dono, "nivel": args.nivel,
                    "prazo": args.prazo, "ledger_head": led.head(),
                    "conteudo": [{"id": i, "tipo": vig[i]["tipo"], "base": vig[i].get("base"),
                                  "confianca": vig[i].get("confianca"), "citacao": f"{caso.name}/{i}"}
                                 for i in args.afirmacao]}
        r = _grava_artefato(caso, f"handover-{args.destino}", conteudo, {**corpo, "conteudo": args.afirmacao},
                            args.autor)
        print(f"{r['id']}: handover {args.destino} proposto ({r['caminho']}); o especialista entrega e registra "
              f"`cases.py handover {caso.name} --alvo {r['id']} --para entregue --motivo …`")
    except Recusado as e:
        return _erro(e)
    return 0


def registrar(sub):
    p = sub.add_parser("backlog", help="backlog de abstracts CTI → hunt (cases/backlog.jsonl)")
    p.add_argument("acao", nargs="?", choices=["listar", "vencidos", "add", "selecionar", "adiar", "descartar",
                                               "derivar"])
    p.add_argument("ab", nargs="?", help="AB-xxxx (selecionar, adiar, descartar, derivar)")
    p.add_argument("--todos", action="store_true", help="listar inclui selecionados e descartados")
    p.add_argument("--json", help="abstract completo em JSON")
    p.add_argument("--tipo-objeto", dest="tipo_objeto")
    p.add_argument("--ref")
    p.add_argument("--comportamento")
    p.add_argument("--local")
    p.add_argument("--evidencia")
    p.add_argument("--ator")
    p.add_argument("--fronteira", help="interna | canal-cliente | externa (obrigatória)")
    p.add_argument("--fator", action="append", help="fator=valor:justificativa (impacto, probabilidade, "
                                                     "testabilidade, custo, frescor; 1–5, 5 = mais prioritário)")
    p.add_argument("--requisito", action="append", help="PIR/SIR (repetível)")
    p.add_argument("--revisar-em", dest="revisar_em")
    p.add_argument("--janela")
    p.add_argument("--motivo")
    p.add_argument("--autor", default="agente:investigador")
    p.set_defaults(func=cmd_backlog)
    p = sub.add_parser("handover", help="propõe handover tipado (artefato) ou muda o estado dele (transicao)")
    p.add_argument("caso")
    p.add_argument("--destino")
    p.add_argument("--afirmacao", action="append")
    p.add_argument("--nivel")
    p.add_argument("--dono")
    p.add_argument("--prazo")
    p.add_argument("--motivo")
    p.add_argument("--alvo", help="R-xxxx do handover, para mudar o estado")
    p.add_argument("--para", help="entregue | aceito | recusado")
    p.add_argument("--autor", default="agente:investigador")
    p.set_defaults(func=cmd_handover)
