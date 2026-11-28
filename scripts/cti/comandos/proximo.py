"""`cases.py proximo` (gatilhos do ciclo, ADR 0012) e `cases.py ach` (matriz ACH calculada, gravada como artefato)."""
import json
from pathlib import Path

from cti import caso_path, ciclo, vocab
from cti.ledger import Ledger


def cmd_proximo(args):
    caso = caso_path(args.caso)
    if not (caso / "case.md").exists():
        raise SystemExit(f"caso não encontrado: {args.caso}")
    res = ciclo.gatilhos(caso, args.linha)
    print(json.dumps(res, ensure_ascii=False, indent=1) if args.json else ciclo.formatar(res))
    return 0


def cmd_ach(args):
    caso = caso_path(args.caso)
    led = Ledger(caso)
    regs = list(led.estado().values())
    if not any(r["tipo"] == "linha" and r["id"] == args.linha for r in regs):
        raise SystemExit(f"linha não encontrada: {args.linha}")
    t = ciclo.tecnica("julgamento_ach")
    r = t.executar(regs, {"linha": args.linha}, {"caso_dir": str(caso)})
    corpo = json.dumps(r, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    import hashlib  # noqa: PLC0415
    sha = hashlib.sha256(corpo.encode()).hexdigest()
    destino = Path(caso) / "artefatos" / f"julgamento.ach-{args.linha}-{sha[:8]}.json"
    destino.parent.mkdir(parents=True, exist_ok=True)
    destino.write_text(corpo, encoding="utf-8")
    art = led.acrescentar("artefato", {
        "tipo_artefato": "julgamento.ach", "caminho": str(destino.relative_to(caso)), "sha256": sha,
        "executor": "stdlib", "tecnica": f"{t.ID}@{t.VERSAO}", "parametros": {"linha": args.linha},
        "linha": args.linha, "versao_nucleo": str(vocab("motor.versao_nucleo", "1.0")), "vencedora": r["vencedora"],
        "derivado_de": r["detalhe"]["hipoteses"] + list(r["matriz"])}, autor="ferramenta:cases")
    print(f"{art['id']} {destino.relative_to(caso)}")
    for x in r["ranking"]:
        print(f"- {x['hipotese']} [{x['papel']}]: {x['inconsistencias']} inconsistência(s), {x['consistencias']} "
              "consistência(s)")
    print(f"vencedora: {r['vencedora'] or 'empate (sem vencedora)'}")
    for a in r["avisos"]:
        print(f"aviso: {a}")
    return 0


def registrar(sub):
    p = sub.add_parser("proximo", help="gatilhos de movimento do ciclo (sugestões; nada é gravado)")
    p.add_argument("caso")
    p.add_argument("--linha")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_proximo)
    p = sub.add_parser("ach", help="matriz ACH calculada da linha, gravada como artefato julgamento.ach")
    p.add_argument("caso")
    p.add_argument("--linha", required=True)
    p.set_defaults(func=cmd_ach)
