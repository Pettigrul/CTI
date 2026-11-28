"""`motorctl`: CLI do motor local de logs (contratos.md §3; ADR 0013 §9). Nunca abre socket (NF-03).

Saída: uma linha de JSON compacto, sempre dentro de `motor.tetos`. Código de saída: 0 completo ou parcial,
3 `nao-executado` (com motivo), 2 erro de uso ou recusa.
"""
import argparse
import json
import socket
import sys
import time

from . import disponibilidade_duckdb, envelope, tetos

EXIT_OK, EXIT_ERRO, EXIT_NAO_EXECUTADO = 0, 2, 3


def _sem_rede():
    """NF-03: o motor não tem rede. Qualquer tentativa de socket vira erro explícito."""
    class _Bloqueado(socket.socket):
        def __init__(self, *a, **k):
            raise OSError("NF-03: motorctl não abre socket")

    socket.socket = _Bloqueado
    socket.create_connection = lambda *a, **k: (_ for _ in ()).throw(OSError("NF-03: motorctl não abre socket"))


def _json_arg(texto, nome):
    if texto is None:
        return None
    try:
        return json.loads(texto)
    except ValueError as e:
        raise SystemExit(_emitir({"execucao": "nao-executado", "motivo": "parametro-invalido",
                                  "detalhe": f"{nome}: JSON inválido ({e.msg})"}, EXIT_ERRO)) from None


def _emitir(obj, codigo=EXIT_OK):
    print(envelope.para_texto(obj))
    return codigo


def _aviso_executor(obj):
    estado, _ = disponibilidade_duckdb()
    if estado != "disponivel":
        obj.setdefault("avisos", [])
        if "fallback(dependencia: duckdb)" not in obj["avisos"]:
            obj["avisos"].append("fallback(dependencia: duckdb)")
    return obj


def _caso(args):
    from . import store  # noqa: PLC0415
    if not getattr(args, "caso", None):
        raise store.ErroStore("--caso é obrigatório", motivo="caso-obrigatorio")
    return store.caso_dir_de(args.caso)


def cmd_ingerir(args):
    from . import ingest  # noqa: PLC0415
    caso = _caso(args)
    try:
        out = ingest.ingerir(caso, args.arquivo, mapa=args.mapa, fonte=args.fonte, formato=args.formato, tz=args.tz,
                             ano=args.ano, execucao_origem=args.execucao_origem)
    except ingest.NaoExecutado as e:
        info = envelope.limpar(e.info, tetos()["valor"])[0]
        return _emitir({"execucao": "nao-executado", "motivo": e.motivo, **info}, EXIT_NAO_EXECUTADO)
    return _emitir(_aviso_executor(envelope.resposta(out)))


def cmd_reconstruir(args):
    from . import ingest  # noqa: PLC0415
    out = ingest.reconstruir(_caso(args))
    return _emitir(_aviso_executor(envelope.resposta(out)))


def cmd_perfil(args):
    from . import perfil  # noqa: PLC0415
    meta, itens = perfil.perfil(_caso(args), fonte=args.fonte, campo=args.campo, executor=args.executor)
    return _emitir(_aviso_executor(envelope.resposta(meta, itens, limite=args.limite,
                                                     criterio="fonte, campos antes de nativo, presença")))


def cmd_consulta(args):
    from . import consulta, runner  # noqa: PLC0415
    caso = _caso(args)
    t0 = time.monotonic()
    if args.sql:
        meta, itens, total = consulta.sql_nativo(caso, args.sql, limite=args.limite, timeout_s=args.timeout)
        total = len(itens or [])  # o corte de linhas já é `parcial(truncado)` com contagem exata
    else:
        filtro = _json_arg(args.filtro, "--filtro") or {}
        try:
            meta, itens, total = consulta.comum(caso, filtro, args.agregar, args.por, args.bucket, args.limite,
                                                args.executor)
        except consulta.ErroConsulta as e:
            return _emitir({"execucao": "nao-executado", "motivo": e.motivo, "detalhe": str(e)}, EXIT_NAO_EXECUTADO)
        if meta["agregar"] == "linhas":
            total = len(itens)
    saida = envelope.resposta(meta, itens, limite=args.limite, total=total, criterio="ordem da agregação")
    if meta.get("execucao", "").startswith("nao-executado"):
        return _emitir(saida, EXIT_NAO_EXECUTADO)
    if args.passo:
        mostrados = len((saida.get("dado_nao_confiavel") or {}).get("itens") or [])
        bytes_ctx = len(envelope.para_texto(saida).encode("utf-8")) + 20
        try:
            x = runner.gravar_resultado_consulta(caso, args.passo, meta, mostrados, bytes_ctx,
                                                 round(time.monotonic() - t0, 3))
        except runner.ErroRunner as e:
            return _emitir({"execucao": "nao-executado", "motivo": e.motivo, "detalhe": str(e)}, EXIT_ERRO)
        saida["resultado"] = x["id"]
    if not args.sql and args.executor != "duckdb":
        _aviso_executor(saida)
    return _emitir(saida, EXIT_OK if not str(saida.get("execucao", "")).startswith("falhou") else EXIT_ERRO)


def cmd_tecnica(args):
    from . import runner  # noqa: PLC0415
    params = _json_arg(args.params, "--params") or {}
    try:
        out = runner.executar_tecnica(_caso(args), args.id, args.passo, params, executor=args.executor,
                                      limite=args.limite, receita=args.receita)
    except runner.ErroRunner as e:
        info = envelope.limpar(e.info, tetos()["valor"])[0]
        codigo = EXIT_NAO_EXECUTADO if e.motivo in ("volume-acima-do-fallback",) else EXIT_ERRO
        return _emitir({"execucao": "nao-executado", "motivo": e.motivo, "detalhe": str(e)[:300], **info}, codigo)
    return _emitir(out)


def cmd_bruto(args):
    from . import store  # noqa: PLC0415
    t = tetos()
    caso = _caso(args)
    pedidos = args.ev_ref
    maximo = int(t["bruto_max"])
    if len(pedidos) > maximo:
        return _emitir({"execucao": "nao-executado", "motivo": "acima-do-teto", "pedidos": len(pedidos),
                        "maximo": maximo}, EXIT_NAO_EXECUTADO)
    itens, erros = [], []
    for ref in pedidos:
        try:
            itens.append(store.bruto(caso, ref))
        except store.ErroStore as e:
            erros.append({"ev_ref": ref, "motivo": e.motivo})
    t2 = {**t, "valor": int(t.get("valor_max", 1024)), "bytes": min(len(pedidos) * int(t["bruto_bytes"]),
                                                                     int(t["bytes_max"])),
          "itens": maximo}
    meta = {"execucao": "completo" if not erros else "parcial", "untrusted": True, "pedidos": len(pedidos)}
    if erros:
        meta["erros"] = envelope.limpar(erros, t["valor"])[0]
    return _emitir(envelope.resposta(meta, itens, t=t2, criterio="ordem pedida"))


def cmd_estado(args):
    from . import store  # noqa: PLC0415
    est = store.estado(_caso(args))
    ings = est.pop("ingestoes")
    return _emitir(_aviso_executor(envelope.resposta(est, ings, criterio="ordem de ingestão")))


def cmd_tecnicas(args):
    from . import tecnicas  # noqa: PLC0415
    lista, erros = tecnicas.listar()
    meta = {"n": len(lista), "duckdb": disponibilidade_duckdb()[0]}
    if erros:
        meta["com_erro"] = envelope.limpar(erros, 160)[0]
    t = {**tetos(), "itens": tetos()["itens_max"], "bytes": tetos()["bytes_max"]}
    return _emitir(envelope.resposta(meta, lista, t=t, criterio="id"))


def cmd_mapas(args):
    from . import mapas  # noqa: PLC0415
    caso = _caso(args) if args.caso else None
    lista = []
    for nome, origem in mapas.listar(caso).items():
        try:
            m = mapas.carregar(nome, caso)
            lista.append({"mapa": nome, "versao": m.get("versao"), "origem": origem, "fonte": m["fonte"],
                          "deteccao": bool(mapas.assinaturas(m)), "compoe": m.get("compoe")})
        except mapas.ErroMapa as e:
            lista.append({"mapa": nome, "origem": origem, "erro": e.motivo})
    t = {**tetos(), "itens": tetos()["itens_max"], "bytes": tetos()["bytes_max"]}
    return _emitir(envelope.resposta({"n": len(lista)}, lista, t=t, criterio="nome"))


def cmd_op(args):
    if args.op_id == "op.perfil":
        args.fonte, args.campo = args.fonte, None
        return cmd_perfil(args)
    if args.op_id == "op.serie":
        args.sql, args.agregar = None, "serie"
        args.passo = None
        return cmd_consulta(args)
    if args.op_id == "op.normalizar-chave":
        from .. import evento  # noqa: PLC0415
        if not (args.tipo and args.valor is not None):
            return _emitir({"execucao": "nao-executado", "motivo": "parametro-invalido",
                            "detalhe": "op.normalizar-chave exige --tipo e --valor"}, EXIT_ERRO)
        norm = evento.normalizar_valor(args.tipo, args.valor)
        return _emitir(envelope.resposta({"execucao": "completo", "op": args.op_id, "tipo": args.tipo},
                                         [{"bruto": args.valor, "normalizado": norm}]))
    return _emitir({"execucao": "nao-executado", "motivo": f"indisponivel(op: {args.op_id})",
                    "disponiveis": ["op.perfil", "op.serie", "op.normalizar-chave"]}, EXIT_NAO_EXECUTADO)


def parser():
    ap = argparse.ArgumentParser(prog="motorctl", description="Motor local de logs do caso (sem rede).")
    sub = ap.add_subparsers(dest="cmd", required=True)

    def caso(p, obrigatorio=True):
        p.add_argument("--caso", required=obrigatorio, help="id do caso (em $CTI_CASES ou cases/) ou caminho")

    p = sub.add_parser("ingerir", help="ingere um arquivo de log no caso")
    p.add_argument("arquivo")
    caso(p)
    p.add_argument("--mapa", help="nome do mapa (knowledge/curado/mapas ou cases/<id>/mapas); padrão: detecção")
    p.add_argument("--fonte", help="rótulo da fonte (padrão: o `fonte` do mapa)")
    p.add_argument("--formato", help="jsonl|json|csv|tsv|zeek|syslog|squid|kv (padrão: detecção)")
    p.add_argument("--tz", help="fuso declarado para timestamps sem fuso (ex.: -03:00)")
    p.add_argument("--ano", type=int, help="ano dos timestamps RFC 3164 (sem ano)")
    p.add_argument("--execucao-origem", help="execução de quem gerou o bruto, ex.: parcial(truncado) (R-T2)")
    p.set_defaults(f=cmd_ingerir)

    p = sub.add_parser("reconstruir", help="refaz work/ a partir de raw/telemetria e do ledger")
    caso(p)
    p.set_defaults(f=cmd_reconstruir)

    p = sub.add_parser("perfil", help="op.perfil: presença, cardinalidade, top-N, janela e buracos")
    caso(p)
    p.add_argument("--fonte")
    p.add_argument("--campo")
    p.add_argument("--executor", choices=["stdlib", "duckdb"])
    p.add_argument("--limite", type=int)
    p.set_defaults(f=cmd_perfil)

    p = sub.add_parser("consulta", help="filtro DSL com agregação COUNT-FIRST, ou SQL só leitura (--sql)")
    caso(p)
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument("--filtro", help="JSON do filtro comum (cti.evento.casa_filtro)")
    g.add_argument("--sql", help="um único SELECT sobre a vista `eventos` (executor DuckDB)")
    p.add_argument("--agregar", choices=["contar", "top", "distintos", "serie"])
    p.add_argument("--por", help="campo, atributo do topo ou ent:<tipo>[:<papel>]")
    p.add_argument("--bucket", help="intervalo da série (30s, 15m, 1h, 1d)")
    p.add_argument("--limite", type=int)
    p.add_argument("--timeout", type=float)
    p.add_argument("--executor", choices=["stdlib", "duckdb"])
    p.add_argument("--passo", help="grava um `resultado` para este passo")
    p.set_defaults(f=cmd_consulta)

    p = sub.add_parser("tecnica", help="executa uma técnica e grava artefato + resultado")
    p.add_argument("id", nargs="?", help="<familia>.<slug>[@versao] (opcional com --receita)")
    p.add_argument("--receita", help="receita de knowledge/curado/tecnicas.yaml; --params sobrepõe os dela")
    caso(p)
    p.add_argument("--passo", required=True)
    p.add_argument("--params", help="JSON de parâmetros (inclui `filtro`, `cobertura`, `semente`)")
    p.add_argument("--executor", choices=["stdlib", "duckdb"])
    p.add_argument("--limite", type=int)
    p.set_defaults(f=cmd_tecnica)

    p = sub.add_parser("bruto", help="registro bruto por ev_ref (até 5), escapado e marcado untrusted")
    p.add_argument("ev_ref", nargs="+")
    caso(p)
    p.set_defaults(f=cmd_bruto)

    p = sub.add_parser("estado", help="ingestões, contagens e executores do caso")
    caso(p)
    p.set_defaults(f=cmd_estado)

    p = sub.add_parser("tecnicas", help="técnicas registradas")
    p.set_defaults(f=cmd_tecnicas)

    p = sub.add_parser("mapas", help="mapas de dados disponíveis")
    caso(p, obrigatorio=False)
    p.set_defaults(f=cmd_mapas)

    p = sub.add_parser("op", help="operações do motor: op.perfil, op.serie, op.normalizar-chave")
    p.add_argument("op_id")
    caso(p, obrigatorio=False)
    p.add_argument("--fonte")
    p.add_argument("--filtro", default="{}")
    p.add_argument("--por")
    p.add_argument("--bucket")
    p.add_argument("--tipo")
    p.add_argument("--valor")
    p.add_argument("--limite", type=int)
    p.add_argument("--timeout", type=float)
    p.add_argument("--executor", choices=["stdlib", "duckdb"])
    p.set_defaults(f=cmd_op)
    return ap


def main(argv=None):
    _sem_rede()
    args = parser().parse_args(argv)
    from . import store  # noqa: PLC0415
    try:
        return args.f(args)
    except store.ErroStore as e:
        return _emitir({"execucao": "nao-executado", "motivo": e.motivo, "detalhe": str(e)[:300]}, EXIT_ERRO)
    except Exception as e:  # noqa: BLE001  (a saída continua JSON e dentro do teto)
        from ..ledger import Recusado  # noqa: PLC0415
        if isinstance(e, Recusado):
            return _emitir({"execucao": "nao-executado", "motivo": f"recusado({e.nivel})", "detalhe": str(e)[:300]},
                           EXIT_ERRO)
        raise


if __name__ == "__main__":
    sys.exit(main())
