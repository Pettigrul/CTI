"""`detctl lint`: checagens estáticas de uma DET, sem executar eventos e sem gravar nada.

É o degrau barato antes do `validar` (do barato ao caro): reaproveita G1 (forma), G2 (ATT&CK) e G3 (campos contra o
catálogo do alvo), confere N0 (nenhuma forma habilitada), traduz em memória e passa o lint estrutural das formas
nativas, confere se as fixtures declaradas existem e se leem (sem avaliá-las) e se a origem cita afirmações e
evidências vigentes do caso. Não escreve `gates.json`, `nativo/`, `README.md`, `status:` nem o ledger, e por isso não
muda a maturidade: só o `validar` calcula status.
"""
import json
from pathlib import Path

from ..ledger import Ledger
from . import datadog, yaral
from .attack import g2
from .avaliador import ErroFixture, _arquivos, ler_eventos
from .campos import g3
from .gates import NATIVOS, _habilitadas, traduzir
from .regra import ErroRegra, carregar, g1


NOTA = "lint estático: nada foi executado nem gravado; o status só muda por detctl validar"


def _lista(v):
    return v if isinstance(v, list) else [v] if v else []


def lint(caso_dir, det_dir):
    """Devolve {det, ok, verificacoes{nome: ok|erro|aviso|nao-executado}, erros[], avisos[]}."""
    caso_dir, det_dir = Path(caso_dir), Path(det_dir)
    erros, avisos, verif = [], [], {}

    def marcar(nome, es, av=()):
        erros.extend(f"{nome}: {x}" for x in es)
        avisos.extend(f"{nome}: {x}" for x in av)
        verif[nome] = "erro" if es else ("aviso" if av else "ok")

    led = Ledger(caso_dir)
    vig = led.estado() if led.existe() else None
    try:
        regra, _texto = carregar(det_dir)
    except ErroRegra as e:
        marcar("forma", [str(e)])
        for nome in ("attack", "campos", "n0", "nativo", "testes", "origem"):
            verif[nome] = "nao-executado"
        return {"det": det_dir.name[:7], "ok": False, "verificacoes": verif, "erros": erros, "avisos": avisos,
                "nota": NOTA}

    r, det, av, compilada = g1(regra, det_dir, set(vig) if vig is not None else None)
    marcar("forma", det if r != "aprovado" else [], av)
    r, det, av, _exist = g2(regra)
    marcar("attack", det if r != "aprovado" else [], av)

    campos_ok = False
    if compilada is None:
        verif["campos"] = "nao-executado"
    else:
        r, det, av, _tab = g3(regra, compilada)
        if r.startswith("nao-verificado"):
            marcar("campos", [], [f"{r}: {'; '.join(det)}"])
        else:
            marcar("campos", det if r != "aprovado" else [], av)
            campos_ok = r == "aprovado"

    n0 = _habilitadas(regra, det_dir)
    marcar("n0", [f"N0 (nenhuma forma habilitada): {a}" for a in n0])

    # formas nativas: tradução em memória, lint estrutural e comparação com o que está em nativo/
    es, av = [], []
    if not campos_ok or n0:
        verif["nativo"] = "nao-executado"
    else:
        for alvo in regra.get("alvos") or ["yaral", "datadog"]:
            try:
                texto, extra = traduzir(regra, compilada, det_dir, alvo, gravar=False)
            except (yaral.ErroTraducao, datadog.ErroTraducao) as e:
                es.append(f"{alvo}: tradução impossível: {e}")
                continue
            if alvo == "yaral":
                e, a = yaral.lint(texto, json.loads(extra))
            else:
                e, a = datadog.lint(texto.strip(), json.loads(extra))
            es += [f"{alvo}: {x}" for x in e]
            av += [f"{alvo}: {x}" for x in a]
            for rel, gerado in zip(NATIVOS[alvo], (texto, extra)):
                p = det_dir / rel
                if not p.exists():
                    av.append(f"{rel} ainda não gerado (rode detctl validar ou traduzir)")
                elif p.read_text(encoding="utf-8") != gerado:
                    av.append(f"{rel} difere da tradução da lógica atual (editado à mão ou desatualizado): "
                              "rode detctl traduzir/validar, não edite nativo/")
        marcar("nativo", es, av)

    # testes declarados: existência e leitura das fixtures, sem avaliá-las
    es, av = [], []
    testes = det_dir / "testes"
    for sub in ("positivos", "negativos"):
        arqs = _arquivos(testes / sub)
        if not arqs:
            es.append(f"nenhuma fixture em testes/{sub}/*.jsonl")
        for p in arqs:
            try:
                evs, _meta = ler_eventos(p, det_dir)
            except ErroFixture as e:
                es.append(str(e))
                continue
            if not evs:
                es.append(f"testes/{sub}/{p.name}: sem eventos")
    if compilada is not None:
        efet = {p.stem for p in _arquivos(testes / "efetividade")}
        for f in compilada["filtros"]:
            if f not in efet:
                es.append(f"filtro {f} sem prova de efetividade (testes/efetividade/{f}.jsonl)")
        for stem in sorted(efet - set(compilada["filtros"])):
            es.append(f"testes/efetividade/{stem}.jsonl não corresponde a nenhum filtro negado na condição")
    marcar("testes", es, av)

    # origem: afirmações e evidências do caso, vigentes e do tipo certo
    es, av = [], []
    origem = regra.get("origem") if isinstance(regra.get("origem"), dict) else {}
    afs, evs = _lista(origem.get("afirmacoes")), _lista(origem.get("evidencias"))
    if not afs:
        av.append("origem sem afirmação do caso: a regra não tem base nem evidência para o handover "
                  "(crie com detctl novo --de-afirmacao)")
    if vig is None:
        if afs or evs:
            av.append("caso sem ledger: afirmações e evidências de origem não conferidas")
    else:
        for rid, tipo in [(a, "afirmacao") for a in afs] + [(e, "evidencia") for e in evs]:
            reg = vig.get(rid)
            if reg is None:
                continue  # inexistência já é erro do G1 (forma)
            if reg.get("tipo") != tipo:
                es.append(f"{rid} é {reg.get('tipo')}, não {tipo}")
            elif reg.get("_corrigido_por"):
                av.append(f"{rid} foi corrigido por {reg['_corrigido_por']}: confira se a regra ainda traduz o "
                          "registro corrigido")
            elif tipo == "afirmacao" and "revisa" in reg:
                es.append(f"{rid} é afirmação de revisão, não achado do caso")
    marcar("origem", es, av)

    return {"det": regra.get("id") or det_dir.name[:7], "ok": not erros, "verificacoes": verif, "erros": erros,
            "avisos": avisos, "nota": NOTA}
