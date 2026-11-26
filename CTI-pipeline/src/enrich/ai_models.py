"""Descoberta de modelos no gateway — a cadeia de IA para de ser lista cravada.

POR QUE EXISTE
    A cadeia vivia como três nomes no código (`mimo-v2.5-free`, `big-pickle`,
    `deepseek-v4-flash-free`) e os três passaram a responder
    `401 ModelError: Model X is not supported`. Não foi caso isolado: #91 fechou
    exatamente isso com OUTRO modelo, e #87 já dizia que a oferta muda sem aviso.
    Cravar nome de modelo é apostar que a oferta de terceiro fica parada — e ela
    não fica.

    O `Free` que a interface mostra ("MiMo V2.5 Free") é RÓTULO DE COBRANÇA, não
    parte do id. O id na API é `mimo-v2.5`. Metade dos 401 vinha daí: o código
    pedia um id que nunca existiu no `/v1/models`.

A DIVISÃO DE TRABALHO
    O gateway diz quais modelos EXISTEM     -> `disponiveis()`
    O bench diz quais modelos JULGAM BEM    -> PREFERENCIA (ordem, abaixo)
    A cadeia é a interseção, na ordem da preferência.

    Nome em PREFERENCIA não é promessa de existir: é só ordem de escolha. Modelo
    que sumiu do gateway é ignorado em silêncio, sem quebrar o scan.

DEGRADAÇÃO
    Gateway fora / sem chave -> devolve a PREFERENCIA como está (o comportamento
    de antes desta mudança). Nunca fica pior do que era.
"""
import json
import os
import urllib.error
import urllib.request

ENDPOINT = os.environ.get("OPENCODE_GO_ENDPOINT",
                          "https://opencode.ai/zen/go/v1/chat/completions")
UA = os.environ.get("AI_UA", "cti-pipeline/1.0")


def models_url(endpoint=None):
    """`/v1/chat/completions` -> `/v1/models`. Override por env quando o gateway mudar."""
    u = os.environ.get("OPENCODE_GO_MODELS_URL")
    if u:
        return u
    e = endpoint or ENDPOINT
    return e.rsplit("/chat/completions", 1)[0] + "/models"


# Ordem de preferência. Duas passadas do bench (selftest_ai_models.py, 03/08/2026, 21 e 8
# modelos, 5 casos cada) sobre a oferta REAL do gateway — a lista anterior era o bench de
# 24/07 mapeado no chute, e trazia `kimi-k2.7-code`, que dá 0/10.
#
#   modelo           run1   run2   agregado          latência
#   gpt-5.6-luna     4/5    5/5    9/10 · 9/10 JSON    5,5s   <- primário
#   minimax-m2.7     5/5    4/5    9/10 · 9/10 JSON     21s
#   mimo-v2.5-pro    5/5    4/5    9/10 · 9/10 JSON     25s
#   kimi-k2.6        5/5    3/5    8/10 · 9/10 JSON     21s
#   kimi-k2.7-code   0/5    0/5    0/10 · 0/10 JSON      —    <- morto, saiu
#
# LEIA O DESACORDO, não só o placar: nenhum modelo pontuou perfeito nas duas passadas, e o
# veredito automático do bench pulou de kimi-k2.6 para gpt-5.6-luna entre elas. Com 5 casos,
# a variância engole a diferença de qualidade — o que separou LIMPO foi latência (3-4x) e o
# que é determinístico é o 0/10. Então: ordem por latência entre os que nunca caíram de 8/10,
# e nada aqui é "o melhor modelo", é "os que não deram problema, o mais rápido primeiro".
#
# O VIÉS do primário, medido em 15 achados (3x cada tipo), determinístico nas 3 repetições:
#   chave-exemplo AWS -> ruido/info      (certo)
#   .git exposto      -> real/baixa      (certo, severidade baixa demais)
#   sink innerHTML    -> provavel/media  (certo)
#   takeover          -> provavel/media  (era p/ ser real/alta — REBAIXA)
#   banner CVE velho  -> ruido/info      (era p/ ser provavel/baixa — REBAIXA)
# Ele é CONSERVADOR por construção (o system prompt manda rebaixar na dúvida) e erra para
# baixo, nunca para cima — o oposto do north-mini/ling, que chutavam "critica" pra tudo.
# Isso é tolerável AQUI e só aqui porque a invariante do ASM manda que veredito da IA seja
# PISTA, não portão: achado rebaixado continua no banco e no painel, só ranqueado abaixo.
# Num desenho onde a IA descartasse, este viés seria eliminatório.
#
# Famílias DISTINTAS de propósito: o kimi mostrou (#57) que uma família cai junta, então
# fallback dentro da mesma família não protege. As quatro abaixo são de quatro provedores.
PREFERENCIA = [m.strip() for m in os.environ.get(
    "AI_MODEL_PREFERENCE",
    "gpt-5.6-luna,minimax-m2.7,mimo-v2.5-pro,kimi-k2.6").split(",") if m.strip()]


def disponiveis(key, endpoint=None, timeout=15):
    """ids que o gateway declara AGORA. [] quando não dá para saber (sem chave, fora,
    resposta em formato inesperado) — o chamador trata [] como 'não sei', não como
    'nenhum'. A diferença importa: 'não sei' mantém a cadeia estática de pé."""
    if not key:
        return []
    req = urllib.request.Request(models_url(endpoint), headers={
        "Authorization": "Bearer " + key, "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            dados = json.loads(r.read().decode("utf-8", "replace"))
    except (urllib.error.URLError, OSError, ValueError, json.JSONDecodeError):
        return []
    itens = dados.get("data") if isinstance(dados, dict) else dados
    if not isinstance(itens, list):
        return []
    return [m["id"] for m in itens if isinstance(m, dict) and m.get("id")]


def montar_cadeia(key, preferencia=None, oferta=None, endpoint=None):
    """(primário, [fallbacks]) resolvidos contra o que o gateway oferece agora.

    `oferta` é injetável para teste. Devolve (None, []) só quando não há preferência
    NEM oferta — aí não existe cadeia possível e o chamador pula a triagem."""
    pref = list(preferencia if preferencia is not None else PREFERENCIA)
    tem = oferta if oferta is not None else disponiveis(key, endpoint)

    if not tem:                      # gateway não respondeu: segue como antes
        cadeia = pref
    else:
        cadeia = [m for m in pref if m in tem]
        if not cadeia:
            # A preferência inteira sumiu do gateway. Melhor um modelo não medido do
            # que triagem zerada: usa a oferta na ordem do gateway e DEIXA ISSO VISÍVEL
            # pra quem lê o log — é palpite, não escolha de bench.
            cadeia = list(tem)
    return (cadeia[0], cadeia[1:]) if cadeia else (None, [])


def resolver(key, configurado=None, preferencia=None, oferta=None, endpoint=None, log=None):
    """A cadeia que a etapa vai usar DE FATO, dado o que o config pediu.

    O config (`recon.yaml`, manifesto, `--model`) pede um modelo. Este é o único ponto
    que confere se o pedido ainda existe no gateway:

      pedido existe          -> ele é o primário (a escolha do operador vence)
      pedido NÃO existe      -> cai na cadeia resolvida e GRITA no log
      gateway não respondeu  -> obedece o pedido (não dá pra saber; não piorar)

    A regra do meio é o conserto de #141: `recon.yaml` pedia `mimo-v2.5-free`, id que o
    gateway não tem, e a etapa devolvia 0 de 86 sem ninguém notar. Config apontando pro
    vazio agora degrada com barulho em vez de zerar em silêncio."""
    say = log or (lambda m: None)
    tem = oferta if oferta is not None else disponiveis(key, endpoint)
    primario, fallbacks = montar_cadeia(key, preferencia, tem, endpoint)

    if configurado:
        # O primário resolvido vira o 1º fallback — ele é o mais bem colocado no bench,
        # e perdê-lo só porque o operador escolheu outro deixaria a rede de proteção pior.
        resto = [m for m in ([primario] + list(fallbacks or [])) if m and m != configurado]
        if not tem or configurado in tem:
            return configurado, resto
        say(f"modelo configurado '{configurado}' NAO existe no gateway "
            f"({len(tem)} disponiveis) -> usando '{primario}'. Corrija o config.")
    return primario, fallbacks


def explicar(key, preferencia=None, endpoint=None):
    """Resumo legível pro preflight e pro log: o que existe, o que foi escolhido, e o
    que a preferência pediu e o gateway não tem."""
    pref = list(preferencia if preferencia is not None else PREFERENCIA)
    tem = disponiveis(key, endpoint)
    primario, fallbacks = montar_cadeia(key, pref, tem, endpoint)
    return {
        "gateway_respondeu": bool(tem),
        "oferta": tem,
        "preferencia": pref,
        "ausentes": [m for m in pref if tem and m not in tem],
        "primario": primario,
        "fallbacks": fallbacks,
        "por_palpite": bool(tem) and primario not in pref,
    }


def testar(key, model, endpoint=None, timeout=45):
    """Uma chamada mínima de verdade. `/v1/models` diz o que o gateway ANUNCIA; só a
    chamada diz o que ele ACEITA — o `deepseek-v4-flash` está na lista e responde 403
    RegionError (hospedado na China, exige opt-in). Anunciado != utilizável.

    Devolve (ok, http, mensagem)."""
    body = json.dumps({"model": model, "max_tokens": 8,
                       "messages": [{"role": "user", "content": "responda apenas: ok"}]}).encode()
    req = urllib.request.Request(endpoint or ENDPOINT, data=body, headers={
        "Authorization": "Bearer " + key, "Content-Type": "application/json", "User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return (r.status == 200, r.status, "")
    except urllib.error.HTTPError as e:
        try:
            msg = json.loads(e.read().decode("utf-8", "replace"))["error"]["message"][:120]
        except Exception:                                          # noqa: BLE001
            msg = ""
        return (False, e.code, msg)
    except (urllib.error.URLError, OSError) as e:
        return (False, 0, str(e)[:120])


def _key():
    k = os.environ.get("OPENCODE_GO_KEY")
    if k:
        return k.strip()
    for p in (os.environ.get("OPENCODE_GO_KEYFILE"),
              os.path.expanduser("~/.opencode-go.key"), "/root/.opencode-go.key"):
        if p and os.path.exists(p):
            with open(p) as f:
                return f.read().strip()
    return None


def main(argv=None):
    import argparse
    ap = argparse.ArgumentParser(description="Lista os modelos do gateway e resolve a cadeia.")
    ap.add_argument("--testar", action="store_true",
                    help="chama cada modelo anunciado (anunciado != utilizável)")
    ap.add_argument("--json", action="store_true")
    a = ap.parse_args(argv)

    key = _key()
    if not key:
        print("sem OPENCODE_GO_KEY — nada a listar", flush=True)
        return 2

    info = explicar(key)
    if not info["gateway_respondeu"]:
        print("gateway não respondeu em " + models_url() +
              " — cadeia segue a preferência estática", flush=True)

    testes = {}
    if a.testar:
        for m in info["oferta"]:
            ok, http, msg = testar(key, m)
            testes[m] = {"ok": ok, "http": http, "msg": msg}

    if a.json:
        print(json.dumps({**info, "testes": testes}, ensure_ascii=False, indent=2))
        return 0

    print(f"gateway anuncia {len(info['oferta'])} modelo(s)")
    for m in info["oferta"]:
        t = testes.get(m)
        marca = "" if not t else ("  OK" if t["ok"] else f"  FALHA {t['http']} {t['msg']}")
        print(f"  {m}{marca}")
    if info["ausentes"]:
        print("preferidos que o gateway NÃO tem: " + ", ".join(info["ausentes"]))
    print(f"cadeia: primário={info['primario']} fallbacks={info['fallbacks'] or '(nenhum)'}"
          + ("   [POR PALPITE: a preferência inteira sumiu]" if info["por_palpite"] else ""))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
