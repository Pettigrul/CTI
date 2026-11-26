#!/usr/bin/env python3
"""Selftest das fontes — bate em cada API de verdade e diz qual está viva.

Existe porque "0 resultados" é ambíguo entre "nada novo" e "a API mudou/expirou a chave".
Endpoint público muda e passa a exigir auth sem aviso (o abuse.ch fez isso; a
ransomware.live sinaliza rate limit com 404). Antes de confiar num número do painel:

    python3 src/collect/selftest_sources.py            # todas as fontes ativas
    python3 src/collect/selftest_sources.py --fonte cisa_kev
    python3 src/collect/selftest_sources.py --missao vuln_intel

Saída: uma linha por fonte com status, quantidade e um exemplo. Código de saída 1 se
alguma fonte SEM dependência de chave falhar (essas deveriam funcionar sempre).
"""
import os
import sys
import time
import argparse

RAIZ = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
sys.path.insert(0, os.path.join(RAIZ, "src", "orchestrator"))
sys.path.insert(0, os.path.join(RAIZ, "src", "normalize"))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from manifest import M          # noqa: E402
import harmonize as H           # noqa: E402

# Fontes que funcionam sem nenhuma chave — se uma destas falha, é problema de verdade.
SEM_CHAVE = {"cisa_kev", "epss", "nvd", "urlhaus", "feodo", "ransomware_live",
             "ransom_sector", "ct_newcerts", "attack", "reports_rss", "stealer"}

# Chave de ambiente que cada fonte precisa (para explicar o "pulado" em vez de "quebrado").
CHAVE = {"threatfox": "ABUSECH_AUTH_KEY", "malwarebazaar": "ABUSECH_AUTH_KEY",
         "otx_pulses": "OTX_API_KEY", "abuseipdb": "ABUSEIPDB_API_KEY",
         "greynoise": "GREYNOISE_API_KEY", "vulners": "VULNERS_API_KEY",
         "hibp": "HIBP_API_KEY", "intelx": "INTELX_API_KEY"}


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--fonte", help="testa só esta fonte")
    ap.add_argument("--missao", help="testa só esta missão (fase)")
    ap.add_argument("--pausa", type=float, default=2.0,
                    help="segundos entre fontes (várias APIs limitam por IP)")
    a = ap.parse_args(argv)

    fases = [a.missao] if a.missao else ["ioc_reputation", "vuln_intel", "brand", "adversary"]
    problemas = []
    print(f"{'fonte':<18} {'status':<10} {'n':>7}  exemplo / motivo")
    print("-" * 88)

    for fase in fases:
        for nome, fn, cfg in M.sources(fase):
            if a.fonte and nome != a.fonte:
                continue
            if cfg.get("role") == "DESSCORING":
                print(f"{nome:<18} {'n/a':<10} {'-':>7}  desscoring: precisa de IPs de uma coleta")
                continue
            chave_env = CHAVE.get(nome)
            if chave_env and not os.environ.get(chave_env):
                print(f"{nome:<18} {'pulado':<10} {'-':>7}  sem {chave_env}")
                continue
            t0 = time.time()
            try:
                registros = fn(cfg) or []
                evs = H.harmonize_many(registros, nome, {"trust": cfg.get("trust")})
            except Exception as e:
                print(f"{nome:<18} {'ERRO':<10} {'-':>7}  {type(e).__name__}: {e}")
                problemas.append(nome)
                continue
            dt = time.time() - t0
            if evs:
                ex = f"{evs[0]['obs_type']}:{evs[0]['obs_value'][:42]}"
                print(f"{nome:<18} {'ok':<10} {len(evs):>7}  {ex}  ({dt:.1f}s)")
            else:
                marca = "VAZIO" if nome in SEM_CHAVE else "vazio"
                print(f"{nome:<18} {marca:<10} {0:>7}  nenhum registro ({dt:.1f}s)")
                if nome in SEM_CHAVE:
                    problemas.append(nome)
            time.sleep(a.pausa)

    if problemas:
        print(f"\n✗ fontes sem chave que não retornaram nada: {', '.join(problemas)}")
        print("  Investigue antes de confiar no painel — pode ser mudança de API.")
        return 1
    print("\n✓ todas as fontes testadas responderam")
    return 0


if __name__ == "__main__":
    sys.exit(main())
