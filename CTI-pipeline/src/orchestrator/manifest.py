#!/usr/bin/env python3
"""Loader do config/feeds.yaml — o catálogo modular de fontes por missão.

Mesmo contrato do manifest.py do ASM: DEFAULTS aqui espelham o comportamento mínimo;
o YAML SOBRESCREVE. Sem o arquivo (ou sem pyyaml), a pipeline roda nos DEFAULTS —
editar o YAML nunca é obrigatório e nunca quebra.

    from manifest import M
    M.enabled("brand")                  -> bool
    M.get("vuln_intel", "cadence")      -> "6h"
    M.sources("ioc_reputation")         -> [(nome, fn, cfg), ...] já resolvidos
"""
import os
import sys

DEFAULTS = {
    "ioc_reputation": {"enabled": True, "cadence": "6h", "run": "runner", "sources": [
        {"name": "threatfox", "fn": "threatfox_recent", "trust": 80, "enabled": True},
        {"name": "urlhaus", "fn": "urlhaus_recent", "trust": 85, "enabled": True},
        {"name": "feodo", "fn": "feodo_blocklist", "trust": 90, "enabled": True},
    ], "decay_days": {"ip": 14, "url": 30, "domain": 90, "hash": 3650}},
    "vuln_intel": {"enabled": True, "cadence": "6h", "run": "runner", "sources": [
        {"name": "cisa_kev", "fn": "cisa_kev", "trust": 100, "enabled": True},
        {"name": "epss", "fn": "epss_top", "trust": 95, "enabled": True},
        {"name": "nvd", "fn": "nvd_recent", "trust": 90, "enabled": True},
    ], "alert_when": {"kev": True, "epss_gte": 0.5, "cvss_gte": 9.0}},
    "brand": {"enabled": True, "cadence": "24h", "run": "runner", "sources": [],
              "typosquat_alert_when": {"resolves": True, "has_mx_or_cert": True}},
    "adversary": {"enabled": True, "cadence": "24h", "run": "runner", "sources": []},
    "asm_inventory": {"enabled": True, "cadence": "24h", "mode": "repo",
                      "repo": "bVtron/ASM-recon", "path": "targets", "required": False},
    "ai_extract": {"enabled": True, "model": "", "workers": 4, "budget": 200},
    "ai_relevance": {"enabled": True, "model": "", "workers": 6, "budget": 400},
    "ai_digest": {"enabled": True, "model": "", "cadence": "7d"},
    "export": {"stix_bundle": {"enabled": True}, "blocklist": {"enabled": True,
               "min_confidence": 70}, "misp_push": {"enabled": False}},
    "discord": {"enabled": True, "min_relevance": 70},
}

_RAIZ = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..")
_CFG = os.path.join(_RAIZ, "config", "feeds.yaml")
_PROFILE = os.path.join(_RAIZ, "config", "profile.yaml")


def _log(m):
    sys.stderr.write(f"[manifest] {m}\n")
    sys.stderr.flush()


def _merge(base, over):
    if isinstance(base, dict) and isinstance(over, dict):
        out = dict(base)
        for k, v in over.items():
            out[k] = _merge(base.get(k), v) if k in base else v
        return out
    return over


def _carregar_yaml(caminho, vazio=None):
    try:
        import yaml
    except ImportError:
        _log("pyyaml ausente — usando DEFAULTS")
        return vazio if vazio is not None else {}
    try:
        with open(caminho, encoding="utf-8") as f:
            return yaml.safe_load(f) or (vazio if vazio is not None else {})
    except FileNotFoundError:
        _log(f"{os.path.basename(caminho)} não encontrado — usando DEFAULTS")
    except Exception as e:
        _log(f"erro lendo {os.path.basename(caminho)}: {type(e).__name__} — usando DEFAULTS")
    return vazio if vazio is not None else {}


class _Manifest:
    def __init__(self):
        self.cfg = _merge(DEFAULTS, _carregar_yaml(_CFG))
        self.profile = _carregar_yaml(_PROFILE)

    def enabled(self, fase):
        # Fase ausente do config é tratada como LIGADA, igual ao ASM: desligar é ato
        # explícito. Esquecer de declarar não deve silenciar uma missão inteira.
        return bool((self.cfg.get(fase) or {}).get("enabled", True))

    def get(self, fase, chave=None, padrao=None):
        f = self.cfg.get(fase) or {}
        return f if chave is None else f.get(chave, padrao)

    def _resolver_input(self, spec):
        """`input: profile.brands` -> a lista real do profile.yaml."""
        if not isinstance(spec, str) or not spec.startswith("profile."):
            return spec if isinstance(spec, list) else []
        alvo = self.profile
        for parte in spec.split(".")[1:]:
            if not isinstance(alvo, dict):
                return []
            alvo = alvo.get(parte)
        if alvo is None:
            return []
        return alvo if isinstance(alvo, list) else [alvo]

    def sources(self, fase, modulo=None):
        """Resolve as fontes ATIVAS da fase em (nome, função, cfg).

        Fonte com `fn` que não existe no módulo é PULADA com aviso — config apontando
        para função inexistente não pode derrubar a rodada inteira (custou dois
        incidentes no ASM: #91 e #141).
        """
        if modulo is None:
            sys.path.insert(0, os.path.join(_RAIZ, "src", "collect"))
            import sources as modulo  # noqa: E402
        fase_cfg = self.cfg.get(fase) or {}
        out = []
        for s in fase_cfg.get("sources") or []:
            if not s.get("enabled", True):
                continue
            fn = getattr(modulo, s.get("fn") or "", None)
            if not callable(fn):
                _log(f"{fase}/{s.get('name')}: função '{s.get('fn')}' não existe — pulando")
                continue
            cfg = dict(s)
            cfg["_profile"] = self.profile
            cfg["_resolved_input"] = self._resolver_input(s.get("input"))
            cfg["_meus_dominios"] = [d.lower() for d in (self.profile.get("domains") or [])]
            # herda config de fase que as fontes precisam (ex.: decay, limiares)
            for k in ("decay_days", "alert_when", "typosquat_alert_when"):
                if k in fase_cfg:
                    cfg[k] = fase_cfg[k]
            out.append((s.get("name") or s.get("fn"), fn, cfg))
        return out

    def fases_da_cadencia(self, cadencia):
        """Fases cuja `cadence` bate — é assim que um workflow sabe o que rodar."""
        return [f for f, c in self.cfg.items()
                if isinstance(c, dict) and c.get("cadence") == cadencia and c.get("enabled", True)]


M = _Manifest()
