"""Biblioteca de conhecimento (ADR 0009; spec §10). Só leitura, sem rede (NF-03).

- `knowledge/catalogo/<classe>/<fonte>.jsonl`: compilado de terceiros por `kbctl kb build`, com `manifest.json`
  (sha256, contagens, descartes, versão, licença SPDX de `fontes.yaml`).
- `knowledge/curado/`: escrito pelo harness (cartões, ameaças, chaves, técnicas, mapas, regras).

Todo registro devolvido leva a referência `kb:<fonte>:<id>@<versao>`, que é link e nunca evidência.
O `detctl`, o motor e o grafo usam estas mesmas funções.
"""
import functools
import json
import re
from pathlib import Path

from .. import ROOT, knowledge_dir, miniyaml


def catalogo_dir():
    return knowledge_dir() / "catalogo"


def curado_dir():
    return knowledge_dir() / "curado"


def glossario_path():
    return ROOT / "GLOSSARY.md"


def ref(fonte, id_, versao=None):
    return f"kb:{fonte}:{id_}@{versao or '?'}"


# ---------- leitura ----------
@functools.lru_cache(maxsize=None)
def _yaml(caminho, _mtime):
    return miniyaml.load(caminho)


def yaml(caminho):
    """Lê YAML do subconjunto do miniyaml; None se não existir."""
    p = Path(caminho)
    if not p.exists():
        return None
    return _yaml(str(p), p.stat().st_mtime_ns)


def curado(nome):
    return yaml(curado_dir() / nome)


def fontes():
    """Pins de `knowledge/catalogo/fontes.yaml` (à mão): id -> entrada."""
    d = yaml(catalogo_dir() / "fontes.yaml") or {}
    return {f["id"]: f for f in d.get("fontes", [])}


def manifest():
    p = catalogo_dir() / "manifest.json"
    return json.loads(p.read_text(encoding="utf-8")) if p.exists() else {"fontes": {}}


def versao(fonte):
    return (manifest().get("fontes", {}).get(fonte) or {}).get("versao") or (fontes().get(fonte) or {}).get("versao")


@functools.lru_cache(maxsize=None)
def _jsonl(caminho, _mtime):
    with open(caminho, encoding="utf-8") as f:
        return tuple(json.loads(x) for x in f if x.strip())


def registros(fonte):
    """Registros compilados de uma fonte (vazio se não compilada)."""
    f = fontes().get(fonte)
    if not f:
        return ()
    p = catalogo_dir() / f["arquivo"]
    if not p.exists():
        return ()
    return _jsonl(str(p), p.stat().st_mtime_ns)


def fontes_da_classe(classe):
    return [fid for fid, f in sorted(fontes().items()) if f.get("classe") == classe]


def lista_de(dado, *chaves):
    """Aceita lista no topo ou sob uma das chaves (formato tolerante a arquivos de outros autores)."""
    if dado is None:
        return []
    if isinstance(dado, list):
        return dado
    for k in chaves:
        if isinstance(dado.get(k), list):
            return dado[k]
    if isinstance(dado, dict):
        # mapa id -> entrada
        if all(isinstance(v, dict) for v in dado.values()):
            return [{"id": k, **v} for k, v in dado.items()]
    return []


def tecnicas_analiticas():
    return lista_de(curado("tecnicas.yaml"), "tecnicas")


def capacidades():
    return lista_de(curado("capacidades.yaml"), "capacidades")


def chaves():
    return lista_de(curado("chaves.yaml"), "chaves")


def skills():
    """Fichas `skill.yaml` das skills (ADR 0014): nome -> ficha."""
    out = {}
    base = ROOT / ".agents" / "skills"
    for p in sorted(base.glob("*/skill.yaml")) if base.exists() else []:
        try:
            out[p.parent.name] = yaml(p) or {}
        except miniyaml.ErroYaml:
            out[p.parent.name] = {"_erro": "skill.yaml ilegível"}
    return out


FRONT_RX = re.compile(r"^---\n(.*?)\n---\n(.*)$", re.S)


def frontmatter(caminho):
    """(meta, corpo) de um .md com frontmatter YAML (subconjunto do miniyaml)."""
    texto = Path(caminho).read_text(encoding="utf-8")
    m = FRONT_RX.match(texto)
    if not m:
        return {}, texto
    return miniyaml.loads(m.group(1)) or {}, m.group(2)


def cartoes():
    """Cartões de `knowledge/curado/cartoes/*.md`: id -> (meta, corpo, caminho)."""
    out = {}
    d = curado_dir() / "cartoes"
    for p in sorted(d.glob("*.md")) if d.exists() else []:
        meta, corpo = frontmatter(p)
        out[meta.get("id") or p.stem] = (meta, corpo, p)
    return out


def ameacas():
    out = {}
    d = curado_dir() / "ameacas"
    for p in sorted(d.glob("*.yaml")) if d.exists() else []:
        a = yaml(p) or {}
        out[a.get("id") or p.stem] = a
    return out


# ---------- escrita de YAML (subconjunto do miniyaml) ----------
_CHAVE_RX = re.compile(r"^[A-Za-z_][\w.-]*$")


def _esc(v):
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return json.dumps(v)
    return json.dumps(str(v), ensure_ascii=False)


def _chave(k):
    return k if _CHAVE_RX.match(str(k)) else json.dumps(str(k), ensure_ascii=False)


def yaml_dump(valor, ind=0):
    """Serializa em YAML de bloco que o miniyaml e o yaml.safe_load leem igual (strings sempre entre aspas)."""
    pad = " " * ind
    linhas = []
    if isinstance(valor, dict):
        if not valor:
            return pad + "{}"
        for k, v in valor.items():
            if isinstance(v, (dict, list)) and v:
                linhas.append(f"{pad}{_chave(k)}:")
                linhas.append(yaml_dump(v, ind + 2))
            elif isinstance(v, (dict, list)):
                linhas.append(f"{pad}{_chave(k)}: {'{}' if isinstance(v, dict) else '[]'}")
            else:
                linhas.append(f"{pad}{_chave(k)}: {_esc(v)}")
        return "\n".join(linhas)
    if isinstance(valor, list):
        if not valor:
            return pad + "[]"
        for v in valor:
            if isinstance(v, dict) and v:
                sub = yaml_dump(v, ind + 2).splitlines()
                linhas.append(f"{pad}- {sub[0].lstrip()}")
                linhas.extend(sub[1:])
            elif isinstance(v, list) and v:
                linhas.append(f"{pad}-")
                linhas.append(yaml_dump(v, ind + 2))
            else:
                linhas.append(f"{pad}- {_esc(v) if not isinstance(v, (dict, list)) else ('{}' if isinstance(v, dict) else '[]')}")
        return "\n".join(linhas)
    return pad + _esc(valor)


def indice_texto():
    """Bloco de índice do AGENTS.md, renderizado de `knowledge/indice.yaml` (≤ 1,5 KB, NF-15)."""
    d = yaml(knowledge_dir() / "indice.yaml") or {}
    linhas = [f"### {d.get('titulo', 'Conhecimento')}", "", d.get("intro", ""), ""]
    linhas += [f"- `{e['cmd']}`: {e['para']}" for e in d.get("entradas", [])]
    if d.get("cartoes"):
        linhas.append(f"- Cartões: {', '.join(d['cartoes'])}")
    return "\n".join(linhas).strip() + "\n"
