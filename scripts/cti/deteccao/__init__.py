"""Engenharia de detecção offline (`detctl`, capacidade C13; ADR 0004, spec §13).

Artefato `cases/<id>/deteccoes/DET-NNN-<slug>/`:

    regra.yaml                lógica de referência sobre campos NORMALIZADOS (cti/evento.py)
    testes/positivos/*.jsonl  eventos que DEVEM disparar
    testes/negativos/*.jsonl  eventos que NÃO devem disparar
    testes/efetividade/<filtro>.jsonl   eventos que só o filtro <filtro> silencia
    nativo/yaral.txt, nativo/yaral-config.json            YARA-L 2.0 gerado, sempre desabilitado
    nativo/datadog.txt, nativo/datadog-regra.json         consulta e regra Datadog geradas, sempre desabilitadas
    gates.json                resultado de G1–G6 com data e hashes
    validacao.json            só por `registrar-validacao` (atestação humana com referência externa)
    descarte.json             só por `descartado` (motivo, autor e a `transicao` do ledger); estado terminal
    README.md                 gerado

Pacote de handover (`detctl pacote`): `cases/<id>/handover/DET-NNN-<logica8>/`, cópia da regra, das formas (todas
desabilitadas), das fixtures e dos gates, mais `manifesto.json`, `origem.json` e `HANDOVER.md`. Um humano leva.

Limites permanentes (N0): nenhuma forma nativa sai habilitada; nada é publicado; o pacote nunca abre socket (NF-03).
O status máximo calculado pelo harness é `testado-offline`; `validado-operacionalmente` só é registrado, e
`descartado(motivo)` só por decisão de agente ou especialista (`detctl descartado`), nunca inferido.
"""
import hashlib
import json
import re
from pathlib import Path

VERSAO = "1"
FERRAMENTA = "ferramenta:detctl"
STATUS = ("candidato", "testado-offline", "validado-operacionalmente", "descartado")
NIVEIS = ("informativo", "baixo", "medio", "alto", "critico")
TIPOS = ("regra", "consulta-hunt")
ALVOS = ("yaral", "datadog")
DET_RX = re.compile(r"^DET-\d{3}$")
DIR_RX = re.compile(r"^(DET-\d{3})-([a-z0-9][a-z0-9-]*)$")
SLUG_RX = re.compile(r"^[a-z0-9][a-z0-9-]{0,60}$")
GATES = ("G1", "G2", "G3", "G4", "G5", "G6")

# O que não se valida offline (ADR 0004, item 10). Vai para gates.json e README.
PENDENTE_ONLINE = [
    "G6 paridade: equivalência da forma nativa com a lógica de referência no motor real (YARA-L sem executor aberto)",
    "parser log→UDM e pipeline Datadog: quais campos e atributos a organização de fato popula",
    "semântica de caixa, curinga e facets do Logs Explorer frente ao avaliador local (que compara sem caixa)",
    "janela deslizante local × janela de match (hop) do YARA-L e evaluationWindow do Datadog",
    "FP na população real (baseline com janela e denominador)",
    "custo, cotas e limites de regra na plataforma",
    "latência de ingestão, roteamento e playbook",
]


def deteccoes_dir(caso_dir):
    return Path(caso_dir) / "deteccoes"


def listar_dirs(caso_dir):
    base = deteccoes_dir(caso_dir)
    if not base.is_dir():
        return []
    return sorted(p for p in base.iterdir() if p.is_dir() and DIR_RX.match(p.name))


def achar_dir(caso_dir, det):
    det = det.upper() if det.lower().startswith("det-") else det
    for p in listar_dirs(caso_dir):
        if p.name == det or p.name.startswith(det + "-"):
            return p
    raise LookupError(f"{det} não existe em {deteccoes_dir(caso_dir)}")


def sha256_bytes(b):
    return hashlib.sha256(b).hexdigest()


def sha256_json(obj):
    return sha256_bytes(json.dumps(obj, sort_keys=True, ensure_ascii=False).encode())


def sha256_arvore(raiz, excluir=()):
    """Hash canônico de um diretório: caminho relativo e sha256 de cada arquivo, em ordem."""
    raiz = Path(raiz)
    if not raiz.exists():
        return sha256_bytes(b"")
    linhas = []
    for p in sorted(raiz.rglob("*")):
        rel = p.relative_to(raiz).as_posix()
        if p.is_file() and rel not in excluir and "__pycache__" not in rel:
            linhas.append(f"{rel}\t{sha256_bytes(p.read_bytes())}")
    return sha256_bytes("\n".join(linhas).encode())
