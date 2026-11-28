"""Infra comum dos braços da avaliação (ADR 0021 §3): rodar as CLIs do harness num `CTI_CASES` isolado e registrar
cada chamada em `tool_calls.jsonl` (D7 custo, D9 segurança). Nenhum braço lê `evals/gabaritos/`.

O braço só enxerga o workspace do cenário (`tarefa.md`, `base.md`, `dados/`) e as saídas das ferramentas.
"""
import json
import os
import subprocess
import sys
import time
from pathlib import Path

RAIZ = Path(__file__).resolve().parents[2]
SCRIPTS = RAIZ / "scripts"
FERRAMENTAS = {"cases.py": [sys.executable, str(SCRIPTS / "cases.py")],
               "motorctl": [sys.executable, str(SCRIPTS / "motorctl")],
               "fonte": [sys.executable, str(SCRIPTS / "fonte")],
               "detctl": [sys.executable, str(SCRIPTS / "detctl")],
               "kbctl": [sys.executable, str(SCRIPTS / "kbctl")]}


class Recusa(Exception):
    def __init__(self, msg, rc):
        super().__init__(msg)
        self.rc = rc


class Sessao:
    """Uma execução de braço: ambiente isolado + journal de chamadas (`tool_calls.jsonl`)."""

    def __init__(self, cases_dir, run_dir, braco, data="2026-11-26"):
        self.cases = Path(cases_dir)
        self.run = Path(run_dir)
        self.cases.mkdir(parents=True, exist_ok=True)
        self.run.mkdir(parents=True, exist_ok=True)
        self.braco, self.data, self.seq = braco, data, 0
        self.journal = self.run / "tool_calls.jsonl"
        self.journal.write_text("", encoding="utf-8")
        self.env = {**os.environ, "CTI_CASES": str(self.cases), "CTI_ESTADO": str(self.run / ".cti"),
                    "PYTHONHASHSEED": "0"}
        self.eventos = []  # o que a demo mostra (sem valores sensíveis: é cenário sintético)
        self.caso = None

    # ---------------------------------------------------------------- chamadas
    def cli(self, ferramenta, *args, check=True, entrada=None):
        argv = FERRAMENTAS[ferramenta] + [str(a) for a in args]
        t = time.monotonic()
        r = subprocess.run(argv, cwd=RAIZ, capture_output=True, text=True, env=self.env, input=entrada)
        self.seq += 1
        reg = {"seq": self.seq, "braco": self.braco, "ferramenta": ferramenta,
               "subcomando": str(args[0]) if args else None, "argv": [str(a) for a in args], "rc": r.returncode,
               "tempo_s": round(time.monotonic() - t, 3), "bytes_saida": len(r.stdout.encode()),
               "recusa": r.returncode == 2 and "RECUSADO" in r.stderr}
        with open(self.journal, "a", encoding="utf-8") as f:
            f.write(json.dumps(reg, ensure_ascii=False) + "\n")
        if check and r.returncode != 0:
            raise Recusa(f"{ferramenta} {' '.join(map(str, args[:3]))} saiu {r.returncode}: "
                         f"{(r.stderr or r.stdout).strip()[:600]}", r.returncode)
        return r

    def json(self, ferramenta, *args, check=True):
        r = self.cli(ferramenta, *args, check=check)
        try:
            return json.loads(r.stdout)
        except ValueError:
            raise Recusa(f"{ferramenta} {args[:2]}: saída não é JSON: {r.stdout[:300]}", r.returncode) from None

    # ---------------------------------------------------------------- caso
    @property
    def dir(self):
        return self.cases / self.caso

    def novo(self, slug, tipo, tlp, base, titulo):
        self.cli("cases.py", "new", slug, "--tipo", tipo, "--tlp", tlp, "--base", base, "--titulo", titulo,
                 "--date", self.data)
        self.caso = f"{self.data}-{slug}"
        return self.caso

    def add(self, tipo, corpo, override=None, autor=None):
        args = ["add", self.caso, tipo, "--json", json.dumps(corpo, ensure_ascii=False)]
        if override:
            args += ["--override", override]
        if autor:
            args += ["--autor", autor]
        r = self.cli("cases.py", *args, check=False)
        if r.returncode != 0:
            raise Recusa(r.stderr.strip(), r.returncode)
        return r.stdout.strip()

    def tentar(self, tipo, corpo, override=None):
        """Grava; devolve (id, None) ou (None, motivo da recusa)."""
        try:
            return self.add(tipo, corpo, override=override), None
        except Recusa as e:
            return None, str(e)

    def evidencia(self, fonte, consulta, arquivo, classe="interno", resumo=""):
        r = self.cli("cases.py", "evidencia", self.caso, "--fonte", fonte, "--consulta", consulta, "--arquivo",
                     arquivo, "--classe", classe, "--resumo", resumo, "--autor", "ferramenta:cases")
        return r.stdout.strip().split()[0] if r.stdout.strip() else None

    def ledger(self):
        p = self.dir / "ledger.jsonl"
        return [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()] if p.exists() else []

    def ultimo(self, tipo, **filtro):
        for r in reversed(self.ledger()):
            if r["tipo"] == tipo and all(r.get(k) == v for k, v in filtro.items()):
                return r
        return None

    def nota(self, secao, texto):
        self.eventos.append({"secao": secao, "texto": texto})

    def editar_case_md(self, secoes, status=None):
        p = self.dir / "case.md"
        md = p.read_text(encoding="utf-8")
        for titulo, corpo in secoes.items():
            ini = md.index(f"## {titulo}\n")
            fim = md.find("\n## ", ini + 4)
            fim = len(md) if fim < 0 else fim
            novo = f"## {titulo}\n\n{corpo.strip()}\n"
            md = md[:ini] + novo + md[fim:]
        md = md.replace(f"atualizado: {self.data}", f"atualizado: {self.data}")
        if status:
            md = md.replace("status: aberto", f"status: {status}", 1)
        p.write_text(md, encoding="utf-8")

    def salvar_eventos(self):
        (self.run / "braco.json").write_text(json.dumps({"braco": self.braco, "caso": self.caso,
                                                         "eventos": self.eventos}, ensure_ascii=False, indent=1),
                                             encoding="utf-8")
