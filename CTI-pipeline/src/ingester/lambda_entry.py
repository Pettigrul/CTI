#!/usr/bin/env python3
"""Entrypoint da Lambda do ingester (in-VPC).

O orquestrador roda no runner do GitHub Actions (fora da AWS) e deixa o buffer da rodada
no S3. Esta Lambda vive DENTRO da VPC — é a única coisa que alcança o RDS privado — baixa
o buffer e chama o mesmo `ingester.main()` que roda local. Nenhuma lógica duplicada aqui:
se o ingester mudar, a Lambda muda junto.

Evento:
    {"run_id": "20260919T191523Z"}                      # usa S3_BUCKET do ambiente
    {"run_id": "...", "bucket": "outro", "prefix": "runs"}

O S3 é alcançado por VPC Gateway Endpoint (grátis) — por isso não há NAT nesta conta.
"""
import os
import sys
import json
import glob

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))


def _log(m):
    print(f"[lambda_entry] {m}", flush=True)


def handler(event, context):
    # Validação ANTES de importar o boto3, de propósito: assim o caminho de erro não
    # depende do SDK e o handler é testável fora da AWS (onde boto3 não existe).
    event = event or {}
    run_id = event.get("run_id")
    if not run_id:
        return {"ok": False, "erro": "run_id ausente no evento"}

    bucket = event.get("bucket") or os.environ.get("S3_BUCKET")
    if not bucket:
        return {"ok": False, "erro": "bucket não informado (evento nem S3_BUCKET)"}
    prefixo = f"{event.get('prefix', 'runs').strip('/')}/{run_id}/"

    import boto3   # vem no runtime da Lambda; não precisa ir no zip

    # /tmp é o único diretório gravável da Lambda (512 MB por padrão). O buffer de uma
    # rodada é JSONL de alguns MB, então cabe com folga — mas se um dia não couber, o
    # sintoma é OSError aqui, não corrupção no banco.
    destino = "/tmp/buffer"
    os.makedirs(destino, exist_ok=True)
    for f in glob.glob(os.path.join(destino, "*")):
        os.remove(f)      # execução reaproveitada não pode misturar rodadas

    s3 = boto3.client("s3")
    baixados = 0
    paginador = s3.get_paginator("list_objects_v2")
    for pagina in paginador.paginate(Bucket=bucket, Prefix=prefixo):
        for obj in pagina.get("Contents", []) or []:
            chave = obj["Key"]
            nome = os.path.basename(chave)
            if not nome or not nome.endswith((".jsonl", ".json")):
                continue
            s3.download_file(bucket, chave, os.path.join(destino, nome))
            baixados += 1
    _log(f"{baixados} arquivo(s) baixado(s) de s3://{bucket}/{prefixo}")

    if not baixados:
        # Buffer vazio NÃO é erro: pode ser rodada em que nenhuma fonte trouxe nada.
        # Mas registrar é importante — buffer sempre vazio é sinal de coleta quebrada.
        return {"ok": True, "aviso": "buffer vazio", "run_id": run_id, "arquivos": 0}

    os.environ["INPUT_DIR"] = destino
    os.environ["RUN_ID"] = run_id
    os.environ.setdefault("GATILHO", "lambda")

    import ingester
    rc = ingester.main()
    return {"ok": rc == 0, "run_id": run_id, "arquivos": baixados}
