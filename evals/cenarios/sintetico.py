"""Blocos comuns dos geradores de cenário sintético (ADR 0021 §2).

Tudo fictício: banco `Banco Exemplo`, domínio `banco-exemplo.example`, AD `BEX`, IPs de documentação (RFC 5737:
192.0.2.0/24 interno, 198.51.100.0/24 e 203.0.113.0/24 externos). Nenhum marcador de geração vai para os registros
(nada de `SIMULATION`, `event_host_uuid` ou rótulo de ataque): o gabarito fica só em `evals/gabaritos/`.

Determinismo: toda aleatoriedade vem de um `random.Random(semente)` passado explicitamente; a saída é JSONL com chaves
ordenadas e `\n`, então a mesma semente gera os mesmos bytes (NF-04).
"""
import base64
import hashlib
import json
import random
from datetime import datetime, timedelta, timezone
from pathlib import Path

DOMINIO = "banco-exemplo.example"
AD = "BEX"
FQDN = f"bex.{DOMINIO}"
UTC = timezone.utc


def t0(iso):
    return datetime.fromisoformat(iso.replace("Z", "+00:00")).astimezone(UTC)


def iso(d, ms=True):
    s = d.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%S.%f")
    return (s[:-3] if ms else s[:-7]) + "Z"


def guid(rng):
    h = "%032x" % rng.getrandbits(128)
    return "{%s-%s-%s-%s-%s}" % (h[:8], h[8:12], h[12:16], h[16:20], h[20:])


def logon_id(rng):
    return hex(rng.randrange(0x100000, 0xFFFFFF))


def zeek_uid(rng):
    alfa = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
    return "C" + "".join(rng.choice(alfa) for _ in range(17))


def ps_enc(texto):
    return base64.b64encode(texto.encode("utf-16-le")).decode()


class Saida:
    """Acumula registros por arquivo e escreve JSONL canônico, ordenado pelo relógio de cada fonte."""

    def __init__(self):
        self.arquivos = {}

    def add(self, arquivo, ts, reg):
        self.arquivos.setdefault(arquivo, []).append((ts, len(self.arquivos.get(arquivo, [])), reg))

    def escrever(self, destino):
        destino = Path(destino)
        destino.mkdir(parents=True, exist_ok=True)
        manifesto = {}
        for nome in sorted(self.arquivos):
            regs = sorted(self.arquivos[nome], key=lambda x: (x[0], x[1]))
            texto = "".join(json.dumps(r, sort_keys=True, ensure_ascii=False) + "\n" for _, _, r in regs)
            (destino / nome).write_text(texto, encoding="utf-8")
            manifesto[nome] = {"registros": len(regs), "sha256": hashlib.sha256(texto.encode()).hexdigest()}
        return manifesto


# ------------------------------------------------------------------ Winlogbeat (Sysmon + Security)

class Windows:
    def __init__(self, saida, rng, arquivo="winlogbeat.jsonl"):
        self.s, self.rng, self.arq = saida, rng, arquivo
        self.rec = 1000

    def _base(self, ts, host, canal, eid, dados, provider):
        self.rec += 1
        reg = {"@timestamp": iso(ts), "agent": {"type": "winlogbeat", "version": "8.15.0"},
               "event": {"code": str(eid), "provider": provider},
               "host": {"name": host},
               "winlog": {"channel": canal, "computer_name": f"{host.upper()}.{FQDN}", "event_id": eid,
                          "record_id": self.rec, "provider_name": provider, "event_data": dados}}
        self.s.add(self.arq, ts, reg)
        return reg

    def sysmon(self, ts, host, eid, **dados):
        dados.setdefault("UtcTime", ts.strftime("%Y-%m-%d %H:%M:%S.%f")[:-3])
        return self._base(ts, host, "Microsoft-Windows-Sysmon/Operational", eid, dados,
                          "Microsoft-Windows-Sysmon")

    def sec(self, ts, host, eid, **dados):
        return self._base(ts, host, "Security", eid, dados, "Microsoft-Windows-Security-Auditing")

    # atalhos
    def proc(self, ts, host, usuario, imagem, linha, guid_, pid, pai_guid, pai_img, logon, pai_linha=""):
        return self.sysmon(ts, host, 1, Image=imagem, CommandLine=linha, ProcessGuid=guid_, ProcessId=str(pid),
                           ParentProcessGuid=pai_guid, ParentImage=pai_img, ParentCommandLine=pai_linha,
                           User=usuario, LogonId=logon, IntegrityLevel="Medium",
                           Hashes="SHA256=" + hashlib.sha256(imagem.lower().encode()).hexdigest().upper())

    def conexao(self, ts, host, usuario, imagem, guid_, pid, src, dst, porta, sport=None):
        return self.sysmon(ts, host, 3, Image=imagem, ProcessGuid=guid_, ProcessId=str(pid), User=usuario,
                           Protocol="tcp", Initiated="true", SourceIp=src,
                           SourcePort=str(sport or self.rng.randrange(49152, 65535)), DestinationIp=dst,
                           DestinationPort=str(porta))

    def dns(self, ts, host, usuario, imagem, guid_, pid, nome, resp):
        return self.sysmon(ts, host, 22, Image=imagem, ProcessGuid=guid_, ProcessId=str(pid), User=usuario,
                           QueryName=nome, QueryStatus="0", QueryResults=f"::ffff:{resp};")

    def logon(self, ts, host, usuario, tipo, lid, ip="-", lguid="{00000000-0000-0000-0000-000000000000}",
              pacote="Kerberos", dominio=AD, estacao="-"):
        return self.sec(ts, host, 4624, TargetUserName=usuario, TargetDomainName=dominio, TargetLogonId=lid,
                        LogonType=str(tipo), IpAddress=ip, IpPort="0" if ip == "-" else str(self.rng.randrange(49152, 65535)),
                        LogonGuid=lguid, AuthenticationPackageName=pacote, WorkstationName=estacao,
                        LogonProcessName="Kerberos" if pacote == "Kerberos" else "NtLmSsp",
                        SubjectUserName="-", SubjectLogonId="0x0")

    def logoff(self, ts, host, usuario, lid, tipo):
        return self.sec(ts, host, 4634, TargetUserName=usuario, TargetDomainName=AD, TargetLogonId=lid,
                        LogonType=str(tipo))
