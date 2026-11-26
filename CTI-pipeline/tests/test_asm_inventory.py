"""O parser do pacote do ASM-recon. Se ele erra, a correlação inteira erra em silêncio."""
import os
import sys
import json
import tempfile

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src", "collect"))
import asm_inventory as A


def test_parse_tech_separa_produto_e_versao():
    # É o que permite casar com o CPE do NVD.
    assert A.parse_tech("Nginx:1.18.0") == ("nginx", "1.18.0")
    assert A.parse_tech("PHP") == ("php", None)
    assert A.parse_tech("Apache HTTP Server:2.4.52") == ("apache http server", "2.4.52")
    assert A.parse_tech("") == (None, None)


def _pacote(dirbase):
    alvo = os.path.join(dirbase, "exemplo.com")
    os.makedirs(alvo)
    with open(os.path.join(alvo, "hosts.csv"), "w", encoding="utf-8") as f:
        f.write("subdominio,status,servidor,titulo,tech,o_que_e_ia\n")
        f.write("www.exemplo.com,200,nginx,Home,\"Nginx:1.18.0,PHP\",Portal público\n")
    with open(os.path.join(alvo, "subdomains.txt"), "w", encoding="utf-8") as f:
        f.write("www.exemplo.com\nvpn.exemplo.com\n")
    with open(os.path.join(alvo, "cve-leads.json"), "w", encoding="utf-8") as f:
        json.dump([{"_host": "www.exemplo.com", "cve": "cve-2024-1234", "fonte": "shodan"}], f)
    with open(os.path.join(alvo, "origem.json"), "w", encoding="utf-8") as f:
        json.dump([{"ip": "10.0.0.1", "verified": True, "serves": "www.exemplo.com"},
                   {"ip": "10.0.0.2", "verified": False}], f)
    return alvo


def test_parse_target_completo():
    with tempfile.TemporaryDirectory() as d:
        alvo = _pacote(d)
        inv = A.parse_target(alvo, "exemplo.com")

        hosts = {a["host"] for a in inv["assets"]}
        # host sem resposta HTTP também entra: inventário incompleto é pior que host morto
        assert hosts == {"www.exemplo.com", "vpn.exemplo.com"}

        techs = {(t["produto"], t["versao"]) for t in inv["tech"]}
        assert techs == {("nginx", "1.18.0"), ("php", None)}

        assert inv["cve_leads"][0]["cve"] == "CVE-2024-1234"   # normalizado para maiúsculo

        www = next(a for a in inv["assets"] if a["host"] == "www.exemplo.com")
        assert www["origem"] is True and www["ips"] == ["10.0.0.1"]  # só a origem VERIFICADA


def test_pacote_vazio_nao_explode():
    with tempfile.TemporaryDirectory() as d:
        inv = A.parse_target(d, "nada.com")
        assert inv == {"assets": [], "tech": [], "cve_leads": [], "exposures": []}
