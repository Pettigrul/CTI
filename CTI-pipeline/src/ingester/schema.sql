-- =============================================================================
-- Schema da pipeline de CTI (cti_db) — RDS PRÓPRIO, conta AWS separada do ASM.
-- Idempotente: o ingester roda isto a cada execução (CREATE IF NOT EXISTS / ALTER ADD).
--
-- Três camadas:
--   1. EVENTO       — a linha canônica de todo feed (ontologia IntelMQ). Append-only.
--   2. GRAFO        — STIX-lite: entidades e relações (o modelo do OpenCTI, sem o Elastic).
--   3. INVENTÁRIO   — espelho do ASM-recon. É o que torna a correlação um JOIN local.
-- =============================================================================

CREATE SCHEMA IF NOT EXISTS cti;
CREATE EXTENSION IF NOT EXISTS pg_trgm;      -- busca por similaridade (typosquat, nome de ator)

-- ---------------------------------------------------------------------------
-- 0. Procedência
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cti.sources (
  id            SERIAL PRIMARY KEY,
  nome          TEXT NOT NULL UNIQUE,      -- = `name` no feeds.yaml
  missao        TEXT,                      -- ioc_reputation | vuln_intel | brand | adversary
  -- 0-100. Entra no score; NUNCA é portão. Fonte ruim é anotada, não silenciada — o
  -- analista precisa ver que a informação existe e que a fonte é fraca.
  confiabilidade SMALLINT DEFAULT 50 CHECK (confiabilidade BETWEEN 0 AND 100),
  tlp           TEXT DEFAULT 'amber',      -- clear|green|amber|red — governa o EXPORT, não a coleta
  ativo         BOOLEAN DEFAULT TRUE,
  ultima_coleta TIMESTAMPTZ,
  ultimo_erro   TEXT
);

CREATE TABLE IF NOT EXISTS cti.runs (
  run_id      TEXT PRIMARY KEY,
  iniciado_em TIMESTAMPTZ NOT NULL DEFAULT now(),
  terminado_em TIMESTAMPTZ,
  gatilho     TEXT,                        -- schedule|dispatch|webhook
  cadencia    TEXT,                        -- 15m|1h|6h|24h|7d
  fontes_ok   INT DEFAULT 0,
  fontes_erro INT DEFAULT 0,
  n_eventos   INT DEFAULT 0,
  n_novos     INT DEFAULT 0
);

-- ---------------------------------------------------------------------------
-- 1. EVENTO canônico — ontologia de harmonização do IntelMQ
--    Um feed heterogêneo (CSV do abuse.ch, JSON do OTX, RSS) vira SEMPRE esta linha.
--    É o contrato que permite somar 20 fontes sem 20 tabelas.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cti.events (
  id            BIGSERIAL PRIMARY KEY,
  -- Hash do conteúdo semântico do evento (não do JSON cru): mesma ameaça, mesmo hash,
  -- independente de qual feed contou. É o que faz `last_seen` subir em vez de duplicar.
  dedup_hash    TEXT NOT NULL UNIQUE,
  id_source     INT REFERENCES cti.sources(id) ON DELETE SET NULL,
  feed_name     TEXT,
  run_id        TEXT,

  -- tempo (IntelMQ separa os três de propósito: mentir sobre "quando" invalida a análise)
  time_source   TIMESTAMPTZ,               -- quando a FONTE diz que aconteceu
  time_observed TIMESTAMPTZ DEFAULT now(), -- quando NÓS coletamos
  first_seen    TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen     TIMESTAMPTZ NOT NULL DEFAULT now(),
  n_sightings   INT DEFAULT 1,

  -- classificação (taxonomia IntelMQ / RSIT)
  taxonomy      TEXT,                      -- malicious-code | intrusion-attempts | fraud | ...
  cls_type      TEXT,                      -- c2-server | phishing | scanner | infected-system | ...
  cls_identifier TEXT,                     -- família/rótulo: cobaltstrike, grandoreiro, ...

  -- observável principal
  obs_type      TEXT NOT NULL,             -- ip|domain|url|hash-sha256|hash-md5|email|asn|cve|btc|cert
  obs_value     TEXT NOT NULL,

  -- contexto
  confidence    SMALLINT CHECK (confidence BETWEEN 0 AND 100),
  tlp           TEXT DEFAULT 'amber',
  malware_name  TEXT,
  threat_actor  TEXT,
  src_asn       TEXT,
  src_country   CHAR(2),
  descricao     TEXT,
  ref_url       TEXT,

  -- Qual foi a ÚLTIMA rodada que reviu este evento. Sem isto, não dá para responder
  -- "o feed X parou de reportar este C2?" — que é sinal de takedown ou de feed morto.
  last_seen_run TEXT,

  raw           JSONB                      -- o registro original, sempre preservado
);
CREATE INDEX IF NOT EXISTS events_obs_idx      ON cti.events (obs_type, obs_value);
CREATE INDEX IF NOT EXISTS events_lastseen_idx ON cti.events (last_seen DESC);
CREATE INDEX IF NOT EXISTS events_cls_idx      ON cti.events (taxonomy, cls_type);
CREATE INDEX IF NOT EXISTS events_actor_idx    ON cti.events (threat_actor) WHERE threat_actor IS NOT NULL;

-- Observável deduplicado = o NÓ. events é o histórico; observables é o estado atual.
CREATE TABLE IF NOT EXISTS cti.observables (
  id          BIGSERIAL PRIMARY KEY,
  tipo        TEXT NOT NULL,
  valor       TEXT NOT NULL,
  first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
  n_fontes    INT DEFAULT 1,               -- corroboração: N fontes independentes > 1 fonte forte
  score       SMALLINT DEFAULT 0,          -- reputação agregada COM decay (feeds.yaml: decay_days)
  -- GreyNoise e afins ABATEM o score (role: DESSCORING). Scanner de massa não é ameaça
  -- direcionada. Marca-se, não se apaga: o mesmo IP pode virar C2 amanhã.
  benigno     BOOLEAN DEFAULT FALSE,
  benigno_motivo TEXT,
  UNIQUE (tipo, valor)
);
CREATE INDEX IF NOT EXISTS observables_score_idx ON cti.observables (score DESC) WHERE NOT benigno;

-- ---------------------------------------------------------------------------
-- 2. GRAFO STIX-lite — o modelo do OpenCTI em forma relacional
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cti.entities (
  id          BIGSERIAL PRIMARY KEY,
  stix_type   TEXT NOT NULL,               -- threat-actor|intrusion-set|malware|campaign|tool|
                                           -- attack-pattern|vulnerability|identity|report
  nome        TEXT NOT NULL,
  aliases     TEXT[] DEFAULT '{}',
  descricao   TEXT,
  first_seen  TIMESTAMPTZ,
  last_seen   TIMESTAMPTZ,
  confidence  SMALLINT DEFAULT 50,
  -- setor/país que o ator historicamente ataca — casa com profile.yaml (org.sector/country)
  setores_alvo TEXT[] DEFAULT '{}',
  paises_alvo  TEXT[] DEFAULT '{}',
  refs        JSONB,
  criado_em   TIMESTAMPTZ DEFAULT now(),
  UNIQUE (stix_type, nome)
);
CREATE INDEX IF NOT EXISTS entities_nome_trgm ON cti.entities USING gin (nome gin_trgm_ops);

CREATE TABLE IF NOT EXISTS cti.relationships (
  id           BIGSERIAL PRIMARY KEY,
  id_origem    BIGINT NOT NULL REFERENCES cti.entities(id) ON DELETE CASCADE,
  tipo         TEXT NOT NULL,              -- uses|targets|attributed-to|variant-of|indicates|...
  id_destino   BIGINT NOT NULL REFERENCES cti.entities(id) ON DELETE CASCADE,
  confidence   SMALLINT DEFAULT 50,
  first_seen   TIMESTAMPTZ DEFAULT now(),
  last_seen    TIMESTAMPTZ DEFAULT now(),
  fonte        TEXT,
  UNIQUE (id_origem, tipo, id_destino)
);

-- Liga observável → entidade (o "indicates" do STIX, aqui direto para não inflar o grafo)
CREATE TABLE IF NOT EXISTS cti.observable_entity (
  id_observable BIGINT NOT NULL REFERENCES cti.observables(id) ON DELETE CASCADE,
  id_entity     BIGINT NOT NULL REFERENCES cti.entities(id) ON DELETE CASCADE,
  fonte         TEXT,
  first_seen    TIMESTAMPTZ DEFAULT now(),
  PRIMARY KEY (id_observable, id_entity)
);

-- MITRE ATT&CK
CREATE TABLE IF NOT EXISTS cti.attack_techniques (
  tech_id     TEXT PRIMARY KEY,            -- T1566.001
  nome        TEXT NOT NULL,
  tatica      TEXT,
  descricao   TEXT,
  plataformas TEXT[],
  atualizado_em TIMESTAMPTZ DEFAULT now()
);
CREATE TABLE IF NOT EXISTS cti.entity_techniques (
  id_entity  BIGINT NOT NULL REFERENCES cti.entities(id) ON DELETE CASCADE,
  tech_id    TEXT NOT NULL REFERENCES cti.attack_techniques(tech_id) ON DELETE CASCADE,
  fonte      TEXT,
  first_seen TIMESTAMPTZ DEFAULT now(),
  PRIMARY KEY (id_entity, tech_id)
);

-- ---------------------------------------------------------------------------
-- 3. MISSÕES — tabelas especializadas (o que não cabe no evento genérico)
-- ---------------------------------------------------------------------------

-- Vuln intel. O CPE é a chave que casa com a tech do ASM.
CREATE TABLE IF NOT EXISTS cti.vulns (
  cve           TEXT PRIMARY KEY,
  descricao     TEXT,
  cvss          NUMERIC(3,1),
  cvss_vector   TEXT,
  epss          NUMERIC(6,5),              -- probabilidade de exploração em 30 dias
  epss_percentil NUMERIC(6,5),
  kev           BOOLEAN DEFAULT FALSE,     -- CISA Known Exploited Vulnerabilities
  kev_added     DATE,
  kev_due_date  DATE,
  kev_ransomware BOOLEAN DEFAULT FALSE,
  published     TIMESTAMPTZ,
  modified      TIMESTAMPTZ,
  cpes          TEXT[] DEFAULT '{}',
  refs          JSONB,
  atualizado_em TIMESTAMPTZ DEFAULT now()
);
CREATE INDEX IF NOT EXISTS vulns_kev_idx  ON cti.vulns (kev) WHERE kev;
CREATE INDEX IF NOT EXISTS vulns_epss_idx ON cti.vulns (epss DESC NULLS LAST);
CREATE INDEX IF NOT EXISTS vulns_cpes_idx ON cti.vulns USING gin (cpes);

-- Marca / vazamento / typosquat
CREATE TABLE IF NOT EXISTS cti.brand_alerts (
  id          BIGSERIAL PRIMARY KEY,
  tipo        TEXT NOT NULL,               -- typosquat|leak|stealer|paste|cert|mention
  marca       TEXT,
  valor       TEXT NOT NULL,               -- domínio, e-mail, URL do paste...
  -- Um typosquat REGISTRADO e parado é inventário; um que RESOLVE e tem MX/cert é ameaça.
  resolve     BOOLEAN,
  tem_mx      BOOLEAN,
  tem_cert    BOOLEAN,
  detalhe     JSONB,
  fonte       TEXT,
  first_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen   TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (tipo, valor)
);
CREATE INDEX IF NOT EXISTS brand_tipo_idx ON cti.brand_alerts (tipo, last_seen DESC);

-- Ransomware (vítimas públicas — sinal de atividade do grupo no seu setor/país)
CREATE TABLE IF NOT EXISTS cti.ransomware_victims (
  id            BIGSERIAL PRIMARY KEY,
  grupo         TEXT NOT NULL,
  vitima        TEXT NOT NULL,
  dominio       TEXT,
  setor         TEXT,
  pais          CHAR(2),
  publicado_em  TIMESTAMPTZ,
  url           TEXT,
  first_seen    TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (grupo, vitima, publicado_em)
);
CREATE INDEX IF NOT EXISTS ransom_setor_idx ON cti.ransomware_victims (setor, publicado_em DESC);

-- Relatórios (entrada da extração por IA)
CREATE TABLE IF NOT EXISTS cti.reports (
  id           BIGSERIAL PRIMARY KEY,
  titulo       TEXT NOT NULL,
  url          TEXT UNIQUE,
  fonte        TEXT,
  publicado_em TIMESTAMPTZ,
  resumo       TEXT,
  -- Hash do corpo: só re-extrai quando o texto MUDA (change-detection, padrão do ASM).
  corpo_sig    TEXT,
  extraido_em  TIMESTAMPTZ,
  first_seen   TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- ---------------------------------------------------------------------------
-- 4. INVENTÁRIO — espelho do pacote publicado em bVtron/ASM-recon.
--    NÃO é FDW nem replicação: é import de artefato. O ASM continua em outra conta,
--    outro RDS, sem saber que este projeto existe.
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cti.assets (
  id          BIGSERIAL PRIMARY KEY,
  alvo        TEXT NOT NULL,               -- domínio-raiz (= targets/<alvo>/ no ASM-recon)
  host        TEXT NOT NULL,               -- subdomínio
  status      INT,
  servidor    TEXT,
  titulo      TEXT,
  o_que_e     TEXT,                        -- resumo da IA do ASM
  ips         TEXT[] DEFAULT '{}',
  origem      BOOLEAN DEFAULT FALSE,       -- IP de origem atrás do CDN (origem.json)
  importado_em TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (alvo, host)
);
CREATE INDEX IF NOT EXISTS assets_host_idx ON cti.assets (host);

-- hosts.csv traz tech como "Nginx:1.18.0,PHP:7.4". Aqui vira linha, com vendor/produto/versão
-- separados — é assim que casa com o CPE do NVD.
CREATE TABLE IF NOT EXISTS cti.asset_tech (
  id         BIGSERIAL PRIMARY KEY,
  id_asset   BIGINT NOT NULL REFERENCES cti.assets(id) ON DELETE CASCADE,
  produto    TEXT NOT NULL,                -- normalizado minúsculo: "nginx"
  versao     TEXT,                         -- "1.18.0" ou NULL quando o httpx não detectou
  bruto      TEXT,                         -- o que o httpx devolveu, preservado
  UNIQUE (id_asset, produto, versao)
);
CREATE INDEX IF NOT EXISTS asset_tech_prod_idx ON cti.asset_tech (produto);

-- CVE leads que o ASM já levantou (passivo, não confirmado). Entra como sinal de
-- corroboração — não como verdade.
CREATE TABLE IF NOT EXISTS cti.asset_cve_lead (
  id        BIGSERIAL PRIMARY KEY,
  id_asset  BIGINT REFERENCES cti.assets(id) ON DELETE CASCADE,
  host      TEXT,
  cve       TEXT NOT NULL,
  fonte     TEXT,
  ip        TEXT,
  UNIQUE (host, cve)
);

CREATE TABLE IF NOT EXISTS cti.asset_exposure (
  id        BIGSERIAL PRIMARY KEY,
  alvo      TEXT,
  host      TEXT,
  tipo      TEXT NOT NULL,
  chave     TEXT NOT NULL,
  detalhe   JSONB,
  UNIQUE (tipo, chave)
);

-- ---------------------------------------------------------------------------
-- 5. CORRELAÇÃO e RELEVÂNCIA — o produto final da pipeline
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS cti.correlations (
  id         BIGSERIAL PRIMARY KEY,
  -- por que isto me diz respeito
  tipo       TEXT NOT NULL,     -- cve_x_tech | ioc_x_meu_ip | typosquat_x_marca |
                                -- ransomware_x_setor | ator_x_setor | leak_x_dominio
  cti_ref    TEXT NOT NULL,     -- CVE-2024-1234 | 1.2.3.4 | LockBit ...
  asset_ref  TEXT,              -- host/IP/marca do MEU lado
  motivo     TEXT NOT NULL,     -- frase legível: por que casou (auditável, sem LLM)
  score      SMALLINT NOT NULL CHECK (score BETWEEN 0 AND 100),
  id_pir     TEXT,              -- PIR-1..PIR-6 (config/pirs.yaml)
  first_seen TIMESTAMPTZ NOT NULL DEFAULT now(),
  last_seen  TIMESTAMPTZ NOT NULL DEFAULT now(),
  notificado BOOLEAN DEFAULT FALSE,
  UNIQUE (tipo, cti_ref, asset_ref)
);
CREATE INDEX IF NOT EXISTS correl_score_idx ON cti.correlations (score DESC, last_seen DESC);
CREATE INDEX IF NOT EXISTS correl_pir_idx   ON cti.correlations (id_pir);

-- Anotação da IA. Camada ADITIVA: linha AUSENTE = a IA não rodou, não que o item é irrelevante.
-- Nenhum consumidor pode usar isto para ESCONDER registro — só para ordenar (invariante do ASM).
CREATE TABLE IF NOT EXISTS cti.relevance (
  id           BIGSERIAL PRIMARY KEY,
  ref_tipo     TEXT NOT NULL,   -- correlation | event | vuln | report | brand_alert
  ref_id       TEXT NOT NULL,
  score        SMALLINT CHECK (score BETWEEN 0 AND 100),
  justificativa TEXT,
  acao_sugerida TEXT,
  modelo       TEXT,
  via_fallback BOOLEAN DEFAULT FALSE,
  criado_em    TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (ref_tipo, ref_id)
);

-- ---------------------------------------------------------------------------
-- 6. VIEWS dos PIRs — cada uma é um painel no Grafana e uma regra de alerta
-- ---------------------------------------------------------------------------

-- PIR-1: vuln explorada ativamente atingindo tecnologia exposta nossa
CREATE OR REPLACE VIEW cti.v_pir_vuln_exposta AS
SELECT c.id, c.cti_ref AS cve, c.asset_ref AS host, c.motivo, c.score,
       v.cvss, v.epss, v.kev, v.kev_due_date, v.kev_ransomware, v.descricao,
       r.score AS score_ia, r.justificativa, r.acao_sugerida,
       c.first_seen, c.last_seen
FROM cti.correlations c
JOIN cti.vulns v ON v.cve = c.cti_ref
LEFT JOIN cti.relevance r ON r.ref_tipo = 'correlation' AND r.ref_id = c.id::text
WHERE c.tipo = 'cve_x_tech'
ORDER BY v.kev DESC, c.score DESC, v.epss DESC NULLS LAST;

-- PIR-2: typosquat VIVO (registrado-e-parado fica no banco, fora do painel)
CREATE OR REPLACE VIEW cti.v_pir_typosquat_vivo AS
SELECT b.id, b.marca, b.valor AS dominio, b.resolve, b.tem_mx, b.tem_cert,
       b.detalhe, b.first_seen, b.last_seen,
       r.score AS score_ia, r.justificativa
FROM cti.brand_alerts b
LEFT JOIN cti.relevance r ON r.ref_tipo = 'brand_alert' AND r.ref_id = b.id::text
WHERE b.tipo = 'typosquat' AND b.resolve AND (b.tem_mx OR b.tem_cert)
ORDER BY b.first_seen DESC;

-- PIR-3: credencial / dado nosso em vazamento
CREATE OR REPLACE VIEW cti.v_pir_credencial_vazada AS
SELECT b.id, b.tipo, b.valor, b.detalhe, b.fonte, b.first_seen, b.last_seen
FROM cti.brand_alerts b
WHERE b.tipo IN ('leak', 'stealer', 'paste')
ORDER BY b.first_seen DESC;

-- PIR-4: ransomware ativo no nosso setor/país
CREATE OR REPLACE VIEW cti.v_pir_ransomware_setor AS
SELECT rv.grupo, rv.vitima, rv.setor, rv.pais, rv.publicado_em, rv.url,
       c.score, c.motivo
FROM cti.ransomware_victims rv
LEFT JOIN cti.correlations c
       ON c.tipo = 'ransomware_x_setor' AND c.cti_ref = rv.grupo
ORDER BY rv.publicado_em DESC;

-- PIR-5: IOC apontando pra infraestrutura nossa (isto é incidente, não intel)
CREATE OR REPLACE VIEW cti.v_pir_ioc_proprio AS
SELECT c.id, c.cti_ref AS ioc, c.asset_ref AS ativo, c.motivo, c.score,
       o.tipo, o.n_fontes, o.score AS score_reputacao, o.benigno, o.benigno_motivo,
       c.first_seen, c.last_seen
FROM cti.correlations c
LEFT JOIN cti.observables o ON o.valor = c.cti_ref
WHERE c.tipo = 'ioc_x_meu_ip'
ORDER BY c.score DESC, c.last_seen DESC;

-- PIR-6: TTP emergente entre atores relevantes
CREATE OR REPLACE VIEW cti.v_pir_ttp_emergente AS
SELECT t.tech_id, t.nome, t.tatica,
       count(DISTINCT et.id_entity) AS n_atores,
       array_agg(DISTINCT e.nome) AS atores,
       max(et.first_seen) AS visto_em
FROM cti.entity_techniques et
JOIN cti.attack_techniques t ON t.tech_id = et.tech_id
JOIN cti.entities e ON e.id = et.id_entity
GROUP BY t.tech_id, t.nome, t.tatica
ORDER BY max(et.first_seen) DESC;

-- Visão de saúde da coleta (feed morto é o modo de falha silencioso do CTI:
-- ninguém percebe que parou de chegar dado, só que "anda calmo").
CREATE OR REPLACE VIEW cti.v_saude_fontes AS
SELECT s.nome, s.missao, s.confiabilidade, s.ativo, s.ultima_coleta, s.ultimo_erro,
       now() - s.ultima_coleta AS atraso,
       (SELECT count(*) FROM cti.events e WHERE e.id_source = s.id
          AND e.time_observed > now() - interval '7 days') AS eventos_7d
FROM cti.sources s
ORDER BY s.ultima_coleta NULLS FIRST;
