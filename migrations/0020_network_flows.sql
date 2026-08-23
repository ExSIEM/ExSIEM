-- NetFlow / IPFIX flow store (Build 50 audit, B50-UI-001).
--
-- network_flows used to be defined inline in server/netflowCollector.ts with a
-- best-effort boot-time CREATE TABLE that only ran once the UDP collector
-- started — so a clean install had no network_flows relation and every
-- /api/netflow endpoint returned HTTP 500. The table is now declared in
-- shared/schema.ts (so drizzle-kit push creates it on fresh installs); this
-- migration covers already-deployed databases upgrading through the
-- supplemental-SQL path. Idempotent by IF NOT EXISTS throughout.

CREATE TABLE IF NOT EXISTS network_flows (
  id              varchar PRIMARY KEY DEFAULT gen_random_uuid(),
  tenant_id       varchar,
  collector_ip    text NOT NULL,
  src_ip          text NOT NULL,
  dst_ip          text NOT NULL,
  src_port        integer DEFAULT 0,
  dst_port        integer DEFAULT 0,
  protocol        integer DEFAULT 0,
  protocol_name   text DEFAULT 'OTHER',
  bytes           bigint DEFAULT 0,
  packets         bigint DEFAULT 0,
  duration_ms     integer DEFAULT 0,
  tcp_flags       integer DEFAULT 0,
  tos             integer DEFAULT 0,
  src_asn         integer DEFAULT 0,
  dst_asn         integer DEFAULT 0,
  flow_version    integer DEFAULT 5,
  flow_direction  text DEFAULT 'unknown',
  threat_score    real DEFAULT 0,
  is_anomalous    boolean DEFAULT false,
  tags            jsonb DEFAULT '[]'::jsonb,
  flow_start_at   timestamp,
  flow_end_at     timestamp,
  created_at      timestamp DEFAULT now()
);

CREATE INDEX IF NOT EXISTS idx_network_flows_tenant    ON network_flows(tenant_id);
CREATE INDEX IF NOT EXISTS idx_network_flows_src_ip    ON network_flows(src_ip);
CREATE INDEX IF NOT EXISTS idx_network_flows_dst_ip    ON network_flows(dst_ip);
CREATE INDEX IF NOT EXISTS idx_network_flows_anomalous ON network_flows(is_anomalous);
CREATE INDEX IF NOT EXISTS idx_network_flows_created   ON network_flows(created_at);
