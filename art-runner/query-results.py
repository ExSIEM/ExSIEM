#!/usr/bin/env python3
"""
query-results.py — Query ExSIEM PostgreSQL for alerts fired by ART tests.
"""
import os, sys, json, time
import psycopg2
import psycopg2.extras

DB_HOST = os.environ.get("DB_HOST", "db")
DB_USER = os.environ.get("DB_USER", "exsiem")
DB_PASS = os.environ.get("DB_PASS", "arttest123")
DB_NAME = os.environ.get("DB_NAME", "exsiem_db")

def connect(retries=15):
    for i in range(retries):
        try:
            return psycopg2.connect(
                host=DB_HOST, user=DB_USER, password=DB_PASS,
                dbname=DB_NAME, connect_timeout=5
            )
        except Exception as e:
            if i < retries - 1:
                time.sleep(2)
            else:
                raise

def main():
    print("\n" + "═"*68)
    print("  QUERYING ExSIEM DATABASE FOR FIRED ALERTS")
    print("═"*68)

    conn = connect()
    cur = conn.cursor(cursor_factory=psycopg2.extras.RealDictCursor)

    # Wait up to 30s for the pipeline to process ingested logs
    print("  Waiting 15s for realtime pipeline to process logs...")
    time.sleep(15)

    # Total alerts fired in this session
    cur.execute("SELECT COUNT(*) as total FROM alerts WHERE created_at > NOW() - INTERVAL '10 minutes'")
    total = cur.fetchone()["total"]
    print(f"\n  Alerts fired in last 10 minutes: {total}")

    # Alerts by severity
    cur.execute("""
        SELECT severity, COUNT(*) as cnt
        FROM alerts
        WHERE created_at > NOW() - INTERVAL '10 minutes'
        GROUP BY severity
        ORDER BY CASE severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END
    """)
    rows = cur.fetchall()
    if rows:
        print("\n  Breakdown by severity:")
        for r in rows:
            bar = "█" * min(int(r["cnt"]), 40)
            print(f"    {r['severity']:<10} {r['cnt']:>4}  {bar}")

    # Individual alerts
    cur.execute("""
        SELECT a.title, a.severity, a.description, a.created_at,
               cr.name as rule_name, cr.mitre_technique_ids
        FROM alerts a
        LEFT JOIN correlation_rules cr ON cr.id = a.correlation_rule_id
        WHERE a.created_at > NOW() - INTERVAL '10 minutes'
        ORDER BY
          CASE a.severity WHEN 'critical' THEN 1 WHEN 'high' THEN 2 WHEN 'medium' THEN 3 ELSE 4 END,
          a.created_at DESC
        LIMIT 100
    """)
    alerts = cur.fetchall()

    if alerts:
        print(f"\n  Fired Alerts (up to 100):")
        print(f"  {'SEVERITY':<10} {'RULE':<45} {'MITRE'}")
        print(f"  {'─'*10} {'─'*45} {'─'*15}")
        seen_rules = set()
        for a in alerts:
            rule = (a.get("rule_name") or a.get("title") or "Unknown")[:44]
            sev = (a.get("severity") or "?")
            mitre = ",".join(a.get("mitre_technique_ids") or [])[:15] or "-"
            icon = {"critical": "🔴", "high": "🟠", "medium": "🟡", "low": "🟢"}.get(sev, "⚪")
            print(f"  {icon} {sev:<9} {rule:<45} {mitre}")
            seen_rules.add(rule)
        print(f"\n  Unique rules triggered: {len(seen_rules)}")
    else:
        print("\n  ⚠  No alerts fired — check syslog was received (pipeline may need more time)")

    # Rules that NEVER fired (coverage gaps from our test)
    cur.execute("""
        SELECT name, mitre_technique_ids
        FROM correlation_rules
        WHERE is_enabled = true
          AND (last_triggered IS NULL OR last_triggered < NOW() - INTERVAL '10 minutes')
        ORDER BY name
        LIMIT 20
    """)
    never_fired = cur.fetchall()

    cur.execute("SELECT COUNT(*) as c FROM correlation_rules WHERE is_enabled = true")
    total_rules = cur.fetchone()["c"]

    print(f"\n  Total enabled rules:  {total_rules}")
    print(f"  Rules that fired:     {len(set(a.get('rule_name') or '' for a in alerts))}")
    print(f"  Coverage rate:        {len(set(a.get('rule_name') or '' for a in alerts))/max(total_rules,1)*100:.1f}%")

    # Logs ingested
    cur.execute("SELECT COUNT(*) as c FROM security_logs WHERE timestamp > NOW() - INTERVAL '10 minutes'")
    logs_ingested = cur.fetchone()["c"]
    print(f"\n  Log lines ingested:   {logs_ingested}")

    print("\n" + "═"*68)
    print("  COMPLETE — results saved to /results/atomic-results.jsonl")
    print("═"*68 + "\n")

    # Write summary JSON
    summary = {
        "total_alerts": total,
        "logs_ingested": logs_ingested,
        "total_rules": total_rules,
        "alerts": [dict(a) for a in alerts],
    }
    with open("/results/summary.json", "w") as f:
        json.dump(summary, f, indent=2, default=str)

    conn.close()
    return 0 if total > 0 else 1

if __name__ == "__main__":
    sys.exit(main())
