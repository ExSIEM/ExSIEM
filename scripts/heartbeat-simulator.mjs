#!/usr/bin/env node
/**
 * Heartbeat simulator for demo cluster nodes.
 * Sends periodic heartbeats via the cluster API so nodes stay "online"
 * in the fleet dashboard during development/demo.
 */

import { readFileSync } from "fs";
import { resolve, dirname } from "path";
import { fileURLToPath } from "url";

const __dirname = dirname(fileURLToPath(import.meta.url));
const CLUSTER_KEY = process.env.CLUSTER_KEY ?? "exsiem-test-cluster-key-2024";
const BASE_URL = process.env.BASE_URL ?? "http://localhost:5000";
const INTERVAL_MS = 30_000;

const DEMO_NODES = [
  { id: "dd96c6f6-f9a6-46d0-8d8d-c2251be1a8fe", name: "exsiem-ingest-01",     baseEps: 2450, peak: 5200,  total: 1250000 },
  { id: "3f1720cb-0514-4420-9ba1-023df57351a5", name: "exsiem-ingest-02",     baseEps: 1875, peak: 4100,  total: 980000  },
  { id: "86f535e2-0ced-474b-9279-fb128c29c133", name: "exsiem-ingest-03",     baseEps: 3100, peak: 6800,  total: 1750000 },
  { id: "dad9d523-8326-4982-a73a-068f5a80696b", name: "exsiem-manager-01",    baseEps: 0,    peak: 100,   total: 5000000 },
  { id: "7133ad37-725b-41f9-a38f-5b2ecf76f71e", name: "exsiem-standalone-01", baseEps: 850,  peak: 2300,  total: 450000  },
];

let tick = 0;

async function sendHeartbeat(node) {
  const jitter = Math.floor((Math.random() - 0.5) * node.baseEps * 0.15);
  const epsCurrent = Math.max(0, node.baseEps + jitter);
  const epsForwardedTotal = node.total + epsCurrent * tick * (INTERVAL_MS / 1000);

  try {
    const res = await fetch(`${BASE_URL}/api/cluster/nodes/heartbeat`, {
      method: "POST",
      headers: {
        "Content-Type": "application/json",
        "x-cluster-key": CLUSTER_KEY,
      },
      body: JSON.stringify({ nodeId: node.id, epsCurrent, epsForwardedTotal }),
    });
    if (!res.ok) {
      const text = await res.text();
      console.error(`[${node.name}] heartbeat failed ${res.status}: ${text}`);
    }
  } catch (err) {
    console.error(`[${node.name}] heartbeat error:`, err.message);
  }
}

async function runHeartbeats() {
  tick++;
  await Promise.all(DEMO_NODES.map(sendHeartbeat));
  console.log(`[heartbeat-sim] tick ${tick} — ${DEMO_NODES.length} nodes refreshed`);
}

console.log(`[heartbeat-sim] Starting — interval=${INTERVAL_MS}ms, target=${BASE_URL}`);
runHeartbeats();
setInterval(runHeartbeats, INTERVAL_MS);
