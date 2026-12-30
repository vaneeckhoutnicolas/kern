# Heimdall ops runbook

This runbook covers incident response for every alert defined in `kern_explorer/monitoring/alerts/kern-alerts.yml`. Each section is reachable directly via the `runbook_url` annotation embedded in each alert.

**Maintainer**: Nicolas Van Eeckhout (founder). **Audience**: anyone on the on-call rotation for a Kern network (devnet, Yggdrasil testnet, Midgard mainnet).

The commands below are written for a Unix shell: PowerShell does not read them as they are.

**General response protocol**:

1. Acknowledge the alert in your paging tool to stop re-paging
2. Open Heimdall `/health` and `/metrics` to confirm the symptom
3. Apply the runbook step-by-step. **Stop at the first fix that resolves the symptom.**
4. Once resolved, record in the incident log: what fired, root cause, what fixed it, what could prevent recurrence
5. If you escalate, hand off the incident log so the next responder doesn't repeat your steps

---

## L1 baseline

### `KernConsensusHaltSuspected`

**Severity**: critical · **Team**: validators

**Symptom**: `kern_chain_head_age_seconds > 30` for at least 1 minute.

**What this means**: the chain head has not advanced for 30+ seconds. Either consensus has stalled or Heimdall lost its view of the chain. Under normal operation, head age stays under 2 seconds.

**Triage in order**:

1. **Is Heimdall the issue, or the chain?** Open `http://heimdall:8800/health`. If `node_reachable: false`, Heimdall lost its node, and says nothing of the chain: confirm the node URL in the `KERN_RPC` env var, and look at the node itself. A node that bounds its reads is reachable. If `same_network` is `false`, `KERN_RPC` leads to a node of another network than the one the index holds: nothing of it is indexed.

2. **Is the indexer stuck while the node is fine?** If `node_reachable: true` and `indexer_lag_blocks > 0` and growing, the chain is advancing but Heimdall is not keeping up. Check Heimdall logs for SQLite errors or RPC timeouts. Restart Heimdall.

3. **Is consensus genuinely halted?** If `node_reachable: true` and `node_head_level` equals `indexed_head_level` and neither is advancing, the chain itself has stalled. Continue to step 4.

4. **Validator check**. `/validators` on Heimdall gives the validators of the next level and their weight, not who is online: ask their operators, or read the peers of a node on its `/chain/health`. Consensus needs more than 2/3 of the weight online to make progress. If validators have dropped, page the validator on-call rotation.

5. **Validator coordination**. If validators are online but consensus still stalls, this is a P0 incident. Convene the validator coordination channel. The most likely cause is a network partition (validators online but not seeing each other) or a software bug triggered on a specific block payload.

6. **Last resort**. If a software bug is suspected and root-cause analysis takes time, prepare a coordinated restart. A validator keeps its data directory and its signing journal ([setup-validator.md](setup-validator.md), Step 13), and nobody restarts without a reason: a node that restarts no longer sees that blocks come dated behind its clock ([running-a-node.md](running-a-node.md), "Common operations"). Document everything.

**Prevention**:
- Maintain ≥ 5 validators for safety margin
- Monitor `kern_chain_head_age_seconds` for slow trends, not just spikes — the `KernConsensusSlow` alert catches early degradation

---

### `KernConsensusSlow`

**Severity**: warning · **Team**: validators

**Symptom**: `kern_chain_head_age_seconds > 5` for at least 5 minutes.

**What this means**: blocks are still being produced but slower than the ~1 s target. May be a precursor to a full halt.

**Triage**:
- Check validator hosts for CPU / network saturation
- Check P2P connectivity between validators (some validators may have lost a peer)
- Check for unusually large blocks

If the issue is one slow validator, ask them to investigate or restart. The chain tolerates < 1/3 of stake being slow or offline; if multiple validators are slow simultaneously, escalate to `KernConsensusHaltSuspected` workflow.

---

### `HeimdallIndexerStuck`

**Severity**: warning · **Team**: ops

**Symptom**: `rate(heimdall_indexed_blocks_total[5m]) == 0` for at least 5 minutes.

**What this means**: Heimdall's indexer has not advanced. The chain may or may not be healthy — this is specifically about Heimdall.

**Triage**:

1. Open `/health`. Is the node reachable?
2. If yes and `indexer_lag_blocks` is large and not shrinking, Heimdall is failing to ingest. Check logs for:
   - SQLite errors (disk full, permissions, WAL file corruption)
   - RPC timeouts (the node is slow to respond to `/chain/block/{level}`)
   - The node bounds its reads: the log says how long the node says to wait, and the indexer waits that long
   - An answer of the node that the indexer refuses: the log says that the answer of the node for a level is not a block of structure version 1, and why. Nothing of it is written, and the indexer asks for that level again
3. Restart Heimdall. It resumes from the last persisted cursor.
4. If the issue persists across restart, the indexer DB may be corrupt. Stop Heimdall, back up `heimdall.sqlite`, delete it, and let the indexer rebuild from genesis. This takes hours for a mature chain — only do it if you have no alternative.

---

## Escalation matrix

| Severity | Action | Escalate to |
|---|---|---|
| `critical` L1 | Page immediately | Validator on-call → Foundation tech lead if not acknowledged in 15 min |
| `warning` any | Acknowledge in standup channel within 4 hours | None unless persists > 24 hours |
| `info` any | Review at the weekly ops standup | None |

---

## Recovery commands

These are the commands you'll run most often during incidents. Adjust paths as appropriate for your deployment.

**Restart Heimdall**:
```bash
docker-compose -f kern_explorer/monitoring/docker/docker-compose.monitoring.yml restart heimdall
# Or systemd: systemctl restart heimdall
```

**Reset Heimdall indexer (last resort, hours of rebuild)**:
```bash
docker-compose -f docker-compose.monitoring.yml stop heimdall
docker volume rm docker_heimdall_data       # adjust name to your compose project
docker-compose -f docker-compose.monitoring.yml up -d heimdall
```

**Tail Heimdall logs**:
```bash
docker-compose -f docker-compose.monitoring.yml logs -f heimdall
```

**Force re-evaluation of all alerts** (clears stuck firing-but-resolved alerts):
```bash
curl -X POST http://prometheus:9090/-/reload
```

**Check which alerts are firing**:
```bash
curl http://prometheus:9090/api/v1/alerts | jq '.data.alerts[] | {name: .labels.alertname, state, severity: .labels.severity}'
```

**Read the storage of a contract**, on the interface of the node:
```bash
curl http://node:8732/chain/contract/kn1... | jq .storage
```

---

## See also

- [`setup-heimdall-operator.md`](setup-heimdall-operator.md) — installation and configuration
- [`heimdall-postgres-migration.md`](heimdall-postgres-migration.md) — when SQLite is no longer enough (Midgard mainnet)
- [`setup-validator.md`](setup-validator.md) — validator-side operations

---

*Founder: Nicolas Van Eeckhout. License: Apache-2.0.*
