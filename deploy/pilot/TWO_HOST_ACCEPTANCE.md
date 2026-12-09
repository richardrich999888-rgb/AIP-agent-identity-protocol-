# Two-host acceptance: collector on a different host (Sniffer Dog S2)

`two_host_acceptance.sh` runs the real `aip-probe` on the observed agent
host (A) and the real `aip-collector` on a second host (B), then verifies
the collector's archives offline on A from B's public key alone. It is the
two-host form of `validation/pilot_e2e/run.sh`, which runs the same daemons
on one host.

**Status: not yet run on two hosts.** This environment has one machine;
another process, container or network namespace on it is not a second host,
and the script refuses one (below). Running it needs a second Linux host the
owner provides. See `docs/sniffer/LOOP_PROGRESS.md`, S2.

## What you need

| | Host A (agent host) | Host B (collector host) |
|---|---|---|
| Role | observed host: probe + workload; runs the script | holds the only evidence key |
| OS | Linux with tracefs and the `sched`, `sock:inet_sock_set_state`, `sock:sock_send_length` tracepoints (kernel 6.4+ for the last) | Linux, same CPU architecture as A (the script copies A's build; otherwise build on B, see below) |
| Privilege | root (CAP_PERFMON + CAP_NET_ADMIN for the sensors) | an SSH account that can run a process and listen on the chosen port; root not needed |
| Software | Rust toolchain (the repository's pinned version), Python 3, git checkout of this repository | Python 3, `sha256sum`, `base64`, `mktemp` |
| Clock | chrony per `chrony-cert-in.conf` | chrony per `chrony-cert-in.conf`; the collector refuses to start unsynchronised |
| Network | reaches B on TCP `<port>` | accepts TCP `<port>` from A; reachable by SSH from A |

The two hosts must differ in kernel boot (`/proc/sys/kernel/random/boot_id`)
and installation (`/etc/machine-id`). A cloned VM image must have its
machine id regenerated (`systemd-machine-id-setup` after removing
`/etc/machine-id`), or the run refuses.

## Run

On host A, as root, from the repository root:

```bash
# key-based SSH from A to B, no prompt (BatchMode)
ssh -o BatchMode=yes collector@10.0.0.2 true
COLLECTOR_SSH=collector@10.0.0.2 COLLECTOR_ENDPOINT=10.0.0.2:8443 \
  deploy/pilot/two_host_acceptance.sh validation/two_host/results/run8-two-host
```

Exit 0 and `PASSED: collector on a different host` only if every check
below held. The output directory is sealed with `SHA256SUMS`; check it with
`(cd <dir> && sha256sum -c SHA256SUMS)`.

## What the script checks, in order

1. **Two hosts.** Boot id and machine id differ (`two_host_check.py
   distinct`); the endpoint A dials is neither loopback nor one of A's
   addresses (`endpoint`). Either failing stops the run.
2. The `aip-collector` binary on B is byte-identical to A's release build
   (SHA-256 on both sides, recorded in `environment.txt`).
3. The probe on A connects to B over the authenticated, confidential
   transport (Noise NK, B's static key pinned).
4. After a real workload on A (execs and TCP sends), B signs a new health
   record.
5. **Key custody.** The passphrase is generated on B and the wrapped
   collector key exists only on B; A holds only the probe's transport key,
   which is deleted at the end.
6. **Offline verification on A.** `aip-observe-verify` (a separate process)
   is given the fetched batch and health archives and B's published
   `observer.pub`, nothing else: `VERIFIED`. A copy with one record deleted
   from the middle: `NOT VERIFIED`.
7. **Observed on A, signed on B.** Every pidfd-bound process in the signed
   archive carries A's boot id; none carries B's (`two_host_check.py
   archive`).

## What a pass establishes, and what it does not

Establishes: observations made on host A were signed by a key that was
generated on, and never left, host B, and an auditor holding only B's
public key accepts the archive and refuses an edited one.

Does not establish:
- **Independent administration.** If one team administers both hosts, a
  root attacker on A who also controls B defeats the separation. Record who
  administers B in the result (e.g. a `ADMINISTRATION.txt` signed off per
  `DPO_SIGNOFF_TEMPLATE.md`); the script cannot check it.
- **Hardware-bound keys.** The collector key is wrapped with a passphrase
  file on B (software custody). HSM custody is `HSM_CUSTODY.md`, separate.
- **The moat verdicts.** This run proves where evidence is signed. It does
  not run the decision point or the reconciler; the moat sets
  (`integrations/moat/results/`) are single-host.

## Rehearsal on one host (script test only)

`TWO_HOST_REHEARSAL_SAME_HOST=1` runs every stage when "host B" is not a
different host (e.g. `TWO_HOST_SSH` pointed at a local wrapper). Steps 1
and 7 are recorded as not established, the output carries a
`REHEARSAL_SAME_HOST` file, and the script exits **3, never 0**. A
rehearsal tests this script; it is never a two-host result.

## Build on B instead (different architecture)

Build `aip-collector` on B at the same commit, then compare its SHA-256 with
a reproducible build, or edit the staging step to skip the copy and point
at B's binary. The script deliberately refuses mismatched architectures
rather than guess.

## Cleanup

The script leaves B's work directory (`/tmp/aip-two-host.XXXXXX`: wrapped
key, passphrase, state) for inspection and prints its path. Remove it when
done; never copy its contents to host A.
