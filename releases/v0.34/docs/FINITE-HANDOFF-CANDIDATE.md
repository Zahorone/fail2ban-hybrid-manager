# Finite handoff source consolidation

This is a development source bundle, not an installer, release or deployment
approval. It consolidates the reviewed private finite manualblock prototypes
without copying private host inventories, databases, logs or outer lab launchers.
The existing fresh/upgrade package builder and its committed-source requirements
remain separate and unchanged.

The source-only assembler is `tools/assemble-finite-handoff.py`. It accepts two
explicitly pinned bootstrap inputs and their supplied operator report files:

- the clean normal-profile prototype;
- its separately reviewed fault-validation variant.

It parses literal source dictionaries using Python's AST. It never imports or
executes their code. Exact module allowlists, source hashes, embedded delegate
pins, fixed loader dependencies and the bounded fault overlay must agree.
Dynamic loader dispatch is reported; it is not declared closed by this analysis.

The archive contains:

| Member | Meaning |
|---|---|
| `payload/` | The 32 clean prototype modules, unchanged from the supplied pinned source. |
| `validation/fault-overlay/` | Seven changed/added validation files, including deliberate fault injection. Never an installation payload. |
| `validation/FAULT-OVERLAY.json` | Exact changes and the reconstructed 34-module validation inventory. |
| `DEPENDENCIES.json` | Fixed loader targets and remaining dynamic-dispatch sites. |
| `WRITER-COVERAGE.json` | Hashes of relevant working-tree entrypoints, shared-helper differences and explicit integration gaps. Not a live host inventory. |
| `MANIFEST.json` | Content identity, assembler/input hashes and limited operator-report provenance. |

All readiness fields remain false. Supplied operator reports are claims with
recorded hashes, not independent root attestation. Component results do not
automatically qualify the assembled archive. The verifier reads members in
memory without extraction and refuses unknown members, changed bytes, unsafe
paths/links/metadata, altered scope or a promoted readiness flag. Repeated builds
with the same inputs and assembler produce identical bytes; existing different
output files are never overwritten.

Use `--help` for the exact required build arguments. `--verify ARCHIVE` performs
source/inventory checks only. There is no `--apply`, remote transfer or root
execution option. Runtime modules still contain private-fixture assumptions;
copying them to production paths is unsupported.

## Integration still required

The follow-up `scripts/f2b-finite-profile.py` renders the selected private
manualblock profile and a pinned callback entry with explicit repair refusal.
It has no installation/apply mode and contains no fault hook. Eleven pure
construction/refusal tests and an own nonroot Fail2Ban SDK test passed; the latter
uses modeled file-only core/startup and own-UID checks, so it does not establish
root/kernel authority. A single private privileged integration gate is prepared
for the generated seven-method profile, unchanged qualified core, original-end
restore, new 30-day ban/unban/sync/save and a modeled pending-condition refusal.
The operator's privileged result passed: actual generated clean entry, restored
original ends, fresh 30-day ban/scoped unban, real sync/save, explicit repair and
three fixed-job refusals, with private cleanup and known degraded host state
preserved. The pending condition was modeled; this does not replace the separate
actual lost-completion evidence. Installed legacy mapping and the complete
writer graph remain open. The earlier source archive remains unchanged and does
not include or inherit acceptance of this follow-up.

The accepted private finite profile is not yet wired into every installed writer.
In particular:

1. Integrate the clean explicit repair refusal without the test injection entry,
   then map the reviewed manualblock profile to actual supported actions.
2. Route the installed Docker hook and participating multiport/recidive callbacks
   through the same admission and original-expiry contract, preserving scope.
3. Integrate only actually installed scheduled jobs; three supported role names
   are not evidence that three jobs exist on a target.
4. Cover direct CLI/helper, unit start/stop/reload and cold-restore paths before
   claiming a closed writer graph.
5. Freeze and qualify the actual candidate and supported recovery/platform/boot/
   packet paths before release assessment.

The shared sync/saver module bodies are qualified only in their reviewed private
wrapper roles. Their presence does not qualify every default/direct entrypoint.
The coverage report records differences from the working tree and grants no
replacement authority. Changing only the new default bantime would not solve
preservation of older finite bans on upgrade/restart.

The follow-up [selected pair adapter](FINITE-PAIR-ADAPTER.md) now implements
pure INPUT/TCP scope checks and metadata-aware native/Docker member planning.
Its nonroot SDK test uses an explicit file kernel model; privileged private
kernel acceptance is pending. It is separate from this unchanged source archive
and does not close installed-writer, lifecycle, scheduler or legacy migration
coverage.

New manualblock bans are intended to use 30 days; existing finite tickets retain
their original absolute ends. Unrelated permanent-ban migration remains separate:
365 days from one immutable UTC decision by default, explicit approval to retain
permanence. This bundle does not implement or authorize that migration.
