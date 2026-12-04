# Migration implementation and test plan

Planning update: 18 November 2026. This document coordinates future work; it
does not add an installer entrypoint or approve production migration. The ban
policy for an unrelated installation is defined in
[Existing Fail2Ban migration plan](EXISTING-FAIL2BAN-MIGRATION-PLAN.md).

## Keep the entrypoints and policies distinct

| Path | Required boundary |
|---|---|
| Fresh install | Keep refusing an existing unsupported installation, custom jails, active bans or history. Do not turn this installer into an implicit migration tool. |
| Recognized project v0.33/v0.34 upgrade | Retain its package, override, backup and rollback checks. Evidence for a recognized baseline does not accept an unrelated installation. |
| Current manualblock transition | New manualblock bans use 30 days. Existing finite tickets retain their recorded absolute expiry, including older annual tickets. Other jail policies remain unchanged. |
| Unrelated existing Fail2Ban migration | Separate inventory, mapping, immutable expiry decisions, handover and recovery. The preview planner records the 365-day default and explicit per-ticket retention decisions. The live inventory collector, handover and recovery remain pending. |

Import is not a new ordinary manual ban: a migrated finite ticket or converted
permanent ticket must not be shortened to the target's 30-day default. Do not
temporarily change a shared jail's default to import individual tickets. New
local manualblock bans must still follow the selected 30-day policy afterward.

## Decisions and data required before apply

1. Define the supported source versions, backends, platforms and enforcement
   shapes. Unknown actions, custom ownership or unsupported CIDR/interval rules
   remain a refusal, not permission to flatten them into singleton global bans.
2. Apply the approved default to permanent source bans: exactly **365 days =
   31,536,000 seconds** from the recorded UTC migration timestamp. This fixed
   duration is resolved, not an open calendar-year decision. Explicit permanent
   retention must identify the entry or bounded mapping and its approval in the
   reviewed plan. Neither the source's permanent flag nor a retry grants that
   approval. Preserve already finite annual tickets as recorded; do not inherit
   a different year constant from an existing helper.
3. Record one migration identity and UTC migration timestamp before mutation.
   Persist each default permanent-to-finite deadline or approved permanent
   retention decision durably. Resume reuses that decision; a new boot, retry or
   repeated import does not restart 365 days or authorize permanence.
4. Inventory effective configuration, runtime tickets, native history, current
   enforcement and persistence. Reconcile disagreements before issuing write
   authority. Missing or unreadable expiry must not be classified as permanent.
5. Define stable source-entry identities using source instance, jail, address or
   network, original ticket identity and enforcement scope. IP alone is not an
   identity; a live file inode alone is not stable across reboot or replacement.
6. Freeze a reviewable per-entry map: adopt, retain under a defined expiry owner,
   or explicitly remove. Unsupported/unmapped entries block the affected apply;
   they must not disappear from the plan. Removal is not implied by inventory.

Each approved entry must retain its source identity, original permanent/finite
designation, original timestamps/count and history reference, mapped target,
enforcement scope, selected mode, any explicit permanent-retention approval and
immutable destination expiry or approved permanent designation. Physical
process/file witnesses and plan hashes supplement these durable identities.

Scope includes address family, host/container path, protocol, ports and relevant
chain/interface boundaries. An SSH-only ban must not become a global host/web or
Docker ban. Merge expiries only for demonstrably identical enforcement scopes;
the same IP in different scopes needs separate decisions. If a target cannot
represent an original finite expiry, refuse or design a separately validated
renewal mechanism to that same expiry; never truncate it silently.

The initial M3 planner accepts normalized inventory and a reviewed mapping. It
binds native history and ticket counts, verifies scope identity, refuses
target collisions and writes a new plan without replacing an existing one.
The exact plan verifies against the original migration epoch. Tests cover
default conversion, explicit supported retention, expired and annual finite
tickets, scope drift and attempts to recalculate on retry. The M2 native
witness now checks runtime membership and timestamps against two read-only
SQLite observations. The private stock nftables fixture demonstrated
separate TCP 22 and TCP 443 rules, lazy creation of the IPv6 set, and
family-specific reject verdicts. Schema 2 records the source and target
verdicts and allows an explicitly reviewed REJECT-to-DROP change only at
the same match and placement. The M2 `--stock-nft` collector binds the loaded
stock single-protocol TCP or UDP multiport and allports actions and runtime members to the actual
nftables rules and emits planner-ready schema 2 inventory. Private integration
tests verify the exact plan and reject changes to kernel verdict, including
TCP reset to ICMP reject, as well as port scope and protocol. A standalone
port range and a mixed list are checked as exact sets of ports. Allports
retains the exact protocol and a dormant stock table is refused. The M3
`verify-current` check compares a fresh inventory with the exact reviewed
plan. A private integration test accepts the unchanged source and refuses a
new IPv6 ban while preserving the plan bytes. M2 support for other source
profiles and M3 revalidation under writer exclusion in a controlled apply
transaction remain open.

An isolated stock-daemon test confirmed that the existing upgrade and
runtime-sync flock paths exclude cooperating processes but still allow a
stock API ban to reach runtime, SQLite and nftables after a successful
`verify-current`. The second check refused the changed history while both
locks stayed held. The approved first external handover uses a maintenance
window. In two isolated phases, a dedicated input/forward drop barrier
survived real stock cleanup. Local IPv4 and IPv6 input tests remained
blocked through shutdown. A pidfd and socket checks confirmed source
closure. Stable closed SQLite matched the review in the clean phase.
A late IPv6 ban caused refusal while the barrier remained. A follow-up
verified dual-stack TCP forwarding between two endpoint namespaces before
the barrier, and blocking before and after source shutdown. Recovery then
timed out during restoration of native tickets. The trace showed
`ignoreself` calling `getaddrinfo` for IPv6 `localhost` without a matching
local hosts alias. A hostname-only amendment still timed out. With both
hostnames resolving locally in both families, the private stock source
restored the original scopes, history and tickets under the unchanged
barrier. Local and forwarded connections resumed after verification and
barrier removal. The optional `--check-local-resolver` collector check now
refuses the missing IPv6 localhost alias before closure and verifies the
stock Fail2Ban self-resolution calls with the exact source namespace and
stable local resolver files. The private test repeated recovery using that
check under the barrier. Custom resolver dependencies, installed writer
exclusion and target activation remain open.

An isolated target capability comparison verified the finite manualblock
adapter's actual INPUT/TCP/allports/DROP kernel shape. Merging the source
with explicit ports into that target would broaden enforcement even with
DROP approval. The default allports REJECT differed in verdict. Matching
allports DROP could plan the elapsed-adjusted 365-day effect, while the
existing finite-only source authority refused the original permanent row.
The dedicated import target builder binds the exact plan and closed
history. A private atomic kernel handover verified distinct stock scopes,
preserved REJECT, original finite and 365-day deadlines, one explicitly
retained IPv6 permanent ban, replay refusal and packet reopening only
after verification. This closes the private scoped-kernel target test.
The import seal and cold-load builder passed a private kernel reconstruction
with elapsed downtime, expired-member omission, an unchanged finite end and
one approved permanent member. Replaying the relative stateful export revived
the expired member in a separate negative-control namespace. Boot identity
and time health were modeled. The approved boot-time hold passed a private
IPv4/IPv6 packet test of scoped public closure, pinned solicited UDP replies,
unsolicited packet refusal, unchanged control ports and verified reopening.
The candidate early-hold and late-restore dependency graph verified against
the lab unit definitions. Actual transient PID1 units enforced the modeled
network and public-start dependencies during late time, clock timeout and
early hold failure. A subsequent run qualified the lab's actual authenticated
Chrony contributors and checked real current boot time before restoring the
private target. A globally flushed private ruleset was refused when the exact
hold disappeared. The fixture modeled the prior boot and private network
startup. Installed early ordering, fresh time-source establishment through
the hold, writer exclusion, real reboot and target jail/filter enrollment
remain separate gates.
The lab inventory also found active NetworkManager alongside
`systemd-networkd`. An expanded offline graph included both managers and
ordered the installed UFW service before the hold. UFW reported its
firewall inactive. The alternate early-writer cycle was refused. The
check used placeholder commands and changed no installed units.
The lab package now contains concrete early and restore units, the writer
inventory capture and an exact-bundle preinstallation check. The exact-code
private run checked the real graph including the existing native overlay
and verified authenticated time, target policy and expiry before hold release.
Modified writer evidence and an unknown listener refused. The runtime audit
also refused missing installed dependencies. The private smoke used a modeled
prior boot and staged dependency adapter. The follow-up lab pilot passed a
real cold start using an independently audited synthetic import. One
finite IPv4 ticket expired while the VM was off, surviving IPv4 and IPv6
deadlines were preserved, and dual-stack packet and first-cron checks passed.
This accepted boot path is scoped to the lab canary. Live enrollment of
third-party jails, full migration and release acceptance remain open.

## Existing evidence and its limits

The private operator ledger reports the following component results. Detailed
receipts, private paths and source pins remain outside the public product docs.

| Component | Reported evidence | Remaining boundary |
|---|---|---|
| Actual callback admission | Real private Fail2Ban IPv4/IPv6 callbacks; pending-marker kernel refusal with live/dead owner | API/runtime/DB can accept a ticket while its kernel effect is refused. API ACK is not enforcement proof. |
| Owner and peer identity | Linux kernel socket credentials, retained pidfds, five private locks and eight refusals | Initial actor/authority were private fixtures. This alone grants no native operation. |
| Actual callback channel | Exact private `actionstart`, original daemon/helper ancestry, forged PID refusal, durable one-use ACK | Effect was one private file; phase and authority were simulated. |
| Native effect authority | Real API-created private annual IPv4 and 30-day IPv6 tickets, clean stop, exact candidate restore batches; 15 refusals | Closed native reference and two private kernel restores only. Expiry comparison used a five-second tolerance; callback transport was not integrated. |
| Combined callback/native effect | Real private startup callback, original finite IPv4/IPv6 authority, one atomic batch, independent audit and exact original expiry/history; forward ACK and injected ACK-loss/replay refusal | Phase authority remains simulated. Missing ACK retains an uncertain consumed claim; it is not completed activation or recovery. Production writer exclusion and permanent bans remain unqualified. |
| Historical managed writer bindings | Captured 11-jail/21-policy/170-family-callback map, four unit entrypoints, six installed helpers and one scheduled runtime-sync-save job; reconstructed map matched the original digest | Evidence publication only, from an earlier preserved-host snapshot. Two legacy Docker cron roles and two planned native helpers were absent, not installed or authorized. No guards were deployed and the transitive writer graph remains open. Original capture failures are retained. |
| Historical callback projection | All 21 captured policies resolved with the pinned installed CommandAction; 150 distinct routes, 170 exact recorded-scope selectors and 170 caller-command refusals | Resolution and selectors only. No runnable effect backend, current daemon family-cache proof, live writer exclusion or deployment. Historical command text is data, not execution authority. |
| Scoped member kernel component | All 44 historical raw element selections supported; four private IPv4/IPv6 finite restore/removal effects, unchanged five-second expiry tolerance, scoped INPUT/FORWARD preservation and atomic rejected batch | Authority and generation remain modeled. No real native-authority/callback integration, production writer coordination, refresh, lifecycle effects or deployment. The earlier expiry-unit test failure remains retained. |
| Scoped backend/native callback integration | New member backend agreed with the independent original native validator; real private custom startup callback restored two original finite tickets in one batch, with independent audit; forward ACK and injected ACK-loss/replay refusal passed | Profile phase remains simulated. ACK-loss retains an uncertain claim and does not establish runtime activation or recovery. General callback causality, all 21 policies, lifecycle/refresh, production writer coordination and deployment remain unqualified. |
| Closed-native coordinator lifecycle | Real private API-seeded source and five-lock owner; original restore, read-only check, complete-member two-set drain and original-expiry restore; three batches and ten refusals passed with native history and foreign policy preserved | Converted manualblock layout only, with a simulated profile phase. No ordinary callback transport/fallback, start/stop/repair/refresh, continuous protection, production writer coordination or deployment. The private drain temporarily removes enforcement. |
| Dedicated lifecycle callback drain | Operation-bound private permit and complete closed-native membership verified through a real custom startup callback; forward ACK and injected ACK-loss/replay refusal passed, preserving native records and foreign policy | Deliberate private enforcement gap: sets remain drained and are not healthy. No restore/recovery/continuity, ordinary stock flush or check callback, full policy coverage or production deployment is accepted. |
| Explicit private lifecycle recovery | Forward and injected missing-ACK cases restored original finite ends through a new daemon/callback, nonce, fixture approval and permit; new durable ACK, replay refusal, runtime/kernel audit and cleanup passed (`mb32-private-explicit-recovery-m6zt3hmh`) | Old missing ACK and uncertain claim retained without adoption. Deliberate enforcement gap; custom startup callbacks and simulated profile phase only. No continuous protection, ordinary callback/full-policy coverage, production writer integration, deployment or release acceptance. |
| Scheduler completion V3 | Private Linux eleven-jail CLI and real pinned sync/save passed; all three controlled generation deferrals returned exit 1 without persistence or kernel effects; source-pin and live/dead-owner refusals preserved state | Controlled timing injection only; actual cron absent and systemd simulated. No native callback guarding, installed writer exclusion or live migration acceptance. |
| Actual private stop/flush to restore | Real enrolled private daemon stop invoked its verified custom `actionflush`, closed the original source without stop resubmission, then a separately approved new actor restored original finite ends and runtime/kernel membership; forward and missing-ACK cases passed (`mb32-private-real-stop-handoff-8pv3eg8e`) | Old uncertain claim retained; deliberate gap and simulated profile phase. No stock raw-template lowering, full-policy coverage, installed writer/native-ingress closure, continuous protection or product migration acceptance. |

These results were reported with host state preserved and no host lifecycle,
native mutation or firewall writes. They do not establish production writer
exclusion, unrelated-installation migration, permanent-ban conversion, packet
enforcement, reboot acceptance or acceptance of a rebuilt release artifact.
Retain original failures alongside later results.

## Blocking restart-expiry regression (2026-11-17)

The actual lab restart audit (`mb32-postrestart-state-audit-h1y13q_p`) found unchanged original native history, active membership, loaded actions, configuration and helpers, but incorrect kernel ends: the manualblock filter ends on 2026-11-21 using the seven-day set default, while the Docker union ends on 2027-11-14, later than the original native end of 2027-11-03. Kernel policy equality also failed; its structural difference remains unclassified. This is a real expiry regression, not merely service PID drift. Preserve the original tickets and both refused raw-check runs; do not accept the degraded state as healthy or change ban durations to make checks pass.

Address original persisted expiry authority for ordinary restored callbacks and union synchronization before resuming raw-check qualification or migration. A pure finite-only source-join prototype now uses runtime membership plus unchanged original native deadlines, with local regression coverage; no kernel integration, production repair or writer-exclusion acceptance is claimed. Permanent migration remains a separate explicit policy. No live repair has been executed.

## Implementation order and exit gates

| Stage | Implementation/output | Exit gate |
|---|---|---|
| M1: finish the current finite-ticket coordinator | Combine the qualified real callback channel with exact native effect authority. Bind original owner/phase, current ticket/history, operation, target/scope, generation and expiry; then cover every native/scheduled writer used by the selected transition. | Combined private real-daemon/kernel test, including stale authority, unauthorized callback and uncertain completion. Two independent component passes do not satisfy this gate. |
| M2: source inventory and mapping | Read-only capability report and source/runtime/DB/firewall comparison; stable migration/source-entry IDs; explicit adopt/retire/remove mapping and expiry ownership. | Unsupported, ambiguous or changing source state refuses before mutation; read-only behavior and scope preservation checked. |
| M3: immutable expiry ledger | Persist default 365-day conversion deadlines in UTC or an explicitly approved permanent-retention decision; keep finite deadlines unchanged. Bind plans and imported entries to those decisions. | Default/exception, expiry, duplicate-import, timezone/leap-day and crash/resume tests pass without fresh TTLs or inferred permanent approval. Unsupported permanent targets refuse. |
| M4: controlled handover and recovery | Stop/fence the reviewed writers, recapture source state, convert only approved structures, activate the mapped owner and verify. Retired detection must not keep generating bans. | Real private source-to-target transition and explicit recovery preserve protection, native history, expiry and foreign rules. No orphaned-rule expiry ownership or automatic adoption of uncertain claims. |
| M5: complete exact-artifact fixtures | Integrate M1–M4 into the intended migration entrypoint and package; freeze the candidate receipt, run required CI and exercise supported mappings/refusals through the actual CLI. | Forward, reapply, changed-source refusal, injected partial failure and scoped recovery/rollback on the exact frozen artifact; state and packet scope are checked separately. |
| M6: VM, boot and packets | Use isolated disposable VM snapshot fixtures with real systemd/cron and independent test/control clients. Test reboot and expiry ownership after handover and recovery. | Required platform/profile gates pass on the exact artifact. Namespace cold-load or membership checks cannot substitute for real reboot/packets. |
| M7: release assessment | Verify unchanged source/archive/inventory receipts, required CI and supported-platform coverage against the accepted candidate. A changed artifact needs a new receipt and the relevant gates again. | Publish only the actually accepted scope. Fresh/recognized-upgrade/third-party migration retain separate readiness statements. |

The combined finite callback/native component, historical binding-map
publication, scoped member kernel component and scoped backend/native callback
integration have now passed their respective private gates. M1 remains open: implement
scope-preserving admission for the captured raw allports/multiport/recidive
callbacks, qualify lifecycle fallback and family deduplication, and integrate
original-owner permits and native ingress handover. Inventory installed jobs
separately from supported entry roles; an absent job must not be installed merely
to satisfy a test's assumed count. Guard actual unit/boot/manual/helper paths
before claiming complete writer exclusion. A local integration review found that the staged scheduler discarded a generation-conflict deferral and still saved/reported success. Staged V3 now requires successful reconciliation before persistence. The private Linux eleven-jail CLI/scheduler integration passed (`mb32-private-scheduler-completion-v3-26p9esqx`): all three controlled generation conflicts returned failure without saver loading or kernel writes, while clean sync/save and live/dead-owner refusals remained functional. Actual cron and installed-writer exclusion remain unqualified. Test the resulting combined
forward/recovery handoff rather than repeating unchanged component gates.

A private read-only callback lowering implementation now distinguishes original stock chain-reference checks from recidive set-existence checks. Its combined 24-route/68-comparison Linux gate is prepared, with local regressions passed; actual historical-catalog/kernel acceptance is pending. The first root attempt (`mb32-private-raw-callback-check-7afyri3k`) refused before any private phase because cron no longer matched its original invocation; preserve that result and diagnose the new service identity without weakening the guard. The read-only diagnostic found only the PID/invocation changed, with original metadata, typed execution and pinned files intact. A V2 gate is prepared for that exact reviewed current identity with retained process-start checks; it preserves the original reference/refusal. Its first run (`mb32-private-raw-callback-check-v2-7z82phep`) then refused before any private phase on writer-process inventory drift; the combined diagnostic found only a replacement Fail2Ban process with unchanged command line, plus PID/invocation changes for cron/Fail2Ban/SSH/networkd and unchanged unit files. Original native history, action/config bytes and kernel absolute expiries now require a read-only post-restart audit before any further requalification; no additional PID exception has been prepared. It grants no mutation or installed-writer authority.

M1 is the immediate continuation of the current manualblock work. M2 inventory
and mapping design can proceed without waiting for privileged execution. The
365-day rule is now fixed. Permanent-retention approval and a verified target
implementation remain required for that exception; current finite-only helpers
must not acquire an implicit permanent bypass. Do not rerun accepted components
unchanged unless integration changes, a failure or a new artifact creates a
specific need.

## Restart expiry regression and next combined gate

A read-only post-restart audit confirmed that the original native ticket/history,
active membership, actions and configuration remain intact, while the native
filter expires earlier and the Docker union later than the recorded annual end.
Do not accept matching membership as matching expiry or adopt this degraded
state as a new healthy reference. Additional structural kernel differences still
require classification independently of this confirmed expiry disagreement.

A private finite source join now uses runtime only for active membership and
original SQLite tickets for canonical ends. A separate pure planner targets only
four already converted timed singleton sets, preserves complete membership and
scope, and requires one atomic transaction with remaining time to original ends.
Permanent sources, implicit legacy conversion and stale authority are refused.
These are staged prototypes, not installed runtime changes or execution grants.

The combined private test is prepared: real API seed, clean private restart,
original history/membership comparison, explicitly modeled early/late TTL fault
provisioning, rejected-batch atomicity, consumed-generation replay refusal and a
fresh four-set correction with independent end/scope checks. Its outer review
preserves the known degraded host without repairing it or relabeling it healthy.
Final local and nonroot Linux checks passed: 69 assertions/test cases plus two
core model scenarios. On 18 November 2026 the operator also reported the combined
private kernel/restart gate PASS: original annual IPv4 and 30-day IPv6 history
and ends were preserved across a real private restart; one eight-command atomic
batch corrected four private converted sets within a five-second end tolerance.
Rejected-batch atomicity, consumed-generation replay refusal, foreign scope and
private cleanup passed. Initial bad TTLs were modeled provisioning and coordinator
phases were simulated. The known degraded host was preserved, not repaired or
accepted healthy. Ordinary restored callbacks, legacy migration and production
ingress / writer exclusion remain unfinished integration work. This result does
not grant live repair or release acceptance.

The next focused private gate is prepared for a dedicated staged manualblock
callback and four-set routine sync. Restored callbacks require original finite
SQLite rows; new callbacks use actual ticket time because the native observer
publishes fresh database rows asynchronously. Routine sync uses active runtime
membership plus original database ends, corrects both short and long leases,
and does not refresh already correct leases. Unknown/stale current members refuse;
pruning, permanent sources and legacy layouts are not implicitly supported.
Thirty-nine relevant tests and five envelope models passed locally and as a
nonroot Linux user. A real owned nonroot Fail2Ban restart with file-only callbacks
also confirmed actual restored/fresh tags and original history/end selection.
On 18 November 2026 the operator reported this combined privileged private
callback/kernel gate PASS: native original expiry was verified before sync,
original annual/30-day tickets remained intact, routine sync corrected explicit
modeled short/long leases in four sets, and a new 30-day ban, idempotence,
missing-original refusal, foreign scope and cleanup passed. The known degraded
host was preserved, not repaired or accepted healthy. Stale-member removal and
scheduled sync/save integration on this new source remain pending. These staged artifact prototypes are not installed
production actions, native-ingress admission or a completed scheduler/stock-action
integration.

A further combined tracked-removal and sync/save gate is prepared. It uses a
previous successful immutable scoped membership/source receipt to authorize
removal only of matching known members absent from fresh active authority;
unknown members refuse. Same-IP remaining-jail expiry remains authoritative.
The fixed private job verifies kernel membership/ends before invoking the exact
qualified persistence snapshots/commit implementation, and a generation conflict
cannot reach the saver. A durable in-progress refusal blocks callbacks/retries
on uncertain completion; successful receipt publication follows persistence.
Twenty-five new cases and five envelope models passed locally and on nonroot
Linux, and real nonroot two-jail scoped unbans confirmed original native row
semantics. On 18 November 2026 the operator reported the combined private kernel /
persistence integration PASS: scoped manual unban retained the same-IP peer at
its original end, last-peer unban removed the known union member, and saved files
omitted that IPv4 while the original IPv6 ticket remained intact. Real qualified
saver commit, unknown-member refusal, generation deferral without saving,
idempotence, foreign scope and cleanup passed. Actual cron installation,
production native-ingress/writer closure, general migration, boot recovery and
packet/release acceptance remain unqualified. The test explicitly
consumes private test tickets through scoped unbans; unaffected tickets, original
host references and the known degraded host remain separately protected.

A focused original-native API drain gate is prepared next. The original owned
process/socket is bound with kernel peers, retained pidfds and process identity.
One stop request is recorded; a lost ACK remains uncertain. Physical closure,
finished helpers, absent original endpoint and stable closed native rows are
separate read-only evidence, never a synthesized ACK or execution grant. A real
nonroot experiment showed that a manual API request can wait for its callback,
queuing stop behind it. The corrected workflow must not hold exclusive callback
admission or publish a stopped phase while waiting. Both real nonroot normal /
missing-ACK modes and 15 control plus five envelope models passed; the initial
pending-mutator timeout remains recorded. On 18 November 2026 the operator reported the privileged combined gate PASS
for normal and injected missing-ACK phases: actual native callback/shared
admission, original five-lock ownership, one queued original stop, clean original
daemon/helper pidfd exit, stable native history and rejection of old/fresh API
clients. Only then was the private stopped marker published; native/scheduled
entries remained blocked after owner release. Lost ACK remained uncertain and
no stop was resubmitted. This deliberately leaves a private protection gap and
performs no restoration. Independently approved finite restore/start authority
and scheduler handoff remain the next integration boundary; this result does
not authorize automatic adoption of uncertain outcomes. Host service/PID1 supervision, arbitrary ingress before closure,
all installed writers and production migration remain unqualified.

A combined private original-owner closed-source/start/scheduler gate is now
prepared and the operator reported both privileged private phases PASS on
18 November 2026. The same original five-lock
lease must cover actual source closure, a separately approved fixture preparation,
a new enrolled startup callback and one-use restoration of unchanged finite native
ends. Only verified completion archives/clears the marker and releases that owner;
the fixed sync/save job then checks the four native/union sets and persists them.
The missing-ACK branch requires a distinct explicit fixture recovery decision and
retains the original uncertain stop outcome. Local approval/preparation/audit-chain
controls and envelope models passed, plus a nonroot Linux own-PID/private-lock
control test whose root credentials were explicitly modeled. The subsequent
privileged result reports original ends/history, durable restore ACK and replay
refusal, verified marker completion, scheduler union synchronization, exact saver
commit and cleanup in both modes. The original lost STOP ACK remains uncertain;
that branch used a separate explicit fixture recovery decision. The known degraded
host was preserved and was not repaired or accepted healthy. This is operator
terminal evidence, not independent retrieval of the private case. Its new daemon
uses a startup probe only:
ordinary callback activation and arbitrary new native API admission remain open,
as do production writer exclusion, protection continuity, actual cron/PID1,
legacy/permanent migration and exact-artifact VM/packet/boot/release gates.

The private ordinary-profile handoff gate was prepared and the operator reported
both privileged private phases PASS on 18 November 2026. The new actor uses a staged API endpoint while actual restored
callbacks verify original finite rules read-only. The selected default endpoint
is published only after restored receipts, verified marker completion and original
five-lock release. A normal-profile record binds the new actor, source, templates
and completed marker. Ordinary new30d ban and scoped fresh unban are then checked
before each real sync/save, preserving the unaffected original ticket histories.
This closes only the selected default-endpoint path, not arbitrary root/staged
access or production ingress.

Installed CommandAction error handling can retry a callback. The staged ordinary
adapter therefore records uncertain mutation completion before effect and audits
request-bound native state before completion; an uncertain marker blocks further
callbacks and the fixed persistence adapter. An already successful event may
return only after a fresh independent state audit, without another dispatch.
Local/nonroot completion/replay and publication models plus actual nonroot
Fail2Ban callback metadata/endpoint tests passed. The subsequent privileged clean-flow result reports actual read-only restored
callbacks, verified owner release before fixed endpoint publication, new30d native
expiry before sync, scoped fresh unban before known union removal/save, durable
completion receipts, original source history/ends and cleanup in both modes.
The original missing STOP ACK remains uncertain under explicit fixture recovery.
This does not accept kernel fault/replay of the new ordinary completion barrier,
full stock fallback/other action families, actual cron/PID1, production writer
closure, continuity or deployment. The known degraded host was preserved rather
than repaired; operator terminal evidence is not independent root retrieval.

A focused privileged normal-completion fault gate was prepared and the operator
reported its combined private kernel gate PASS on 18 November 2026. One fresh forward handoff context combines two actual callback
scenarios: a native success followed by an explicit audited replay of the same
completion event without another dispatch; then a second native effect followed
by a sealed fixture exception before completion returns. The exact accepted
normal core/completion/job implementations remain unchanged. A separately pinned
entry wrapper supplies this bounded test injection, and the reviewed profile
uses an explicit repair-refusal callback rather than replaying startup authority.
The original uncertain completion must remain durable, actual SDK check/repair
must refuse, and all three fixed scheduled entries must refuse without changing
kernel generation, saved policy or earlier successful receipts. Source finite
history/ends are preserved; the additional fault ticket is deliberately not
synchronized, saved, unbanned or accepted healthy.

Own-file controls and a real nonroot owned Fail2Ban experiment passed: one effect
per scenario, actual invariant/repair refusal, all three actual job refusals and
uncertainty retained through clean process stop. The API acknowledged the failed
callback scenario, again confirming that API ACK is not callback completion.
Effects/root credentials in that experiment were modeled. The subsequent
privileged result reports one native effect per scenario, no generation/policy
change on successful replay, retained uncertain completion after the injected
post-effect exception, actual SDK check/explicit repair refusal and all three
fixed jobs refusing without saving. The API acknowledged the failed callback
scenario without it being accepted healthy. Source finite history/ends and
uncertainty through owned cleanup were preserved; host state was not repaired.
This is operator terminal evidence, not independent root evidence retrieval. Controlled same-event replay inside a callback and an
injected post-effect exception do not certify natural crashes, external SDK
retries, mid-kernel timeouts, full stock repair, production ingress/writer closure,
continuity, deployment or release. Already accepted source STOP ACK-loss handling
is retained, rather than repeated as a separate setup branch for this test.

The accepted prototype sources are now consolidated by the source-only
[finite handoff assembler](../tools/assemble-finite-handoff.py), documented in
[Finite handoff candidate](FINITE-HANDOFF-CANDIDATE.md). It freezes 32 clean
modules and a separate seven-file validation overlay reconstructing the
34-module fault fixture. Literal AST parsing, fixed/delegate hashes and bounded
archive verification execute none of the packaged code. The new archive has no
installer or apply command; all readiness flags remain false and component
operator results do not confer artifact acceptance. Thirteen source/refusal tests,
repeatable builds, read-only verification and existing static checks passed.

The coverage report fingerprints 15 working-tree entrypoints and records eight
remaining integration groups. It is not a live target inventory. The repository's
manualblock default still reads one year and its shared sync/saver sources differ
from the privately qualified modules; packaging changes neither. The next source
change must integrate the clean repair refusal and reviewed profile/writer paths,
not merely change the default duration or copy a shared helper over its installed
counterpart. Actual installed jobs, other raw callback families, direct helpers,
unit/boot paths and exact candidate/platform gates remain explicit prerequisites.

The clean profile generator is now implemented as a development-only renderer:
seven fixed callbacks, explicit automatic-repair refusal, source-pinned entry and
unchanged qualified callback core, with no injection wrapper or apply option.
Eleven pure tests passed twice; an own nonroot daemon loaded all seven generated
methods, exercised the actual clean refusal entry and rejected a changed core
pin. That test models root identity/core/startup with own-UID/file-only fixtures.
The single privileged integration gate subsequently passed in the operator's
reported result: generated profile/private kernel integration, original finite
history/ends, fresh 30-day ban/scoped unban, real sync/save and explicit repair/job
refusal with cleanup and degraded host preservation. Its pending condition is
explicitly modeled, not a replacement for accepted actual lost-completion
evidence. Five outer-envelope models and the unchanged host guards passed review.
Installed mapping and the remaining writer graph stay open; production/release
readiness remains false.

The immediate installed-mapping step is a fresh read-only capture of the actual
manualblock native/Docker action pair and five fixed writer sources, under the
unchanged known-degraded-host guards. Nonroot fixed-file checks confirmed that
the installed Docker sync helper contains a relative wall-clock addition in its
hook path. The operator's root capture subsequently passed: the actual selected
pair is `nftables-allports` plus `docker-sync-hook`, across a live 11-jail
inventory. Native enforcement is TCP at the INPUT hook, not permission to extend
it to UDP/all protocols; the native repair property is present but empty. Docker
ban callbacks lack ticket time/restored metadata, and unban lacks ticket time.
The five source pins matched the preceding nonroot read and the original annual
policy remained unchanged. Captured command text stays data; neither inventory
nor the previously accepted private profile authorizes replacing installed
scope or computing a restored deadline as current time plus duration. The
capture performed no kernel fixture or installed writer changes. Next implement
the selected metadata-aware Docker/native pair against this binding, with
original finite ends, remaining-jail union semantics and durable admission; do
not repeat the unchanged inventory or finite component gates as a substitute.

The selected pair adapter is now implemented as the development-only pure
`scripts/f2b-finite-pair.py`, described in
[Finite pair adapter](FINITE-PAIR-ADAPTER.md). It renders metadata-rich role
templates and plans element effects against frozen INPUT/TCP native scope and
existing Docker references. It preserves original finite ends, the longer known
shared union end and deferred Docker unban, while refusing legacy layouts,
unknown membership/expiry, stale generation and pending uncertainty. It grants
no execution or installation authority. Twenty-one source/scope/refusal tests,
two owned-launch failure models and six outer-envelope models passed; a real own
nonroot Fail2Ban seed/restore/callback test also passed with nft replaced by an
explicit file model. The operator subsequently reported that the combined
root/private-kernel gate passed: actual mapped callback/kernel
effects, original annual/30-day ends, fresh 30-day metadata, longer same-IP peer
union, scoped native removal/deferred Docker unban, foreign scope, per-role
completion and modeled-pending repair refusal with cleanup. Its source is real
closed native history, but admission and initial
converted-set/peer provisioning are private fixtures. Original production owner,
installed Docker scope, lifecycle and scheduler integration remain open.
That kernel gate did not independently prove future runtime expiration timers;
original SQLite/kernel ends alone are insufficient. A subsequent own nonroot SDK
experiment reproduced clipping of annual runtime bans to the new 30-day default
and omission of unexpired bans issued 35 days earlier. The development pair now
exposes a coupled `jail_policy`: fixed new 30-day base, enabled incremental mode
with unit multiplier/factor, separate original finite maximum, zero randomness
and no cross-jail escalation. Actual runtime/callback/DB ends agreed after this
correction for fresh and aged sources. Six explicit manual reban probes stayed
30 days; wider count coverage used the installed formula on a data-only double.
A short natural timer calibration retained an original 12-second lifetime under
a new 2-second default and emitted the real expiration unban at the original
end. A finite-source preflight rejected modeled permanent input before actor
spawn. Twenty-six pure tests passed. No host clock/timezone, sudo, nft, installed
configuration or production database changes were made. Original-owner/writer/
scheduler integration and a new complete artifact remain unaccepted; the prior
accepted root launcher and its component scope are preserved unchanged.

## Required test matrix

| ID | Cases | Required observation |
|---|---|---|
| T1: finite expiry | IPv4/IPv6; annual and 30-day tickets; already expired entries; unsupported long durations | Original finite absolute end/count/history retained; expired entries stay inactive; unsupported representation refuses rather than truncates or resets TTL. |
| T2: permanent default/exception | Explicit permanent source marker vs unknown expiry; no retention approval vs valid/stale/out-of-scope approval; both families; unsupported target | Default is the persisted UTC migration timestamp plus 31,536,000 seconds. Only explicit reviewed retention remains permanent across native/kernel/boot state. Preserve source designation and decision in audit; never infer approval or silently downgrade an approved exception. |
| T3: replay and crash | Retry/resume/repeated import; crash before mutation, after submission before ACK, after profile write and during activation | Same logical expiry and entry identity, no duplicate import or silent extension; uncertain outcomes remain fenced until separately reviewed reconciliation. |
| T4: clocks | UTC/local display, DST/leap-day boundaries for fixed 365 days, epoch jumps, unsynchronized time, changed boot/time namespace | Conversion is exactly 31,536,000 seconds, not a calendar-year calculation. Finite source expiry stays unchanged. Stale physical authority refuses; reboot does not recompute the migration timestamp. No host timezone change is required merely to compare epochs. |
| T5: scope and mapping | Jail/name collision; same IP in different jails, scopes or expiries; SSH-only vs web/Docker; custom ports/ignore lists; CIDR/intervals | No broadening, merging of incompatible scopes, loss of local configuration or implicit removal. Unsupported forms refuse before apply. |
| T6: concurrent source/writers | Source ban/unban/count change after inventory; scheduled expiry; cron/native callbacks; owner death; forged peer; changed helper/marker/generation | Stale authority refuses before writes; all relevant writers are covered or the transition is refused. An accepted API ticket without kernel enforcement is reported as a disagreement, not PASS. |
| T7: kernel transaction | Wrong target/family/action/profile, unknown references, already-present member refresh, rejected batch, foreign rules/handles/order | Only the approved scoped effect; unrelated policy remains intact; successful restore uses remaining time to the original end with a recorded measurement tolerance. |
| T8: ownership and recovery | Adopt vs retire-with-expiry vs explicit removal; changed tickets during recovery; permanent-to-finite rollback | One reviewed expiry/boot owner per entry; retired detection stopped; no bare orphan rules. Restoring permanent policy requires an explicit recovery decision. |
| T9: packets and reboot | Real block/control/reopening for each supported scope/family after migration, reboot and recovery | Independent clients and observed traffic/counters prove enforcement and reopening; DB/set membership alone is insufficient. |
| T10: platform/artifact | Supported OS/architecture/backend/profile set; IPv4-only health and separately reachable dual-stack testing; new exact receipt | Required gates match the declared support set. Missing IPv6 topology does not make IPv4 unhealthy, and does not count as an IPv6 packet PASS. Historical receipts are not relabeled for a new archive. |

Unit/saved-data tests cover parsing, decision arithmetic and refusal rules.
Private real-native/kernel fixtures cover authority and transaction behavior.
Actual systemd/cron, clean VM, boot and packet gates retain their own evidence;
none of these layers replaces the next one.

Use snapshots rather than creating more VM clones for the operator workflow.
Save a local checkpoint before each operator `sudo`, preserve all prior evidence
and failed cases, and keep recovery references intact. This plan authorizes no
production command, reboot, snapshot restore, cleanup or deletion.


## Prepared original-owner / mapped scheduler V2 gate (2026-11-18)

The development pair now includes complete-source `reconcile()` and the exact
previously qualified read-only join in `f2b-finite-source.py`. Reconciliation
requires fresh stable native/runtime authority, unchanged generation, exact
previously audited membership and mapped scopes. It corrects original finite
ends, shortens a shared union to the remaining peer's original end, removes only
known inactive members, and leaves already correct timeouts unchanged.

A new versioned private gate combines source closure under the original five-lock
owner, coordinator-owned restore before actor startup, read-only restored actor
callbacks and runtime timer checks, verified owner release, selected private API
publication, and fixed mapped jobs with the unchanged qualified saver. Startup
writes belong directly to the coordinator; this does not integrate or inherit
acceptance of the earlier child-write permit channel. The five lock paths and
peer generation callback are private fixture bindings, not installed writer
coverage.

Local double review passed: 26 pair tests, nine reconciliation tests, seven exact
job-control models and six parent-envelope models. An own nonroot real SDK /
SQLite / five-kernel-lock / pidfd integration passed. Its nft and persistence
backends are file models and root credentials are modeled; the new privileged
kernel and qualified-saver result is still PENDING. The first nonroot harness
failure and its exact inputs remain preserved separately.

The private job test includes a real callback/generation interleave that must
defer before saving, and an actual postcommit source change that must retain its
uncertainty claim. The latter acknowledges that persistence may already have
committed; it is neither a no-write success nor an automatic rollback/retry.

This gate does not qualify source inflight queue drain, arbitrary API ingress
exclusion, all raw callbacks, installed Docker scopes/cron, ordinary lifecycle,
legacy set migration, cold-reload absolute expiry, permanent bans, protection
continuity, host repair or release acceptance. Existing accepted artifacts and
the known degraded host reference remain unchanged. Production M1 remains open.


### Operator result: V2 combined private gate PASS (2026-11-18)

The operator reported `PRIVATE_ORIGINAL_OWNER_MAPPED_SCHEDULER_GATE_PASS` in
`/var/backups/mb32-private-owner-mapped-jobs-v2-7l67lmqq`, with null primary/post
errors and empty cleanup errors. Unlike the preceding nonroot model, this result
used the actual private kernel and qualified saver. It combined the original
five-lock owner, one source stop/pidfd closure, coordinator-owned restore, five
read-only startup callbacks, corrected runtime ends, verified release/private API
publication, mapped source jobs, peer-union shortening and persisted final removal.
Actual callback interleave deferred without save; actual postcommit source drift
retained its uncertain claim after persistence returned, without automatic retry
or rollback. All pending jobs/effects and SDK repair refused as intended.

This is an operator stdout receipt, not an independently retrieved root archive.
The known degraded parent was preserved, not repaired; host lifecycle/native/
firewall writes were zero and apply/release readiness remains false. Private
provisioning/lock paths/peer route and intentional protection gap remain explicit.
Source inflight queue, general native ingress exclusion, complete production
writer coverage, installed Docker/cron, ordinary lifecycle, legacy conversion,
continuity, boot, packets and permanent migration are still unaccepted. The old
child-write permit channel is not integrated by this coordinator-direct result.
The next focused integration boundary is source inflight drain into this accepted
owner/restoration/runtime/job chain; unchanged component gates need not repeat.


### Prepared source-drain / mapped owner V3 gate (2026-11-18)

The next versioned private gate joins one real inflight API ticket and held
actual source actionban to the accepted original-owner mapped restore/runtime/
job sequence. The held source callback has a private FILE effect under shared
admission, not source kernel enforcement. Five owner locks exclude jobs while
the pending callback drains; premature exclusive marker publication and early
closure observation must refuse. The original peer-bound stop is submitted
once. Closure requires daemon/helper pidfd exit, absent original endpoint/pidfile,
stable closed native rows, and old/fresh client refusal.

Only a typed actual stop ACK allows forward restore. An injected missing ACK
remains uncertain even after physical closure: retain pending marker/outcome,
refuse jobs, and execute no restoration/new actor/API publication/qualified save.
Forward restoration derives selected membership from closed native rows, not a
claimed complete prestop runtime inventory. It adds the inflight finite ticket
to the frozen mapped component sequence; seven read-only restored callbacks are
expected under the original owner.

Nonroot own-SDK/SQLite/five Linux-lock/pidfd forward and missing-ACK runs passed.
Nft/persistence and root credential conditions are modeled in those runs. Local
second review passed 17 payload pins, seven parent-envelope models, eleven exact
callback/missing-ACK refusal models and nine reconciliation tests. The new ROOT
kernel/persistence run remains PENDING; prior root artifacts are unchanged.

Preparation exposed a seeding race: the native observer may publish after the
fixture changes the jail duration. V3 waits for the actual annual SQLite row
before changing policy, and asserts annual IPv4 / 30-day IPv6 / annual peer
source durations before drain. Earlier mapped receipts preserve the finite rows
actually observed, but their intended initial annual duration is not established
by an explicit seeding assertion. Do not infer annual source coverage solely
from those intent labels. Their recorded original-end/persistence observations
remain historical. Both nonroot refusals and exact inputs are preserved.

This remains private file-only source callback/provisioned target coverage,
with an intentional protection gap. It does not close general source/staged-root
API ingress, production writer graph, installed source kernel callbacks/Docker/
cron/lifecycle, legacy conversion, continuity, permanent migration, boot, packets
or release acceptance. The known degraded host is preserved, not repaired.


### Operator result: source-drain / mapped V3 PASS (2026-11-18)

The operator reported `PRIVATE_DRAIN_MAPPED_SCHEDULER_GATE_PASS` in
`/var/backups/mb32-private-drain-mapped-v3-5tltffl0`. Both forward and missing-ACK
phases passed with null primary/post errors and empty cleanup lists. Forward
combined the actual inflight source FILE callback and one-stop closed-source
witness with original five-lock mapped restoration, seven read-only callbacks,
verified original runtime ends, release/publication and real qualified saver jobs.
Original annual IPv4 / 30-day IPv6 durations were explicitly checked. Actual
callback conflict deferred before save; postcommit source drift retained its
uncertain claim without automatic retry/rollback. Missing ACK retained the marker
and refused all jobs without restore/new actor/publication/kernel/save effects,
even though physical source closure was observed.

This records user-provided operator stdout, not an independently fetched root
archive. Source callback effect remains FILE ONLY, and membership is derived
from closed native rows; general source/staged-root ingress and source kernel
callback/lifecycle coverage are not proved. Private provisioning, deliberate
protection gap and production writer/installed Docker/cron/legacy/continuity/
boot/packet/permanent/release boundaries remain. The known degraded host stayed
unrepaired with zero lifecycle/native/firewall writes; apply/release readiness
remains false. Next work targets exact source kernel writer/lifecycle routes,
not another unchanged V3 run.


### Prepared isolated stock source kernel V4 gate (2026-11-18)

A new versioned private gate replaces the V3 file-only source with fresh original
`nftables-allports` source definitions, pinned to three observed dependencies:
`nftables-allports.conf`, `nftables.conf` and `nftables-common.local`. The historical
`nftables-common.conf` name is absent on this lab and is not assumed or created.
Original normal IPv4/IPv6 action dispatch creates fresh untimed INPUT/TCP sets.
A fixed held wrapper for the inflight IPv4 ticket performs the same typed native
member add under shared admission; it accepts no caller-provided command text.

An independent post-stop snapshot must show removal of the isolated source
sets/rules/table and exact preservation of a separate foreign sentinel policy.
Daemon exit zero is not accepted as proof of this state. This qualifies the
normal shutdown endstate only, not every callback ACK or fallback path. Forward
continues the original-owner mapped restore/runtime/jobs chain only after this
check and a typed stop ACK. Missing ACK retains the marker with no postclosure
restore/new actor/publication/save; the earlier source kernel effects are still
explicitly reported rather than mislabeled as zero kernel activity.

Both nonroot own-SDK phases passed using actual original stock shell dispatch
against an OWN fake nft/file model and a file persistence model. Root/ancestor
credentials are modeled. This is not actual kernel or qualified saver acceptance;
the new privileged run remains PENDING. Eighteen payloads, seven exact parent
models and nine scope/shutdown refusal tests passed second review. Accepted V3
components remain unchanged except the worker and source drain/held integration.

Preserved failures exposed a prefix comparison that confused IPv4 and IPv6 set
names, and a missing `handle` token in the fake nft delete-rule parser. Both were
corrected; diagnostic input/outputs remain frozen. The latter demonstrated why
a successful shutdown process can coexist with an incorrect modeled firewall
and why independent state audit is required.

This source fixture is isolated, fresh and untimed. It refuses shared references
or timed legacy definitions rather than claiming migration coverage for them.
Installed legacy conversion, production writer/native ingress closure, ordinary
complete lifecycle, continuity, Docker/cron installation, boot, packets, permanent
migration and release acceptance remain separate. Known degraded host unchanged.


### Operator result: isolated stock source kernel V4 PASS (2026-11-18)

The operator reported `PRIVATE_SOURCE_KERNEL_MAPPED_GATE_PASS` in
`/var/backups/mb32-private-source-kernel-v4-axo2mhdy`. Forward and missing-ACK
phases passed, primary/post errors are null and cleanup lists empty. Actual
private kernel source insertion and independent shutdown/foreign-policy audit
now passed, alongside original-owner mapped restoration/runtime ends and the
real qualified saver. The actual annual IPv4/30-day IPv6 source and seven
read-only callbacks were verified. Generation-conflict deferral and retained
postcommit-source uncertainty passed. Missing ACK retained its marker without
postclosure restore/publication/save, despite observed physical source closure.

This is an operator stdout receipt, not independent root archive retrieval.
Only fresh unshared stock source definitions are covered; timed/shared installed
legacy conversion remains unaccepted. General production writer/native ingress
closure, installed Docker/cron, ordinary complete lifecycle, continuity, boot,
packets, permanent migration and release remain separate. Host lifecycle/native/
firewall changes were zero; known degraded parent is still unhealthy/unrepaired,
with apply/release readiness false. Next work targets preserved timed/shared
references and conversion/recovery rather than repeating unchanged V4 components.


### Prepared two-set shared native conversion / compatible recovery V5 (2026-11-18)

The new development-only `scripts/f2b-finite-shared.py` is a pure planner for a
bounded native layout: two timed `interval,timeout` / auto-merge / default-seven-
day sets, each referenced by original INPUT/TCP and FORWARD/TCP443 rules. It
requires closed original finite source identity, unchanged generation, complete
known active membership and the exact observed stop delta (only owned INPUT
references removed, selected sets emptied, shared FORWARD references preserved).
Unknown members, merged prefixes/ranges, unexpected references/ports/definition
changes or foreign-policy drift refuse. Canonical singleton prefixes are allowed.

One atomic conversion replaces the two definitions with singleton timed sets,
restores original finite ends and reinstates original rule selectors/order using
foreign rule anchors. Compatible recovery restores the seven-day default while
retaining singleton timeout definitions and original per-element ends. It does
NOT reenable unsafe auto-merge or restart the old writer, and is not a byte-for-
byte rollback of the unsafe source layout. The ordinary pair adapter still
refuses multiple native enforcement references; this change does not broaden it.

A new private V5 fixture prepares that legacy shape and explicitly clipped
seven-day kernel timeouts from own real SDK source tickets. Under the original
five-lock owner, a real inflight source mutation/stop yields the preserved shared
sets and FORWARD references. Forward and explicit recovery test independent
original-end and foreign handle/chain-order audits. A deliberate known-invalid
batch must reject without ANY partial kernel change, including members, while
its private generation is consumed. Fresh domain/epoch checks and commit-time
source/layout checks precede legitimate writes. The original marker remains
blocking after descriptor release; no target/old-writer activation, API publication
or qualified persistence is executed or inherited from V4 acceptance.

Seventeen planner tests, seven parent-envelope models, five physical clock
checks, two complete atomic-observation checks, unchanged pair/source tests and
release static checks passed second review. Both nonroot own-SDK/SQLite/pidfd/
five-lock modes passed against a FAKE nft/file model; root credentials are
modeled. Actual privileged kernel result remains PENDING. The first refusal and
exact sources are preserved: the fake CLI renderer initially failed on foreign
rules in the INPUT chain and therefore could not expose owned handles to stock
teardown. The independent stop audit correctly refused that result; the renderer
was fixed. Prior V4/V3 artifacts remain frozen.

This is a two-native-set private kernel conversion/recovery gate, not shared
ordinary callback/SDK activation, Docker union conversion, production writer or
native ingress closure, installed migration, continuity, boot, packet, permanent
migration or release acceptance. The known degraded host is preserved/unrepaired.


### Operator result: shared native V5 kernel conversion/recovery PASS (2026-11-18)

The operator reported `PRIVATE_SHARED_NATIVE_CONVERSION_GATE_PASS` in
`/var/backups/mb32-private-shared-native-v5-i5vupz5g`. Both forward and compatible
kernel recovery passed with null primary/post errors and empty cleanup lists.
Two shared INPUT/TCP and FORWARD/TCP443 native sets preserved original annual
IPv4 / 30-day IPv6 ends, native history, foreign handles and chain rule order.
The rejected batch had no partial commit and consumed its private generation.
Recovery kept singleton timeouts without reactivating auto-merge or the old writer.

The strict ordinary pair's shared adoption refusal and retained blocking marker
were verified; three jobs denied both under owner locks and after their release.
No target/old writer activation, API publication or qualified save was performed.
This is an operator stdout receipt, not independent ROOT archive retrieval.
Initial legacy shape and bad seven-day TTLs were private fixture provisioning.
The known degraded host remains unhealthy/unrepaired, with zero host lifecycle/
native/firewall mutations and apply/release readiness false.

Next work needs an explicit shared-scope callback/owner contract, followed by
runtime/effect audits before release; do not loosen INPUT-only pair safeguards
or rerun unchanged conversion gates. Docker union/persistence, production writer
closure, installed migration, continuity, boot, packets and permanent migration
remain unaccepted. Compatible kernel recovery alone does not authorize restart.


### Shared callback/owner V6 prepared — ROOT result pending (2026-11-19)

A separate pure shared-native contract now enrolls the exact two prepared native
sets with INPUT TCP and FORWARD TCP443 references. The existing INPUT-only pair
adapter remains strict and rejects shared adoption. This prototype is not wired
into an installer or production defaults.

The V6 private gate combines the original five-lock owner, real source closure,
V5 shared conversion, three read-only restored callbacks and original runtime/
kernel expiry audits. Private ordinary callback admission follows verification,
the exact completed-owner archive and actual five-lock release. Actual fresh
30-day IPv4/IPv6 bans and explicit unbans have durable per-effect completion.
A separate mode injects an audit failure after an effect; the pending claim must
remain and block SDK repair, later callbacks and scheduled work without another
kernel/generation change. API transport ACK is recorded separately from effect
success. The injected failure is controlled, not evidence of natural corruption.

Both nonroot SDK/SQLite/Linux-lock/pidfd runs passed with an own-file nft model
and modeled ROOT credential checks. Double review passed 16 callback tests,
17 shared planner tests, 26 unchanged pair tests, 9 source-join tests,
9 activation-barrier tests, 7 parent-envelope cases and release static checks.
Builder output is byte-identical, payload pins match the nonroot receipt, and
accepted V4/V5 operator artifacts remain unchanged. Real-kernel V6 acceptance is
PENDING until operator execution of the versioned sudo script.

No default API publication, Docker union integration or qualified persistence is
accepted here. The three fixed job roles explicitly refuse this unsupported
shared contract. Ordinary lifecycle and natural-expiry callbacks remain OPEN;
fixture cleanup explicitly revokes admission before stopping owned processes,
which does not qualify ordinary shutdown. Production writer/ingress closure,
installed migration, protection continuity, reboot, packets and permanent-ban
migration remain separate gates. The known degraded host is preserved,
unhealthy and unrepaired; apply/release readiness stays false. Permanent bans
remain unsupported by this finite-only prototype; the separate foreign-install
migration decision remains default 365 days with explicit opt-in for permanence.


### V7 parent-only correction after network identity / clock event (2026-11-19)

V6 stopped before any private phase because networkd identity changed. Original
boot remained unchanged. Chrony large forward correction was explicitly approved
once; its initially incomplete system NTP postcheck is retained alongside later
successful synchronization. Original native history, runtime, config/actions and
kernel policy remained exact in the post-clock audit. Old degraded lease ends
remain unhealthy; clock mapping changes do not constitute lease repair.

V7 retains all21 V6 private payloads byte-for-byte, and allows only the exact
recorded networkd PID/invocation and provenance-checked approved clock delta in
the parent expectation. Historical references are not overwritten. Generation
may advance between separate cron-active observations; V7 still requires stable
observations and unchanged generation during its own fenced test. Nine clock
provenance tests and seven parent models passed. ROOT V7 remains PENDING; V6
failure and all lifecycle/natural-expiry/production/release gaps remain retained.


### Operator V7 shared callback/owner kernel PASS (2026-11-19)

Operator case `/var/backups/mb32-private-shared-actor-v7-7xx6l4jx` reports
`PRIVATE_SHARED_CALLBACK_OWNER_GATE_V7_PASS`. Forward and injected audit-failure
phases passed with null errors, empty cleanup lists and completed parent postcheck.
This is a user-pasted stdout receipt, not independent root archive retrieval.
The original V6 refusal and incomplete immediate NTP postcheck remain retained.

Real private kernel/SDK execution verified original annual IPv4 / 30-day IPv6
runtime and kernel ends, same original five-lock owner through source closure/
conversion/target audit, three read-only restored callbacks without generation/
kernel writes, verified archive and lock release before private admission, fresh
30-day bans and explicit unbans in both families, durable completions and foreign
INPUT TCP / FORWARD TCP443 handles/order preservation. The controlled post-effect
audit failure retained uncertainty; actual subsequent SDK attempts and fixed
jobs refused without another kernel/generation effect. API ACK alone did not
constitute callback success. Cleanup admission revocation is fixture-only.

The exact network identity and approved clock mapping were scoped exceptions;
historical references were not overwritten. The known degraded host remained
unhealthy/unrepaired and preserved, with zero host lifecycle/native/firewall
writes. This private PASS does not deploy the 30-day host policy or authorize
apply/release. No default API publication, Docker union integration, qualified
persistence, natural expiry, ordinary lifecycle, production writer/native ingress
closure, protection continuity, boot, packets or permanent migration is accepted.

Next focused work: natural-expiry callback semantics for the explicit shared
contract, preserving the original canonical end and remaining-peer union rules.
Do not substitute elapsed-shorter/new-policy restoration, silently prune unknown
members, weaken pending claims or replay this unchanged accepted gate. Ordinary
lifecycle remains a separate gap; test cleanup refusal is not its implementation.


### V8 known natural expiry prepared — ROOT PENDING (2026-11-19)

Added pure `f2b-finite-shared-expiry.py`, separate from the accepted V7 shared
callback contract. It classifies a previously known, now-due and kernel-absent
member without silently pruning its durable receipt. Only that selected unban
callback retires the receipt; it submits no nft deletion or TTL refresh. A check
never retires queued expiries, and unrelated ordinary effects preserve them.
Unknown members, missing unexpired members, due-but-present members, changed
layout/end/generation and retained uncertainty remain refusals. A new ban on the
same address waits for completion of the expired receipt.

The private callback can wait at most two seconds for an expiry-boundary read to
become consistent, before admission/serial locks. This repeats reads only, checks
pending each time, never repeats an effect and does not broaden the pure expiry
predicate. Unknown membership refuses immediately; persistent mismatch refuses
at the deadline. Every callback still revalidates after acquiring admission.
Unban attempts are explicitly recorded as NOT admitted before that wait, so an
attempt blocked by pending is not mistaken for absence of a real SDK callback.

The prepared V8 gate uses three actual 20-second original native tickets restored
under the 30-day policy, waits on real clocks, verifies actual IPv4/IPv6 unbans,
three durable selected retirements with zero nft delete/refresh, and an actual
post-expiry fresh 30-day ban plus explicit unban. A second mode injects a failure
after the first selected expiry effect; the pending claim must retain uncertainty,
block later actual unban retirements and fixed jobs, and prevent another generation
change. SDK unban does not necessarily invoke actionrepair; the proof observes
actual attempts/pending directly. No wall-clock change is used by this test.

Both own nonroot SDK/SQLite/five-lock/pidfd modes passed with an expiry-aware nft
FILE MODEL and own-UID credential model. This is not real-kernel acceptance.
Review passed 14 expiry decisions, 6 bounded-read cases, the unchanged 16 callback,
17 shared, 26 pair and 9 source-join tests, 9 clock provenance, 9 activation and
7 parent-envelope models, release static checks and idempotent shell generation.
All V7 parent helper ASTs and its recorded network/clock exceptions are unchanged.
Only original source fixture duration assertions change to typed 20s; admission,
stop, original native authority and completion protocols remain pinned.

Earlier failed fixtures/assumptions and the standalone detailed diagnostic are
retained; no operator sudo V8 has run. ROOT result remains PENDING. This scope
excludes same-IP peer/Docker union expiry integration, qualified persistence,
ordinary lifecycle, production writer/ingress closure, installed host migration,
protection continuity, boot, packets, permanent migration and release acceptance.
The separate peer jail stays intact but is not a same-IP union proof. Fixture
cleanup revokes admission, not ordinary lifecycle acceptance. The known degraded
host is preserved, not repaired or accepted healthy; no default policy is deployed.


### V8 ROOT partial result and V9 zero-TTL observation fix (2026-11-19)

V8 operator case `/var/backups/mb32-private-shared-expiry-v8-c_ip7sxl` passed
natural expiry on real private kernel: three original20s tickets under30d policy,
IPv4/IPv6 callbacks, selected receipt retirement with no nft delete/refresh and
post-expiry fresh30d ban/unban. The whole gate REFUSED in expiry-uncertainty;
parent postcheck preserved the known degraded host, with zero host mutations.
The original partial result must not be promoted to whole-gate acceptance.

The retained failure diagnostic shows `192.0.2.18` unban reached read observation
but not admitted unban: strict pair parser raised `Canonical unique finite member`.
No pending marker or injected-fault observation existed; the other two expiries
completed and generation became3. The failed address's receipt remained. The
exact offending raw member was not captured, so zero remaining TTL is a boundary
hypothesis consistent with this parser refusal, not a proven historical raw value.

V9 handles only a narrowly typed known zero-TTL sample as ObservationPending:
canonical singleton, no duplicate, finite nonnegative TTL, known original end
within1s. Both families are parsed for unknown/invalid members before waiting.
A zero sample is never interpreted as absence or permission to retire a receipt.
The existing bounded read loop waits for fresh evidence outside admission/serial
locks, rechecks pending and still refuses a persistent mismatch after2s. No effect
retry or original-expiry rewrite is introduced. Raw zero and final refusal samples
are retained in private diagnostics to avoid losing the offending data again.
The old strict pair parser and shared scope policy remain unchanged.

Both nonroot SDK modes passed with one deliberately injected synthetic zero-TTL
read in EACH mode, and each recorded typed-zero observation before completion.
Firewall/ROOT credentials are still models, not kernel acceptance. Review passed
22 expiry decisions,9 exact read-observation cases, the retained16callback/17shared/
26pair/9join/9clock/9activation tests,7parent models and release static checks.
All V8 worker/source/owner/authority/completion payloads remain exact; only the
expiry decision module and its private callback observation code change. All
parent helper ASTs remain exact V7/V8, including network/clock provenance guards.
Accepted V7 and refused V8 scripts remain immutable; do not rerun the old V8
builder against the newly updated prototype source.

ROOT V9 is PENDING. Scope still excludes same-IP peer/Docker union integration,
qualified persistence, ordinary lifecycle, installed migration, writer/ingress
closure, protection continuity, boot, permanent migration, packets and release.
Known degraded host stays unhealthy/unrepaired and defaults remain undeployed.


### Operator V9 private natural-expiry kernel PASS (2026-11-19)

Operator case `/var/backups/mb32-private-shared-expiry-v9-qanc9zt2` reports
`PRIVATE_SHARED_NATURAL_EXPIRY_GATE_V9_PASS`, both natural-expiry and
expiry-uncertainty phases, null primary/post errors and empty cleanup lists.
Parent postcheck preserved the known degraded host with zero host lifecycle,
native or firewall writes. This is a user-pasted operator receipt, not independent
root archive retrieval. The original V8 partial refusal remains immutable.

Accepted private scope: three real20s original tickets restored under30d policy,
actual IPv4/IPv6 actionunban, original runtime ends and read-only restored callbacks,
three selected expiry completions without nft delete/refresh, then actual fresh30d
ban and explicit unban. Under controlled first expiry post-effect audit failure,
the uncertainty claim remained and later actual attempts could not advance
generation or retire more receipts. No clock change or automatic recovery occurred.

V9's typed zero-TTL observation route was deterministically exercised in both
nonroot model runs. The operator summary confirms V9 phases passed, but does not
itself show whether a raw zero-TTL sample occurred in this root execution; do not
infer that historical V8's offending raw member is now proven to have been zero.
The strict decisions never equate a zero sample with kernel absence.

Next focused integration is same-IP remaining-peer / Docker union expiry:
selected manualblock expiry must leave the longest still-live peer deadline,
and final known union removal must use verified prior membership, without
unknown pruning or TTL renewal. That integration, qualified persistence and
ordinary lifecycle remain OPEN. Production writer/native ingress closure,
installed migration, protection continuity, boot, packets, permanent migration
and release acceptance remain OPEN. Current host policy is not deployed, and
the known degraded kernel is not repaired or accepted healthy.


### V10 explicit four-target same-IP union prepared — ROOT PENDING (2026-11-20)

Added pure `f2b-finite-shared-union.py`. The new contract explicitly enrolls native
INPUT TCP / FORWARD TCP443 plus two private Docker FORWARD TCP443 targets. Exact
full-layout equality covers all foreign objects/handles/order; only the four
selected memberships are variable. Native projection is permitted only after
full enrollment equality and actor-bound union digest checks. The accepted
INPUT-only pair and two-native-set contracts are not relaxed or silently reused
as approval to ignore Docker membership.

The private target uses real40s peer tickets on the same IPv4/IPv6 addresses as
original20s manualblock tickets restored under the30d policy. Actual peer callbacks
invalidate the shared generation under admission/completion barriers and make no
kernel write. The explicit private union job captures both complete runtime jails
and original SQLite rows twice OUTSIDE admission/serial locks, reconstructs the
fresh source capsule, then rechecks generation/scope/clock before any effect.
After durable intent, physical source freshness is checked again immediately
before generation/kernel changes. Post-commit native/source comparison also runs
outside those locks; its failure retains uncertainty, without automatic retry.
This does not prove production ingress exclusion or eliminate every root/API race.

Only a prior completed complete-source receipt permits deletion/retirement of an
old union member. Desired TTLs use the maximum still-active ORIGINAL peer end,
not now+duration. Natural known absence is retired without guessed deletion;
unknown membership refuses. Success publication follows independent kernel audit,
post-source equality, claim/generation recheck and durable receipt write. Callback
and job uncertainty markers block subsequent callbacks and fixed jobs.

Both own nonroot SDK/SQLite/five-lock/pidfd modes passed with an expiry-aware nft
FILE MODEL and own-UID ROOT credential model. Normal mode verifies same-IP max
ends, actual peer unban invalidating an already-captured job (deferred with no
extra kernel/generation/receipt effect), shortening to the remaining manual end,
actual manual expiry while the IPv6 peer remains, final known IPv6 member removal,
unrelated annual peer preservation, and idempotent sync without TTL refresh.
Uncertainty mode injects a failure after the first union batch: claim retained,
no successful receipt, actual later peer/native API requests may ACK runtime but
cannot change enforcement or generation, and later jobs refuse without repair.

Double review passed21 union decisions,7 exact precommit-clock cases,7 parent
models,22 expiry /16 callback /17 shared /26 pair /9 join /9 clock-provenance
regressions, release static checks, shell syntax and idempotent generation.
All V9 parent helpers and authority/fence/completion/source-drain payloads remain
exact. The accepted V9 operator script is frozen. A successful draft before the
last precommit clock check and a test-only natural-wait-budget refusal are retained;
only that fixture wait now allows25s for20s original tickets plus2s audit margin.
Source freshness remains5s. No operator sudo V10 has run.

This qualifies only the prepared private scope after a ROOT result. Installed
Docker scope, actual cron deployment, qualified persistence, ordinary lifecycle,
production writer/ingress closure, installed migration, protection continuity,
boot, packets, permanent migration and release acceptance remain OPEN. No default
API publication, host policy deployment or known-degraded-host repair is included.


### V11 narrow TCP443 representation fix — pre-sudo checkpoint (2026-11-20)

V10 ROOT case `/var/backups/mb32-private-shared-union-v10-plpd4k1j` refused its
first phase with `Refused: Explicit Docker TCP selector`; cleanup was empty and
parent postcheck preserved the known degraded host. The user's subsequent raw
kernel JSON proves the private Docker rules contain exactly `tcp dport443`,
correct-family source-set reference and drop, without the redundant explicit
meta l4proto match. Native FORWARD uses the same three-expression form.

V11 adds only a local-copy normalization when the ENTIRE expression list equals
that exact known TCP443/source/drop suffix. It inserts the redundant TCP selector
only into the comparison copy. Raw rules, handles/order and frozen enrollment
remain unchanged; other ports, UDP, accept verdict, wrong set, inequality,
missing port and extra expression remain refused. All other24 private payloads
are byte-identical to V10; parent helper ASTs, source/clock/identity guards,
callback/job/peer/owner/authority/completion logic are unchanged.

Both own nonroot SDK modes passed with an expiry-aware FILE model that reproduces
the observed three-expression native/Docker JSON. This is not real-kernel V11
acceptance.30 union tests passed; the two new kernel-form positive regressions
fail on frozen V10 while the other28 methods pass. Double review also passed
7 precommit-clock,7 parent models,22 expiry,16 callback,17 shared,26 pair,
9 source-join,9 clock-provenance, release static, idempotent generation and shell
syntax checks. Root result remains PENDING; no V11 sudo has run.

The accepted V9 and refused V10 scripts/evidence are preserved. Do not rerun
old V10/V9 builders against changed repository source. No changes to Lab Runner:
its review request was identified as wrong chat and stopped after read/test only.
No agent sudo, VM clone/reboot/restore, host clock/service/firewall/native mutation
or production deployment occurred. Known degraded host remains unrepaired and
unhealthy. Installed Docker/cron, qualified persistence, ordinary lifecycle,
production writer/ingress closure, installed migration, protection continuity,
boot, permanent migration, packets and release remain OPEN.


## 2026-11-20 — V12 private union test ready for operator sudo

The operator's read-only audit `/var/backups/mb32-two-clock-lineage-audit-v2-98ckkpyb`
completed with error=null, two current observations, strict Chrony correction
0.000311781s and unchanged selected memberships. Original-to-current sampled
BOOTTIME deadlines differ by about0.488s, within the existing5s tolerance.
The original degraded firewall reference remains unhealthy and unrepaired.
This is an operator-output receipt, not independently retrieved root evidence.

V12 changes the parent envelope only: exact observed SSH/networkd PID and
InvocationID exceptions, both separately approved clock-event records, pinned
full lineage audit, actual Chrony correction<=100ms plus normal/fresh source
and NTP flag, and no new epoch step across the private test. Other source,
policy, helper, cron, writer, marker and protected-unit comparisons remain.
All25 private payloads are byte-identical to reviewed V11. V11 and V10 remain
frozen; V11 was never run as root. No new SDK run was needed for this parent-only
change; V11's nonroot SDK/model evidence remains scoped as such.

Checks:8 parent models (including epoch-step refusal),5 clock-provenance methods
including22 invalid-event subcases,12 strict clock-parser tests, exact source and
payload comparisons, deterministic rebuild, Python compile and shell syntax.
Review: `private-shared-union-v12-final-review-20261120.json`.

Operator script: `MANUALBLOCK-V32-PRIVATE-SHARED-UNION-V12-20261120.sh`
SHA256: `a3f93a4877e032ac568b6fd0b28591eb061bb001c1c018141679cb57f82e9727`
Expected status: `PRIVATE_SHARED_UNION_EXPIRY_GATE_V12_PASS`.
Phases: union-expiry, union-uncertainty. Root result PENDING.
Copy script contents on the Mac, paste into the Ubuntu SSH terminal, authenticate
there, and return output. Agent has not executed sudo. Do not run V11 unchanged.
If refused, preserve the new case and inspect its actual error before any retry.

No new clock step, service/native/firewall mutation, repair, baseline adoption,
clone/reboot/snapshot/restore or deployment was performed. Qualified persistence,
ordinary lifecycle, installed Docker/cron scope, production writers/ingress,
installed migration, protection continuity, boot, permanent-ban migration,
packets and release acceptance remain open; ready_for_apply=false.


## 2026-11-20 — V12 private union ROOT PASS received

Operator stdout reports PRIVATE_SHARED_UNION_EXPIRY_GATE_V12_PASS at
`/var/backups/mb32-private-shared-union-v12-mg_6mqh2`. Both union-expiry and
union-uncertainty passed; error/post_error=null and cleanup_errors=[] in both.
This records supplied operator output, not independent retrieval of root files.

Normal phase: actual same-IP IPv4/IPv6 peer40s and original manual20s restored
under30d policy; longest remaining original union ends preserved; removal of a
longer peer shortens to the original manual end. Actual callback invalidates a
captured generation; stale job defers without effect/receipt. Known natural
absence retires only via prior receipt; final known IPv6 peer removed; repeated
sync does not refresh TTL. Unrelated annual peer and foreign handles/order remain.

Fault phase: controlled post-effect union audit failure retains the uncertain
job claim, with no later kernel/generation changes. Mode-specific false flags
for normal-path operations in this phase are not missing acceptance assertions.

Parent postcheck passed with the exact scoped SSH/networkd identities and both
approved clock records. Known degraded host preserved, still unhealthy/unrepaired;
host lifecycle/native/firewall writes=0, reference not overwritten, ready=false.
Original V10 refusal and unexecuted V11 remain retained. V12 script SHA256:
`a3f93a4877e032ac568b6fd0b28591eb061bb001c1c018141679cb57f82e9727`.
Raw output and parsed receipt: private-shared-union-v12-operator-output-20261120.txt
and private-shared-union-v12-pass-receipt-20261120.json.

Next focused integration: qualified persistence of this exact four-target union
result, with generation/source revalidation and no save after deferral or retained
uncertainty. Do not repeat V12 unchanged. Ordinary lifecycle, installed Docker/cron
scope, production writer/ingress closure, installed migration/host repair,
continuity, boot, permanent-ban migration, packets and release remain open.
No new sudo, VM changes, clock correction or host repair performed by agent.


## 2026-11-20 — V13 private shared union persistence, pre-sudo

V12 ROOT PASS remains frozen at mb32-private-shared-union-v12-mg_6mqh2.
V13 adds qualified persistence to that exact four-target union fixture.
Only worker.py, persist.py and union-job.py change;22 payloads including the
qualified saver, owner, authority, callbacks, source closure and planners remain
byte-identical. Qualified saver SHA256 remains
308b1d05fd4aa204a8e9857d59c7be52207e38485cd3e2afc6fc91b4fbaf40cd.
All V12 parent helper ASTs remain exact, including strict Chrony, both approved
clock records, pinned read-only audit and scoped SSH/networkd identities.

The fixed private reconcile-union job verifies source outside admission/serial,
then saves under exclusive admission/serial only after independent kernel audit.
The adapter wraps the unchanged saver's staged/final isolated reload validation:
exact owned layout/order/defaults/foreign values (only isolated handles differ),
all four memberships and original canonical ends within5s. Fresh source clock,
original generation and claim are checked through persistence. API source is
queried again outside admission after save; final generation/claim/kernel and
file hashes are checked before durable completion. No save() lock reacquisition.

A saver return is not completion. Any later failure retains the claim and files;
there is no job retry or post-source-error rollback. Existing internal file-only
rollback within qualified commit remains unchanged, and is not a host repair.
Relative saved TTL validation here is not cold-boot absolute-expiry acceptance.
Unsupported old fixed jobs remain explicitly refused; no production cron install.

Three phases in one operator script:
- union-expiry: actual original20s/native30d policy and same-IP40s peers; qualified
  saves through maximum/shortening/natural expiry/final removal; actual callback
  generation deferral leaves saved files unchanged; idempotent sync no TTL refresh.
- union-uncertainty: controlled kernel post-effect audit failure occurs before
  saver; files unchanged, claim retained, later callback/job/reconcile effects deny.
- save-uncertainty: qualified saver returns, then controlled audit failure retains
  changed files and claim; no success receipt or later save/effect/replay.

Both draft and final nonroot own Linux SDK runs passed all three phases. Root
credentials, nft effects/text and isolated reload are explicitly modeled there;
snapshot/commit/atomic methods and new semantic verifier run in the model.
Final source pins match all25 root payloads. No sudo or host API was used.
10 verifier tests,11 orchestration tests (including source/file/generation drift
and clock expiry/step during save),7 precommit-clock and8 parent models passed.
The saved-file drift regression fails if its final check is removed. Python and
shell syntax, deterministic rebuild, frozen V12 hash and parent/payload comparisons
passed. A draft test aliased current/captured clock dictionaries; that harness
alias was fixed to a copied captured sample. No root source changed for that fix.

Review: private-shared-union-save-v13-final-review-20261120.json.
Final SDK receipt: nonroot-shared-union-save-v13-final-result-20261120.json.
Script: MANUALBLOCK-V32-PRIVATE-SHARED-UNION-SAVE-V13-20261120.sh
SHA256: c332db170f82ef1c96c7f91fec8d71d0ad7dc82dbb42c3ec593a235cf7f79904
Expected PRIVATE_SHARED_UNION_SAVE_GATE_V13_PASS. Root result PENDING.
Copy contents on Mac, paste into Ubuntu SSH, operator authenticates and returns
output. Preserve any refusal and inspect actual evidence before considering retry.

Known degraded host remains unhealthy/unrepaired, no reference overwrite,
clock step, host service/native/firewall mutation, clone/reboot/snapshot/restore
or deployment. Ordinary lifecycle, installed Docker/cron, production writer/API
ingress closure, installed migration/host repair, continuity, boot, permanent-ban
migration, packets and release remain open. ready_for_apply=false.


## 2026-11-20 — V14 saved-layout TCP representation fix, pre-sudo

V13 refused its first union-expiry phase at saved owned-layout comparison;
cleanup_errors=[] and parent postcheck passed. No full V13 phase accepted.
Original refusal at mb32-private-shared-union-save-v13-n66b4j42 remains retained.

Operator structure-only diagnostic mb32-private-save-layout-diagnostic-qg6laavf
reported19 original and reloaded rows, untruncated diff with exactly two changes:
meta l4proto=="tcp" becomes meta l4proto==6. Reconstructed numeric structure
already differs from original symbolic binding; reconstructed==saved reload.
Thus the observed discrepancy is the numeric nft JSON representation, not an
observed rule/port/chain/order change. No original ticket/timer authority or host
acceptance is inferred from that empty-structure private diagnostic.
Receipt: shared-save-layout-diagnostic-captured-receipt-20261120.json.

V14 changes only owned_layout() in the private persistence comparison adapter.
After copying each row and excluding isolated handles as before, only an exact
expression {match:{left:{meta:{key:l4proto}},op:==,right:tcp}} is compared as6.
Raw enrollment and kernel documents remain unchanged. Other selector types,
operators, protocols, ports, actions, set defaults, comments and order remain
strict. Other24 payloads, qualified saver and all V13 parent helpers are exact.
No job/claim/source/freshness/permission checks changed.

14 verifier tests and8 parent models passed. Two new symbolic-original/numeric-
reload positive tests error at the exact historical comparison on frozen V13;
its other12 tests pass. Nonroot own Linux SDK passed all three modes while
explicit nft/root credential/reload models reproduce symbolic native reads and
numeric reload. Source pins match all25 root payloads; this is not root kernel
acceptance. Shell/Python syntax, deterministic rebuild, helper/payload comparison
and frozen V13/V12 hashes passed. Existing V13 job orchestration11/precommit7
checks remain scoped to the exact unchanged job; no repeat needed for this fix.

Review: private-shared-union-save-v14-final-review-20261120.json.
SDK receipt: nonroot-shared-union-save-v14-result-20261120.json.
Script: MANUALBLOCK-V32-PRIVATE-SHARED-UNION-SAVE-V14-20261120.sh
SHA256: 06c2caacf401ef9e186b3e6443ee15a43d123e7ac39fe6a487ab883965f6f9b3
Expected PRIVATE_SHARED_UNION_SAVE_GATE_V14_PASS; root PENDING.
Same phases: union-expiry, union-uncertainty, save-uncertainty.
Operator copies contents on Mac, pastes into Ubuntu SSH, authenticates and sends
output. Do not run old V13 unchanged. Preserve any refusal before further change.

Known degraded host remains unhealthy/unrepaired. No agent sudo, host clock,
service/native/firewall mutation, reference adoption, VM clone/reboot/snapshot/
restore or deployment. Ordinary lifecycle, installed Docker/cron, production
writer/ingress closure, installed migration/repair, continuity, boot, permanent-
ban migration, packets and release remain open; ready_for_apply=false.


## 2026-11-20 — V15 stateful finite snapshots, pre-sudo

V14 refused first union-expiry at original canonical saved expiry, cleanup empty,
parent postcheck passed. Exact original failing member/TTL was not retained, so
that historical instance remains scoped as an expiry refusal, not retrospectively
reclassified. V13 layout refusal and V14 refusal remain frozen.

Operator private kernel probe mb32-private-save-ttl-diagnostic-5sbcihrk aged
modeled IPv4/IPv6 elements7.012100s. Stateless -s output omitted expires and
reloaded original20s/40s timeouts, shifting both BOOTTIME ends+7.062418s.
Stateful output included expires12s/32s and shifted ends-0.905096s, within the
existing5s audit tolerance. No clock change or native-ticket authority inferred.
Receipt: private-save-ttl-diagnostic-captured-receipt-20261120.json.
The earlier FILE model incorrectly assumed -s preserved remaining lifetime.

V15 private persistence adapter now exports both fixed tables with
nft -n list table inet NAME, preserving expires and the saved-at header. It calls
the unchanged qualified commit/staged/final isolated validation implementation.
The frozen saver's stateless snapshots() method remains present but is unused by
this adapter. No installed/default saver or policy was changed. Comparison,
original-end5s tolerance, source/generation/claim, final file hash and fault
retention checks remain exact. Validation failure now captures raw loaded
JSON/binding/state/expected ends in a private SAVE-VALIDATION-REFUSAL file.

Only persist.py and worker.py change;23 other payloads and all V14 parent helper
ASTs are exact. Worker normal phase waits6 actual seconds outside callback locks
before first sync, making timeout replay exceed5s without changing any clock.
The original20s native and40s peer fixture remains, and source freshness is still
captured afterward with unchanged5s validity. Other fixture helpers unchanged.

Corrected nonroot model retains original element timeouts, omits expires for -s,
quantizes stateful expires, and models relative timers from reload time rather
than subtracting saved-file age. Three V15 own Linux SDK modes passed. Actual
export traces:10 stateful table exports normal,0 pre-save fault,2 post-save fault.
A sensitivity run with exact V14 exporter in the aged V15 fixture/model refused
at Saved original canonical expiry, with two stateless exports. This is model
sensitivity, not a rerun of original V14 root evidence. All own sources removed;
nft/kernel/namespace validation and root credentials remain explicitly modeled.

17 adapter/verifier/snapshot tests,3 export-model tests and8 parent models passed.
Source/payload comparisons, Python/shell syntax, deterministic rebuild and frozen
V13/V14 script hashes passed. Job orchestration and original authority unchanged.
Review: private-shared-union-save-v15-final-review-20261120.json.
SDK: nonroot-shared-union-save-v15-result-20261120.json.
Sensitivity: nonroot-shared-union-save-v14-exporter-sensitivity-20261120.json.

Script: MANUALBLOCK-V32-PRIVATE-SHARED-UNION-SAVE-V15-20261120.sh
SHA256: 9a26a590c38bd902b2975eac43818f64d5a2c2402f199891bd86997bb9088174
Expected PRIVATE_SHARED_UNION_SAVE_GATE_V15_PASS; root PENDING.
Modes unchanged: union-expiry, union-uncertainty, save-uncertainty.
Operator copies on Mac, pastes contents into Ubuntu SSH and returns output.
No unchanged V14 rerun, no tolerance widening or historical evidence overwrite.

BLOCKING before installed integration: audit/replace all stateless saver paths
that can refresh finite bans; private V15 is not an installed fix. Relative
expires export is not absolute-expiry cold-boot authority after elapsed downtime.
Ordinary lifecycle, installed Docker/cron, production writer/ingress closure,
installed migration/repair, continuity, boot, permanent migration, packets and
release remain open. Known degraded parent stays unhealthy/unrepaired. No agent
sudo, host lifecycle/native/firewall/time writes or VM change; ready=false.


## 2026-11-20 — V15 private union persistence ROOT PASS received

Operator output reports PRIVATE_SHARED_UNION_SAVE_GATE_V15_PASS at
/var/backups/mb32-private-shared-union-save-v15-yp365eog. All three phases passed,
error/post_error=null, and cleanup_errors=[] for every phase. Evidence is the
supplied operator output, not independent retrieval of the root case files.

Normal union-expiry: stateful expires export and qualified file commit passed
with actual pre-save6s aging beyond the existing5s audit tolerance. Original
remaining peer maximum ends and shortening to original manual end were preserved;
actual generation deferral left saved files unchanged; natural known expiry and
last known removal were persisted, final removed members absent, idempotent sync
without TTL refresh. Unrelated annual peer and foreign handles/order preserved.

union-uncertainty: controlled kernel post-effect audit failure blocked saving,
retained the uncertain claim and allowed no later kernel/generation change.
save-uncertainty: saver returned, controlled later audit failure retained saved
files and claim without replay or later effect. Mode-specific false flags are
intentional branch scope, not missing normal-path assertions.

Parent postcheck passed with original bad reference and exact scoped service/
clock identities. Host lifecycle/native/firewall writes=0, known degraded host
preserved, still unhealthy/unrepaired; no reference overwrite, ready=false,
release=false. V13/V14 refusals and both diagnostics remain historical evidence.
V15 script SHA256 remains9a26a590c38bd902b2975eac43818f64d5a2c2402f199891bd86997bb9088174.
Receipt: private-shared-union-save-v15-pass-receipt-20261120.json.
Raw: private-shared-union-save-v15-operator-output-20261120.txt.

The focused private shared union persistence gate is now complete. Do not repeat
V15 unchanged. Next implementation task: propagate the expiry-preserving export
into the candidate saver and check its relevant callers/regressions before any
installed integration; existing installed/default stateless saver remains UNFIXED
and blocks deployment. This does not authorize live installation or host repair.
Relative expires snapshots remain insufficient as absolute-expiry boot authority
across downtime. Ordinary lifecycle, installed Docker/cron scope, production
writer/ingress closure, installed migration, continuity, boot, permanent-ban
migration, packets and release remain open. No new agent sudo/VM/clock/host writes.


## 2026-11-20 — Candidate persistence source propagation complete

The working-tree v0.34 saver now retains expires via stateful numeric table
exports and a saved-at epoch header. Its snapshot bytes match the exact private
V15 accepted stateful primitive; every other saver function matches that
qualified dependency. No locks/commit/rollback/ports logic changed.

Caller audit corrected remaining current exports in upgrade persistence
preparation, upgrade owned-table/full-text backups and live Docker table refresh.
Fresh install/recovery, port wrapper and fixed sync/save cron already delegate to
the shared saver. Native installer snapshot was already stateful. Historical
bootstrap-v033-lab remains the original stateless source fixture; frozen private
archives and original evidence were not edited.

Seven new repository tests passed, covering aged IPv4/IPv6/counters/foreign text,
failed read without commit, lock-held complete save, real prepare_persistence
on owned paths and extracted Docker capture branch with owned nft stub. Five
behavioral/route regressions fail on the original HEAD source with no test errors.
Existing port-persistence (non-net), upgrade, package and release-static scripts
passed. Python/bash syntax and diff whitespace checks passed. CI now includes the
new regression script; remote CI/private kernel port fixture not run this turn.
The source-only equivalence to V15 does not qualify a rebuilt archive or installer.

Review: candidate-stateful-persistence-source-review-20261120.json.
Review script: review-candidate-stateful-saver-20261120.py.
Repository contract: releases/v0.34/docs/PERSISTENCE-EXPIRY.md.
Candidate runtime sources changed: f2b-save-owned-tables.py,
upgrade-v033-v034.py,04-install-docker-block-v034.sh. New regression:
tests/test_persistence_expiry.py, registered in ipv6-tests CI.

This closes the candidate-source propagation subtask within M1. Installed helper
copies remain unchanged and unqualified. Old finite-handoff archives still carry
their original helper and false readiness; a working-tree change does not fix or
accept them. Relative expires remains insufficient across elapsed downtime;
absolute native-end boot/recovery reconciliation remains open. No live repair,
installation, host service/native/firewall/time action, SSH or sudo performed.
Known lab parent remains explicitly unhealthy/unrepaired.

Next focused M1 work: ordinary lifecycle paths (start/check/flush/stop/reload and
repair refusal) against this shared native/Docker contract, then reviewed actual
writer/ingress coordination. Keep the existing component acceptance scopes;
no unchanged V15 rerun. M1 and release/apply readiness remain OPEN/false.


## 2026-11-20 — V16 read-only lifecycle and retained failure, pre-sudo

This focused M1 gate covers actual prepared shared actionstart/actioncheck/
actionreload and explicit repair refusal. Mutating flush/stop, ordinary restart,
continuity and installed writer/API ingress closure remain unimplemented/open.
The new public development renderer f2b-finite-shared-check.py adds fixed literal
start/reload entries to the existing shared profile, enables non-demand startup,
and retains flush/stop/repair refusal and false install/release flags.

Private V16 starts under the original continuous five-lock owner, verifies
restored original ends, releases that verified owner and reloads the same private
jail with the real fail2ban-client against only its own socket/config. Generation,
kernel, saved files and native history must remain unchanged through reload;
all eight loaded templates are checked. A controlled failure before completion
intent/kernel effect causes actual SDK healthy actioncheck and successful fresh
IPv4 retry; IPv6 fresh ban also completes. This is not uncertain-effect retry.
The canonical repository saver (stateful snapshots/qualified commit) is then
executed and independently validated with the complete original native source.

A modeled unknown member is injected only into a private native set. Actual ban
ACK/runtime/DB publication then causes failed callback/check and explicit SDK
repair refusal. The first failure must not invoke SDK stop/start fallback.
LIFECYCLE-REFUSED.json is written while shared admission and serial locks remain
held. Removing only that known injected fault does not clear the marker. Later
native/peer API attempts and all fixed jobs refuse without generation/kernel/save
changes; retained private runtime/kernel disagreement is explicitly reported.
Owned daemon cleanup is not ordinary lifecycle acceptance and retains the marker.

Pre-sudo review found and discarded a draft with marker publication outside the
locks; the exact dynamic regression rejects it in all three read-operation
subcases. That draft is preserved under readonly-lifecycle-v16-before-atomic-
refusal-review-20261120. No root execution occurred. The first own SDK run
refused an old expected seven-method template; its expectation was corrected to
the new renderer. The second run reached fresh-ban sync and exposed fractional
callback times versus integral SQLite source times, retaining both results.

Installed Fail2Ban1.1.0 addBan source was read without sudo: both original native
rows use int(round(ticket.getTime())). Observed IPv4 callback .314 seconds rounds
down, IPv6 .517 rounds up. The pure pair selector now uses the same encoding for
fresh30d starts/ends, retaining callback_start and timestamp_encoding evidence.
Original restored native ends are unchanged. Canonically expired/future values
still refuse; no generation/source equality or5s tolerance was relaxed. Eight
fractional/both-family subcases plus expiry refusal reject the frozen old selector.

The final own nonroot Linux SDK/model run PASSED one readonly-lifecycle phase,
including actual private reload and first healthy/broken SDK checks, canonical
saver, claim persistence after fixture-only cleanup and clean owned processes.
NFT/kernel effects, isolated persistence loading and root ownership are explicitly
modeled there. Final source pins match all26 root payloads. ROOT remains PENDING.

Checks:7 renderer tests,6 barrier methods including3 failed-read lock subcases,
7 parent models,28 pair tests and68 shared callback/expiry/union tests passed.
The discarded unlock-first draft fails3 lock subcases; old time selector fails
9 subcases across2 methods. Parent helper ASTs remain exact V15;19 old payloads
are byte-identical. Added readonly profile plus changed pair/wire/worker/persist/
saver/callback are pinned. Existing effect/audit bodies are exact V15. Syntax,
deterministic build, frozen V15 hash and current canonical saver equality passed.
CI now includes finite timestamp and read-only renderer tests; remote CI not run.

Script: MANUALBLOCK-V32-PRIVATE-READONLY-LIFECYCLE-V16-20261120.sh
SHA256: b29e8077b4a6d3063816668177e21e391d1cec6c20ad59bdced9e029de02dc8a
Expected PRIVATE_READONLY_LIFECYCLE_GATE_V16_PASS; single readonly-lifecycle phase.
Review: private-readonly-lifecycle-v16-final-review-20261120.json.
SDK receipt: nonroot-readonly-lifecycle-v16-third-result-20261120.json.
Operator copies contents on Mac, pastes into Ubuntu SSH, authenticates and sends
output. Preserve any refusal and read its actual child error before further work.

No agent sudo, host service/native/firewall/time changes, VM clone/reboot/snapshot/
restore, installation or repair. Known degraded host stays unhealthy/unrepaired.
Exact prior clock/unit exceptions and original references retained. Installed
saver/default profile, mutating lifecycle, actual writer/ingress closure, complete
artifact, migration, continuity, boot, permanent migration, packets and release
remain unaccepted. Apply/release readiness=false. Do not rerun accepted V15.


## 2026-11-20 — V16 private read-only lifecycle ROOT PASS received

Operator pasted PRIVATE_READONLY_LIFECYCLE_GATE_V16_PASS from
/var/backups/mb32-private-readonly-lifecycle-v16-m6vc6776. The readonly-lifecycle
phase passed, error/post_error=null and cleanup_errors=[]. The local receipt is
an explicitly labeled summary of supplied operator output, not independently
retrieved root case files and not a full byte-for-byte STATUS.json copy.

Accepted component scope: actual original-owner prepared shared actionstart,
normal actionreload preserving native history/generation/kernel/files, healthy
SDK actioncheck and retry after a controlled known pre-effect failure, actual
both-family fresh30d effects and canonical candidate saver integration. The
fresh selector matches native SQLite int(round(ticket.getTime())) while retaining
raw callback-time evidence; restored original ends remain unchanged.

Negative case: private unknown-member injection caused actual broken invariant
check and explicit repair refusal without first SDK stop/start fallback. The
durable lifecycle marker stayed after known fixture-only fault cleanup. Later
native/peer callbacks and fixed jobs refused without kernel/generation/save
changes. API ACK/runtime/DB disagreement with enforcement is explicitly retained;
this is not a healthy private post-fault activation or automatic recovery.
Owned process cleanup passed and is not ordinary mutating stop acceptance.

Parent postcheck passed: known degraded host preserved and still unhealthy/
unrepaired, no original-reference overwrite, host lifecycle/native/firewall
writes=0, ready/apply/release=false. Prior source and refused cases retained.
Script SHA256 b29e8077b4a6d3063816668177e21e391d1cec6c20ad59bdced9e029de02dc8a.
Receipt: private-readonly-lifecycle-v16-pass-receipt-20261120.json.

Read-only start/check/reload subgate is complete; do not repeat V16 unchanged.
Next M1 block: define and implement scoped mutating flush/stop and complete
source/target restart handoff, preserving original native ends and same-IP peer
union ownership. Production writer/API ingress closure, installed/default
integration, exact artifact, continuous protection, real boot/packets and
permanent migration remain separate open gates. V16 grants none of these.
No new agent sudo, SSH, VM, clock or host changes occurred while recording it.

### 2026-11-21 — V16 received; V17 staged at operator sudo

V16 read-only lifecycle root PASS received from
`/var/backups/mb32-private-readonly-lifecycle-v16-m6vc6776`. Continue M1 with the
narrow coordinator-only native flush/stop gate before implementing a restart.
V17 has two private modes: normal stop reply and injected missing stop ACK.
Both require four actual original-daemon callback roles, a single recomputed
native-member drain, same-IP longer original IPv4/IPv6 peer union preservation,
stable closed native history, actual original pidfd/socket closure, and retained
stopped marker/job refusal. No restore, automatic retry, or restart is attempted.
An intentional private native protection gap is explicit.

Prepared checks passed: pure planner 11, exact completion/refusal barrier 11,
outer-parent models 8, final nonroot own SDK/five-lock/pidfd modes 2. Nft/root
credentials/persistence loading are modeled in those nonroot modes; privileged
kernel acceptance is pending. All existing parent guards stay unchanged, and
known degraded host state is not repaired or adopted healthy. Final shell hash:
`26bc2e2788a461ab3f8ec589faf8e9cc290000497eda064c955a5960a2ea1d74`.

After a root PASS: design original-end restoration and a new read-only restored
actor under the same handoff owner; release admission only after independently
verified runtime/native/kernel agreement. Missing stop ACK retains uncertainty
and is not an automatic continuation grant. Other M1 and later roadmap gates
remain open; this does not add a release or host apply claim.

### 2026-11-21 — V17 root PASS received

`/var/backups/mb32-private-coordinated-stop-v17-wz64x8ir` passed both normal stop
and injected missing-ACK modes. All errors were null, cleanup empty; native drain
once, peer union/history preserved, stopped marker and saved files retained,
next jobs denied. Missing ACK was not reclassified. Host remained known degraded,
with zero host lifecycle/native/firewall writes; readiness/release stayed false.
The preceding V17 pending-root entry is historical. Summary evidence is the
operator's supplied output, not a fresh retrieval of original STATUS bytes.

Next M1 gate: keep one owner continuously across admitted stop, stable closed
source, restoration of still-active original absolute ends and a separate
read-only restored actor. Independently verify native/runtime/kernel agreement
before releasing ordinary admission. Preserve old source/actor evidence and
peer maxima. ACK-loss retains uncertainty and blocks automatic continuation.
Ordinary restart, production writer/ingress closure and later roadmap gates
remain open.
