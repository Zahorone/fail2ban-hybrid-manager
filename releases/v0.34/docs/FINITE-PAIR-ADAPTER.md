# Selected finite native/Docker pair adapter

`scripts/f2b-finite-pair.py` is a development-only, pure source/metadata adapter
and element transaction planner. It performs no command execution, installation,
service operation or file write. A returned plan is data, not mutation authority.
It is not part of the supported installer or migration entrypoint.

The input contract is bound to the reviewed selected manualblock action pair:
`nftables-allports` and `docker-sync-hook`. This mapping does not accept arbitrary
jails, action command text, enforcement scopes or a complete writer graph.

## Implemented behavior

- New manualblock callbacks select 2,592,000 seconds from the actual ticket
  timestamp. They do not add a fresh duration to callback execution time.
- Restored callbacks require the original finite source row, preserving its
  start, duration, end and identity. Missing/expired/ambiguous/permanent source
  refuses; the restored runtime duration does not replace the original end.
- The native target is an existing converted singleton timed set referenced at
  INPUT priority -1 by the original family/source/drop rule restricted to TCP.
  Implicit FORWARD or UDP/all-protocol expansion refuses.
- Kernel chain/rule/set definitions, handles and reference order are frozen.
  Only selected member additions/removals may be planned, in one atomic batch.
- Current members and their finite ends must match complete independently
  verified prior membership. Unknown members, wrong ends, stale generation,
  pending uncertainty, legacy interval/auto-merge sets and unsupported native
  refresh/reban refuse. No broad pruning or automatic repair occurs.
- A Docker ban retains the longer known end when another jail already owns the
  shared member. Docker unban produces no direct shared-member removal: it
  requires independent union reconciliation after the callback worker returns.
  No callback may synchronously query Fail2Ban's own API.

`render_pair()` renders fixed role commands containing IP, bantime, ticket time
and restored metadata. The prototype needs explicitly prepared converted sets;
start is empty and check is read-only. Flush/stop/repair deliberately refuse.
These templates are not installed actions or ordinary lifecycle support.

## Verification and remaining integration

Twenty-one source/expiry/scope/planning/refusal tests passed. A real own nonroot
Fail2Ban seed/restore and selected-action callback test passed using two file
model functions in place of nft and modeled root/namespace checks. It exercised
restored annual IPv4/30-day IPv6 ends, fresh 30-day metadata, same-IP longer peer
union retention, scoped native unban, deferred Docker unban, durable role
completion and explicit modeled-pending repair refusal. This proves SDK/source
control flow against the stated model; it is not a root/kernel result.

A combined privileged private callback/kernel fixture is prepared. It uses real
closed native seed history, a privately enrolled target daemon and the unchanged
qualified completion barrier. Its admission is a fixture-local two-lock setup,
not the original production five-lock owner handoff. Initial converted sets and
peer union are explicit private provisioning. The Docker reference is a frozen
private reference, not installed Docker scope acceptance. The operator reported
the root gate passed: actual mapped callback/kernel
effects, original finite ends, fresh 30-day metadata, longer same-IP peer union,
scoped native unban/deferred Docker unban, foreign scope and per-role completion
were verified. Modeled pending refusal and owned cleanup passed. This accepts
only the stated private member/control-flow scope; the remaining production and
timer boundaries below are unchanged.

Process cleanup must preserve uncertainty and effects; process exit zero does
not mean actionstop succeeded. The deliberately refused lifecycle is not
promoted to a successful stop or recovery. The private namespace disappears on
fixture exit; this is not installed host enforcement cleanup.

The actual production owner/permit chain, participating raw/other-jail writers,
scheduler reconciliation/persistence, full ordinary lifecycle, legacy set
conversion, installed Docker scope, direct helper/unit/boot paths, continuity,
packets and exact-artifact release remain separate unfinished integration.
Existing permanent-ban migration policy remains separate and unsupported here.
The installed annual default and all installed helpers remain unchanged.

Original SQLite/kernel ends do not independently establish the restored daemon's
future expiration timer. The mapped-pair kernel fixture did not qualify that
behavior. A subsequent separate SDK experiment found and corrected a staged
policy regression, described below; it does not qualify a new combined artifact.

## Restored runtime timer correction

In the tested installed Fail2Ban 1.1.0, setting only a 30-day default clips a
restored annual runtime ticket to 30 days, while its SQLite end can remain
unchanged. A still-valid annual/90-day ticket issued 35 days earlier can be
omitted entirely. Correct kernel timeouts cannot prevent a later early native
unban caused by that runtime timer.

`jail_policy()` now provides the coupled development policy: base 2,592,000
seconds, `bantime.increment=true`, unit multiplier and factor, finite restore
maximum 31,557,600 seconds, zero random offset and no cross-jail escalation.
The SDK uses the separate restore maximum only in that mode. Unit multipliers
keep new manual bans fixed at 30 days rather than increasing them. Consumers of
`render_pair()` must materialize its `jail_policy` data together with the action
templates; action templates alone do not fix the timer.

`preflight_policy()` validates the bounded original finite source and records
active ends separately from expired records. Permanent, unknown, over-cap or
future source refuses before actor startup; do not let the SDK implicitly coerce
these records using its maximum. This is not permanent migration or start
authority. It does not replace the original owner/fresh-source checks.

Twenty-six pure tests passed. An own nonroot SDK experiment reproduced both
baseline failures and verified corrected runtime, callback and native database
ends for fresh and privately aged sources. Six explicit private manual reban
probes remained 30 days; their observed manual API ban count was one. Wider
counter coverage used actual installed formula methods bound to a data-only
jail double. A real wall-time calibration used an original 12-second ticket and
a new 2-second default: it stayed active past the new default and automatically
unbanned at the original end, without an explicit unban request. Those short
durations and the aged source's private SDK clock are fixture controls, not
production policy or host clock changes.

This result used no sudo, nft or host API/config/database changes. Accepted root
artifacts remain frozen and their earlier component results are unchanged. The
new coupled policy still needs the combined owner/writer/scheduler and exact
artifact gates before whole-profile or installed migration acceptance.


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

### V17 coordinated native stop — prepared 2026-11-21, privileged result pending

V16 root result `PRIVATE_READONLY_LIFECYCLE_GATE_V16_PASS` was supplied for
`/var/backups/mb32-private-readonly-lifecycle-v16-m6vc6776`; both errors were null,
cleanup was empty, and the known degraded host was preserved, not repaired.

The next narrow gate adds coordinator-only mutating flush/stop, not ordinary
restart. The pure development planner `f2b-finite-shared-drain.py` requires a
complete fresh original native/runtime capsule, exact generation and complete
four-target enrollment, an already correct previously verified union, and no
unresolved effect. It emits only singleton native `delete element` commands;
no set/rule/table flush, recreation, union removal, repair, or lifetime renewal.
The private callback backend recomputes that plan before dispatch rather than
accepting captured command data as authority.

A separate prepared-owner witness binds the original enrolled daemon, actual
five retained kernel lock descriptors, coordinator process image/context,
sealed source and one durable kernel-peer-bound stop intent. Native flush
consumes one generation and one atomic member batch; native stop verifies the
completed drain. Peer flush/stop are audited read-only completions. All four
actual callback roles, unchanged native history and physical pidfd/API closure
must be checked independently of daemon exit or API ACK. Both modes deliberately
retain the stopped marker after owner release and deny subsequent jobs; missing
ACK is never synthesized or retried. There is an intentional private native
protection gap. Original peer union deadlines, definitions, rules, handles/order
and pre-stop saved files must remain unchanged.

Pre-sudo checks: 11 planner cases, 11 exact dispatch/completion-barrier cases,
8 outer-parent models, and both final nonroot own-daemon modes passed. The latter
uses real Fail2Ban dispatch, pidfds and five Linux locks, with root credentials,
nft and persistence loading modeled; it is not kernel acceptance. The first
model draft refused a tuple/list serialization comparison in the witness; the
fixed draft compares the sealed JSON representation. The refusal receipt was
retained. The final model also exercises recomputed typed plan dispatch.

V17 has 28 pinned payloads: 21 retained exactly from V16, five changed private
modules and two new modules. Parent guard functions except orchestration `main`
are AST-identical to V16; the old read-only owner witness, original stop/closure
class and five-lock fence are unchanged. Shell syntax and builder idempotency
passed. Final shell SHA-256:
`26bc2e2788a461ab3f8ec589faf8e9cc290000497eda064c955a5960a2ea1d74`.
No sudo was executed by the agent. Root result remains pending; ordinary
stop/restart, recovery, production writer/API ingress closure, installed scope,
cron/boot/packets/permanent-ban/release acceptance remain unproven.

### V17 privileged result received — 2026-11-21

Operator supplied `PRIVATE_COORDINATED_NATIVE_STOP_GATE_V17_PASS` from
`/var/backups/mb32-private-coordinated-stop-v17-wz64x8ir`. Both coordinated-stop
and stop-ack-loss passed, with null primary/post/per-phase errors and empty
cleanup errors. The private kernel gate confirmed one native member drain,
all four actual callback roles, unchanged native history and original ends,
preserved definitions/rules/handles/order and longer same-IP IPv4/IPv6 peer
union, original five-owner through physical source closure, and one stop attempt.
Stopped marker and pre-stop saved files remained; subsequent jobs refused.
Missing ACK was retained without retry, restoration or restart.

This supersedes the preceding V17 privileged-result-pending status only.
Host state remained known degraded, not repaired; host lifecycle/native/firewall
writes were zero and readiness/release acceptance stayed false. Intentional
private native protection gap and unqualified ordinary restart/production
writer or API ingress closure remain. Next is a separately tested controlled
original-end restoration/restart under the same continuous handoff owner;
ACK-loss must not become an automatic continuation grant.

### Guard for the order of shared INPUT and FORWARD rules

The development planner and the prepared callback contract check managed drop
reachability within each shared chain. An earlier managed drop for the opposite
family is disjoint. A foreign rule is proven disjoint only when it consists of
an exact opposite-family `meta nfproto` equality followed by `accept` or
`drop`. Every other preceding foreign rule is refused for review. The refusal
names the family, chain and handle. The planner preserves rule order.

V28 reproduced an IPv6 native-only TCP/443 bypass because a fixture's
unconditional accept preceded the IPv6 drop. V29 refused that exact layout
before the source daemon was stopped or a conversion claim was written. This
guard covers the bounded shared-chain contract. Deployment still requires
independent packet verification and acceptance of the installed policy.
