# Existing Fail2Ban migration plan

Status: native source witness, kernel-scope collection for the initial stock
profile, preview planner and current-source verification implemented. Broader source profiles, apply,
recovery and release acceptance remain pending. This path is for an existing
third-party Fail2Ban installation. The fresh installer retains its refusal of
custom jails and existing bans/history.

## Approved ban policy — 12 November 2026

For migration from an existing third-party installation into Hybrid Manager,
the approved default converts permanent source bans to **365-day finite bans**.
Retaining a permanent ban requires an explicit decision in the reviewed
migration plan; an existing permanent source flag is not that permission.

- For a finite active ban, preserve its original absolute expiry. Do not restart
  its original duration. Already expired bans must not become active again.
- For a permanent source ban without explicit retention approval, set the new
  expiry to the recorded UTC migration timestamp plus exactly **31,536,000
  seconds** (365 days). Record the timestamp, conversion and absolute expiry
  durably before the first mutation. This is a fixed duration, not a calendar
  year or a helper's existing year constant.
- A permanent target ban is allowed only for an identified entry or clearly
  bounded mapping explicitly approved to remain permanent during migration.
  Record that choice and its approval in the durable plan. If the target cannot
  safely represent it, refuse rather than ignoring the choice or silently
  substituting a finite ban. No retention approval means the 365-day default.
- Retry, resume, repeated import and reboot must reuse the recorded expiry;
  they must never start another 365 days or extend the ban. They must not infer
  permission to retain permanence from a source flag or an earlier attempt.
- Preserve the original permanent designation in the migration audit alongside
  the new expiry, source jail, address/family and original enforcement scope.
- Unknown or unreadable expiry is not evidence of a permanent ban. Refuse that
  entry for review rather than inventing a duration.

Once calculated, the converted absolute expiry is immutable for this migration,
regardless of later policy/default changes. This conversion policy does not
change new local manualblock bans (30 days), other jail defaults, or already
finite source expiries. In particular, an older finite annual ticket is not
recalculated as 365 days. Permanent retention remains planned, not implemented
by current finite-only helpers.

## Approved verdict policy

New Hybrid Manager bans on the managed public-service paths use `DROP`.
For third-party imports, preserve the source verdict, including the
kind of `REJECT`. A reviewed mapping may explicitly change `REJECT` to
`DROP` for its exact source and target jail. The plan records the
approval reference and both verdicts. The rule match and placement
must stay the same. Unknown verdicts and other verdict changes refuse
before a plan is written.

## Proposed workflow

1. Read-only inventory: effective jails, filters/actions, native ban database,
   active API state, IPv4/IPv6 enforcement, custom ports/log paths/ignore lists,
   service ownership and persistence. Identify unsupported configurations.
2. Prepare a reviewable mapping and backup. Show compatible jail adoption,
   retirement with existing bans allowed to expire, and explicit removal as
   separate choices. These modes are proposals, not automatic authorization to
   erase an installation. Preserve each source ban's enforcement scope; an SSH
   ban must not silently become a global web/Docker ban.
3. Persist a migration identity, source snapshot and per-entry expiry decisions
   before mutation. Use stable source identities to prevent duplicate imports
   and deadline extension. Detect changed source bans during the handover.
4. Apply through a separately reviewed transition preserving protection and
   unrelated firewall state. Define one owner for expiry and reboot restoration.
   Retired jails must not keep creating new bans. Bare orphaned firewall rules
   are not a supported expiry mechanism.
5. Verify effective bans, scope, persistence and expiry, and preserve original
   evidence. Define rollback explicitly: restoring original permanent policy
   is an operator recovery decision, not an automatic side effect of retry.

## Required acceptance cases

- Finite ban retains its original expiry; expired entries are not reactivated.
- Permanent source ban receives exactly the recorded 365-day expiry by default,
  including IPv6; leap years, DST and retry do not alter the fixed duration.
- Explicitly approved permanent retention remains permanent in native state,
  enforcement and reboot restoration. Missing, stale or out-of-scope approval
  must not enable permanence; an unsupported target refuses before apply.
- Retry, partial failure before/after apply, resume and reboot preserve that
  same expiry without duplication or accidental re-add.
- Source jail/name collisions, the same IP in multiple jails with different
  scopes/expiries, unknown timestamps and clock changes are handled explicitly.
- Verify real packet block/control/reopening and reboot persistence; mock and
  saved-data tests alone cannot establish these properties.
- Test scoped rollback and preservation of unrelated jails/firewall state.

## Native evidence and preview

`tools/collect-external-native.py` reads the Fail2Ban runtime and SQLite on
Linux. Pass the reviewed IANA zone of the daemon through `--runtime-timezone`,
along with `--source-id` and any nondefault `--socket` or `--database` path.
The collector checks root ownership and local Unix peer credentials before
decoding a reply. It samples runtime and SQLite twice, retains original
ticket counts and the native history digest, and outputs a JSON witness.
It allows the known one-second native rounding difference. Ambiguous or
nonexistent local times, changed evidence and runtime/SQLite expiry
disagreement cause refusal.

Add `--stock-nft` to collect kernel scope and output schema 2 inventory
directly. The supported profile requires exactly one stock action per active
jail in the default input chain and one configured protocol, TCP or UDP.
`nftables-allports` covers every port of that protocol and records
`ports: null` while retaining the specific protocol in the plan.
`nftables-multiport` may specify up to 64 distinct numeric destination ports.
The list may include inclusive ranges written as `443:445`. The collector
expands them to exact port lists and refuses overlapping entries or a range
that exceeds the 64-port limit. The supported verdicts are stock family-specific
ICMP port-unreachable reject, plain drop and `reject with tcp reset` for TCP jails.
The collector reads the loaded action and the kernel
twice in the daemon's network namespace, checks each set against the runtime
ban list, and verifies the selector and verdict for every created family set.
It accepts an absent family set only when there are no active tickets for it.
Competing inbound nftables hooks, overlapping active jail matches, table
options such as `dormant` and unknown rules cause refusal.

```sh
sudo python3 -I -B releases/v0.34/tools/collect-external-native.py \
  --source-id SOURCE_ID --runtime-timezone IANA_ZONE --stock-nft > inventory.json
```

Private tests verified stock rules for TCP 22, TCP 80 and 443, and UDP 22
and 443. The same address and port in TCP and UDP remain separate scopes.
The tests covered both address families and an unused SSH IPv6 set absent
through lazy initialization. The planner verified the resulting inventory.
The collector refused a kernel-only change to the verdict, an extra IPv6
port and a protocol change in an IPv6 rule. A separate test verified that
the plan preserves TCP reset for IPv4 and IPv6 and that the collector
refuses replacing either rule's reset with ICMP port-unreachable reject.
The range test covered a standalone range and a list mixing a singleton
with a range. The collector refused adding a port at the end of the
kernel range for either address family.
The allports tests verified TCP and UDP for IPv4 and IPv6. Replacing
the protocol selector with a different protocol or a single port, or
setting the stock table dormant, caused inventory refusal.

Run the planner from the repository root with an already reviewed inventory
and mapping. `create` writes a new plan file. `verify` uses the original inputs
to check the exact bytes, including the recorded migration epoch and expiry
decisions.

```sh
python3 -I -B releases/v0.34/tools/plan-external-migration.py create inventory.json review.json plan.json
python3 -I -B releases/v0.34/tools/plan-external-migration.py verify inventory.json review.json plan.json
```

Immediately before a proposed handoff, capture `current.json` from the same
source using the collector and source ID above, then run:

```sh
python3 -I -B releases/v0.34/tools/plan-external-migration.py verify-current inventory.json review.json plan.json current.json
```

The verifier checks the exact original plan and compares the new jail scopes,
verdicts, native history and active tickets. It requires an inventory captured
at or after the migration epoch and no more than 30 seconds old on the
verifier's clock. A planned finite deadline that has passed requires review.
The report records both digests and sets `execution_authorized` to false.
This is a point-in-time check of the supplied inventory. The apply transaction
still needs its own writer exclusion and revalidation under that exclusion.

### Stock writer exclusion

A private test acquired the upgrade and runtime-sync locks, confirmed that a
second process could acquire neither lock, and passed `verify-current`.
With both locks still held, stock Fail2Ban then accepted a new IPv6 ban and
published it to runtime, SQLite and nftables. A repeat check refused the changed
history. These locks coordinate Hybrid Manager processes that acquire them.
The stock daemon must be fenced separately before handover.

The approved first handover uses a maintenance window. A dedicated `inet`
table closes input and forwarding before source shutdown. The coordinator
must verify the exact barrier, recheck the reviewed plan, stop the source,
verify API closure and process exit, and compare the closed native history.
A changed history keeps the barrier in place and requires a fresh review.
Traffic may reopen only after the target or an explicitly authorized
recovery has been verified. A console or out-of-band connection is required
because the drop barrier also closes in-band management traffic.

The private closure test verified real IPv4 and IPv6 local input blocking
before and after the stock daemon stopped. The stock cleanup removed its own
table and preserved the maintenance barrier. Unchanged closed SQLite matched
the review. A late IPv6 ban changed that history and caused refusal with the
barrier retained. A follow-up private test used two endpoint namespaces and
a dual-stack router. TCP requests crossed the router before maintenance and
timed out for IPv4 and IPv6 both before and after source shutdown.

Recovery initially reached its 15-second deadline. The stock daemon's
`ignoreself` check ran during restoration of native tickets and performed
hostname lookups for both address families. The private trace stalled at
IPv6 resolution of `localhost`. The original hosts file only defined
the literal `localhost` alias for IPv4, so resolving it for IPv6 could
fall through to the network resolver during the maintenance window.
Adding a hostname record alone did not resolve the timeout.

With a private hosts file serving both `localhost` and the machine hostname
locally for IPv4 and IPv6, the stock daemon restored its original tickets
with `ignoreself` still enabled. Independent runtime, SQLite and nftables
checks passed under the unchanged barrier. The fixture then reopened
local and forwarded traffic for both address families.

For the maintenance path, add `--check-local-resolver` to the inventory
collector invocation. It requires an unconditional files-first hosts lookup,
IPv4 and IPv6 entries for `localhost` and the machine hostname, and a
successful two-second Fail2Ban self-resolution probe in the source daemon's
network, mount and hostname context. The collector checks that the resolver
files remain unchanged through capture. This covers the stock self-address
lookup. Custom resolver-dependent ignore lists, commands and actions still
need separate qualification. The check changes no resolver or firewall
settings. Installed writer exclusion and target activation remain pending.

### Combined private handoff and recovery

V196 exercised a real stock source, isolated cron, native SQLite and nftables
under one maintenance barrier and reviewed writer lease. The exact scheduled
command met the upgrade lock. Direct sync and saver processes waited at the
runtime lock, with zero persistence writes. The target preserved the finite
deadline. Default permanent IPv4 and IPv6 tickets were both assigned the
recorded migration epoch plus 31,536,000 seconds. One separately approved
ticket in each family had no timeout. The packet checks covered both families
and unrelated policy stayed intact.

The handoff component records an immutable intent before submission. A lost
acknowledgement required the already committed target to pass a new kernel audit
under an explicit approval. It did not resubmit. An atomically rejected batch
left the target absent. A separate approval allowed exactly one source restart,
followed by fresh API, SQLite and enforcement checks and durable verification
before releasing the barrier. A late stock API write changed the closed history
and kept the barrier in place without submitting a target batch.

The component takes the reviewed writer lease and source operations from its
caller. These results cover isolated execution. Installation of the writer
handoff on a live target and integration into the released migration CLI remain
open.

### Frozen lab migration CLI

Build the stock import directory with
`python3 -I -B releases/v0.34/tools/build-external-migration.py BUNDLE`.
The builder emits the manifest digest for independent review. The verified
bundle contains the CLI, handoff component and three dependencies. It has a
separate manifest from the boot package.

The CLI expects a root-owned reviewed job in a private Linux namespace. The
job contains `request.json`, `source.json`, `review.json`, `plan.json`,
the original stock configuration under `private-conf`, its SQLite database
and its running API endpoint. The job includes a private writer lock mount
and an initially empty handoff directory. The request binds the source,
review, plan, configuration digests and the actual boot and namespaces.

Use `apply` with `--package-pin`, `--review-pin` and `--job`. Recovery
also requires the separately approved `approval.json` and its
`--approval-pin`. `recover-target` verifies an already committed target,
and `recover-source` starts the original source only after auditing an
absent target. Recovery checks the package and request from the original
transition. A source change while the barrier is active retains the barrier
for a fresh review.

V197 exercised all of these paths through the frozen CLI on the lab VM.
The test counted one import submission and checked both packet families
after verified recovery. Live installation and the separate platform and
release assessment remain open.

### Target capability after source closure

The existing finite manualblock adapter validates a native INPUT/TCP
allports DROP target. A private real-kernel test compared that target with
the stock source inventory. The port-limited jail still differed after an
explicit verdict-change approval. The stock allports jail matched the
selector, but preserving its original REJECT differed from the target's
DROP. A matching allports mapping with an explicit DROP approval could
calculate the remaining portion of the reviewed 365-day deadline. Its
original permanent ticket still failed the existing finite-only native
authority. The test submitted no member effects and activated no target.

The dedicated target builder now binds the exact reviewed plan to the
closed native history and constructs an exclusive nftables table with
separate enforcement sets and rules for each imported jail and family.
It preserves the supported stock INPUT scope and the reviewed verdict.
It derives remaining seconds from the approved absolute end at
materialization and refuses elapsed or out-of-range finite lifetimes
(maximum 31,557,600 remaining seconds). Only exact entries explicitly
approved for permanent retention omit an element timeout.

In a private source-to-target test, the source stopped under the verified
barrier and one atomic batch installed the dedicated target. Kernel and
packet checks verified scoped TCP rejection, an original finite deadline,
the default 365-day deadline and one explicitly retained permanent IPv6
ban. A second submission failed at exclusive creation. The independent
table and maintenance barrier remained intact. Traffic reopened after the
target was verified.

The builder has no apply entry point. The private target owns imported
bans in the kernel for that test. The import seal stores the exact source,
review and deadline authority without a relative nftables batch. The
cold-load builder verifies a pinned seal, machine identity, later boot
and fresh synchronized clock. It omits confirmed expired tickets,
refuses a deadline within clock uncertainty and materializes surviving
lifetimes from the conservative upper end of the clock observation.

The private cold-load test used three real kernel namespaces and elapsed
past an IPv4 deadline. A stateful nftables replay revived that expired ban.
The sealed rebuild omitted it, retained the original finite IPv6 end and
the explicitly permanent IPv6 member, and refused an untrusted clock.
Boot identity and clock health were modeled. Installed authority and
writer exclusion, real reboot, boot-time traffic policy and live target
Fail2Ban jail/filter enrollment remain pending.

The approved boot policy keeps the imported INPUT service scopes closed
until trusted time and target verification pass. The boot-hold builder
checks the pinned import seal and a separately pinned list of time-service
endpoints. Inside the held scopes it permits replies to locally initiated
connections only when the address, transport and source port match an
approved endpoint and conntrack identifies an established reply. It holds
all ports when the reviewed scope is allports. Services outside the
imported scopes retain their existing policy.

A private dual-stack packet test verified the public TCP hold, a separate
unaffected port, solicited UDP replies from approved addresses and refusal
of unsolicited packets from those same endpoints. Missing trusted time
kept the hold in place. After reconstruction and verification, the fixture
removed the hold, the control addresses could connect and the restored
banned addresses remained blocked. Boot state, clock health and the time
service were modeled.

The candidate systemd graph runs the hold after early nftables and before
networking. The network manager requires a successful hold. Clock restore
runs after networking and time-service startup, and managed dependents
require its success. An offline check with the lab's installed unit
dependencies accepted this graph and refused an ordering cycle when early
nftables was made to wait for the post-network restore.

Actual transient units on PID1 verified three outcomes in private network
namespaces. With late trusted time, verification completed and queued public
startup continued. With a clock timeout, the hold remained and public
startup was withheld. With an early hold failure, both network and public
startup were withheld.

The read-only Chrony adapter qualifies the selected server and every combined
source against the pinned endpoint addresses and UDP ports. It requires
authenticated replies, stable source selection, a synchronized kernel clock
and bounded reference age, correction and uncertainty. A private PID1 test
used the lab's actual authenticated Chrony observations and real current boot
identity to restore and verify imported members. The prior boot, private
network startup and delayed observation were modeled. Fresh NTS setup through
the hold during a real reboot remains unqualified.

The kernel hold verifier checks the complete approved rules and their
observed handles before proceeding. A global ruleset flush in a disposable
namespace removed the hold; the verifier then refused restore and systemd
withheld the public service. Detection alone leaves the kernel fence absent.
The current lab unit has reload disabled, and its base loader requires an
empty ruleset. The lab inventory found both NetworkManager and
`systemd-networkd` active. UFW's service was active but its firewall was
disabled. The expanded candidate graph requires the hold from both network
managers and places the UFW startup before the hold. This graph passed the
offline unit check. Moving UFW after the restore introduced a cycle and was
refused. The expanded graph still uses placeholder commands and does not
establish runtime writer exclusion. Installed integration and a real reboot
remain pending. Keep console access available if time cannot be established.

### Lab boot package and preinstallation

Build the directory package from the release sources, then capture candidate
writer evidence on the reviewed lab VM:

```sh
python3 -I -B releases/v0.34/tools/build-external-import-boot.py build /path/to/new/stage
sudo python3 -I -B releases/v0.34/tools/build-external-import-boot.py capture-writers /path/to/new/writers.json
```

The package targets the reviewed lab base loader and its existing native boot
overlay. The actual commands load the hold after the base and inactive UFW.
Both network managers require the hold. The restore service waits for the
native overlay and authenticated Chrony, rebuilds the import and audits scope,
members and deadlines before releasing the hold. Fail2Ban, Docker, cron and
SSH require successful restore. The SSH service dependency is intentional for
this console-assisted lab profile, including on systems using the SSH socket.

Preinstallation requires root-owned staging and enrollment directories.
Review the captured writer evidence independently and retain its exact SHA-256.
The enrollment directory contains `seal.json` from an independently verified
import on this boot, the reviewed `writers.json` and `approval.json`.
`approval.json` has exactly `schema` (integer 1), `machine`, `seal_sha256`,
`endpoints`, `endpoints_sha256` and `writer_pin`. The endpoint list uses
numeric `ip`, `protocol` and `port` fields. Include the reviewed DNS and
NTS bootstrap endpoints when needed by a protected scope. Canonical JSON
digests use the planner's serialization.

```sh
sudo python3 -I -B /path/to/stage/usr/local/libexec/f2b-import-boot/f2b-import-preflight.py \
  /path/to/stage /path/to/enrollment MANIFEST_SHA256
```

The preflight verifies the exact package, real unit dependency graph,
reviewed current writer files, scheduler and network hooks, loaded nftables
entrypoints, matched public listeners, authenticated time and installed
import table. It rejects unknown listeners in scope and configuration
drift. At boot the candidate rechecks the effective unit dependencies, writer
files and hold identity. The checks cover the reviewed lab paths. Any root
administrator or other process with firewall-write capability remains a
separate trust boundary.

The exact bundle preflight and early/restore functions passed against private
nftables and actual lab unit metadata. The negative cases refused modified
writer evidence, an unknown public listener and missing installed dependencies.
The private run modeled prior boot and installation of the dependency drop-ins.
No real enrollment or deployment is produced by the builder.

The lab pilot subsequently passed one cold start with an independently
audited synthetic import on TCP 18444, a console and a Parallels snapshot.
The IPv4 short ban expired while the guest was off. The original IPv4 and
IPv6 long ends survived boot and the first normal cron sync. Packets from the
expired IPv4 source and both controls passed. Both still-banned sources
received TCP resets. Actual Chrony reported a reference from the new boot.
The recorded systemd timeline placed the early hold before both network
managers and the completed restore before Fail2Ban, Docker, cron and SSH.
This qualifies the observed lab canary and its installed boot path. A
third-party migration and enrollment of live target jails remain separate.

A later readiness check found that normal cron saves replaced the bytes of
both nftables snapshots and tripped the original boot guard. Writer inventory
schema 2 pins the saved table layout, preserving rule order, selectors,
verdicts, timeout defaults and static port-set membership. It allows the
save timestamp and validated address elements to vary in the ten exact
sets that the native boot overlay rebuilds from its authoritative source.
Other sets and all other writer files remain byte-pinned. An isolated
nftables reload reproduced the original boot layout, and the staged guard
passed before and after a real scheduled save. The schema 2 candidate has
its own writer pin and requires a reviewed update for existing pilot
enrollments.

A subsequent VM boot reached a separate refusal at the systemd unit
inventory comparison before creating the hold. The VM was returned to its
pre-pilot snapshot after saving the failed state separately. The restored
VM reproduced the original approved unit inventory digest exactly.
Schema 3 retains the full reviewed inventory inside the pinned writer
record and reports the first six differing rows. It still refuses unit
additions, removals and state changes. The failed snapshot reproduced the
previously observed refusal digest. Its only new row was
`snap.mesa-2604.component-monitor.service disabled enabled`.
The five generated and runtime entries checked separately were identical.
The VM was returned to the working pre-pilot branch, where SSH and the
original digest were verified again. The failed snapshot showed the
unit generated by the strict Mesa snap at revision 122, inactive and
disabled, with no drop-in or reverse dependency. Its reviewed unit
file is pinned by digest. The lab inventory tolerates the presence
of that exact file only while effective metadata still shows a
disabled, inactive, untriggered unit with no activation dependency.
Other unit changes still require review. The updated lab package passed
a controlled cold start on 27 November 2026. SSH and IPv4/IPv6 packet
audits passed, and the installed writer check passed again after cron
rewrote both nftables snapshots. The optional Mesa unit was absent on
that boot. The branch with the unit present remains covered by preserved
historical metadata and local tests with modeled unit properties.

A separate private target-jail test used an actual Fail2Ban daemon, a
dedicated import table from the reviewed plan, and packet clients in a
separate network namespace. It passed fresh IPv4/IPv6 ban and unban,
ordinary reload, jail restart and a full daemon stop/start while
preserving native SQLite timestamps and the import table's original
ends. The same IPv4 in a second port-specific import scope stayed
blocked. During daemon stop, target-only members temporarily lost
enforcement. A successful target-jail unban removed the target
membership while the imported member continued to block. Integrating
the imported unban into the ordinary target-jail callback and covering
the target daemon's stop interval remain open. No host firewall changes
were made.

### Explicit retirement of an imported ban

The lab boot candidate accepts an enrollment with approval schema 2
and a mandatory root-protected `retirements.json`. Start with the
following object in the same canonical JSON format as the other
enrollment files and with an empty ticket list:

```json
{"machine":"MACHINE_ID","retired_ticket_ids":[],"schema":1,"seal_sha256":"SEAL_SHA256"}
```

The approved import seal and ticket IDs bind the original jail, address
and policy. The lab administrator can explicitly retire one ticket after
verified boot restore with
`f2b-import-boot.py retire TICKET_ID SEAL_SHA256` from the fixed installed
program path. The operation takes the boot owner lock, verifies the
current import and records the decision durably before submitting one
scoped nftables deletion. A later boot consumes the same decision.
If the reply is lost, repeating the same request verifies the effect
before considering a deletion. A missing, malformed or foreign ledger
refuses restore. Legacy schema 1 enrollments continue to restore without
the retirement feature.

A private test used the actual nftables kernel and packet clients.
Interruption before deletion did not revive the retired IPv4 ticket
when the boot path was replayed in a fresh private ruleset. The same
address stayed blocked on the other port. Injected reply loss after
IPv6 deletion was verified without replay. Unknown tickets, wrong seal
and a missing ledger refused. Boot and clock identity were modeled.
The lab pilot subsequently upgraded to this enrollment for two actual
cold boots. The first boot restored four synthetic members. The installed
retirement command retired one IPv4 ticket and verified idempotent
repetition. After the second boot and the first cron save, the same
ledger digest was present and clients on TCP 18444 could connect from
the retired address before its original expiry. The same IPv4 remained
blocked on TCP 18445. The other IPv4 and IPv6 bans retained their original
deadlines and still blocked the packet probes. The early hold and restore
completed before their respective dependent units started.

The packaged planner also validates the data for explicitly approved
import-only adoption after a daemon exits on the same boot. It binds
the sealed ticket's exact target jail and IP, the original native
dispatch, the verified native-absence receipt and the intended
successor. It checks the approval against a separately pinned digest.
The caller supplies the seal pin from the trusted enrollment and must
still verify predecessor exit and the successor's live runtime,
SQLite and nftables state before applying the decision.

### Explicit same-boot adoption

Use the packaged `plan-external-migration.py` to prepare and review the
decision. The evidence JSON contains `machine`, `boot`, `successor` and
the captured `request`, `dispatch` and `native_receipt` objects. Take the
seal digest from the protected enrollment. Use a private work directory.

```sh
python3 -I -B plan-external-migration.py prepare-adoption \
  seal.json adoption-evidence.json prepared.json --seal-sha256 "$SEAL_SHA256"
```

Review `prepared.json` against the operation and successor you intend to
authorize. Pass the first command's `artifact_sha256` only after that review.

```sh
python3 -I -B plan-external-migration.py approve-adoption \
  seal.json adoption-evidence.json approved.json --seal-sha256 "$SEAL_SHA256" \
  --prepared prepared.json --approve-sha256 "$REVIEWED_PREPARATION_SHA256"
```

Both commands require a fresh output path. The second command emits a
different `artifact_sha256` for the approval. The caller must get that
digest through a trusted operator path and protect the approved file.
An isolated daemon adapter validated the approval from its protected
file and compared it with its own running session, native database and
kernel state before touching the imported membership. It refused a
wrong preparation digest, a missing durable receipt, a wrong successor
and a newer native ban. The packaged commands publish data only.

The restored native ticket verifier uses the finite row captured after
the predecessor exited. With the tested Fail2Ban 1.1.0 implementation,
the restored ticket keeps its original start and duration while the
runtime counter increases by exactly one. The live adapter must also
prove the restored callback refers to the same runtime object, confirm
that the closed SQLite history is unchanged, and verify the scoped
kernel rule and member before the unban. The original cold-boot test
exercised retirement using the installed import-only command.

The staged bundle exposes `f2b-import-boot.py retire-check TICKET_ID SEAL_SHA256 JAIL IP`
for the combined adapter to call before native removal. It verifies the
sealed jail and address, current boot receipt, clock, writer inventory,
ledger and exact active import ruleset under the existing boot lock.
It refuses retired tickets and reports readiness without modifying the
ledger or nftables. The later retirement still verifies live state
again. If conditions change between native removal and import retirement,
the caller must preserve the transaction evidence for recovery.

### Dedicated combined-unban pilot

`tools/build-combined-pilot.py OUTPUT STOCK_NFTABLES_CONF` stages a separate
configuration and a hash manifest. Use the reviewed distribution
`nftables.conf` from the target lab. The deployment path defaults to
`/var/lib/f2b-combined-pilot`. The staged tree has its own Fail2Ban
configuration, socket, PID file, SQLite database, and nftables table.
Review the manifest and run under a root-owned directory with mode 0700.
Create an empty `synthetic.log` and a canonical `profile.json` with fields
`schema` (1), `machine`, `seal_sha256`, `selected` (source ticket ID)
and `ip`. The profile must match an installed schema 2 enrollment
and an active synthetic ticket for `pilot-a-import`, INPUT TCP 18444
with reject by TCP reset. The builder publishes files only.

Use the dedicated socket for every command. After reviewing the action's
`prepare` reply, pass its exact digest to `combined`.

```sh
root=/var/lib/f2b-combined-pilot
sudo /usr/bin/fail2ban-client -c "$root/conf" -s "$root/daemon.sock" -p "$root/daemon.pid" start
sudo /usr/bin/fail2ban-client -s "$root/daemon.sock" \
  set pilot-a-import action combined-pilot prepare '{}'
sudo /usr/bin/fail2ban-client -s "$root/daemon.sock" \
  set pilot-a-import action combined-pilot combined '{"approved_sha256":"REVIEWED_SHA256"}'
```

For a finite fresh ticket the pilot requires the current daemon's
observer witness. For a restored ticket it requires the actual restore
callback and an explicit `enroll_restored` call with the
`evidence_sha256` of a protected `closed-native.json`. Capture that file
after confirming the exact predecessor exited and before starting the
successor. It contains `boot`, `seal_sha256`, `predecessor` (the old
`session` instance), `ticket` (jail, IP, original start, duration and
count), and `db_sha256` (digest of the read-only native history).
The adapter rechecks the closed database digest, original end, runtime
object and live scope before unban. Reload invalidates the enrollment
and the old approval digest.

After a partial result, preserve `native.started` and `native.verified`.
For an explicit handoff, set `defer_import` to `true` on `combined`.
The action returns `NATIVE_VERIFIED_IMPORT_PENDING` only after verifying
native absence and publishing its durable receipt.
With verified native absence, `resume` accepts the reviewed digest
within the same session. For a successor on the same boot, collect its
identity with `session`, and prepare and approve the adoption as above
using the original dispatch and verified receipt. Place the approved
artifact at `adoption-approval.json` in the protected pilot directory.
Invoke `adopt` with the approved artifact digest in `approval_sha256`.
It records `adoption.accepted` and completes import retirement after
checking the live successor, predecessor exit, original receipt and
native absence. The isolated proof used actual process exit and
SIGKILL, modeled boot evidence, and a controlled interruption after the
native receipt.

When a completion already exists, `resume` and `adopt` verify the current
native absence and the exact imported kernel state against the retirement
ledger before returning `BOTH_ALREADY_VERIFIED`. The repeated check
does not repair drift. An isolated test injected a retired member, then
confirmed that the repeated operation refused while preserving the
ledger and the divergent member for diagnosis.

A separate private test created a newer native ban after the successor
started following SIGKILL. Stock startup added an exact second rule to
the dedicated native chain. The adapter refused the resulting policy
and preserved both bans and the original ledger. The updated pilot
startup checks the complete dedicated table under the pilot lock. It
reuses an exact existing policy, creates only a missing family's set
and rule in one nftables transaction, and refuses an unexpected or
duplicate layout. An isolated successor retained the original IPv4 rule
handle, added one IPv6 rule and refused adoption because of the newer
native ticket. The installed candidate then passed on the lab VM using
the current real boot receipt and an active synthetic import. The
restored native ticket kept its original deadline. Following SIGKILL,
the successor retained the rule when a newer ticket was added and
refused adoption while that newer ticket existed. After the test
explicitly removed the newer native ticket, approved adoption retired
the original import. The final packet and ledger audit preserved the
previous retirement, a separate IPv4 port scope, and the IPv6 ban.
After a subsequent real cold boot, the first cron save preserved the
same ledger and all 12 compared evidence files. The retired IPv4
addresses could both connect on TCP 18444 before their original expiry.
The separate IPv4 ban on TCP 18445 and the IPv6 ban on TCP 18444 kept
their original deadlines and still blocked the probes. The native pilot
stayed stopped during the test.

The installed synthetic pilot later passed with an authentic cold-boot
receipt on the Parallels lab VM. The trial independently observed both
memberships before execution and verified native absence in Fail2Ban,
SQLite and nftables afterward. The exact import retirement was durable and
repeat verification succeeded. The selected IPv4 could connect on TCP
18444 while the same address remained blocked on TCP 18445. The other
IPv4 and IPv6 bans stayed active with their original deadlines. The test
stopped only the dedicated daemon and kept its evidence.

| Input | Schema 2 fields |
|---|---|
| Inventory | `source_id`, integer UTC `captured_at`, `native_history_sha256`, `jails` keyed by source jail, and `tickets` |
| Ticket | `jail`, canonical single `ip`, integer UTC `started_at`, `duration_seconds` (positive or exactly `-1`), and positive native `count` |
| Scope | `hook` (`input` or `forward`), `protocol` (`tcp`, `udp` or `all`), sorted unique `ports` or null for every port, `policy_sha256`, and `verdict` |
| Verdict | `drop`, `reject-icmp-port-unreachable` (ICMP or ICMPv6 according to family), or `reject-tcp-reset` for TCP |
| Review | `migration_id`, integer UTC `migration_epoch`, `source_sha256`, `jails` mapping every source jail to `target_jail`, `scope`, `supports_permanent` and `verdict_change_reference`, plus `retain_permanent` |
| Retention decision | Exact permanent source ticket `jail` and `ip`, plus the reviewed decision `reference` |

Set `schema` to 2 on the inventory and review. Older preview inputs need
an explicit verdict and a fresh review before creating a new plan. Set
`verdict_change_reference` to null when keeping the verdict. For an approved
`REJECT` to `DROP` change, enter the decision reference for that mapping.
`source_sha256` hashes UTF-8 JSON
with sorted keys, separators `,` and `:`, ASCII escapes and a final newline.
The reviewer supplies the complete match-and-placement policy digest,
which excludes the separately recorded verdict, and the native history
digest. The planner checks equality and binding. Independent evidence is
required to certify those claims or authorize apply. A target jail/address
collision is refused. The same address can keep separate scopes across
separate targets.

The plan contains its original source and review digests. The CLI refuses
an existing destination path, so retry at that path cannot replace the
recorded deadlines. Verify the stored plan before any later apply operation.
That later operation must independently recapture the source, check target
capability and skip deadlines that have elapsed since plan creation.

Implementation sequencing, current component evidence and the expanded acceptance
matrix are tracked in
[Migration implementation and test plan](MIGRATION-IMPLEMENTATION-TEST-PLAN.md).
