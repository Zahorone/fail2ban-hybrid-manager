# Finite-expiry persistence

Candidate owned-table exports retain nft `expires` metadata. `nft -s` omits
remaining lifetimes: reloading an aged element then starts its original timeout
again. A private kernel probe with IPv4/IPv6 elements aged approximately seven
seconds observed about seven seconds of extension from stateless exports.
Stateful exports retained the original ends within the existing five-second
measurement tolerance. The combined private union/persistence fixture also
passed after real aging beyond that tolerance, including refusal before saving
and retained uncertainty after a completed file write.

## Candidate source routes

| Route | Capture | Boundary |
|---|---|---|
| `f2b-save-owned-tables.py`: ordinary save and port changes | `nft -n list table inet NAME`, with one saved-at epoch header | Read both fixed tables before committing any file. Existing locks, isolated validation, atomic writes and file rollback are unchanged. |
| `upgrade-v033-v034.py`: persistence preparation | Stateful numeric export of each owned live table | No foreign table or Docker NAT capture into deployment files. |
| `upgrade-v033-v034.py`: backup text and owned-table files | Stateful numeric ruleset/table exports | Full ruleset text remains evidence; rollback still submits only the owned tables. |
| `04-install-docker-block-v034.sh`: existing live table refresh | Stateful numeric Docker table export | Preserve returned operator rules, ports and element expiry metadata. |
| `01-install-nftables-v034.sh`: native table snapshot | Already stateful; unchanged | Same relative-expiry limitations apply. |
| `bootstrap-v033-lab.py` | Historical stateless fixture; unchanged | Deliberately models the old source installation, not a current preservation route. |

The saver copies the returned stateful table text, including counter values,
without rewriting rules or calculating a new timeout. Its saved-at comment
records the snapshot epoch; it grants no native ticket or execution authority.
The wrapper's port commands, fixed sync/save cron entry, fresh installation and
fresh recovery invoke the shared saver, so they inherit this candidate source
fix when that helper is eventually installed. No installation is performed by
editing these sources.

## Validation and remaining limits

Run from the repository root:

```sh
python3 -I -B releases/v0.34/tests/test_persistence_expiry.py
python3 -I -B releases/v0.34/tests/test_port_persistence.py
python3 -I -B releases/v0.34/tests/test_upgrade.py
python3 -I -B releases/v0.34/tests/test_upgrade_package.py
python3 -I -B releases/v0.34/tests/test_release_static.py
```

The new regressions cover aged IPv4/IPv6 remaining lifetimes, foreign text,
complete capture before commit, failed reads, upgrade preparation, backup
capture flags and the extracted Docker live-table capture branch. They use
owned files and nft output models, never an installer or the host firewall.
Five regression cases also fail on the original repository sources. The
candidate snapshot bytes match the stateful primitive accepted by the private
kernel fixture; its other saver functions match the qualified dependency.

An `expires` value is relative to the time a file is loaded. A saved-at header
alone does not subtract downtime or make a delayed rollback/reboot preserve an
absolute deadline. Those paths still require native original-end authority,
writer coordination and independent expiry checks. This source correction does
not qualify boot, live recovery, installed writers, the default helper entrypoint
or a new release archive. Historical candidate archives and their receipts are
unchanged; an archive containing the old stateless helper is not fixed by a
working-tree change. Installed copies remain unchanged until a separately
reviewed deployment.

## Delayed cold reconstruction fixture

V31 compared genuinely aged stateful files in two empty private kernel
namespaces. After 8.007 seconds, direct replay extended the sampled ends
by at least 6.039 seconds. Reconstructing the same structure in one batch
with TTLs calculated from the verified original absolute ends preserved all
seven selected members to within 1.896 seconds. Independent checks verified
the original structure, scope and membership. The comparison covers
still-active finite leases in a fixture. Installed boot integration,
expired-member omission and authority across an actual reboot remain open.

V32 extended the private reconstruction fixture with a real 16-second
Fail2Ban peer ticket. The qualified saver captured it before expiry. After
17.917 seconds, direct replay reintroduced the expired member. Reconstruction
from original absolute deadlines omitted it and kept the other seven members
within 1.833 seconds of their original ends. The evidence is from clean nft
namespaces on the same boot. Durable authority across reboot and installation
of the boot entry remain open.

## Closed source across a reboot

The development-only `f2b-finite-boot-authority.py` checks an independently
pinned seal of the closed native snapshot and its last complete runtime
membership. It verifies machine identity, the retained marker, the saved
layout digest and a distinct boot that began after the sealed capture.
Both clock observations need independently verified synchronization. The
consumer refuses a stale sample, a wall clock step and an expiry inside the
computed uncertainty interval. It recomputes the union from surviving tickets,
so an expired manualblock ticket can disappear while a valid peer ticket for
the same IP retains its original union deadline.

V33 ran the authority's same-boot refusal against actual synchronized time
on the test VM. The authority used synthetic ticket data. Cross-boot decisions
were exercised locally with synthetic clocks. The helper performs no I/O or
kernel submission. A caller must keep the seal and its digest in trusted
durable storage, enforce exclusive writer admission, and recheck the source,
layout and fresh time just before composing the kernel transaction. The
remaining timer must be calculated conservatively from the upper end of the
current time estimate at submission.

The installed boot adapter still needs to prevent a raw relative-time snapshot
from loading before this check. It must keep normal Fail2Ban and scheduler
admission closed until verified. A trusted clock may become available only
after the network starts, so behavior on a delayed or unavailable clock must
be specified and tested before installing the service and rebooting the VM.

V34 exercised the startup hold with real systemd transient units and real
nft in a private namespace. The base unit installed empty timed sets and
rules. Without simulated trusted time, restore returned temporary failure
and systemd withheld its dependent writer. A direct writer start also
refused. After the fixture supplied trusted time, restore verified the
original active expiries and omitted the expired member before the dependent
writer ran. Protected service states and identities stayed unchanged. The
clock transition, source and prior boot were modeled. Automatic waiting,
installed unit integration and actual reboot are still separate.

V35 tested bounded automatic waiting with actual systemd and private nft.
The pending writer job stayed queued while restore checked the clock. The
late-availability fixture exposed actual Chrony observations and the writer
ran automatically after verified restore. The timeout fixture withheld
observations, systemd withheld its writer, and independent nft inspection
confirmed the original base policy and zero timed members. Both tests used
a synthetic prior boot and source. An installed boot fixture and real VM
reboot remain open.

## Docker union after Fail2Ban startup

The candidate Docker action passes Fail2Ban's ticket timestamp and restored
flag to the helper. For a restored finite ticket the helper reads the matching
jail, address and start from the standard SQLite database in read-only mode.
It uses the original absolute end and skips an expired ticket. It does not
query the Fail2Ban socket from the callback. The union keeps any longer
existing deadline. Fresh bans keep the existing duration-based behavior.

V39 used real Fail2Ban restarts on the lab VM with both singleton and
auto-merge interval nft sets. The IPv4 address used the longer of two
original jail ends. IPv6 kept its original end. A missing row was refused
with no new element. The tests used the standard database path inside
private mount, network and PID namespaces.

V40 separately shortened an intentionally overlong IPv4 member after
matching every runtime ticket to the finite SQLite rows of two private
jails and stopping the private source. It kept the longer original peer
end, refused an unknown member, and left the other family and the rule
layout intact. This was a fixture-specific operation. An installed repair
still needs writer exclusion, independently verified complete source
membership and post-write verification.

## Early firewall and synchronized ban restore

The lab's pre-network nftables unit cannot wait for an NTP source that
becomes reachable only after networking starts. In V52 the installed
helper accepted a modeled boot clock 120 seconds fast and installed both
finite leases about 121 seconds early. The saved-at check only rejects an
earlier clock and therefore misses this case.

V53 used the current lab rules and a copy of the actual SQLite database
in private mount and network namespaces. The base phase loaded the rules
and cleared the managed address sets in one transaction. Actual systemd
kept a dependent writer pending while the second phase waited. After
real Chrony observations became visible, one scoped overlay restored
both original deadlines and the writer ran. With the observations
withheld, the base remained active with empty managed address sets and
systemd withheld the writer.

V54 verified a staged dependency graph using the lab's installed units.
The overlay follows nftables, networking and Chrony, and Fail2Ban, Docker
and cron wait for the overlay. A negative control that moved the wait
into early nftables produced an ordering cycle. The graph used a
placeholder service command. These checks qualify the private execution
path and the proposed ordering. Installed activation and actual reboot
remain open. During the tested wait, the base rules apply and previously
timed bans are absent until the overlay succeeds.

## Packet behavior after the lab reboot

V60 verified a real lab reboot and the first scheduled sync and save.
The base phase finished at 4.56 seconds and the audited overlay at
13.82 seconds. Fail2Ban, Docker and cron started after the overlay.
Both IPv4 kernel deadlines still matched the original SQLite end.

V61 exercised 48 TCP and UDP probes from private network namespaces
using the saved lab rules and a copy of the native ticket. The original
address could connect during the early phase. After restore the original
address was blocked and the control address stayed reachable. Independent
membership tests showed TCP INPUT filtering and unrestricted protocol
scope in native FORWARD, plus source-address filtering in Docker
PREROUTING. The latter two paths blocked TCP 8443 as well as TCP 443.
These observations describe the current lab rules. V30 exercised a
different, explicitly scoped TCP 443 fixture.

V63 then reopened the copied SQLite database with real Fail2Ban after
applying the lab boot policy. The exact installed native startup callback
appended a fourth identical IPv4 INPUT rule expression where three
already existed. The original rule handles and order remained intact
in the fixture. Idempotent startup and removal of existing duplicates
remain open.

V64 verified an idempotent manualblock startup with real Fail2Ban.
The typed guard kept the three existing equivalent IPv4 TCP rules.
When the IPv4 rule was absent, the original lazy startup created one.
The existing source-only IPv6 scope was preserved and an unexpected
IPv4 UDP rule was refused without a change. V65 verified that the
complete lab configuration changed only the manualblock startup
callback and that the boot loader resolved the same set mappings.
V66 activated that callback and its two files on the running lab VM.
V67 validated a separate removal batch for the two later duplicates
with nftables check mode. V68 removed those duplicates in one batch
and retained the first rule in its original position. V69 confirmed
one matching rule in the live and saved tables after scheduled sync.
V71 confirmed that the matching rule count stayed at one after a real
lab reboot and its first scheduled save. Both scoped leases retained
their original SQLite end within two seconds.
