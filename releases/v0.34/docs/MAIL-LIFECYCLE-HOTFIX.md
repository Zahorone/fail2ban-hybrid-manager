# Scoped mail lifecycle hotfix (no deployment/release implied)

Default check is read-only. Start/stop mail remains unchanged ONLY for `sshd` and
`f2b-exploit-critical`; supported mail instances of other CURRENTLY ENABLED jails
get empty actionstart/actionstop. No whole action is removed. Ban mail, unban,
enforcement, daemon logging, recipients/senders/transports, whitelist, regexes,
native ticket timestamps and recidive 5 bans / 30d -> 30d are unchanged.

Supported stock Debian/Ubuntu mail families: mail, mail-whois, mail-whois-lines,
sendmail, sendmail-whois, sendmail-whois-lines, including multiple named instances.
Installed mail .conf/include MD5 values must match the installed package metadata.
Narrow .local recipient/sender/mailcmd/grep settings and the whois helper are kept,
not copied into public payloads. Unknown lifecycle/ban command definitions, includes,
Python or unidentified mail actions and configured/live drift are REFUSED, not
overwritten or executed. This does not certify arbitrary custom notification code.

The tool preserves raw scalar interpolation inside action options and simple
banaction/mta references while expanding action-list macros to select instances.
It writes only `/etc/fail2ban/jail.d/zzzz-f2b-mail-lifecycle.local` (0600), never
mail-common/action files or the original jail.local/local overrides. A candidate
dump must differ ONLY in selected mail start/stop properties. Two exceptions and
all ban/unban/firewall/transport properties must remain identical. PHP grepopts and
binary-safe evidence remain as configured; no new detection/recidive policy is added.

Verify the archive SHA against the reviewed receipt before extraction. On an
approved target (not by this preparation task), from the extracted archive:

```sh
sudo /usr/bin/python3 scripts/install-mail-lifecycle-hotfix.py --check
# Only after PASS and explicit approval:
sudo /usr/bin/python3 scripts/install-mail-lifecycle-hotfix.py --apply
# Use the exact printed private hotfix backup, not a manager upgrade backup:
sudo /usr/bin/python3 scripts/install-mail-lifecycle-hotfix.py --rollback /EXACT/PRIVATE/HOTFIX-BACKUP
```

Check builds a private temporary candidate and reads the live action properties;
it creates no installed lock/override, sends no test message and invokes no action
or service start/stop/reload. Apply takes the upgrade lock nonblockingly, creates
a root-private backup with config fingerprints, original action properties,
checksums, semantic firewall/native evidence and transaction state, then changes
only the two loaded callback properties per targeted instance. Those property
assignments do not execute action commands; no daemon reload/restart or ban/unban
API is used. The shared read-only nft comparator allows proven natural expiry and
increasing counters, not policy/membership/expiry mutations. Native ticket checks
likewise allow only proven natural expiry, not a reset or re-add.

Do not hold the runtime-hook lock while querying Fail2Ban; the upgrade lock excludes
cooperative manager/cron transactions. Noncooperative traffic/admin changes can
make the post-check refuse. Automatic recovery restores ONLY callback fields still
owned by this attempt and the matching generated file, never someone else's
transport/enforcement edit or bans. Keep backup/state private; `applying`,
`recovering`, `rolling-back` or `recovery-required` is NOT PASS. Do not blindly rerun
or clean partial state. Successful rollback restores callback values without
executing start/stop; exceptions are never touched in either direction.

If a setter refuses before changing a callback, recovery recognizes the original
value as already restored; it does not treat that unchanged value as a concurrent
edit. A third-party value different from both original and owned empty value is
still refused. Physical mail include sections are inspected without inherited
DEFAULT keys being mistaken for include filenames; missing .conf definitions
are refused, while absent optional .local files are allowed.

Any intervening local config/action change makes rollback refuse instead of
overwriting it. This is an active-profile receipt, not an agent watching future
configuration edits: newly enabled/added jails or changed action-list macros require
reviewed rollback/replan. Do not install atop an unknown same-named override.
Before combining with a full manager upgrade/rollback, review/replan this owned
overlay against both configurations; no automatic integration or lifecycle claim
for a different artifact is implied. It never changes the existing manager's
upgrade/native rollback or boot-preparation files, nor enables/disables any service.

The dedicated CI job builds the standalone archive twice and tests that exact
payload with a real private-namespace daemon, all six mail families, both exception
jails, real start/stop and ban callbacks, binary PHP evidence, rollback and injected
setter failure. Its private /run, config, logs, DB, backup directories and network
namespace are separate from the runner daemon; network has loopback only.
Test results are acceptance only when that job actually passes, not merely because
the workflow is present. Unit/reader tests do not execute live daemon callbacks.
CI uses only synthetic addresses and local sinks: no SMTP or external whois.
Namespace lifecycle tests are NOT production mail delivery, real VM reboot or
packet acceptance. No final release, production deployment, branch cleanup or
new development-version work is authorized. Never publish generated overrides,
backup manifests, live dumps, real recipient/host/address data or mailbox output.
