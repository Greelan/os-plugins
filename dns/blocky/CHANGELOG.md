# Changelog

## 1.8_1 - 2026-12-17

- PyYAML 6.0.5.
- Requires OPNsense 26.1.11 or later, or Business Edition 26.4.1p2 or later.
- A deny list entry without a source defines a group with no entries; a client mapped only to such groups is not filtered.
- Cache exclusions are checked as Go reads them, so a pattern that would stop Blocky is refused.
- A list source of only spaces is refused.

## 1.8 - 2026-12-06

- Blocky 0.38.0.
- Host overrides can answer only the clients of a client profile.
- With Special-use domains on, service.arpa is answered locally, so names a Thread border router serves there need a domain override.
- A DoH or API client behind a reverse proxy is taken from its forwarding headers only when the proxy is listed under Trusted proxies.

## 1.7 - 2026-11-28

- Import copies the file as it is, and leaves out and reports what the settings refuse.
- Fewer checks repeat Blocky's own: Apply shows why Blocky refuses a setting.
- Settings that would stop Blocky at start are refused.
- Zone $INCLUDE lines and database options that read a file are refused again; a database connection string can still be a file: value.
- The client name order applies without a lookup upstream.

## 1.6 - 2026-11-26

- Blocky 0.37.0 and PyYAML 6.0.4.
- Apply refuses a configuration Blocky would not read, and says why.
- Only a full administrator can change the settings (OPNsense 26.1.11 or Business Edition 26.4.1p2 or later); zone $INCLUDE lines and database file options are accepted.
- Clients can be left out of the query log, and the metrics client label turned off.
- Imports follow Blocky more closely and show their warnings.
- The firewall, router advertisements and ISC DHCP use Blocky only when it listens on every address.
- Settings Blocky cannot use are refused or written as Blocky reads them; help matches Blocky 0.37.

## 1.5 - 2026-11-10

- Blocky 0.36.0.
- Blocky now logs to syslog itself, so each line in the log keeps its own severity instead of all showing as Notice.
- The Go profiler at /debug can be turned off.

## 1.4_13 - 2026-10-10

- A query log connection string cannot name a file for Blocky to read, such as allowAllFiles or sslkey; such options go in a file: value.
- Redis and query log settings refuse line breaks; hosts file sources are trimmed and refuse control characters.

## 1.4_12 - 2026-10-04

- Settings with a default cannot be saved empty.
- Choices read as words, e.g. Warning instead of warn.
- The Blocky log can be chosen for remote logging.

## 1.4_11 - 2026-10-03

- Stopping Blocky and importing a configuration through configd take calls from root and the web interface only.

## 1.4_10 - 2026-10-02

- Importing a zone file whose first record has no name keeps it as written.
- Switching on or deleting an entry Blocky could not start with is refused with the reason; a dialog edit that leaves no "default" upstream, or repeats a rewrite or schedule, says so on the entry.
- NULL as a dropped query type, a zero flush interval, a block type that is no address, a resolver with a trailing dot and a stamp without pinned addresses are refused on save.
- A signing request cannot be chosen as the certificate.
- A list entry starting with http, such as httpbin.org, is an inline entry, not a download.
- An import keeps the selected certificate, takes durations, weekdays, log levels and hosts lines as Blocky does, and keeps a secret's spelling, e.g. 0000.
- A file: secret is not refused as missing when the web interface runs without root.
- A CSV or SQLite log target kept from 1.3 is cleared.
- Many host overrides or conditional forwards render far faster.

## 1.4_9 - 2026-09-25

- Host overrides, conditional forwards, client groups and client names given in more than one entry are combined instead of stopping Blocky from starting.
- Group names made of digits, and quotes in rebinding allowed domains, no longer stop Blocky from starting.
- Duplicate rewrites or schedule names, over-long durations, and PROXY protocol on a listener with no port are refused on save.

## 1.4_8 - 2026-09-25

- Settings Blocky would refuse at startup, including an unparsable zone file, are refused on save.
- Zone file names end with a dot unless an $ORIGIN line comes first.
- Importing negative cache times no longer fails.

## 1.4_7 - 2026-09-25

- Upstream resolvers are checked when saved, so a mistyped one no longer stops Blocky from starting.
- A custom zone whose first line starts with a space no longer stops Blocky from starting.

## 1.4_6 - 2026-09-25

- The Redis passwords and query log target have a button to show what is being typed.

## 1.4_5 - 2026-09-25

- The saved Redis passwords and query log target can be removed with the Remove link under them; typing a new value replaces them.

## 1.4_4 - 2026-09-25

- Blocky no longer reads or connects to what free text names: zone $INCLUDE lines, resolv files outside the list directory, and Unix sockets for Redis (other than the Redis plugin's) or dnstap are refused, and removed or switched off on upgrade.

## 1.4_3 - 2026-09-25

- The unauthenticated HTTP API is off by default, as upstream has it, and the old default port 4000 is switched off on upgrade.

## 1.4_2 - 2026-09-25

- Files Blocky writes or reads from disk use fixed locations; see the field help.
- Certificate file paths are removed; use the trust store.
- Secrets are no longer sent to the browser.
- Restart Blocky DNS proxy can be run from cron or an ACME automation.

## 1.3_3 - 2026-09-25

- A quote in a cache exclude pattern or query log ignored domain no longer stops Blocky from starting, and neither field can add settings to the generated configuration.
- Importing a config.yml respects read-only accounts and no longer races other saves.
- Download cache directories and CSV or SQLite query log targets must be under /var.

## 1.3_2 - 2026-09-23

- The certificate and key path fields stay hidden until advanced mode is on.

## 1.3_1 - 2026-09-22

- Importing a config.yml that quotes a value no longer fails.

## 1.3 - 2026-09-22

- Internal architecture and namespaces refactored.

## 1.2_1 - 2026-09-21

- A list entry holding several lines no longer breaks the generated configuration.
- An unquoted MAC address in config.yml is reported rather than imported as a number.

## 1.2 - 2026-09-21

- The exported certificate now carries its issuing chain, so clients can validate it.
- Certificate file paths are hidden when a trust store certificate is selected.
- The certificate written to disk is recorded in the log.

## 1.1_1 - 2026-09-20

- Import results no longer show escaped characters.

## 1.1 - 2026-09-20

- Certificate for DoT/DoH can be picked from System: Trust.
- Generated files are removed on uninstall.

## 1.0 - 2026-09-16

- Initial release.
