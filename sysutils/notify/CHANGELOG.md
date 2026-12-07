# Changelog

## 1.11 - 2026-12-08

- Apprise 2.4.0, adding anypush, CallMeBot, CallMeMCP, CUPS and IPP printers, MAX, NextMsg, Notifly, Opush, Sparetext, Taskade, Teltonika, textbee, Vikunja, VK, WAHA and WirePusher; Revolt is now Stoat.
- An email sender's name goes in From, e.g. `Firewall <fw@example.com>`.
- IPv6 server addresses are no longer refused, and one entered as Hostname works with a Port.
- List entries are separated by commas only, so an entry can hold spaces.

## 1.10_1 - 2026-11-29

- Channels hide everything Apprise masks, now including Gorush device tokens, LINE recipient IDs and an SMSEagle token given as user=.

## 1.10 - 2026-11-28

- The channel dialog fills its fields from more URLs; an option Apprise decides per channel shows as not set.
- Channels no longer store or list their saved URL.
- Template addresses with % escapes and IPv6 email servers with a zone ID are refused.
- A Monit filter whose services were all deleted no longer passes every alert.

## 1.9 - 2026-11-21

- Apprise 2.3.0, adding AWS End User Messaging Social (WhatsApp), Azure Communication Services email, Bale, Instagram, Notify! and OpsiMate, with a security fix (GHSA-rmjg-h4cf-m74j). PyYAML 6.0.4.

## 1.8_1 - 2026-11-12

- From core 26.7.9, syslog-ng writes a log message repeated within 30 seconds once, then a line saying how many more times it came. Those repeats now count toward the message instead of being sent as a message of their own.

## 1.8 - 2026-11-09

- Apprise 2.2.0, adding CM.com, FireHydrant, Groundmail, Gupshup, Infobip, KakaoTalk, Kaleyra, Nostr, SMSTunnel, Telesign, Whapi.Cloud and xMatters; Burst SMS is now Kudosity, and burstsms:// channels work as before.
- Nostr is offered, and a Nostr URL taken, only with py-cryptography installed, as without it Nostr can only publish public notes, not send direct messages.

## 1.7_1 - 2026-10-31

- A summary's graph shows rates to one decimal, so a low rate no longer reads 0.
- From core 26.7.8, Monit's status is read through core, and a login's source is the address core logs at the end of the line, not one written into the user name.

## 1.7 - 2026-10-25

- Apprise 2.1.0, adding Better Stack, GitHub, GoAlert, Gorush, ilert, incident.io, LFG Alarm, OneBot (QQ), Squadcast, Zalo and Zoho Cliq; Amazon Chime is gone, as it is no longer in service.
- Markdown 3.11.2, so a Matrix notification keeps the text after an unclosed end tag, e.g. in a failed login's user name.
- Channels can no longer be cloned, since a clone got none of the secrets and showed the service fields of the last channel opened.
- Interpret Emojis can be left unset or set to No; with No, Discord shows e.g. an IPv6 or MAC address as written rather than with emoji.

## 1.6_3 - 2026-10-13

- A summary lists its latest events newest first.

## 1.6_2 - 2026-10-13

- A new device's notification names it.
- A summary's latest events include held and repeated log messages, each at the time it was logged.
- Events listed per summary, on the General tab, sets how many of the latest events a summary lists.

## 1.6_1 - 2026-10-12

- A failed notification is retried at the check its delay ends on, not a minute later.
- Services name the sender Notify instead of Apprise, e.g. as a Discord embed's author.

## 1.6 - 2026-10-12

- Apprise 2, adding Delta Chat, Mobile Message, Telnyx, WPUSH and YouLMK; Simplepush needs a current API Token and cannot encrypt.
- Saved PGP, Apprise API and Fluxer settings read as before; an imported URL says what Apprise 2 reads differently.
- A server address Apprise 2 cannot read, e.g. some IPv6 addresses, is refused rather than sent to a service's cloud.
- Secrets stay out of the dialog, the saved URL shown and send errors.
- Email without a format gets plain text; Notify Format lists only the formats a service takes.
- Markdown services show alert text as written; the report link is a link there and on HTML services.
- A failed send is retried even with Optional Service set.
- A stopped service is reported after 4 to 6 minutes at the default check interval; the startup notice is sent even when no services are listed yet.
- VPN peers are queried only with a VPN configured.

## 1.5_8 - 2026-10-03

- Sending, building and importing a channel, and deleting an archived summary, through configd take calls from root and the web interface only.

## 1.5_7 - 2026-10-03

- The summary's processor graph is drawn against 100%.

## 1.5_6 - 2026-10-02

- A token given as token= in a custom URL, as Slack and ntfy allow, stays out of the browser.
- The saved URL shown for a JSON, Form or XML channel leaves out its path, which is often its secret.
- Building, importing and testing a channel need the page-all privilege, as saving does.
- A choice spelled another way in a custom URL, e.g. priority=High, survives saving the channel again.
- A test or summary that cannot run says why; a running check is waited for and reported.
- A gateway alarm or CARP change waits for a running check instead of being dropped.
- The Status tab names events and reports a denied request.
- The notify log can be forwarded as an application under remote logging.
- The daily update check steps aside for an enabled Firmware update check cron job.
- Apply from another tab switches to a General setting that failed.
- The report link address cannot carry credentials.

## 1.5_5 - 2026-10-01

- No repeated certificate or firmware notices after a pause.
- IPv6 temporary addresses are left out again.
- An imported bool is read as Apprise reads it, e.g. emojis=t.
- An empty file argument, e.g. template=, is accepted.
- A VPN peer first seen down is recorded, not reported.
- Switching Notify off drops the pages of unsent summaries.

## 1.5_4 - 2026-10-01

- An imported URL with a template given as an https:// address fills its fields again.
- An imported URL keeps every setting Apprise reads, e.g. emojis, an email sender or a timeout.
- A URL naming a local file is refused, with the reason, before Apprise reads it.
- The Status page lists channels saved with several URLs, which are not sent to.
- A test that fails unexpectedly says why, rather than to wait for a check.

## 1.5_3 - 2026-09-30

- A template or PGP key given as an https:// address is fetched only over verified https, never through a redirect.
- A test notification waits for a running check rather than sending alongside it.

## 1.5_2 - 2026-09-30

- A channel URL is checked as Apprise builds its service, so no local file can be named after a # or a ;, in a native webhook URL or in a second URL; a channel takes one URL.
- A header written with a leading space stays write-only, like one with a +.
- A delivery that trips up Apprise fails alone and is retried, rather than stopping the check.
- An imported URL fills the fields from Apprise's own form of it, so e.g. ntfy tags, email recipients and a Slack channel no longer leave it a custom URL.

## 1.5_1 - 2026-09-29

- A channel's saved URL shows addresses as typed, e.g. @ rather than %40.

## 1.5 - 2026-09-29

- Service stopped event: a service down for 5 minutes, and back, as the Services widget shows it; not while booting or updating firmware, nor on a CARP standby.
- A UPS status that cannot be read for a moment no longer hides its return to online.
- A log message at a higher severity is sent even when the same text was sent within the hour.
- Archived summaries of a deleted channel are removed within two checks, not only when a summary is due.
- System data is read through core's own actions, as the dashboard reads it; memory and disk use in summaries match the dashboard.
- UPS power reads the UPS the apcupsd or NUT plugin is set up for, and only while that plugin is enabled.
- Firmware updates list reinstalls, downgrades and obsolete packages too, as the Firmware page does.

## 1.4_6 - 2026-09-28

- Processor and state table graphs are drawn in a single color, like the interface graphs.

## 1.4_5 - 2026-09-28

- Summary graphs setting: none, the busiest interface, the 3 busiest (the default, now for blocks as well as traffic) or all.
- A VPN status that cannot be read no longer reports every peer as disconnected, then connected again.

## 1.4_4 - 2026-09-28

- Summary reports follow dark mode, charts included, where the browser or mail app supports it.
- On a phone, summary reports fit the screen and keep their text sizes: long values wrap and pie charts sit above their tables.

## 1.4_3 - 2026-09-27

- The summary's current status lists stopped services, as the Services widget shows them.
- The short text summary counts gateways online and names only those with a problem.

## 1.4_2 - 2026-09-27

- Apply is shown only on the General and Channels tabs.
- With health reporting off, a summary says why it has no graphs; a graph with no data in the period is logged.

## 1.4_1 - 2026-09-27

- The Status queue and the Archive are grids, with paging, search and sorting.

## 1.4 - 2026-09-27

- Daily, weekly or monthly summary per channel: current status, chosen events, firewall blocks, traffic and system health; by email as HTML with graphs and pie charts.
- Other services get a short summary, split if the service needs it, with a link to the full report on the firewall.
- Sent summaries are kept, 60 daily, 52 weekly and 12 monthly per channel, and open from the new Archive tab, where they can also be deleted.
- Critical log messages event, from the local logs, with a severity setting.
- Summaries list top IDS signatures and sources, login outcomes, users and sources, VPN peer changes and log programs.
- WireGuard peers are reported online, stale or offline, as on the dashboard.
- Wireless access point links in running state count as up.
- A UPS battery fault while on line power is reported as a failure.
- A System Status entry dropping below the chosen level is reported as resolved.
- IDS alerts are no longer missed around log rotation or in a busy log.
- A malformed IDS alert is skipped instead of stalling the log.
- A failed command no longer resets link, address, CARP or counter baselines.
- Templates and public keys are fetched over https only.
- Text from outside, such as a login name of @everyone, no longer pings anyone on Discord.
- A failed settings read no longer resets recorded state.
- Queued digests are dropped once the channel no longer takes their events.
- An IPv6-only uplink (DHCPv6, SLAAC, 6rd, 6to4 or an IPv6 gateway) is watched for address changes.
- A digest lists titles while they fit and counts the rest, and a notification longer than the service accepts is cut rather than refused.

## 1.3_6 - 2026-09-26

- Email set to mailto with STARTTLS uses STARTTLS instead of unencrypted SMTP, and the dialog shows the mode actually used.

## 1.3_5 - 2026-09-25

- A channel with a saved advanced secret or file, such as a Discord template, opens with advanced settings shown.

## 1.3_4 - 2026-09-25

- Importing a URL is faster: the list of Apprise services is built once per request.

## 1.3_3 - 2026-09-25

- Failed logins shortly before midnight are no longer missed when the audit log moves to a new day.
- Raising the System Status level no longer reports the items it hides as resolved.
- Queued notifications dropped over the queue limit are logged.

## 1.3_2 - 2026-09-25

- A saved template, key or other optional secret on a channel can be removed with the Remove link under it; typing a new value replaces it.

## 1.3 - 2026-09-25

- Files a service uses, such as a Discord or Telegram template, FCM and VAPID keys or PGP keys, are pasted into the channel and stored with it, and templates and public keys may be an https address; a URL can no longer point at a local file.
- Text from outside, such as a failed login's user name, is escaped for services that show HTML.

## 1.2_1 - 2026-09-25

- Channel URLs with headers or extra parameters are kept as custom URLs, so those values are not sent to the browser.
- Importing a URL no longer mangles characters such as `&`.
- Queued notifications survive a long shutdown or a failed settings read.

## 1.2 - 2026-09-24

- Channels and settings can only be changed by an administrator, since every event reports on the firewall rather than on one account. This replaces the per-event check added in 1.1.

## 1.1 - 2026-09-24

- A channel can only be given events whose data the account saving it can already see elsewhere in the web interface.

## 1.0_4 - 2026-09-24

- Channel URLs, which hold credentials, are no longer sent to the browser with the channel list.
- The record of queued notifications is readable only by root.

## 1.0_3 - 2026-09-23

- System Status reports each new occurrence, not only the first, and says when one is resolved.
- A configd answer with nothing in it is no longer read as a failure.
- Notifications with nothing but a title, such as a VPN connection, are sent rather than refused.

## 1.0 - 2026-09-22

- Initial release.
