"""Channel URLs: files a service opens come only from the channel, and outside text is escaped."""

import http.server
import json
import re
import os
import random
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time as time_module
import unittest
import urllib.parse

SCRIPTS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "opnsense", "scripts",
                       "OPNsense", "Notify")
sys.path.insert(0, os.path.join(SCRIPTS, "lib"))
sys.path.insert(0, SCRIPTS)
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import apprise_urls  # noqa: E402
import chart  # noqa: E402
import common  # noqa: E402
import notify  # noqa: E402
import summary  # noqa: E402

notify.log = summary.log = lambda *args: None
notify.TEMP_DIR = tempfile.gettempdir()
CHANNEL = "11111111-2222-4333-8444-555555555555"  # a model UUID


def handed_over(run, request):
    """What run_build or run_parse answers for a request handed over as the web interface does."""
    prefix = "notify_build_" if run is notify.run_build else "notify_parse_"
    with tempfile.NamedTemporaryFile("w", prefix=prefix, dir=notify.TEMP_DIR, delete=False) as handle:
        json.dump(request, handle)
    try:
        return run(handle.name)
    finally:
        os.unlink(handle.name)


class Case(unittest.TestCase):
    def setUp(self):
        self.keys = tempfile.mkdtemp()
        notify.KEY_DIR = os.path.join(self.keys, "keys")
        self.channel = {"uuid": CHANNEL, "url": "", "files": {}}
        notify.saved_channel = lambda uuid: self.channel

    def tearDown(self):
        shutil.rmtree(self.keys)

    def build(self, service, **fields):
        """Save the channel as the dialog would, and keep what was stored."""
        result = handed_over(notify.run_build, {"uuid": CHANNEL, "service": service,
                                                "fields": dict(changed="1", **fields)})
        if "url" in result:
            self.channel.update(url=result["url"], files=result["files"])
        return result


class FileArguments(Case):
    def test_only_where_the_service_opens_a_file(self):
        self.assertEqual(notify.file_args("discord"), {"template"})
        self.assertEqual(notify.file_args("guilded"), {"template"})  # a Discord subclass
        self.assertEqual(notify.file_args("mailtos"), {"pgppub", "pgpprv"})
        self.assertEqual(notify.file_args("msg91"), set(), "a template ID, not a file")

    def test_local_files_are_refused(self):
        for url in ["discord://1/a?template=/etc/master.passwd", "discord://1/a?TEMPLATE=file:///etc/x",
                    "discord://1/a?template=%2Fetc%2Fx", "mailtos://u:p@e.com?pgpprv=/root/k"]:
            self.assertTrue(notify.local_file_args(url), url)
            self.assertIsNone(notify.check_url(url)[0], url)
        self.assertEqual(notify.local_file_args("msg91://a/s/p?template=abc123"), [])
        self.assertEqual(notify.local_file_args("discord://1/a?template="), [], "empty: Apprise ignores it")

    def test_only_public_files_are_fetched(self):
        self.assertEqual(notify.local_file_args("discord://1/a?template=https://example.com/t.json"), [])
        self.assertEqual(notify.local_file_args("mailtos://u:p@e.com?pgppub=https://keys.example/a.asc"), [])
        self.assertEqual(notify.local_file_args("mailtos://u:p@e.com?pgpprv=https://keys.example/a.asc"), ["pgpprv"])
        self.assertEqual(notify.local_file_args("discord://1/a?template=http://example.com/t.json"), ["template"],
                         "only fetched over https")


class StoredFiles(Case):
    WEBHOOK = {"webhook_id": "123", "webhook_token": "abc"}

    def test_paste_keep_replace_remove(self):
        result = self.build("discord", template='{"content": "old"}', **self.WEBHOOK)
        self.assertEqual(result["url"], "discord://123/abc?template=stored")
        self.assertEqual(result["files"], {"template": '{"content": "old"}\n'})
        self.assertEqual(self.build("discord", **self.WEBHOOK)["files"], {"template": '{"content": "old"}\n'})
        replaced = self.build("discord", template='{"content": "new"}', __clear_template="1", **self.WEBHOOK)
        self.assertEqual(replaced["files"], {"template": '{"content": "new"}\n'}, "typing wins over Remove")
        removed = self.build("discord", __clear_template="1", **self.WEBHOOK)
        self.assertEqual((removed["url"], removed["files"]), ("discord://123/abc", {}))

    def test_plain_http_is_refused(self):
        result = self.build("discord", template="http://example.com/t.json", **self.WEBHOOK)
        self.assertIn("https://", result["error"])

    def test_a_server_address_is_left_to_apprise(self):
        # however Apprise reads it, e.g. a zone ID it takes for no server
        for url in ("ntfy://[fe80::1%25igb0_vlan10]/alerts", "ntfys://fe80::1%25igb1:8080/alerts",
                    "mailtos://u:p@fe80::1%25igb1:587?to=a@example.com&from=b@example.com"):
            self.assertEqual(notify.refused(url), "", url)

    def test_the_dialog_writes_an_ipv6_server_in_brackets(self):
        result = self.build("ntfys", host="fe80::1%igb1", port="8080", targets="alerts")
        self.assertIn("://[fe80::1%25igb1]:8080/", result.get("url", ""), result)
        self.assertEqual(notify.one_plugin(result["url"])[0].port, 8080)

    def test_a_list_entry_keeps_its_spaces(self):
        # entries are separated by commas, as the field says; Vikunja takes a project's name
        result = self.build("vikunjas", token="tk_abcdef123456", host="vikunja.example.com", targets="#Home Lab, #Office")
        self.assertEqual(notify.one_plugin(result["url"])[0].targets, [("project", "Home Lab"), ("project", "Office")])

    def test_a_single_field_a_list_fills_is_not_offered(self):
        # ntfy's Topic is its Targets holding one, which the dialog fills from them
        fields = next(s["fields"] for s in notify.run_services() if s["id"] == "ntfys")
        self.assertEqual([f["key"] for f in fields if f["key"] in ("topic", "targets")], ["targets"])

    def test_fields_apprise_reads_as_others_are_refused(self):
        # a secure CUPS URL is always for a print server, so a printer alone is read as one
        self.assertIn("Printers", self.build("cupss", targets="OfficePrinter").get("error", ""))
        self.assertNotIn("error", self.build("cupss", schema="cups", targets="OfficePrinter"))

    def test_private_keys_are_pasted_not_fetched(self):
        result = self.build("mailtos", user="fw", password="pw", host="smtp.example.com", targets="a@example.com",
                            pgpprv="https://keys.example.com/private.asc")
        self.assertIn("a private key is not fetched", result["error"])
        result = self.build("mailtos", user="fw", password="pw", host="smtp.example.com", targets="a@example.com",
                            pgpprv="http://keys.example.com/private.asc")
        self.assertIn("a private key is not fetched", result["error"], "not asked for https first")

    def test_the_saved_url_reads_as_typed(self):
        result = self.build("mailtos", user="fw", password="pw", host="example.com", targets="admin@example.com")
        self.assertNotIn("target", result, "never stored: the dialog asks the backend for it")
        self.assertTrue(self.shown(result["url"]).endswith("/admin@example.com"), self.shown(result["url"]))

    @staticmethod
    def shown(url):
        return notify.shown_url(notify.check_url(url)[0], url)

    def test_the_saved_url_is_shown_as_masked_now(self):
        saved = notify.saved_url
        notify.saved_url = lambda uuid: "json://hooks.example.com/api/webhook/abc123"
        try:
            self.assertEqual(notify.run_describe(CHANNEL)["target"], "json://hooks.example.com/...")
        finally:
            notify.saved_url = saved

    def test_a_receivers_path_is_not_shown(self):
        # a webhook receiver's secret is often its path, which Apprise does not mask
        self.assertEqual(self.shown("json://hooks.example.com/api/webhook/abc123"),
                         "json://hooks.example.com/...")
        self.assertEqual(self.shown("forms://u:p@hooks.example.com:8443/abc123"),
                         "forms://u:****@hooks.example.com:8443/...")
        self.assertEqual(self.shown("xml://hooks.example.com"), "xml://hooks.example.com/")
        self.assertEqual(self.shown("tgram://123456:ABC-DEF1234ghIkl-zyx57W2v1u123ew11/12345"),
                         "tgram://1...1/12345/", "elsewhere Apprise masks the secret itself")
        # Matrix's access token where its user would stand, which Apprise masks as well
        self.assertEqual(self.shown("matrixs://syt_S3CRETaccessTOKEN@matrix.example.com/!room:example.com"),
                         "matrixs://s...N@matrix.example.com/!room:example.com")
        self.assertEqual(self.shown("sendgrid://abcd:fw@example.com/to@example.com").split("@")[0],
                         "sendgrid://a...d:fw", "a sender in the password slot is no secret")
        # a secret that is also a word, or also the user name, is not pointed out
        self.assertEqual(self.shown("ntfys://bob:ntfy@ntfy.example.com/alerts"), "ntfys://bob:****@ntfy.example.com/alerts")
        self.assertEqual(self.shown("ntfys://ntfy.example.com/alerts?user=alerts&password=pw"),
                         "ntfys://alerts:****@ntfy.example.com/alerts")

    def test_a_choice_left_unselected_is_not_a_value(self):
        result = self.build("ntfys", host="ntfy.sh", targets="topic", priority=None)
        self.assertNotIn("priority", result["url"], result)

    def test_the_browser_never_gets_them(self):
        self.build("discord", template='{"content": "x"}', **self.WEBHOOK)
        described = notify.describe_url(self.channel["url"])
        self.assertNotIn("template", described["fields"])
        self.assertIn("template", described["saved"])

    def test_written_private_and_pruned(self):
        self.build("discord", template='{"content": "x"}', **self.WEBHOOK)
        path = os.path.join(notify.KEY_DIR, f"{CHANNEL}-template")
        url = notify.with_key_files(self.channel)
        self.assertIn(notify.urllib.parse.quote(path, safe=""), url)
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
        notify.prune_key_files([{"uuid": CHANNEL, "url": "discord://123/abc"}])
        self.assertFalse(os.path.exists(path))

    def test_an_encoded_marker_is_still_written(self):
        self.build("discord", template='{"content": "x"}', **self.WEBHOOK)
        self.channel["url"] = self.channel["url"].replace("template=stored", "templat%65=%73tored")
        self.assertIn(notify.urllib.parse.quote(notify.KEY_DIR, safe=""), notify.with_key_files(self.channel))
        notify.prune_key_files([self.channel])
        self.assertEqual(os.listdir(notify.KEY_DIR), [f"{CHANNEL}-template"], "kept while in use")

    def test_a_channel_id_is_not_a_path(self):
        self.build("discord", template='{"content": "x"}', **self.WEBHOOK)
        with self.assertRaises(ValueError):
            notify.with_key_files(dict(self.channel, uuid="../../etc/x"))
        with self.assertRaises(ValueError):
            summary.archive_report({}, "../x", "daily", 0)

    def test_a_request_that_is_not_an_object(self):
        for request in ([], {"fields": ["x"]}):
            self.assertIn("error", handed_over(notify.run_build, request))
            self.assertIn("error", handed_over(notify.run_parse, request))

    def test_only_the_web_interface_handover_is_read(self):
        url = "json://example.com"
        with tempfile.TemporaryDirectory() as elsewhere:
            outside = os.path.join(elsewhere, "notify_parse_x")
            with open(outside, "w") as handle:
                json.dump({"url": url}, handle)
            # read from the web interface's tmp by name, wherever the path points
            self.assertIn("error", notify.run_parse(outside))
            self.assertIn("error", notify.run_parse("/etc/hosts"))
            link = os.path.join(notify.TEMP_DIR, f"notify_parse_link{os.getpid()}")
            os.symlink(outside, link)
            try:
                self.assertIn("error", notify.run_parse(link))
            finally:
                os.unlink(link)
        with tempfile.NamedTemporaryFile("w", prefix="notify_build_", dir=notify.TEMP_DIR, delete=False) as handle:
            json.dump({"url": url}, handle)
        try:
            self.assertIn("error", notify.run_parse(handle.name), "a build request is not an import")
        finally:
            os.unlink(handle.name)
        self.assertEqual(handed_over(notify.run_parse, {"url": url, "x": "#" * (1024 * 1024)}),
                         {"error": "The request is larger than 1 MB."})
        self.assertNotIn("error", handed_over(notify.run_parse, {"url": url}))

    def test_tokens_named_as_secrets_are_private(self):
        # Apprise leaves some unmarked, e.g. Mastodon's access token (see PRIVATE_TOKENS)
        import re
        services, _ = notify.apprise_services()
        shown = {(service_id, key) for service_id, service in services.items() for key, token in service["tokens"].items()
                 if not token["private"] and re.search(r"token|key|secret|password|auth", token["label"], re.I)}
        # where alerts go in Splunk; Session's server public key (offered with cryptography), whose secret is the seed
        self.assertEqual(shown - {("sessions", "user")}, {("splunk", "routing_key")}, "not a credential")

    def test_a_linked_or_waiting_handover_is_not_read(self):
        with tempfile.NamedTemporaryFile("w", dir=notify.TEMP_DIR, delete=False) as handle:
            json.dump({"url": "json://example.com"}, handle)
        link = os.path.join(notify.TEMP_DIR, f"notify_parse_hard{os.getpid()}")
        fifo = os.path.join(notify.TEMP_DIR, f"notify_parse_fifo{os.getpid()}")
        os.link(handle.name, link)
        os.mkfifo(fifo)
        try:
            self.assertIn("error", notify.run_parse(link), "another name for someone else's file")
            self.assertIn("error", notify.run_parse(fifo), "a pipe nobody writes to does not hold the check")
        finally:
            for path in (handle.name, link, fifo):
                os.unlink(path)

    def test_file_args_checked_for_this_apprise(self):
        import apprise
        self.assertEqual(apprise.__version__, notify.FILE_ARGS_APPRISE,
                         "a new Apprise: check which arguments it opens as files, the defaults it does not use "
                         "(NO_DEFAULT) and the internals the URL checks call (see FILE_ARGS_APPRISE), then update it")

    def test_only_the_listed_arguments_open_a_file(self):
        # every service with each argument it lists, and the usual file names, set to a path: what
        # Apprise then loads as a file must be in FILE_ARGS, so a new Apprise is checked here
        import builtins
        import re
        import apprise
        names = {arg for args in notify.FILE_ARGS.values() for arg in args} | {
            "pgpkey", "attach", "file", "path", "cert", "key", "ca", "config", "include"}
        loaded, current = set(), {}
        add, opened = apprise.AppriseAttachment.add, builtins.open

        def seen(value):
            for item in value if isinstance(value, (list, tuple)) else [value]:
                if isinstance(item, str) and "/NOTIFY-SWEEP/" in item:
                    loaded.add((current["schema"], item.rsplit("/", 1)[1]))
                    return True
            return False

        def spy_add(attachments, value, *args, **kwargs):
            seen(value)
            return add(attachments, value, *args, **kwargs)

        def spy_open(file, *args, **kwargs):
            if seen(file):
                raise OSError("not opened")
            return opened(file, *args, **kwargs)

        apprise.AppriseAttachment.add, builtins.open = spy_add, spy_open
        try:
            for entry in apprise.Apprise().details(show_disabled=True)["schemas"]:
                protocols = list(entry.get("secure_protocols") or []) + list(entry.get("protocols") or [])
                details = entry["details"]
                bases = []
                for template in details["templates"] if protocols else []:
                    values = {}
                    for key in re.findall(r"{(\w+)}", template):
                        token = details["tokens"].get(key, {})
                        choices = token.get("values") or []
                        values[key] = protocols[0] if key == "schema" else str(choices[0]) if choices else \
                            "1" if token.get("type") in ("int", "float") else "abc123"
                    bases.append(template.format(**values))
                # one its own token checks accept, e.g. Telegram's bot token, so its arguments are reached
                built = apprise_urls.build(entry, apprise.Apprise.instantiate) if protocols else None
                for base in bases + ([built] if built else []):
                    current["schema"] = protocols[0]
                    for arg in set(details.get("args", {})) | names:
                        try:
                            apprise.Apprise.instantiate(f"{base}{'&' if '?' in base else '?'}{arg}=/NOTIFY-SWEEP/{arg}")
                        except Exception:
                            pass
        finally:
            apprise.AppriseAttachment.add, builtins.open = add, opened
        self.assertIn(("discord", "template"), loaded, "the sweep sees a file argument")
        self.assertEqual({(schema, arg) for schema, arg in loaded if arg not in notify.file_args(schema)}, set())

    def test_a_private_file_replaces_a_link_rather_than_follow_it(self):
        with tempfile.TemporaryDirectory() as folder:
            outside = os.path.join(folder, "outside")
            with open(outside, "w") as handle:
                handle.write("kept")
            path = os.path.join(folder, "private", "state.json")
            os.makedirs(os.path.dirname(path), mode=0o700)
            for only_changed in (False, True):
                if os.path.lexists(path):
                    os.unlink(path)
                os.symlink(outside, path)
                common.write_private(path, "new", only_changed=only_changed)
                self.assertFalse(os.path.islink(path))
                self.assertEqual(os.stat(path).st_mode & 0o777, 0o600)
                with open(path) as handle:
                    self.assertEqual(handle.read(), "new")
                with open(outside) as handle:
                    self.assertEqual(handle.read(), "kept")

    def test_urls_read_as_apprise_reads_them(self):
        # Apprise 2.2 strips the URL before VALID_URL_RE, which no longer allows surrounding space
        self.assertEqual(notify.url_parts(" discord://1/abc?format=markdown "), ("discord", "format=markdown"))
        # a # does not end the query for Apprise, and ; splits it as & does
        for url in ("slack://T1/B2/C3/#general?template=/etc/master.passwd",
                    "discord://1/abc?x=1;template=/etc/master.passwd", " discord://1/abc?template=/etc/master.passwd",
                    # a native webhook, which Apprise turns into discord://
                    "https://discord.com/api/webhooks/123456/abcdef?template=/etc/master.passwd"):
            self.assertEqual(notify.local_file_args(url), ["template"], url)
        self.assertIsNone(notify.check_url("discord:\\\\1/abc?template=/etc/master.passwd")[0],
                          "no service Apprise can build")
        plugin, error = notify.check_url("discord://1/abc?x=1,discord://1/abc?template=/etc/master.passwd")
        self.assertIsNone(plugin, "Apprise's add() would split it into two, the second unchecked")
        self.assertIn("one URL per channel", error)
        self.assertEqual(notify.local_file_args("discord://1/abc?template=/etc/master.passwd&template=stored"), [],
                         "the last one is what Apprise uses")

    def test_a_stored_file_found_as_apprise_finds_it(self):
        self.build("discord", template='{"content": "x"}', **self.WEBHOOK)
        path = notify.urllib.parse.quote(os.path.join(notify.KEY_DIR, f"{CHANNEL}-template"), safe="")
        base = self.channel["url"].split("?", 1)[0]
        for query in ("x=1;template=stored", "template=%20stored%20", "template=/x&template=stored"):
            self.assertIn(f"template={path}", notify.with_key_files(dict(self.channel, url=f"{base}?{query}")), query)
        # the last is what Apprise takes: an https template after a stored one is fetched, not stored
        url = notify.with_key_files(dict(self.channel, url=f"{base}?template=stored&template=https://example.com/t"))
        self.assertEqual(notify.url_args(url)["template"], "https://example.com/t?verify=yes&redirect=no")
        # to Apprise this is the file "stored#frag", so it is refused rather than put in place
        self.assertEqual(notify.local_file_args(f"{base}?template=stored#frag"), ["template"])

    def imported(self, url):
        return handed_over(notify.run_parse, {"url": url})

    def test_an_import_in_apprise_own_form(self):
        # what Apprise takes under another name lands in the field for it
        found = self.imported("ntfys://ntfy.sh/topic?priority=high;tags=warning")
        self.assertEqual(found["fields"].get("xtags"), "warning")
        self.assertFalse(found["fields"].get("__query"), "nothing left over to carry along")
        found = self.imported("mailtos://u:p@example.com?from=fw@example.com&to=a@example.com,b@example.com")
        self.assertEqual(found["service"], "mailtos")
        self.assertEqual(found["fields"]["targets"], "a@example.com, b@example.com")
        # Apprise renders a choice by name where the field offers its value: the field's choice
        self.assertEqual(self.imported("gotify://example.com/token1234?priority=8")["fields"]["priority"], "8")
        self.assertEqual(self.imported("pover://" + "u" * 30 + "@" + "a" * 30 + "?priority=high")["fields"]["priority"],
                         "1")

    def test_an_import_keeps_a_remote_file_as_pasted(self):
        # Apprise renders e.g. Discord's template encoded twice, with cache=yes added
        for url in ("discord://1/abc?template=https://h/t.json", "slack://T1/B2/C3?template=https://h/t.json",
                    "tgram://123:abc/1?template=https://h/t.json"):
            found = self.imported(url)
            self.assertEqual((found.get("service"), found.get("fields", {}).get("template")),
                             (url.split(":", 1)[0], "https://h/t.json"), url)
        self.assertEqual(self.imported("mailtos://u:p@example.com?pgppub=https://h/k.asc")["fields"]["pgppub"],
                         "https://h/k.asc")

    def test_an_import_keeps_what_url_leaves_out(self):
        # Apprise's url() drops e.g. emojis=, and Email's from= beside a to=
        found = self.imported("apprises://example.com/token?emojis=yes")
        self.assertEqual((found["service"], found["fields"].get("emojis")), ("apprises", "yes"))
        found = self.imported("mailtos://u:p@example.com?from=fw@example.com&to=a@example.com,b@example.com")
        self.assertEqual((found["fields"]["targets"], found["fields"].get("from")),
                         ("a@example.com, b@example.com", "fw@example.com"))
        found = self.imported("dingtalk://abcdefghij/?emojis=yes&rto=3")
        self.assertEqual((found["fields"].get("emojis"), found["fields"].get("rto")), ("yes", "3"))

    def test_a_bool_spelled_as_apprise_reads_it(self):
        # t, y or on are yes to Apprise (parse_bool), so they are yes in the field's box too
        self.assertEqual(self.imported("dingtalk://abcdefghij/?emojis=t")["fields"].get("emojis"), "yes")
        self.assertEqual(self.imported("apprises://example.com/token?emojis=on")["fields"].get("emojis"), "yes")
        self.assertIn("tts=yes", notify.query_from(notify.apprise_services()[0]["discord"], {"tts": "y"}))

    def test_emojis_unset_is_not_no(self):
        # Apprise reads no emojis= as unset (the asset's None), not as the False its details give;
        # Discord tells them apart, escaping :name: only for no
        self.assertEqual([notify.one_plugin(f"discord://1/abc{q}")[0].interpret_emojis for q in ("", "?emojis=no")],
                         [None, False])
        discord = notify.apprise_services()[0]["discord"]
        self.assertNotIn("default", discord["options"]["emojis"], "the dialog offers Not set")
        self.assertEqual([notify.query_from(discord, {"emojis": v}) for v in ("", "no", "yes")],
                         ["", "emojis=no", "emojis=yes"])
        self.assertEqual(self.imported("discord://1/abc?emojis=no")["fields"].get("emojis"), "no")
        self.assertNotIn("emojis", self.imported("discord://1/abc")["fields"])

    def test_text_without_a_scheme_is_not_several_urls(self):
        self.assertFalse(notify.several_urls("my webhook token"))
        self.assertIn("Unsupported URL", notify.check_url("my webhook token")[1])

    def test_every_service_imports_its_options_as_apprise_reads_them(self):
        # each option of each service Apprise has, read off the plugin it builds from the pasted URL
        # and from the import, which must not differ
        import apprise
        import syslog
        self.addCleanup(syslog.closelog)  # Apprise's syslog with logperror=yes opens it onto stderr
        services, schemas = notify.apprise_services()
        missing, changed, reached = object(), [], 0
        for entry in apprise.Apprise().details()["schemas"]:
            protocols = list(entry.get("secure_protocols") or []) + list(entry.get("protocols") or [])
            service_id = next((schemas[p] for p in protocols if p in schemas), None)
            base = apprise_urls.build(entry, apprise.Apprise.instantiate) \
                if service_id and entry.get("enabled", True) else None
            if base is None:
                continue
            join = "&" if "?" in base else "?"
            for key, field in services[service_id]["options"].items():
                values = {"choice": field.get("values", [])[:3],
                          "bool": ["no", "yes"], "int": [str((field.get("min") or 0) + 3)],
                          "float": [str((field.get("min") or 0) + 3)], "file": []}.get(field["type"], ["abc"])
                for value in values:
                    url = f"{base}{join}{key}={notify.urllib.parse.quote(value, safe='')}"
                    pasted, _ = notify.check_url(url)
                    if pasted is None:
                        continue
                    found = notify.describe_url(url, keep_secrets=True)
                    if not found.get("service"):
                        continue  # kept as a custom URL, as pasted
                    saved, _, error = notify.from_service(found["service"], found["fields"], "")
                    imported = notify.one_plugin(saved)[0] if not error else None
                    # store= maps to a store object built anew each time; the setting is persistent_storage
                    attr = "persistent_storage" if key == "store" else field.get("map_to") or key
                    before = getattr(pasted, attr, missing)
                    after = getattr(imported, attr, missing) if imported is not None else missing
                    if callable(before):
                        continue  # held under another name, e.g. Vikunja's color as color_by_type
                    if before is missing and after is missing:
                        continue
                    reached += 1
                    if repr(getattr(before, "value", before)) != repr(getattr(after, "value", after)):
                        changed.append(f"{entry['service_name']} {key}={value}")
        self.assertGreater(reached, 500, "Apprise's options were reached")
        self.assertEqual(changed, [])

    def test_every_service_imports_its_choices_into_their_fields(self):
        # each service Apprise has, from a URL built out of its own rules: a choice Apprise writes
        # another way than it declares, e.g. Gotify's priority 8 as high, still fills the field
        import apprise
        services, schemas = notify.apprise_services()
        unbuilt, wrong, reached = [], [], 0
        for entry in apprise.Apprise().details()["schemas"]:
            protocols = list(entry.get("secure_protocols") or []) + list(entry.get("protocols") or [])
            service_id = next((schemas[p] for p in protocols if p in schemas), None)
            choices = {k: f for k, f in services[service_id]["options"].items() if f["type"] == "choice"} \
                if service_id else {}
            if not choices or not entry.get("enabled", True):
                continue
            base = apprise_urls.build(entry, apprise.Apprise.instantiate)
            if base is None:
                unbuilt.append(str(entry["service_name"]))
                continue
            reached += 1
            join = "&" if "?" in base else "?"
            for key, field in choices.items():
                tried = [field["values"][0]]
                for value in field["values"]:
                    plugin = apprise.Apprise.instantiate(f"{base}{join}{key}={value}")
                    written = notify.url_args(plugin.url(privacy=False)).get(key) if plugin else None
                    if written and written not in field["values"]:
                        tried.append(written)
                for value in tried:
                    found = self.imported(f"{base}{join}{key}={notify.urllib.parse.quote(value)}")
                    got = (found.get("fields") or {}).get(key)
                    if found.get("service") and got not in ("", None) and got not in field["values"]:
                        wrong.append(f"{entry['service_name']} {key}={value}: {got}")
        self.assertGreater(reached, 100, "Apprise's services were reached")
        self.assertEqual(unbuilt, [], "a service no URL could be built for")
        self.assertEqual(wrong, [])

    def test_a_service_needing_a_missing_module_is_not_offered(self):
        # Apprise offers AMQP, but without pika or python-qpid-proton every URL of it fails
        import importlib.util
        find_spec = importlib.util.find_spec
        try:
            for installed in (None, "pika", "proton"):
                importlib.util.find_spec = lambda name, *args: object() if name == installed else None
                notify.apprise_services.cache_clear()
                self.assertEqual("amqp" in notify.apprise_services()[1], installed is not None, installed)
        finally:
            importlib.util.find_spec = find_spec
            notify.apprise_services.cache_clear()
        if not any(find_spec(m) for m in ("pika", "proton")):
            self.assertIsNone(notify.check_url("amqp://user:pass@broker.example.com/exchange")[0])

    def test_nostr_is_not_offered_without_cryptography(self):
        # without it a direct message fails, so the one URL that sends is a public note
        import importlib.util
        find_spec = importlib.util.find_spec
        try:
            for installed in (False, True):
                importlib.util.find_spec = lambda name, *args: object() if installed and name == "cryptography" \
                    else None
                notify.apprise_services.cache_clear()
                self.assertEqual("nostr" in notify.apprise_services()[1], installed, installed)
        finally:
            importlib.util.find_spec = find_spec
            notify.apprise_services.cache_clear()
        if not find_spec("cryptography"):
            self.assertIsNone(notify.check_url(f"nostr://{'ab' * 32}")[0])

    def test_a_url_the_fields_would_rebuild_otherwise_stays_custom(self):
        url = "discord://123456789/abcdefghijklmnop?avatar=no"
        self.assertEqual(notify.describe_url(url)["service"], "discord")
        compose = notify.compose
        notify.compose = lambda service, values: ("discord://123456789/other", [])
        try:
            self.assertEqual(notify.describe_url(url), {"service": "", "custom": True})
        finally:
            notify.compose = compose

    def test_a_remote_file_only_over_verified_https(self):
        # Apprise follows a redirect, which can lead to plain http, and takes verify=no from the file's URL
        import apprise
        base = "discord://123456789/abcdefghijklmnop?template="
        for nested in ("https://example.com/t.json", "https://example.com/t.json?verify=no&redirect=yes"):
            url = notify.with_key_files({"uuid": CHANNEL, "url": base + notify.urllib.parse.quote(nested, safe=""),
                                         "files": {}})
            plugin = apprise.Apprise.instantiate(url)
            fetched = [a for att in vars(plugin).values() if isinstance(att, apprise.AppriseAttachment) for a in att]
            self.assertEqual([(a.redirects, a.verify_certificate) for a in fetched], [(False, True)], nested)

    def test_a_remote_file_address_decoded_again_is_refused(self):
        # the plugin decodes the address once more than the query does, so %3F could smuggle in verify=no
        for nested in ("https://example.com/t.json%3Fverify%3Dno", "https://example.com/t%20x.json"):
            url = "discord://123456789/abcdefghijklmnop?template=" + notify.urllib.parse.quote(nested, safe="")
            plugin, error = notify.check_url(url)
            self.assertIsNone(plugin, nested)
            self.assertIn("% escapes", error)
        self.assertIsNotNone(notify.check_url("discord://123456789/abcdefghijklmnop?template=https://example.com/t.json")[0])

    def test_a_header_with_a_leading_space_stays_write_only(self):
        # Apprise reads a leading space as +, a header that can carry a credential: kept, never shown
        for url in ("jsons://h/?%20Authorization=secret", "jsons://h/?+Authorization=secret", "jsons://h/?-x=secret"):
            described = notify.describe_url(url)
            self.assertEqual(described["service"], "jsons", url)
            self.assertNotIn("secret", json.dumps(described["fields"]), url)
            edited, _, error = notify.from_service("jsons", {**described["fields"], "port": "8443"}, url)
            plugin = notify.check_url(edited)[0]
            self.assertEqual((error, plugin.port, "secret" in plugin.url(privacy=False)), ("", 8443, True), edited)

    def test_one_path_from_url_to_plugin(self):
        # several URLs saved in one channel before are refused at delivery too, not sent to one mangled
        ok, error = notify.deliver({"uuid": CHANNEL, "url": "json://a/b, json://c/d"}, "t", "b", "info")
        self.assertFalse(ok)
        self.assertIn("one URL per channel", error)
        # a plugin tripping over the URL is an invalid URL, not a crash
        self.assertIsNone(notify.check_url("dbus://[")[0])
        # a saved channel's / # is read as Apprise reads it
        self.assertEqual(notify.describe_url("slack://T1ABCDEFG/B1ABCDEFG/abcdefghijklmnopqrstuvwx/#general")
                         .get("service"), "slack")

    def test_a_secret_under_another_name_never_reaches_the_browser(self):
        # a token given by its alias is no field, so it would ride along in the query field
        for url in ("slack://#general?token=xoxb-123-456-ABCDEF", "ntfys://ntfy.sh/topic?token=tk_secret",
                    "dingtalk://token/?secret=abcdef", "apprises://example.com/token123?pass=S3CRETpass",
                    "telnyx://15551234567/15557654321?user=S3CRETkey", "jsons://h/?PASSWORD=x",
                    # an alias of a private argument, and a name the plugin reads without listing it
                    "exotel://+15551234567:user@example.com@+15551234567?key=S3CRET",
                    "gchat://workspace/webhookkey/webhooktoken?threadkey=S3CRET"):
            described = notify.describe_url(url)
            fields = json.dumps(described.get("fields", {}))
            secret = url.rpartition("=")[2]
            self.assertNotIn(secret, fields if len(secret) > 1 else json.loads(fields).values(), url)
        # a token Apprise masks in its own URL without marking it private
        for url, key in (("mastodons://AbC123accessTOKEN@mastodon.example.com", "token"),
                         ("smseagles://AbC123accessTOKEN@sms.example.com/+15551234567", "token")):
            described = notify.describe_url(url)
            self.assertNotIn(key, described["fields"], url)
            self.assertIn(key, described["saved"], url)
        # what no field holds but Apprise reads is kept, out of the browser, and through an edit
        url = "ntfys://ntfy.sh/topic?retry=2"
        self.assertNotIn("__query", notify.describe_url(url)["fields"])
        self.assertEqual(notify.describe_url(url, keep_secrets=True)["fields"]["__query"], "retry=2")
        edited, _, _ = notify.from_service("ntfys", {**notify.describe_url(url)["fields"], "priority": "high"}, url)
        self.assertEqual((notify.check_url(edited)[0].retry, notify.check_url(edited)[0].priority), (2, "high"))
        # a secret Apprise copies into another field, which is left to the private one
        for url, key in (("ntfys://tk_S3CRETaccessTOKEN@ntfy.example.com/alerts", "user"),
                         ("matrix://" + ("s3cret" * 11)[:64], "host")):
            described = notify.describe_url(url)
            self.assertTrue(described["service"], url)
            self.assertNotIn(key, described["fields"], url)
            self.assertNotIn("3CRET", json.dumps(described["fields"]).upper(), url)
        # a value that is also the secret's but has a place of its own stays, e.g. a user named as the password
        described = notify.describe_url("ntfys://admin:admin@ntfy.example.com/alerts")
        self.assertEqual((described["service"], described["fields"]["user"]), ("ntfys", "admin"))
        # a name Apprise does not read is left out, one it reads into a field is held by the field
        for url in ("ntfys://ntfy.example.com/alerts?topic=other", "gotifys://gotify.example.com/Atoken12345?host=x"):
            self.assertNotIn("__query", notify.describe_url(url)["fields"], url)
        self.assertEqual(notify.describe_url("ntfys://ntfy.example.com/alerts?port=8443")["fields"]["port"], "8443")

    def test_what_apprise_masks_is_private(self):
        # any token Apprise's own URL masks is kept out of the browser, whether or not it is marked private
        import inspect
        from apprise.plugins import N_MGR
        services, _ = notify.apprise_services()
        shown = []
        for service_id, service in services.items():
            masked = set(re.findall(r"pprint\(\s*self\.(\w+)\s*,\s*privacy", inspect.getsource(N_MGR[service_id].url)))
            shown += [(service_id, k) for k, t in service["tokens"].items() if not t["private"] and t["map_to"] in masked]
        # nor any other value it masks, e.g. Gorush's device tokens or LINE's user IDs among the targets
        import apprise
        for entry in apprise.Apprise().details()["schemas"]:
            url = apprise_urls.build(entry, lambda u: notify.one_plugin(u)[0])
            described = notify.describe_url(url) if url else {}
            secrets = notify.url_secrets(url) if described.get("service") else set()
            shown += [(described["service"], k) for k, v in described.get("fields", {}).items()
                      if secrets & {v, *v.split(", ")}]
        for url in ("gorush://push.example.com/devicetoken1", "line://channeltoken/Uabcdef0123456789"):
            if "targets" in notify.describe_url(url)["fields"]:
                shown.append((url, "targets"))
        self.assertEqual(shown, [], "add them to PRIVATE_TOKENS")
        self.assertNotIn("user", notify.describe_url("bulkvs://MyBulkUser:S3cretPassw0rd@15551234567/15557654321")["fields"])
        # and a token Apprise marks private under another name, e.g. Stoat's channel as target_channel
        described = notify.describe_url("revolt://BOTTOKENabcdefC/targetchan1")
        self.assertEqual((described["service"], described["fields"].get("targets"), "targets" in described["saved"]),
                         ("stoats", None, True))

    def test_apprise_masks_only_through_pprint(self):
        # plugin_secrets reads what Apprise masks from the plugin's pprint: with pprint masking
        # nothing, the masked URL is the full one, for every service
        import apprise
        from apprise.url import URLBase
        masked = []
        for entry in apprise.Apprise().details()["schemas"]:
            url = apprise_urls.build(entry, lambda u: notify.one_plugin(u)[0])
            plugin = notify.one_plugin(url)[0] if url else None
            if plugin is None:
                continue
            plugin.pprint = lambda content, privacy=True, *args, **kwargs: URLBase.pprint(content, False, *args, **kwargs)
            if plugin.url(privacy=True) != plugin.url(privacy=False):
                masked.append(url)
        self.assertEqual(masked, [])
        # a token Apprise reads from ?user=, which no field names
        self.assertIn("S3CRETtoken", notify.url_secrets("smseagles://tok@example.com/+15551234567?user=S3CRETtoken"))

    def test_the_dialog_reads_options_as_apprise_does(self):
        # ; splits as & does, a key is read in lowercase and a value trimmed
        fields = notify.describe_url("discord://1/abc?format=markdown;avatar=no")["fields"]
        self.assertEqual((fields["format"], fields["avatar"]), ("markdown", "no"))
        self.assertEqual(notify.describe_url("discord://1/abc?FORMAT=%20text%20")["fields"]["format"], "text")

    def test_a_new_channel_takes_the_scheme_apprise_names_first(self):
        # its first secure one, not an alias added later, e.g. telegram:// or Revolt's
        services = notify.apprise_services()[0]
        self.assertEqual([services[s]["tokens"]["schema"]["default"] for s in ("tgram", "stoats", "ntfys")],
                         ["tgram", "stoats", "ntfys"])

    def test_a_part_apprise_folds_into_a_field_shows_there(self):
        # Email's name=, no field from Apprise 2.4, is read into the sender: From shows both
        url = "mailtos://fw:pw@mail.example.com?from=fw@example.com&to=a@example.org&name=Firewall"
        described = notify.describe_url(url)
        self.assertEqual(described.get("fields", {}).get("from"), "Firewall <fw@example.com>")
        saved, _, error = notify.from_service(described["service"], described["fields"], url)
        self.assertEqual((error, notify.one_plugin(saved)[0].from_addr), ("", ("Firewall", "fw@example.com")))

    def test_a_channel_opened_and_saved_unchanged_keeps_its_settings(self):
        # where Apprise's own rendering loses a setting, e.g. a name= that is an address or its app
        # ID, or an option under its short name
        for url in ("mailtos://fw:pw@mail.example.com?to=a@example.org&from=fw@example.com&name=noreply@example.com",
                    "mailtos://fw:pw@mail.example.com?to=a@example.org&from=fw@example.com&name=Apprise",
                    "pagertree://int_abcdefgh?thirdparty=mine&tid=xyz", "workflow://example.com/1/1?pa=yes&powerautomate=no",
                    "max://AbCdEf0123456789xyz/12345?v=2"):
            described = notify.describe_url(url, keep_secrets=True)
            if described.get("custom"):
                continue
            saved, _, error = notify.from_service(described["service"], described["fields"], url)
            self.assertTrue(notify.same_settings(url, notify.one_plugin(url)[0], saved), (url, saved))

    def test_an_option_under_its_short_name_opens_in_its_field(self):
        url = "max://AbCdEf0123456789xyz/12345?v=2"
        described = notify.describe_url(url, keep_secrets=True)
        self.assertEqual(described["fields"].get("version"), "2")
        saved, _, _ = notify.from_service("max", {**described["fields"], "version": "1"}, url)
        self.assertEqual(notify.one_plugin(saved)[0].version, "1")
        url = "pagertree://int_abcdefgh?tid=xyz"
        described = notify.describe_url(url, keep_secrets=True)
        self.assertEqual(described["fields"].get("thirdparty"), "xyz")
        saved, _, _ = notify.from_service("pagertree", {**described["fields"], "thirdparty": "typed"}, url)
        self.assertEqual(notify.one_plugin(saved)[0].thirdparty, "typed")

    def test_a_delivery_that_trips_fails_alone(self):
        saved = notify.deliver_once
        notify.deliver_once = lambda *args: 1 / 0
        try:
            ok, error = notify.deliver({"uuid": CHANNEL, "url": "discord://1/abc"}, "t", "b", "info")
        finally:
            notify.deliver_once = saved
        self.assertFalse(ok)
        self.assertIn("ZeroDivisionError", error)

    def test_import_asks_for_https(self):
        self.assertIn("Give an https:// address for template",
                      notify.check_url("discord://1/a?template=http://example.com/t.json")[1])

    def test_old_channels_with_http_are_told_to_use_https(self):
        ok, error = notify.deliver({"uuid": CHANNEL, "url": "discord://1/a?template=http://example.com/t.json"},
                                   "t", "b", "info")
        self.assertFalse(ok)
        self.assertIn("Give an https:// address for template", error)

    def test_pruning_never_loads_apprise(self):
        saved = notify.stored_file_args
        notify.stored_file_args = lambda url: self.fail("Apprise's services loaded for nothing")
        try:
            notify.prune_key_files([{"uuid": CHANNEL, "url": "discord://1/a"}])  # no key directory yet
            os.makedirs(notify.KEY_DIR)
            notify.prune_key_files([{"uuid": CHANNEL, "url": "discord://1/a"}])  # empty
            open(os.path.join(notify.KEY_DIR, f"{CHANNEL}-template"), "w").close()
            notify.prune_key_files([{"uuid": CHANNEL, "url": "discord://1/a?template=stored", "files": {"template": "x"}}])
            self.assertEqual(os.listdir(notify.KEY_DIR), [f"{CHANNEL}-template"], "listed with the channel: kept")
        finally:
            notify.stored_file_args = saved

    def test_a_url_naming_a_file_is_refused_before_apprise_builds_it(self):
        import apprise
        saved = apprise.Apprise.instantiate
        apprise.Apprise.instantiate = lambda *args, **kwargs: self.fail("built before it was refused")
        try:
            for url in ("discord://1/a?template=/etc/master.passwd", "discord://1/a?template=ftp://x/y",
                        "mailtos://u:p@example.com?pgppub=ftp://x/y"):
                plugin, error = notify.check_url(url)
                self.assertIsNone(plugin, url)
                self.assertIn("names a file in", error, url)
        finally:
            apprise.Apprise.instantiate = saved

    def test_old_channels_with_several_urls_are_listed(self):
        saved = notify.load_config
        notify.load_config = lambda: {"general": {}, "channels": [
            {"uuid": CHANNEL, "enabled": "1", "description": "both", "events": [], "url": "json://a/b, json://c/d"},
            {"uuid": "x", "enabled": "1", "description": "one", "events": [], "url": "json://a/b"},
            {"uuid": "y", "enabled": "0", "description": "off", "events": [], "url": "json://a/b json://c/d"}]}
        try:
            self.assertEqual(notify.run_status()["split"], ["both"])
        finally:
            notify.load_config = saved

    def test_a_stored_file_is_no_secret(self):
        ok, error = notify.deliver({"uuid": CHANNEL, "url": "mailtos://u:pass@example.com?to=a@example.com&pgp=encrypt&pgppub=stored",
                                    "files": {}}, "t", "b", "info")
        self.assertEqual((ok, error), (False, "The file for pgppub is not stored with this channel; paste it again."))

    def test_old_channels_with_a_path_do_not_send(self):
        ok, error = notify.deliver({"uuid": CHANNEL, "url": "discord://1/a?template=/etc/master.passwd"}, "t", "b", "info")
        self.assertFalse(ok)
        self.assertIn("paste its contents", error)


class Defaults(Case):
    """A default Apprise declares may hold for part of a service only, e.g. Email's STARTTLS."""
    FIELDS = {"user": "me@example.com", "password": "secret", "host": "example.com",
              "targets": "alerts@example.com", "smtp": "smtp.gmail.com"}

    def built(self, **fields):
        url, _, error = notify.from_service("mailtos", dict(self.FIELDS, **fields), "")
        self.assertEqual(error, "")
        return url, notify.check_url(url)[0]

    def test_a_chosen_mode_is_kept_where_it_is_not_the_default(self):
        url, plugin = self.built(schema="mailto", mode="starttls")
        self.assertIn("mode=starttls", url)
        self.assertEqual((plugin.secure_mode, plugin.port), ("starttls", 587))

    def test_an_option_left_empty_is_apprises_to_decide(self):
        for schema, mode in (("mailtos", "starttls"), ("mailto", "insecure")):
            url, plugin = self.built(schema=schema)
            self.assertNotIn("mode=", url)
            self.assertEqual(plugin.secure_mode, mode)
            self.assertNotIn("mode", notify.describe_url(url)["fields"], "the dialog shows it not set")
        self.assertNotIn("default", notify.apprise_services()[0]["mailtos"]["options"]["mode"])

    def test_options_follow_a_template_that_has_a_query(self):
        # Nextcloud Talk's templates end in ?secret={secret}
        url, _, error = notify.from_service("nctalks", {"host": "cloud.example.com", "targets": "room1",
                                                        "secret": "S3cr3t", "silent": "yes"}, "")
        plugin = notify.check_url(url)[0]
        self.assertEqual((error, plugin.secret, plugin.silent), ("", "S3cr3t", True), url)
        self.assertNotIn("S3cr3t", json.dumps(notify.describe_url(url)), "the secret stays write-only")

    def test_a_path_between_fields_keeps_its_slashes(self):
        # Fluxer's {host}{path}{webhook_id} carries no separators of its own
        fields = {"host": "fluxer.example.com", "path": "custom/api", "webhook_id": "123456789012345678",
                  "webhook_token": "abcdefABCDEF1234"}
        url, _, error = notify.from_service("fluxers", fields, "")
        self.assertEqual((error, notify.check_url(url)[0].fullpath), ("", "/custom/api/"), url)
        self.assertTrue(url.startswith("fluxers://fluxer.example.com/custom/api/123456789012345678/"), url)

    def test_a_field_also_in_the_query_is_held_by_the_field(self):
        # left in the query it would win over the field, so the field could not change it
        for url, key, value, attribute, read in [
                ("fluxers://fluxer.example.com/123456789012345678/abcdefABCDEF1234?path=/x", "path", "/y", "fullpath", "/y/"),
                ("mmosts://mm.example.com/abcdefghijklmnopqrstuvwxyz?botname=alerts", "user", "other", "user", "other"),
                ("gotifys://gotify.example.com/Atoken12345?port=8443", "port", "9443", "port", 9443)]:
            described = notify.describe_url(url)
            self.assertTrue(described["service"], url)
            self.assertNotIn("__query", described["fields"], url)
            edited, _, error = notify.from_service(described["service"], {**described["fields"], key: value}, url)
            self.assertEqual(getattr(notify.check_url(edited)[0], attribute), read, edited)

    def test_a_template_query_is_read_as_fields(self):
        url, _, error = notify.from_service("nctalks", {"host": "cloud.example.com", "targets": "room1",
                                                        "secret": "S3cr3t"}, "")
        described = notify.describe_url(url)
        self.assertEqual((error, described.get("service")), ("", "nctalks"), url)
        self.assertIn("secret", described["saved"])

    def test_a_port_is_optional_where_apprise_lists_it_only_with_one(self):
        # Fluxer's templates carry a bot name only beside a port; Apprise reads it without one
        fields = {"host": "fluxer.example.com", "botname": "Firewall", "webhook_id": "123456789012345678",
                  "webhook_token": "abcdefABCDEF1234"}
        url, _, error = notify.from_service("fluxers", fields, "")
        self.assertEqual((error, notify.check_url(url)[0].user), ("", "Firewall"), url)

    def test_a_root_path_is_given_as_apprise_takes_it(self):
        # Fluxer's empty path is /api/; the host root is path=/, as the 1.0.1 migration saves it
        fields = {"host": "fluxer.example.com", "webhook_id": "123456789012345678", "webhook_token": "abcdefABCDEF1234"}
        url, _, error = notify.from_service("fluxers", dict(fields, path="/"), "")
        self.assertEqual((error, notify.check_url(url)[0].fullpath), ("", "/"), url)
        saved = "fluxers://fluxer.example.com/123456789012345678/abcdefABCDEF1234?path=/"
        described = notify.describe_url(saved)
        self.assertEqual((described["service"], described["fields"]["path"]), ("fluxers", "/"))
        self.assertNotIn("__query", described["fields"])

    def test_a_service_with_several_formats_matches_the_message_unless_one_is_chosen(self):
        import apprise
        services, schemas = notify.apprise_services()
        self.assertNotIn("default", services["mailtos"]["options"]["format"])
        # Apprise 2 sends anything else in a format it takes, so only those are offered
        self.assertEqual(services["mailtos"]["options"]["format"]["values"], ["html", "text"])
        self.assertEqual(services[schemas["tgram"]]["options"]["format"]["values"], ["html", "markdown"])
        url, plugin = self.built(format="")
        self.assertNotIn("format=", url)
        self.assertEqual(plugin.resolve_format(apprise.NotifyFormat.TEXT), apprise.NotifyFormat.TEXT)
        self.assertNotIn("format", notify.describe_url(url)["fields"])
        url, plugin = self.built(format="html")
        self.assertIn("format=html", url)
        self.assertEqual(plugin.resolve_format(apprise.NotifyFormat.TEXT), apprise.NotifyFormat.HTML)
        # one format only: the default is what it sends anyway
        self.assertEqual(services[schemas["gotify"]]["options"]["format"].get("default"), "text")

    def test_a_default_apprise_does_not_declare_is_shown_as_it_uses_it(self):
        # NO_DEFAULT options show no default; a saved channel's hint is what Apprise uses, per channel
        cases = [("mailtos://u:p@example.com/a@example.com", "mode", "starttls"),
                 ("mailto://u:p@example.com/a@example.com", "mode", "insecure"),
                 ("ntfys://topic", "mode", "cloud"), ("ntfys://ntfy.sh/topic", "mode", "private"),
                 ("barks://example.com/device1", "archive", None), ("discord://1/abc", "emojis", None),
                 ("mailto://u:p@example.com/a@example.com?mode=ssl", "mode", None)]
        for url, key, hint in cases:
            described = notify.describe_url(url)
            self.assertTrue(described["service"], url)
            self.assertNotIn("default", notify.apprise_services()[0][described["service"]]["options"][key], url)
            self.assertEqual(described.get("used", {}).get(key), hint, url)
        self.assertEqual(notify.describe_url("mailto://u:p@example.com/a@example.com?mode=ssl")["fields"]["mode"], "ssl")

    @staticmethod
    def setting(plugin, key, field):
        """The option's own setting in a plugin, as text where it is a plain value, and as Apprise renders it."""
        value = getattr(plugin, field["map_to"], None)
        value = getattr(value, "value", value)
        plain = isinstance(value, (str, int, float, bool, type(None), list, tuple, set))
        return notify.field_text(value).lower() if plain else None, notify.url_args(plugin.url(privacy=False)).get(key)

    def test_no_default_is_what_apprise_finds(self):
        # a default the dialog shows is what Apprise sets with the option left out, on each service's
        # sample URL; one that depends on the rest of the channel is read from the plugin's code
        # (see NO_DEFAULT), as no sample shows them all
        import apprise
        services, schemas = notify.apprise_services()
        uncovered = set()
        for entry in apprise.Apprise().details()["schemas"]:
            base = apprise_urls.build(entry, lambda u: notify.one_plugin(u)[0])
            service_id = schemas.get(notify.url_schema(base or ""))
            if base is None or service_id is None:
                continue
            for scheme in dict.fromkeys(list(entry.get("secure_protocols") or []) + list(entry.get("protocols") or [])):
                url = scheme + base[base.index("://"):]
                plugin = notify.one_plugin(url)[0]
                if plugin is None:
                    continue
                for key, field in services[service_id]["options"].items():
                    if "default" not in field or field["type"] == "file":
                        continue
                    written = notify.one_plugin(notify.with_query(url, f"{key}={notify.urllib.parse.quote(field['default'], safe='')}"))[0]
                    if written is not None and self.setting(plugin, key, field) != self.setting(written, key, field):
                        uncovered.add((type(plugin).__name__, key))
        self.assertEqual(sorted(uncovered), [], "defaults Apprise does not use: add them to NO_DEFAULT")
        # each entry names an option of a service Apprise has, offered here or not (FCM needs cryptography)
        from apprise.plugins import N_MGR
        offered = {(c, k) for entry in apprise.Apprise().details(show_disabled=True)["schemas"]
                   for c in notify.class_names(N_MGR[(entry.get("secure_protocols") or entry.get("protocols"))[0]]) | {None}
                   for k in entry["details"]["args"]}
        self.assertEqual([(c, k) for c, keys in notify.NO_DEFAULT.items() for k in keys if (c, k) not in offered], [])


class Escaping(unittest.TestCase):
    def test_outside_text_is_escaped_for_html_services(self):
        received = {}

        class Capture(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                received.update(json.loads(self.rfile.read(int(self.headers["Content-Length"]))))
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Capture)
        threading.Thread(target=server.handle_request, daemon=True).start()
        # a JSON target told to take HTML stands in for services that render it, e.g. Telegram
        url = f"json://127.0.0.1:{server.server_port}/?format=html"
        ok, _ = notify.deliver({"uuid": CHANNEL, "url": url}, "Failed login",
                               '<a href="https://evil.example">Unlock</a>', "warning")
        server.server_close()
        self.assertTrue(ok)
        self.assertNotIn("<a", received["message"])
        self.assertIn("&lt;a", received["message"])


class Collectors(Case):
    def ids(self, lines, mode="a"):
        with open(self.eve, mode) as handle:
            handle.writelines(line + "\n" for line in lines)

    def alert(self, n):
        return json.dumps({"event_type": "alert", "src_ip": "10.0.0.1", "dest_ip": "10.0.0.2",
                           "alert": {"signature": f"sig {n}", "severity": 1}}, separators=(",", ":"))

    def setUp(self):
        super().setUp()
        self.eve = os.path.join(self.keys, "eve.json")
        notify.IDS_LOG = self.eve
        self.ids(["start"], "w")
        self.state, _ = notify.check_ids({"general": {}}, None)

    def test_ids_reads_the_end_of_a_rotated_log(self):
        self.ids([self.alert(1)])
        os.rename(self.eve, self.eve + ".0")
        self.ids([self.alert(2)], "w")
        _, messages = notify.check_ids({"general": {}}, self.state)
        self.assertEqual([m["title"] for m in messages], ["sig 1", "sig 2"])

    def test_ids_reads_a_rotated_log_once_even_when_the_new_one_is_unreadable(self):
        self.ids([self.alert(1)])
        os.rename(self.eve, self.eve + ".0")
        self.ids([self.alert(2)], "w")
        os.chmod(self.eve, 0)
        try:
            state, messages = notify.check_ids({"general": {}}, self.state)
        finally:
            os.chmod(self.eve, 0o644)
        self.assertEqual([m["title"] for m in messages], ["sig 1"])
        _, messages = notify.check_ids({"general": {}}, state)
        self.assertEqual([m["title"] for m in messages], ["sig 2"])

    def test_ids_keeps_alerts_among_other_events_and_says_what_it_passed_over(self):
        flow = json.dumps({"event_type": "flow", "pad": "x" * 200})
        self.ids([flow] * 20000 + [self.alert(n) for n in range(notify.LOG_LINES + 3)] + [flow] * 20000)
        _, messages = notify.check_ids({"general": {}}, self.state)
        alerts = [m for m in messages if m["title"].startswith("sig ")]
        self.assertEqual(len(alerts), notify.LOG_LINES)
        self.assertEqual(alerts[-1]["title"], f"sig {notify.LOG_LINES + 2}")
        self.assertIn("3 IDS alerts before the latest", messages[0]["body"])

    def test_a_new_device_is_named_in_its_title(self):
        # as core's `hostwatch dump_full` lists hosts: a row per address, the vendor null when unknown
        rows = [["vtnet1", "64:4b:f0:70:4b:bf", "10.0.0.15", "CalDigit, Inc"]]
        saved = notify.configctl_json
        notify.configctl_json = lambda *args: {"rows": rows} if args == ("hostwatch", "dump_full") else None
        config = {"interfaces": {"vtnet1": "LAN"}}
        try:
            state, messages = notify.check_device(config, None)
            self.assertEqual(messages, [], "what is there at first is recorded")
            rows += [["vtnet1", "AA:BB:CC:00:00:01", "fe80::1", "Apple, Inc."],
                     ["vtnet1", "aa:bb:cc:00:00:01", "2001:db8::1", "Apple, Inc."],
                     ["vtnet1", "aa:bb:cc:00:00:01", "10.0.0.20", "Apple, Inc."],
                     ["igb2_vlan99", "9e:15:02:34:ea:59", "fe80::2", None],
                     ["igb2_vlan99", "9e:15:02:34:ea:59", "2001:db8::2", None]]
            _, messages = notify.check_device(config, dict(state, checked=0))
        finally:
            notify.configctl_json = saved
        self.assertEqual([(m["title"], m["body"]) for m in messages], [
            ("New device on LAN: aa:bb:cc:00:00:01 (Apple, Inc.) at 10.0.0.20",
             "aa:bb:cc:00:00:01 (Apple, Inc.) at 10.0.0.20"),
            ("New device on igb2_vlan99: 9e:15:02:34:ea:59 at 2001:db8::2",
             "9e:15:02:34:ea:59 (unknown vendor) at 2001:db8::2")])

    def test_auth_reads_the_end_of_yesterday(self):
        config = {"general": {}}
        days = [os.path.join(self.keys, f"audit_{d}.log") for d in ("20260925", "20260926")]
        def write(path, mode, text):
            with open(path, mode) as handle:
                handle.write(text)
        write(days[0], "w", "start\n")
        notify.audit_log = lambda: days[0]
        state, _ = notify.check_auth(config, None)
        write(days[0], "a", "user admin: authentication failed\n")
        write(days[1], "w", "user root: authentication failed\n")
        notify.audit_log = lambda: days[1]
        _, messages = notify.check_auth(config, state)
        self.assertEqual([m["body"] for m in messages],
                         ["user admin: authentication failed", "user root: authentication failed"])

    def test_auth_source_is_the_address_core_ends_its_line_with(self):
        # as AuthenticationFactory logs from 26.7.8 on: the remote address last, or - without one
        self.addCleanup(setattr, notify, "audit_log", notify.audit_log)
        path = os.path.join(self.keys, "audit_20261030.log")
        notify.audit_log = lambda: path
        with open(path, "w") as handle:
            handle.write("start\n")
        state, _ = notify.check_auth({"general": {"authLogins": "1"}}, None)
        using = r"[using OPNsense\Auth\Services\WebGui + OPNsense\Auth\Local]"
        header = '<38>1 2026-10-30T10:00:00+11:00 fw.example audit 4242 - [meta sequenceId="1"] '
        with open(path, "a") as handle:
            handle.writelines(header + line + "\n" for line in [
                f"user admin authenticated successfully for WebGui {using} at 192.0.2.10",
                f"user root could not authenticate for WebGui. {using} at 2001:db8::5",
                "user x from 203.0.113.66 could not authenticate for OpenVPN. [using - + -] at -",
                f"user admin could not authenticate for WebGui. {using}",  # before 26.7.8
                "user carol: authentication failed from 198.51.100.7"])
        _, messages = notify.check_auth({"general": {"authLogins": "1"}}, state)
        self.assertEqual([m["facts"].get("source") for m in messages],
                         ["192.0.2.10", "2001:db8::5", None, None, "198.51.100.7"])

    MONIT_XML = ('<?xml version="1.0" encoding="ISO-8859-1"?><monit><service type="3"><name>unbound</name>'
                 '<status>512</status><status_hint>0</status_hint><monitor>1</monitor></service></monit>')

    def monit(self, actions, fetched, config=None):
        """check_monit's messages for a service gone missing, and the socket requests it made."""
        for name in ("MONIT_SOCKET", "configctl_json", "UnixHTTPConnection"):
            self.addCleanup(setattr, notify, name, getattr(notify, name))
        notify.MONIT_SOCKET = os.path.join(self.keys, "monit.sock")
        open(notify.MONIT_SOCKET, "w").close()
        answers = {("configd", "actions", "json"): actions, ("monit", "fetch", "xml"): fetched}
        notify.configctl_json = lambda *args: answers.get(args)
        requests, body = [], self.MONIT_XML.encode()

        class Socket:
            def __init__(self, path):
                pass

            def request(self, method, url, headers):
                requests.append(headers)

            def getresponse(self):
                return type("Response", (), {"status": 200, "read": lambda self: body})()

        notify.UnixHTTPConnection = Socket
        _, messages = notify.check_monit(config or {}, {"unbound": ""})
        return [(m["title"], m["body"]) for m in messages], requests

    def test_monit_status_comes_through_core_action(self):
        messages, requests = self.monit({"monit fetch": {}},
                                        {"response": self.MONIT_XML, "http_code": 200, "error": None})
        self.assertEqual(messages, [("Monit: unbound", "Does not exist")])
        self.assertEqual(requests, [], "the socket is left to core")

    def test_monit_status_comes_from_the_socket_before_core_has_the_action(self):
        messages, requests = self.monit({"firmware poll": {}}, None, {"monit": {"username": "u", "password": "p"}})
        self.assertEqual(messages, [("Monit: unbound", "Does not exist")])
        self.assertEqual(requests, [{"Authorization": "Basic dTpw"}])

    def test_monit_status_comes_from_the_socket_when_core_action_has_no_answer(self):
        # e.g. a program check's output that is not UTF-8, which the action's JSON cannot carry
        messages, requests = self.monit({"monit fetch": {}}, None)
        self.assertEqual(messages, [("Monit: unbound", "Does not exist")])
        self.assertEqual(len(requests), 1)

    def test_status_dropping_below_the_level_is_resolved(self):
        self.addCleanup(setattr, notify, "system_status", notify.system_status)
        item = {"statusCode": 0, "title": "Disk", "message": "low"}
        notify.system_status = lambda: {"disk": item}
        config = {"general": {"statusLevel": "warning"}}
        state, _ = notify.check_status(config, None)
        state["checked"] = 0
        notify.system_status = lambda: {"disk": dict(item, statusCode=1)}  # now a notice
        _, messages = notify.check_status(config, state)
        self.assertEqual([m["title"] for m in messages], ["Disk is resolved"])

    def test_ups_battery_fault_outranks_online(self):
        saved = notify.ups_status
        try:
            types = []
            for last, now in (("online", "online low battery"), ("online", "online lowbatt"),
                              ("online charging replace battery", "online replace battery")):
                notify.ups_status = lambda config, now=now: [("ups", now, "")]
                types.append(notify.check_ups({}, {"ups": last})[1][0]["type"])
        finally:
            notify.ups_status = saved
        self.assertEqual(types, ["failure", "failure", "warning"], "NUT and apcupsd; a lasting fault is not new")

    def test_a_ups_not_read_keeps_its_state(self):
        saved = notify.ups_status
        try:
            notify.ups_status = lambda config: []  # its daemon restarting
            state, _ = notify.check_ups({}, {"ups": "on battery"})
            notify.ups_status = lambda config: [("ups", "online", "")]
            _, messages = notify.check_ups({}, state)
        finally:
            notify.ups_status = saved
        self.assertEqual([m["title"] for m in messages], ["UPS ups is online"])

    def test_an_unreadable_status_code_is_not_resolved(self):
        self.addCleanup(setattr, notify, "system_status", notify.system_status)
        item = {"statusCode": -1, "title": "Crash", "message": "core dumped"}
        notify.system_status = lambda: {"crash": item}
        state, _ = notify.check_status({"general": {}}, None)
        state["checked"] = 0
        notify.system_status = lambda: {"crash": dict(item, statusCode=None)}
        _, messages = notify.check_status({"general": {}}, state)
        self.assertEqual(messages, [])

    def test_status_below_level_is_not_resolved(self):
        self.addCleanup(setattr, notify, "system_status", notify.system_status)
        item = {"statusCode": 0, "title": "Firmware", "message": "stale"}
        notify.system_status = lambda: {"firmware": item}
        state, _ = notify.check_status({"general": {"statusLevel": "warning"}}, None)
        state["checked"] = 0
        state, messages = notify.check_status({"general": {"statusLevel": "error"}}, state)
        self.assertEqual(messages, [])
        notify.system_status = lambda: {}
        state["checked"] = 0
        _, messages = notify.check_status({"general": {"statusLevel": "error"}}, state)
        self.assertEqual(messages, [])  # no longer tracked, so its recovery is not news either


class Summaries(unittest.TestCase):
    # core's `filter diag info interfaces`, as its pfstatistics.py reads pfctl -vvsInterfaces
    PF_INTERFACES = {"interfaces": {
        "all": {"cleared": "2026-09-24T10:00:00", "in4_pass_packets": 7, "in4_pass_bytes": 7},
        "vtnet0": {"cleared": "2026-09-24T10:00:00", "references": 12,
                   "in4_pass_packets": 1000, "in4_pass_bytes": 500000, "in4_block_packets": 20,
                   "in4_block_bytes": 1200, "out4_pass_packets": 900, "out4_pass_bytes": 90000,
                   "out4_block_packets": 0, "out4_block_bytes": 0, "in6_pass_packets": 10,
                   "in6_pass_bytes": 1000, "in6_block_packets": 5, "in6_block_bytes": 400}}}
    # core's `filter diag info rules`, as its pfstatistics.py reads pfctl -vvsrules
    PF_RULES = {"rules": {"nat rules": {}, "filter rules": {
        "@0 scrub on vtnet0 all fragment reassemble": {"evaluations": 100, "packets": 50, "bytes": 900, "states": 0},
        '@1 block drop in log inet all label "02f4bab031b57d1e30553ce08e0ec131"': {
            "evaluations": 1234, "packets": 40, "bytes": 2400, "states": 0, "inserted": "uid 0 pid 4242 ",
            "state_creations": 0},
        '@2 block drop in log inet6 all label "02f4bab031b57d1e30553ce08e0ec131"': {
            "evaluations": 1234, "packets": 2, "bytes": 120, "states": 0},
        '@3 pass in quick on lo0 all label "0f8a3d1e5b6c4d2e8f9a0b1c2d3e4f5a"': {
            "evaluations": 99, "packets": 999, "bytes": 9999, "states": 3}}}}

    PATCHED = ("sample_counters", "pf_states", "configctl_json", "boot_time", "addresses",
               "link_states", "carp_states", "read_firmware", "pf_interfaces",
               "pf_block_rules")

    def setUp(self):
        self.run = common.subprocess.run
        self.saved = {name: getattr(summary, name) for name in self.PATCHED}

    def tearDown(self):
        common.subprocess.run = self.run
        for name, value in self.saved.items():
            setattr(summary, name, value)

    def pf(self, rules):
        other = summary.configctl_json
        summary.configctl_json = lambda *args: rules if args == ("filter", "diag", "info", "rules") else other(*args)

    def test_interface_counters(self):
        summary.configctl_json = lambda *args: self.PF_INTERFACES if args == ("filter", "diag", "info",
                                                                             "interfaces") else None
        found, cleared = summary.pf_interfaces()
        self.assertEqual(found["vtnet0"]["in_pass"], [1010, 501000], "IPv4 and IPv6 together")
        self.assertEqual(found["vtnet0"]["in_block"], [25, 1600])
        self.assertEqual(cleared["vtnet0"], "2026-09-24T10:00:00")
        summary.configctl_json = lambda *args: None
        self.assertIsNone(summary.pf_interfaces(), "nothing read is not all zero")
        self.pf({})
        self.assertIsNone(summary.pf_block_rules())

    def test_an_odd_pf_value_costs_only_its_counter(self):
        odd = {"interfaces": {"vtnet0": {"in4_pass_packets": 5, "in4_pass_bytes": 50, "in4_block_packets": None,
                                         "in4_block_bytes": 1}}}
        summary.configctl_json = lambda *args: odd
        found, _ = summary.pf_interfaces()
        self.assertEqual(found, {"vtnet0": {"in_pass": [5, 50]}})

    def test_counters_sampled(self):
        summary.configctl_json = lambda *args: self.PF_INTERFACES
        self.pf(self.PF_RULES)
        sample, loads, cleared = self.saved["sample_counters"]({"vtnet0"}, True)
        self.assertEqual(sample["if vtnet0 in_pass bytes"], 501000)
        self.assertFalse([k for k in sample if " all " in k], "groups and unassigned interfaces left out")
        self.assertEqual(sample["rule 02f4bab031b57d1e30553ce08e0ec131"], 42)
        self.assertEqual(loads, {"02f4bab031b57d1e30553ce08e0ec131": "4242/2"})
        self.assertEqual(cleared, {"all": "2026-09-24T10:00:00", "vtnet0": "2026-09-24T10:00:00"})
        summary.pf_interfaces, summary.pf_block_rules = (lambda: None), (lambda: None)
        self.assertEqual(self.saved["sample_counters"]({"vtnet0"}, True), ({}, None, None),
                         "unreadable, not zero")
        self.assertEqual(self.saved["sample_counters"](set(), False), ({}, {}, {}), "not asked for")

    def test_current_status(self):
        now = 1_790_000_000
        summary.addresses = lambda: {"vtnet0": ["2001:db8::1", "192.0.2.1"]}
        summary.link_states = lambda names: {"vtnet0": "active", "vtnet1": "no carrier"}
        summary.carp_states = lambda: ["MASTER", "MASTER", "BACKUP"]
        gateways = {"WAN_GW": {"status_translated": "Online", "delay": "5.1 ms", "loss": "0.0 %"},
                    "WAN6_GW": {"status": "down"}}
        services = [{"name": "unbound", "description": "Unbound DNS", "status": "unbound is running as pid 7."},
                    {"name": "openvpn", "id": "1", "description": "OpenVPN client", "status": "openvpn is not running."},
                    {"name": "openvpn", "id": "2", "description": "OpenVPN client", "status": "openvpn is not running."},
                    {"name": "cron", "description": "Cron", "status": "cron is not running."},
                    {"name": "pf", "description": "Packet Filter", "nocheck": True, "status": "pf is running."}]
        answers = {("interface", "gateways", "status"): gateways, ("service", "list"): services}
        summary.configctl_json = lambda *args: answers.get(args)
        widget = common.configctl_json
        common.configctl_json = summary.configctl_json  # the Services widget rules read it there
        common.service_states.cache_clear()
        try:
            summary.read_firmware = lambda: {"connection": "ok", "upgrade_packages": [{"name": "a"}],
                                             "upgrade_major_version": "27.1", "last_check": "Mon Sep 28"}
            config = {"general": {"certDays": "14"}, "interfaces": {"vtnet0": "WAN", "vtnet1": "LAN"},
                      "uplinks": ["vtnet0"], "certificates": [
                          {"expires": now + 3 * 86400, "label": "Certificate", "description": "web"},
                          {"expires": now + 90 * 86400, "label": "Certificate", "description": "far"},
                          {"expires": now - 86400, "label": "Authority", "description": "old"}]}
            lines = summary.current_status(config, now)
            summary.read_firmware = lambda: {"connection": "error", "last_check": "Mon Sep 28"}
            failed = summary.current_status(config, now)
            summary.read_firmware = lambda: None
            missing = summary.current_status(config, now)
        finally:
            common.configctl_json = widget
            common.service_states.cache_clear()
        self.assertIn("WAN address: 192.0.2.1, 2001:db8::1", lines, "IPv4 first")
        self.assertIn("Gateway WAN_GW: Online, RTT 5.1 ms, loss 0.0 %", lines)
        self.assertIn("Gateway WAN6_GW: down", lines)
        self.assertIn("Links down: LAN no carrier", lines)
        self.assertIn("CARP: 1 BACKUP, 2 MASTER", lines)
        self.assertIn("Services: 1 of 4 running; stopped: Cron, OpenVPN client (2)", lines, "unchecked left out")
        self.assertTrue([line for line in lines if line.startswith("Firmware: 1 update(s) pending, 27.1 available")])
        self.assertEqual([line for line in lines if line.startswith(("Certificate", "Authority"))],
                         ["Authority: old expired", "Certificate: web expires in 3 day(s)"], "soonest first")
        self.assertIn("Firmware: The last update check failed (checked Mon Sep 28)", failed)
        self.assertIn("Firmware: No update check result", missing)

    def test_system_health(self):
        # as core's `system sysctl values` and `system diag disk` answer
        values = {"kern.boottime": "{ sec = 1790000000, usec = 0 } Mon Sep 21 00:00:00 2026",
                  "hw.physmem": "8000000000", "vm.stats.vm.v_page_count": "1000",
                  "vm.stats.vm.v_free_count": "200", "vm.stats.vm.v_inactive_count": "100",
                  "vm.stats.vm.v_cache_count": "0", "vm.stats.vm.v_laundry_count": "0",
                  "kstat.zfs.misc.arcstats.size": "2000000000"}
        disk = {"devices": [{"mountpoint": "/tmp", "used_pct": 1, "total_bytes": 1},
                            {"mountpoint": "/", "used_pct": 41, "total": "29.8G", "total_bytes": 32000000000}]}
        answers = {("system", "diag", "disk"): disk}
        summary.configctl_json = lambda *args: answers.get(args, values if args[:3] == ("system", "sysctl", "values")
                                                           else None)
        lines = summary.system_health()
        self.assertTrue(lines[0].startswith("Up "))
        self.assertEqual(lines[1:], ["Memory 45% used of 7,629 MB, ZFS cache 1,907 MB", "Disk 41% used of 29.8G"])
        del values["kstat.zfs.misc.arcstats.size"]
        self.assertEqual(summary.system_health()[1], "Memory 70% used of 7,629 MB", "UFS: no ZFS cache")
        summary.configctl_json = lambda *args: answers.get(args)
        self.assertEqual([line.split()[0] for line in summary.system_health()], ["Disk"], "sysctl unreadable")
        # up to 26.7, df's own JSON
        answers[("system", "diag", "disk")] = {"storage-system-information": {"filesystem": [
            {"name": "devfs", "type": "devfs  ", "blocks": "1.0K", "used-percent": 0, "mounted-on": "/dev"},
            {"name": "zroot/ROOT/default", "type": "zfs    ", "blocks": "10G", "used": "1.3G", "available": "9.2G",
             "used-percent": 12, "mounted-on": "/"}]}}
        self.assertEqual(summary.system_health(), ["Disk 12% used of 10G"])

    def test_block_rules_only(self):
        self.pf(self.PF_RULES)
        self.assertEqual(summary.pf_block_rules(), ({"02f4bab031b57d1e30553ce08e0ec131": 42},
                                                   {"02f4bab031b57d1e30553ce08e0ec131": "4242/2"}))

    def test_reset_counters_count_in_full(self):
        self.assertEqual(summary.counter_growth(None, {"a": 5}), {}, "first sample is the baseline")
        self.assertEqual(summary.counter_growth({"a": 5, "b": 9}, {"a": 8, "b": 3, "c": 4}),
                         {"a": 3, "b": 3}, "a counter not sampled before is a baseline")
        self.assertEqual(summary.counter_growth({}, {"rule x": 7}), {"rule x": 7}, "a rule that started matching")
        self.assertEqual(summary.counter_growth({}, {"rule x": 7}, rules=False), {}, "rules not sampled before")

    def test_rule_reload_resets_rule_counters(self):
        previous, current = {"rule x": 10000, "if a in_block packets": 50}, {"rule x": 12000, "if a in_block packets": 60}
        self.assertEqual(summary.counter_growth(previous, current, reset={"rule x"}),
                         {"rule x": 12000, "if a in_block packets": 10}, "interface counters survive a reload")
        summary.sample_counters = lambda devices, rules: (dict(current), {"x": "2"}, {})
        summary.pf_states = lambda: None
        channel = {"uuid": CHANNEL, "events": [], "summary": "daily", "summarySections": ["firewall"]}
        config = {"general": {}, "interfaces": {"a": "WAN"}}
        now = summary.last_boundary(int(notify.time.time()), "daily", 7, 1) - 60
        previous_state = {"counters": previous, "loads": {"x": "1"}, "rules": True,
                          "channels": {CHANNEL: {"since": now - 30, "schedule": "daily", "totals": {}, "peaks": {}}}}
        state, _ = summary.update_summaries(config, [channel], previous_state, [], now)
        self.assertEqual(state["channels"][CHANNEL]["totals"]["rule x"], 12000, "loaded by another pfctl")
        summary.sample_counters = lambda devices, rules: (dict(current), {"x": "1"}, {})
        state, _ = summary.update_summaries(config, [channel], previous_state, [], now)
        self.assertEqual(state["channels"][CHANNEL]["totals"]["rule x"], 2000, "the same load does not reset")
        summary.sample_counters = lambda devices, rules: (dict(current), {"x": "2"}, {})
        state, _ = summary.update_summaries(dict(config, keepCounters=True), [channel], previous_state, [], now)
        self.assertEqual(state["channels"][CHANNEL]["totals"]["rule x"], 2000, "kept counters only grow")

    def test_failed_and_cleared_readings(self):
        self.assertEqual(summary.counter_growth({"rule x": 1000005}, {"rule x": 800010}, shrunk={"rule x"}), {},
                         "a label that lost rules keeps the rest's counts")
        self.assertEqual(summary.counter_growth({"rule x": 1000005}, {"rule x": 8000}), {"rule x": 8000},
                         "an edited rule starts again")
        summary.pf_states = lambda: None
        channel = {"uuid": CHANNEL, "events": [], "summary": "daily", "summarySections": ["firewall"]}
        config = {"general": {"summaryHour": "24"}, "interfaces": {"a": "WAN"}}
        now = summary.last_boundary(int(notify.time.time()), "daily", 7, 1) - 1000
        state = {"counters": {"rule x": 5000000, "if a in_block packets": 50}, "loads": {"x": "1"},
                 "cleared": {"a": "T1"}, "rules": True,
                 "channels": {CHANNEL: {"since": now - 30, "schedule": "daily", "totals": {}, "peaks": {}}}}
        summary.sample_counters = lambda devices, rules: ({"if a in_block packets": 55}, None, {"a": "T1"})
        state, _ = summary.update_summaries(config, [channel], state, [], now)
        self.assertEqual(state["channels"][CHANNEL]["totals"], {"if a in_block packets": 5}, "rules not read")
        summary.sample_counters = lambda devices, rules: ({"rule x": 5000010, "if a in_block packets": 60},
                                                         {"x": "1"}, {"a": "T2"})
        state, _ = summary.update_summaries(config, [channel], state, [], now + 60)
        self.assertEqual(state["channels"][CHANNEL]["totals"], {"if a in_block packets": 5}, "read at most every 5 minutes")
        state, _ = summary.update_summaries(config, [channel], state, [], now + summary.SAMPLE_SECONDS)
        self.assertEqual(state["channels"][CHANNEL]["totals"], {"if a in_block packets": 65, "rule x": 10},
                         "a cleared interface starts from zero; the rule carried over grows by 10")

    def test_kept_counters_edit_or_removal(self):
        summary.pf_states = lambda: None
        summary.boot_time = lambda: 100
        channel = {"uuid": CHANNEL, "events": [], "summary": "weekly", "summarySections": ["firewall"]}
        now = summary.last_boundary(int(notify.time.time()), "weekly", 7, 1) + 60
        config = {"general": {}, "keepCounters": True, "interfaces": {}}
        for rules, expected in ((2, 8000), (1, 0)):
            state = {"counters": {"rule x": 10000}, "loads": {"x": "1/2"}, "rules": True, "boot": 100,
                     "channels": {CHANNEL: {"since": now - 30, "schedule": "weekly", "totals": {}, "peaks": {}}}}
            summary.sample_counters = lambda devices, r, n=rules: ({"rule x": 8000}, {"x": f"9/{n}"}, {})
            state, _ = summary.update_summaries(config, [channel], state, [], now)
            self.assertEqual(state["channels"][CHANNEL]["totals"].get("rule x", 0), expected,
                             "edited: its counter restarted" if rules == 2 else "a pf rule of the label removed")

    def test_kept_counters_reset_on_reboot(self):
        summary.pf_states = lambda: None
        summary.sample_counters = lambda devices, rules: ({"rule x": 3000}, {"x": "9"}, {})
        channel = {"uuid": CHANNEL, "events": [], "summary": "weekly", "summarySections": ["firewall"]}
        now = summary.last_boundary(int(notify.time.time()), "weekly", 7, 1) + 60
        state = {"counters": {"rule x": 5000000}, "loads": {"x": "1"}, "rules": True, "boot": 100,
                 "channels": {CHANNEL: {"since": now - 30, "schedule": "weekly", "totals": {}, "peaks": {}}}}
        summary.boot_time = lambda: 200
        state, _ = summary.update_summaries({"general": {}, "keepCounters": True, "interfaces": {}}, [channel],
                                           state, [], now)
        self.assertEqual(state["channels"][CHANNEL]["totals"], {"rule x": 3000})

    def test_new_period_keeps_the_closing_reading(self):
        summary.pf_states = lambda: (900, 1000)
        summary.sample_counters = lambda devices, rules: ({}, {}, {})
        channel = {"uuid": CHANNEL, "events": [], "summary": "daily", "summarySections": ["health"]}
        now = summary.last_boundary(int(notify.time.time()), "daily", 7, 1) + 60
        state = {"channels": {CHANNEL: {"since": now - 86400, "schedule": "daily", "totals": {}, "peaks": {}}}}
        state, due = summary.update_summaries({"general": {}, "interfaces": {}}, [channel], state, [], now)
        self.assertEqual(len(due), 1)
        self.assertEqual(state["channels"][CHANNEL]["peaks"]["states"], 900)

    def test_monthly_boundaries(self):
        def at(*args):
            return int(summary.datetime.datetime(*args).timestamp())

        def boundary(now, date):
            return summary.datetime.datetime.fromtimestamp(summary.last_boundary(now, "monthly", 7, 1, date))
        self.assertEqual(boundary(at(2026, 3, 15, 12), 31), summary.datetime.datetime(2026, 2, 28, 7))
        self.assertEqual(boundary(at(2026, 3, 31, 8), 31), summary.datetime.datetime(2026, 3, 31, 7))
        self.assertEqual(boundary(at(2026, 1, 10, 12), 15), summary.datetime.datetime(2025, 12, 15, 7))
        self.assertEqual(boundary(at(2028, 2, 29, 6), 31), summary.datetime.datetime(2028, 1, 31, 7))
        self.assertEqual(boundary(at(2028, 3, 1, 6), 31), summary.datetime.datetime(2028, 2, 29, 7))
        self.assertEqual(boundary(at(2026, 5, 1, 6), 30), summary.datetime.datetime(2026, 4, 30, 7))
        self.assertEqual(boundary(at(2026, 3, 1, 6), 30), summary.datetime.datetime(2026, 2, 28, 7),
                         "a day past a short month's end is its last day")

    def test_boundaries(self):
        now = int(summary.datetime.datetime(2026, 9, 26, 6, 30).timestamp())  # a Saturday
        self.assertEqual(summary.datetime.datetime.fromtimestamp(summary.last_boundary(now, "daily", 7, 1)),
                         summary.datetime.datetime(2026, 9, 25, 7, 0))
        self.assertEqual(summary.datetime.datetime.fromtimestamp(summary.last_boundary(now, "weekly", 7, 1)),
                         summary.datetime.datetime(2026, 9, 21, 7, 0))

    def test_period_is_due_once_after_its_hour(self):
        summary.sample_counters = lambda devices, rules: ({"if vtnet0 in_block packets": 10, "if vtnet0 in_pass bytes": 5}, {}, {})
        summary.pf_states = lambda: (100, 1000)
        channel = {"uuid": CHANNEL, "events": [], "summary": "daily", "summaryEvents": ["gateway"],
                   "summarySections": ["firewall", "health"]}
        config = {"general": {"summaryHour": "7"}, "interfaces": {"vtnet0": "WAN"}}
        start = int(summary.datetime.datetime(2026, 9, 26, 6, 0).timestamp())
        state, due = summary.update_summaries(config, [channel], None, [], start)
        self.assertEqual(due, [])
        summary.sample_counters = lambda devices, rules: ({"if vtnet0 in_block packets": 25, "if vtnet0 in_pass bytes": 9}, {}, {})
        state, due = summary.update_summaries(config, [channel], state, [], start + 1800)
        self.assertEqual(due, [])
        self.assertEqual(state["channels"][CHANNEL]["totals"], {"if vtnet0 in_block packets": 15},
                         "traffic is not among the channel's sections")
        found = summary.message("gateway", "failure", "Gateway WAN_GW is down", "")
        state, due = summary.update_summaries(config, [channel], state, [found], start + 3660)
        self.assertEqual(len(due), 1)
        self.assertEqual(due[0][1]["events"], {"gateway": 1}, "found in the check that ends the period")
        self.assertEqual(state["channels"][CHANNEL]["totals"], {}, "a new period starts")
        _, due = summary.update_summaries(config, [channel], state, [], start + 3720)
        self.assertEqual(due, [])

    def test_summary_events_are_not_sent_as_they_happen(self):
        channel = {"uuid": CHANNEL, "events": ["config"], "summary": "weekly", "summaryEvents": ["gateway"]}
        gateway = summary.message("gateway", "failure", "Gateway WAN_GW is down", "")
        self.assertEqual(summary.subscribed([channel]), {"config", "gateway"})
        self.assertFalse(notify.wants(channel, gateway))
        period = summary.add_events({}, channel, [gateway, summary.message("config", "info", "x", "")])
        self.assertEqual(period["events"], {"gateway": 1})

    def test_the_latest_events_tally_with_the_counts(self):
        channel = {"uuid": CHANNEL, "summary": "weekly", "summaryEvents": ["syslog", "device"]}
        now = int(notify.time.time())
        # the first as recorded before repeats were listed, with no count
        period = {"since": now - 3600, "events": {"syslog": 2, "device": 1}, "totals": {},
                  "recent": [{"title": "New device on LAN", "time": now - 120},
                             {"title": "dhclient: exiting.", "time": now - 60, "count": 2}]}
        item = summary.build_summary({}, channel, period, now)
        rows = {part["title"]: part["rows"] for part in item["report"]["sections"]}
        self.assertEqual([r[1] for r in rows["Latest 3 of 3"]], ["dhclient: exiting. (2 times)", "New device on LAN"],
                         "newest first")

    def test_events_listed_per_summary(self):
        channel = {"uuid": CHANNEL, "summary": "weekly", "summaryEvents": ["gateway"]}
        now = int(notify.time.time())
        found = [summary.message("gateway", "failure", f"Gateway {n} is down", "") for n in range(3)]
        period = summary.add_events({"since": now - 3600, "totals": {}}, channel, found, 2)
        self.assertEqual([r["title"] for r in period["recent"]], ["Gateway 1 is down", "Gateway 2 is down"])
        self.assertEqual(summary.add_events({}, channel, found, 0)["recent"], [], "0 lists none")

        def titles(general):
            item = summary.build_summary({"general": general}, channel, period, now)
            return [part["title"] for part in item["report"]["sections"]]
        self.assertIn("Latest 2 of 3", titles({}))
        self.assertIn("Latest 1 of 3", titles({"summaryLatest": "1"}), "lowered during the period")
        self.assertEqual(titles({"summaryLatest": "0"}), ["Events in the period"], "only the counts")

    def test_report(self):
        summary.configctl_json = lambda *args: [{"id": "02f4", "descr": "Default deny / state violation rule"}] \
            if args == ("filter", "list", "rule_ids") else None
        channel = {"uuid": CHANNEL, "summary": "weekly", "summaryEvents": ["gateway"],
                   "summarySections": ["firewall", "traffic"]}
        now = int(notify.time.time())
        period = {"since": now - 3600, "events": {"gateway": 1},
                  "recent": [{"title": "Gateway WAN_GW is down", "time": now - 60}], "totals": {
            "if vtnet0 in_block packets": 1500, "if vtnet0 in_block bytes": 90000,
            "if vtnet0 in_pass bytes": 2500000, "if vtnet0 out_pass bytes": 300000, "rule 02f4": 1500}}
        config = {"interfaces": {"vtnet0": "WAN"}, "eventLabels": {"gateway": "Gateway status"}}
        item = summary.build_summary(config, channel, period, now)
        self.assertEqual((item["event"], item["uuid"], item["title"]), ("summary", CHANNEL, "Weekly summary"))
        rows = {part["title"]: part["rows"] for part in item["report"]["sections"]}
        self.assertEqual(rows["Events in the period"], [["Gateway status", "1"]])
        self.assertIn("Latest 1 of 1", rows)
        self.assertTrue(next(p for p in item["report"]["sections"] if p["title"] == "Latest 1 of 1")["keep"],
                        "its times kept on one line")
        self.assertEqual(rows["Firewall blocks"], [["WAN", "1,500", "0", "90.0 kB"]])
        self.assertEqual(rows["Block rules matched most"], [["Default deny / state violation rule", "1,500"]])
        self.assertEqual(rows["Traffic"], [["WAN", "2.5 MB", "300.0 kB"]])
        self.assertEqual(item["body"].splitlines()[1:], [
            "Events: 1 Gateway status", "Blocked: 1,500 packets",
            "Most blocks: Default deny / state violation rule (1,500)", "Traffic: WAN 2.5 MB in, 300.0 kB out"],
            "the short text for services that are not email")


class SummaryTiming(unittest.TestCase):
    def setUp(self):
        self.tz = os.environ.get("TZ")
        summary.GRAPHS.clear()

    def tearDown(self):
        if self.tz is None:
            os.environ.pop("TZ", None)
        else:
            os.environ["TZ"] = self.tz
        notify.time.tzset()
        summary.GRAPHS.clear()

    def test_the_repeated_hour_when_clocks_go_back_is_due_once(self):
        os.environ["TZ"] = "America/New_York"
        notify.time.tzset()
        first = 1793509500  # 2026-11-01 01:05 EDT; an hour later it is 01:05 again, EST
        boundary = summary.last_boundary(first, "daily", 1, 1)
        self.assertLessEqual(boundary, first)
        self.assertEqual(summary.last_boundary(first + 3600, "daily", 1, 1), boundary)

    def test_a_queued_summary_goes_only_while_the_channel_has_one(self):
        item = summary.message("summary", "info", "Daily summary", "")
        self.assertTrue(notify.wants({"events": [], "summary": "daily"}, item))
        self.assertFalse(notify.wants({"events": [], "summary": "none"}, item))

    def test_a_period_opened_now_starts_from_a_reading_taken_now(self):
        taken = []
        saved = summary.sample_growth, summary.pf_states
        summary.sample_growth = lambda *args: taken.append(1) or ({}, {"counters": {}})
        summary.pf_states = lambda: None
        try:
            now = 1790000000
            previous = {"counters": {}, "sampled": now - 10, "channels": {}}
            channel = {"uuid": CHANNEL, "summary": "daily", "summarySections": ["traffic"], "events": []}
            summary.update_summaries({"general": {}}, [channel], previous, [], now)
        finally:
            summary.sample_growth, summary.pf_states = saved
        self.assertEqual(taken, [1], "read now, although the last reading was only seconds ago")

    def test_each_graph_is_drawn_once_per_run(self):
        drawn, saved = [], summary.draw_graph
        summary.draw_graph = lambda spec, directory: drawn.append(spec["name"]) or f"/x/{spec['name']}"
        summary.GRAPHS.clear()
        try:
            spec = {"name": "cpu-system.png", "start": 1, "end": 2}
            self.assertEqual(summary.drawn_graph(spec), summary.drawn_graph(dict(spec)))
            summary.drawn_graph(dict(spec, end=3))
        finally:
            summary.draw_graph = saved
            summary.GRAPHS.clear()
        self.assertEqual(drawn, ["cpu-system.png", "cpu-system.png"], "once per period, not per channel")

    def test_health_data_is_read_once_per_file(self):
        reads, saved, folder = [], summary.configctl_json, tempfile.mkdtemp()
        summary.configctl_json = lambda *a: reads.append(a[2]) or self.health(self.FETCH)
        try:
            for end in (1727000700, 1727000800):
                summary.draw_series({"kind": "blocks", "key": "wan", "title": "WAN", "name": "blocks-wan.png",
                                     "start": 1727000100, "end": end}, os.path.join(folder, str(end)))
        finally:
            summary.configctl_json = saved
            shutil.rmtree(folder)
        self.assertEqual(reads, ["wan-packets.rrd"], "two periods, one reading")

    def test_a_percentage_is_drawn_against_100(self):
        tops, saved, folder = [], (summary.configctl_json, summary.chart_png), tempfile.mkdtemp()
        cpu = {name: [10.0, 32.0, 20.0] for name in ("user", "nice", "system", "interrupt")}
        summary.configctl_json = lambda *a: self.health(cpu if "processor" in a[2] else self.FETCH)
        summary.chart_png = lambda series, marks, **kw: tops.append(kw.get("top")) or b""
        summary.GRAPHS.clear()
        try:
            for kind, key in (("cpu", "system"), ("blocks", "wan")):
                summary.draw_series({"kind": kind, "key": key, "title": key, "name": f"{kind}.png",
                                     "start": 1727000100, "end": 1727000700}, folder)
        finally:
            summary.configctl_json, summary.chart_png = saved
            summary.GRAPHS.clear()
            shutil.rmtree(folder)
        self.assertEqual(tops, [100, None], "a percentage has a fixed top, a count fits its peak")

    @staticmethod
    def health(rows, step=300):
        """Core's `health fetch` answer for {source: [values]} from 1727000100 on, one step apart."""
        count = len(next(iter(rows.values())))
        last = 1727000100 + (count - 1) * step
        return {"step": step, "lastupdate": last, "sets": [{
            "pdp_per_row": 1, "step_size": step, "recorded_time": (count - 1) * step,
            "ds": [{"key": name, "values": [[(1727000100 + i * step) * 1000, v] for i, v in enumerate(values)]}
                   for name, values in rows.items()]}]}

    FETCH = {"inblock": [10.0, None, 30.0], "outblock": [2.0, None, 4.0], "inblock6": [5.0, None, None],
             "outblock6": [None, None, 1.0]}

    def test_the_finest_average_that_reaches_back(self):
        fine = self.health({"user": [1.0, 2.0]}, step=60)["sets"][0]
        coarse = self.health({"user": [5.0] * 10}, step=60)["sets"][0]
        coarse.update(step_size=300, recorded_time=2700)
        data = {"lastupdate": 1727000160, "sets": [fine, coarse]}
        self.assertEqual(len(summary.health_rows(data, 1727000100, 1727000160)), 2, "the fine one reaches back")
        rows = summary.health_rows(data, 1726998000, 1727000160)
        self.assertEqual(rows[1][0] - rows[0][0], 300, "else the one that reaches furthest")

    def test_an_infinite_reading_is_a_gap(self):
        rows = summary.health_rows(self.health({"user": [1.0, None, float("-inf")]}), 1727000100, 1727000700)
        self.assertEqual([row["user"] for _, row in rows], [1.0, None, None])

    def test_fetch_keeps_gaps(self):
        rows = summary.health_rows(self.health(self.FETCH), 1727000100, 1727000700)
        self.assertEqual([stamp for stamp, _ in rows], [1727000100, 1727000400, 1727000700])
        self.assertEqual(rows[0][1], {"inblock": 10.0, "outblock": 2.0, "inblock6": 5.0, "outblock6": None})
        self.assertEqual(set(rows[1][1].values()), {None})

    def test_blocked_graph_counts_packets_both_ways(self):
        rrd, calls = tempfile.mkdtemp(), []
        saved = summary.configctl_json
        summary.configctl_json = lambda *args: calls.append(args) or self.health(self.FETCH)
        try:
            graph = summary.draw_graph({"kind": "blocks", "key": "wan", "name": "b.png", "title": "WAN blocked",
                                       "start": 1727000100, "end": 1727000700}, rrd)
            with open(graph["path"], "rb") as handle:
                image = handle.read()
        finally:
            summary.configctl_json = saved
            shutil.rmtree(rrd)
        self.assertEqual(calls[0], ("health", "fetch", "wan-packets.rrd"))
        self.assertEqual(image[:8], b"\x89PNG\r\n\x1a\n")
        self.assertEqual(chart.struct.unpack(">II", image[16:24]), chart.GRAPH_SIZE)
        self.assertEqual(graph["legend"], [("In", "#e15759", "peak 30.0 packets/s, average 22.5 packets/s", "area"),
                                           ("Out", "#76b7b2", "peak 5.0 packets/s, average 3.5 packets/s", "line")],
                         "IPv4 and IPv6 added")

    def test_stale_health_data_is_logged(self):
        rrd, logged = tempfile.mkdtemp(), []
        saved = summary.configctl_json, summary.log
        summary.configctl_json = lambda *args: self.health({"user": [None, None]}, step=60)
        summary.log = lambda priority, text: logged.append(text)
        try:
            graph = summary.draw_graph({"kind": "cpu", "key": "system", "name": "c.png", "title": "Processor",
                                        "start": 1727000100, "end": 1727000160}, rrd)
        finally:
            summary.configctl_json, summary.log = saved
            shutil.rmtree(rrd)
        self.assertIsNone(graph)
        self.assertIn("has no data for the period", logged[0], "files left from when health reporting was on")

    def test_graphs_per_setting(self):
        totals = {f"if igc{i} {kind} {unit}": 1000 - i for i in range(5)
                  for kind in ("in_pass", "in_block") for unit in ("bytes", "packets")}
        # busiest, but unassigned since, so it has no health data
        totals.update({f"if igc9 {kind} {unit}": 5000 for kind in ("in_pass", "in_block") for unit in ("bytes", "packets")})
        config = {"interfaces": {f"igc{i}": f"NET{i}" for i in range(5)},
                  "ifnames": {f"igc{i}": f"opt{i}" for i in range(5)}}
        channel = {"uuid": CHANNEL, "summary": "daily", "summarySections": ["firewall", "traffic", "health"],
                   "summaryEvents": []}
        period = {"since": 0, "schedule": "daily", "totals": totals, "peaks": {}}
        saved = summary.system_health, summary.configctl_json
        summary.system_health, summary.configctl_json = (lambda: []), (lambda *a: None)
        try:
            drawn, colored = {}, {}
            for choice in ("none", "top1", "top3", "all"):
                report = summary.build_summary(dict(config, general={"summaryGraphs": choice}), channel, period, 100)
                drawn[choice] = [[g["name"] for g in p["graphs"]] for p in report["report"]["sections"]]
                colored[choice] = [[g.get("color") for g in p["graphs"]] for p in report["report"]["sections"]]
        finally:
            summary.system_health, summary.configctl_json = saved
        self.assertEqual(drawn["none"], [[], [], []])
        self.assertEqual(drawn["top1"], [["blocks-opt0.png"], ["traffic-opt0.png"], ["cpu-system.png", "states-system.png"]],
                         "one without health data is passed over, not counted")
        self.assertEqual([len(p) for p in drawn["top3"]], [3, 3, 2], "busiest first, blocks as well as traffic")
        self.assertEqual([len(p) for p in drawn["all"]], [5, 5, 2])
        self.assertEqual(colored["top3"][1], list(chart.PIE_COLORS[1:4]),
                         "each as its donut slice; the busiest, without health data, keeps its color")
        self.assertEqual(colored["top3"][2], [None, None], "system graphs keep their own")

    def test_no_graphs_without_health_reporting(self):
        channel = {"uuid": CHANNEL, "summary": "daily", "summarySections": ["health"], "summaryEvents": []}
        period = {"since": 0, "schedule": "daily", "peaks": {}}
        saved = summary.system_health
        summary.system_health = lambda: []
        try:
            off = summary.build_summary({"healthReporting": False}, channel, period, 100)["report"]
            on = summary.build_summary({"healthReporting": True}, channel, period, 100)["report"]
        finally:
            summary.system_health = saved
        self.assertEqual([p["graphs"] for p in off["sections"]], [[]])
        self.assertIn("health reporting is off", summary.summary_html(off, {}))
        self.assertEqual((on["note"], len(on["sections"][0]["graphs"])), ("", 2))
        saved = summary.system_health
        summary.system_health = lambda: []
        try:
            none = summary.build_summary({"healthReporting": False, "general": {"summaryGraphs": "none"}},
                                         channel, period, 100)["report"]
        finally:
            summary.system_health = saved
        self.assertEqual(none["note"], "", "no graphs were wanted")
        summary.system_health = lambda: []
        try:
            every = summary.build_summary({"healthReporting": False, "general": {"summaryGraphs": "all"}},
                                          channel, period, 100)["report"]
        finally:
            summary.system_health = saved
        self.assertIn("health reporting is off", every["note"], "all is no limit, not none")

    def test_an_interface_graph_takes_its_slice_color(self):
        rrd = tempfile.mkdtemp()
        saved = summary.configctl_json
        summary.configctl_json = lambda *args: self.health({"inpass": [1.0, 3.0], "outpass": [2.0, 4.0]})
        try:
            graph = summary.draw_graph({"kind": "traffic", "key": "wan", "name": "t.png", "title": "WAN traffic",
                                        "start": 1727000100, "end": 1727000400, "color": "#f28e2b"}, rrd)
        finally:
            summary.configctl_json = saved
            shutil.rmtree(rrd)
        self.assertEqual([(color, look) for _, color, _, look in graph["legend"]],
                         [("#f28e2b", "area"), ("#f28e2b", "line")], "In the area, Out the line")
        caption = summary.graph_caption_html("WAN traffic", graph)
        self.assertIn(f'<span style="color:#f28e2b;opacity:{chart.AREA_SHADE}">&#9632;</span>&nbsp;In', caption,
                      "its square shaded as the area")

    def test_the_firmware_check_time_is_shown_as_other_times(self):
        os.environ["TZ"] = "Australia/Sydney"
        notify.time.tzset()
        # as core's check.sh records it with date(1), the day padded with a space
        self.assertEqual(summary.firmware_checked({"last_check": "Tue Oct 13 04:12:30 AEDT 2026"}), "2026-10-13 04:12")
        self.assertEqual(summary.firmware_checked({"last_check": "Sat Oct  3 14:05:00 AEST 2026"}), "2026-10-03 14:05")
        self.assertEqual(summary.firmware_checked({"last_check": "Tue Oct 13 04:12:30 CEST 2026"}),
                         "Tue Oct 13 04:12:30 CEST 2026", "another zone kept as written")
        self.assertEqual(summary.firmware_checked({"last_check": "unknown"}), "unknown")
        self.assertEqual(summary.firmware_checked(None), "unknown")

    def test_brief_status(self):
        lines = ["WAN address: 203.0.113.7, 2001:db8::7, fd00::7", "Gateway WAN: Online, RTT 1.1 ms, loss 0.0 %",
                 "Gateway WAN6: Online", "Gateway VPN: Latency, Packetloss, RTT 900 ms, loss 30.0 %",
                 "6 of 6 interface links up"] + [f"Certificate: c{i} expires in {i} day(s)" for i in range(5)]
        self.assertEqual(summary.brief_status(lines), [
            "WAN address: 203.0.113.7 (+2)", "Gateways: 2 online; VPN Latency, Packetloss", "6 of 6 interface links up",
            "Certificate: c0 expires in 0 day(s)", "Certificate: c1 expires in 1 day(s)", "Certificate: c2 expires in 2 day(s)",
            "and 2 more certificates"])
        self.assertIn("Gateways: WAN down", summary.brief_status(["Gateway WAN: down"]), "none online")

    def test_rates(self):
        self.assertEqual(summary.rate(950, "bits"), "950.0 bit/s")
        self.assertEqual(summary.rate(0.4, "packets"), "0.4 packets/s", "a low rate is not rounded to 0")
        self.assertEqual(summary.rate(0.004, "packets"), "<0.1 packets/s", "nor a lower one")
        self.assertEqual(summary.rate(0, "packets"), "0.0 packets/s")
        self.assertEqual(summary.rate(999.96, "bits"), "1.0 kbit/s", "not 1000.0 bit/s")
        self.assertEqual(summary.rate(212_400_000, "bits"), "212.4 Mbit/s")
        self.assertEqual(summary.rate(3_120, "states"), "3,120")
        self.assertEqual(summary.rate(12.4, "percent"), "12%")

    def test_day_marks(self):
        first = int(summary.datetime.datetime(2026, 9, 1, 12).timestamp())
        self.assertEqual(len(chart.day_marks(first, first + 3 * 86400)), 3)
        self.assertEqual(len(chart.day_marks(first, first + 30 * 86400)), 4, "Mondays only over a month")


class Model(unittest.TestCase):
    def test_summary_offers_the_same_events(self):
        import xml.etree.ElementTree as ET
        model = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "src", "opnsense", "mvc", "app",
                             "models", "OPNsense", "Notify", "Notify.xml")
        root = ET.parse(model).getroot()
        options = [[(o.tag, o.text) for o in root.find(f".//{name}/OptionValues")]
                   for name in ("events", "summaryEvents")]
        self.assertEqual(options[0], options[1], "an event added to one list belongs in the other")


class Optional(unittest.TestCase):
    def test_a_failed_send_is_not_taken_as_sent(self):
        # Apprise counts an optional service's failure as sent, which would skip the queue
        ok, error = notify.deliver({"uuid": CHANNEL, "url": "json://127.0.0.1:9/?optional=yes"}, "t", "b", "info")
        self.assertFalse(ok, error)
        self.assertNotIn("optional", notify.apprise_services()[0]["jsons"]["options"])


class SlowService(unittest.TestCase):
    def test_a_slow_send_is_waited_for(self):
        # as Apprise 1.13: given up on, it could still arrive, and the queue would send it again
        import apprise

        class Slow(http.server.BaseHTTPRequestHandler):
            def do_POST(self):
                self.rfile.read(int(self.headers["Content-Length"]))
                time_module.sleep(2)
                self.send_response(200)
                self.end_headers()

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Slow)
        threading.Thread(target=server.handle_request, daemon=True).start()
        limit = apprise.AppriseAsset._service_timeout
        apprise.AppriseAsset._service_timeout = 1.0  # Apprise's 60 s, shortened
        try:
            ok, error = notify.deliver({"uuid": CHANNEL, "url": f"json://127.0.0.1:{server.server_port}/"},
                                       "t", "b", "info")
        finally:
            apprise.AppriseAsset._service_timeout = limit
            server.server_close()
        self.assertTrue(ok, error)


class SendErrors(unittest.TestCase):
    URL = "lark://S3CRET-12345678-token"

    def failing(self, outcome):
        import requests
        from apprise.plugins import lark
        saved = lark.requests.post

        def post(*args, **kwargs):
            if isinstance(outcome, Exception):
                raise outcome
            return outcome
        lark.requests.post = post
        self.addCleanup(setattr, lark.requests, "post", saved)
        self.requests = requests

    def test_what_apprise_says_carries_no_secret(self):
        self.failing(__import__("requests").ConnectionError(
            "HTTPSConnectionPool(host='open.larksuite.com', port=443): Max retries exceeded with url: "
            "/open-apis/bot/v2/hook/S3CRET-12345678-token (Caused by NewConnectionError('refused'))"))
        ok, error = notify.deliver({"uuid": CHANNEL, "url": self.URL}, "t", "b", "info")
        self.assertFalse(ok)
        self.assertIn("/open-apis/bot/v2/hook/****", error)
        self.assertNotIn("S3CRET", error)

    def test_a_secret_is_masked_wherever_it_ends(self):
        self.assertEqual(notify.masked("404 for url: https://h/hook/S3CRETtoken123.", {"S3CRETtoken123"}),
                         "404 for url: https://h/hook/****.")
        # named on its own, e.g. PagerTree's integration ID in its connection error
        ok, error = self.deliver_failing("pagertree://int_S3CRET123")
        self.assertEqual((ok, error), (False, "A Connection error occurred sending PagerTree notification to ****."))
        started = time_module.monotonic()
        notify.masked("x" * 200000, {"S3CRET"})
        self.assertLess(time_module.monotonic() - started, 1, "a long reply is read once")

    def deliver_failing(self, url):
        import requests
        from apprise.plugins import pagertree
        saved = pagertree.requests.post

        def refused(*args, **kwargs):
            raise requests.ConnectionError("refused")
        pagertree.requests.post = refused
        try:
            return notify.deliver({"uuid": CHANNEL, "url": url}, "t", "b", "info")
        finally:
            pagertree.requests.post = saved

    def test_an_unreadable_saved_url_is_not_quoted(self):
        self.assertEqual(notify.one_plugin("tgram://hunter2/-100123")[1], "Unparseable Telegram URL tgram://...")

    def test_a_send_that_went_stays_sent(self):
        saved = notify.deliver_once, notify.url_secrets
        notify.deliver_once = lambda *args: (True, "The mail server refused x@example.com (550 no).")
        notify.url_secrets = lambda url: 1 / 0
        try:
            self.assertEqual(notify.deliver({"uuid": CHANNEL, "url": self.URL}, "t", "b", "info"), (True, ""))
        finally:
            notify.deliver_once, notify.url_secrets = saved

    def test_a_reply_after_the_reason_is_left_out(self):
        reply = self.requests_response(502, "<html>\n<body>Bad gateway</body>\n</html>")
        self.failing(reply)
        self.assertEqual(notify.deliver({"uuid": CHANNEL, "url": self.URL}, "t", "b", "info"),
                         (False, "Lark notification failed: 502 - <html>"))

    @staticmethod
    def requests_response(status, text):
        import requests
        response = requests.Response()
        response.status_code, response._content = status, text.encode()
        return response


class PartlyRefusedEmail(unittest.TestCase):
    def relay(self, refuse):
        """A mail server refusing recipients whose address starts with refuse; returns its port and
        the recipients of each message it took."""
        server = socket.socket()
        server.bind(("127.0.0.1", 0))
        server.listen(5)
        taken: list = []

        def serve():
            while True:
                try:
                    conn, _ = server.accept()
                except OSError:
                    return
                with conn, conn.makefile("rwb") as stream:
                    def say(text):
                        stream.write(text.encode() + b"\r\n")
                        stream.flush()
                    say("220 relay")
                    recipients = []
                    for line in stream:
                        command = line.decode().strip().upper()
                        if command.startswith("RCPT TO"):
                            refused = command.startswith(f"RCPT TO:<{refuse.upper()}")
                            say("550 no such user" if refused else "250 ok")
                            recipients += [] if refused else [command]
                        elif command == "DATA":
                            say("354 go")
                            for data in stream:
                                if data in (b".\r\n", b".\n"):
                                    break
                            taken.append(recipients)
                            say("250 queued")
                        elif command == "QUIT":
                            say("221 bye")
                            break
                        else:
                            say("250 ok")
        threading.Thread(target=serve, daemon=True).start()
        self.addCleanup(server.close)
        return server.getsockname()[1], taken

    def send(self, port, recipients):
        url = f"mailto://example.com:{port}?smtp=127.0.0.1&mode=insecure&from=fw@example.com&{recipients}"
        return notify.deliver({"uuid": CHANNEL, "url": url}, "t", "b", "info")

    def test_an_email_some_recipients_got_is_sent(self):
        # as Apprise 1.13: resending would reach those who have it again
        port, taken = self.relay("gone@")
        ok, warning = self.send(port, "to=admin@example.com&bcc=gone@example.com")
        self.assertTrue(ok, warning)
        self.assertEqual(len(taken), 1)
        self.assertIn("gone@example.com (550 no such user)", warning, "with the server's reply")
        self.assertEqual(self.send(port, "to=gone@example.com")[0], False, "nobody got it")

    def test_a_failed_message_is_why_beside_one_partly_refused(self):
        port, taken = self.relay("gone")
        ok, error = self.send(port, "to=gone1@example.com,admin@example.com&cc=gone2@example.com")
        self.assertFalse(ok)
        self.assertEqual(len(taken), 1, "the message to admin went")
        self.assertIn("gone1@example.com", error)
        self.assertNotIn("gone2", error)


class Vpn(unittest.TestCase):
    def test_a_vpn_with_nothing_configured_is_not_asked(self):
        asked = []
        saved = notify.configctl_json
        notify.configctl_json = lambda *args: asked.append(args[0]) or {}
        try:
            for vpn, wanted in [({"wireguard": False, "openvpn": False}, []),
                                ({"wireguard": True, "openvpn": False}, ["wireguard"]),
                                ({"wireguard": False, "openvpn": True}, ["openvpn"]),
                                (None, ["wireguard", "openvpn"])]:
                asked.clear()
                config = {} if vpn is None else {"vpn": vpn}
                self.assertEqual(notify.check_vpn(config, {}), ({}, []), vpn)
                self.assertEqual(asked, wanted, vpn)
        finally:
            notify.configctl_json = saved

    def test_a_peer_still_goes_offline_when_its_vpn_is_removed(self):
        current, messages = notify.check_vpn({"vpn": {"wireguard": False, "openvpn": False}},
                                             {"WireGuard wg0 abcdefghijkl": "online"})
        self.assertEqual((current, [m["title"] for m in messages]), ({}, ["WireGuard wg0 abcdefghijkl is offline"]))


class TextEmail(Case):
    # email kept to text gets the summary as short text with a link, which the dialog warns of
    def test_only_email_kept_to_text(self):
        self.text = lambda url: notify.text_email(notify.check_url(url)[0])
        base = "mailtos://u:p@example.com?to=a@example.com"
        self.assertTrue(self.text(f"{base}&format=text"))
        self.assertTrue(self.text(f"{base}&format=html&format=text"), "the last one counts, as in Apprise")
        self.assertFalse(self.text(base))
        self.assertFalse(self.text("discord://"), "a URL Apprise refuses")
        self.assertFalse(self.text(f"{base}&format=markdown"), "email cannot take markdown: HTML")
        self.assertFalse(self.text("deltachat://u:p@example.com?format=html"),
                         "an email subclass that takes text only: the short text whatever the format")
        self.assertFalse(self.text("mailgun://user@example.com/key/a@example.com?format=text"),
                         "not email to Apprise: it gets the short text anyway")

    def test_said_by_the_dialog(self):
        self.assertEqual(sorted(s["id"] for s in notify.run_services() if s["email"]), ["mailtos"])
        self.channel["url"] = "mailtos://u:p@example.com?to=a@example.com&format=text"
        self.assertTrue(notify.run_describe(CHANNEL).get("textEmail"))
        self.channel["url"] = "mailtos://u:p@example.com?to=a@example.com"
        self.assertNotIn("textEmail", notify.run_describe(CHANNEL))
        self.assertTrue(handed_over(notify.run_parse, {"url": "mailtos://u:p@example.com?to=a@example.com&format=text"})
                        .get("textEmail"))


class RefusedReason(Case):
    # why Apprise refused a URL, with the value it quotes only where all of the URL was just typed
    BAD = "stackfield://a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d?token=secret123"

    def request(self, **request):
        return handed_over(notify.run_parse if "parse" in request else notify.run_build, {"uuid": CHANNEL, **request})

    def test_typed(self):
        for request in ({"parse": 1}, {}):  # imported, or typed in the box
            self.assertEqual(self.request(**request, url="mailtos://u:p@example.com?to=a@example.com&pgp=yes")["error"],
                             "The Email PGP mode specified (yes) is invalid.")
        self.assertIn("(secret123)", self.request(url=self.BAD)["error"], "a custom URL typed in the box")

    def test_saved(self):
        self.channel["url"] = self.BAD
        error = self.request(url="")["error"]
        self.assertEqual(error, "An invalid Stackfield webhook token was specified.", "the saved URL, left as it was")
        ok, error = notify.deliver(self.channel, "t", "b", "info")
        self.assertEqual((ok, error), (False, "An invalid Stackfield webhook token was specified."))

    def test_an_apprise_api_url_without_a_version_is_pointed_out(self):
        self.assertIn("version 1", self.request(parse=1, url="apprises://h/abc123").get("error", ""))
        for url in ["apprises://h/abc123?version=2", "apprises://h/abc123?v=1", "json://h/abc123",
                    "https://h/notify/abc123"]:
            self.assertNotIn("version 1", self.request(parse=1, url=url).get("error", ""), url)

    def test_a_fluxer_server_without_a_path_is_pointed_out(self):
        # Apprise 1.13 read no path, in the URL or as path=
        for url in ["fluxer://fluxer.example.com/123456/token", "fluxer://fluxer.example.com:8080/v1/123456/token"]:
            self.assertIn("path=/", self.request(parse=1, url=url).get("error", ""), url)
        for url in ["fluxer://fluxer.example.com/123456/token?path=/", "fluxer://fluxer.example.com/123456/token?path=/v1",
                    "fluxer://123456/token"]:
            self.assertNotIn("path=/", self.request(parse=1, url=url).get("error", ""), url)

    def test_saved_value_is_not_shown_in_part(self):
        for token in ["ab(cd)ef", "abc%0ASECRETTAIL", "abc%E2%80%A8SECRETTAIL", "abc%00SECRETTAIL"]:
            self.channel["url"] = self.BAD.replace("secret123", token)
            self.assertEqual(self.request(url="")["error"], "An invalid Stackfield webhook token was specified.", token)

    def test_pgp_without_a_key_is_not_sent(self):
        # Apprise no longer reads pgpkey=, and says so itself on Test instead of sending in plain text
        from unittest import mock
        from apprise.plugins.email import base
        with mock.patch.object(base, "AppriseSMTPController") as smtp:
            smtp.return_value.__enter__.return_value.sendmail.return_value = True
            ok, error = notify.deliver({"uuid": CHANNEL, "url": "mailtos://u:p@example.com?to=a@example.com"
                                        "&pgpkey=https://h/k.asc&pgp=encrypt"}, "t", "b", "info")
        self.assertFalse(ok)
        self.assertIn("PGP", error)
        smtp.return_value.__enter__.return_value.sendmail.assert_not_called()

    def test_a_simplepush_key_needs_the_new_service(self):
        # Apprise 2 talks to Simplepush's new API, where a key for the previous one is no API Token
        found = self.request(parse=1, url="spush://KEYABC?event=firewall")
        self.assertIn("API Token", found.get("error", ""))


class Migration(unittest.TestCase):
    """The migration (M1_0_1, in PHP) reads a saved query as Apprise does: each part as parse_qsd
    reads it, and a pgp= value as Apprise 1.13 did (apprise1_pgp); its rewrites are checked against
    both Apprises in migration_test.php."""
    @staticmethod
    def apprise1_pgp(value):
        """The PGP mode Apprise 1.13 read from a pgp= value that Apprise 2 refuses, or None: 1.13 took
        a mode's start as 2 does, else a yes or no (parse_bool, which 2 keeps as it was)."""
        from apprise.plugins.email.base import PGP_MODES
        from apprise.utils.parse import parse_bool
        if value.lower() in ("", "none") or any(mode.startswith(value.lower()) for mode in PGP_MODES):
            return None
        return "encrypt" if parse_bool(value) else "no"

    READER = """<?php
require getenv('BOOTSTRAP');
$read = function ($name, ...$args) {
    return (new ReflectionMethod('OPNsense\\Notify\\Migrations\\M1_0_1', $name))->invoke(null, ...$args);
};
$out = [];
foreach (json_decode(file_get_contents('php://stdin'), true) as $text) {
    [$key, $value] = $read('pair', $text);
    $out[] = [$key, $value, $read('readByApprise2', $value) ? null : $read('pgpMode', $value)];
}
echo json_encode($out);
"""

    def test_the_migration_reads_a_query_as_apprise_does(self):
        if not os.environ.get("OPNSENSE_CORE") or not shutil.which("php"):
            self.skipTest("needs php and an OPNSENSE_CORE checkout")
        names = ("pgp", "pgpkey", "pgppub", "version", "v", "path")
        # every character Python's strip() takes, and some it does not
        spaces = [chr(c) for c in range(0x110000) if chr(c).isspace()] + ["\u180e", "\u200b", "\ufeff", "\u2060"]
        words = ["pgp", "PGP", "pgpkey", "pgp\u212aey", "PgPpUb", "version", "V", "path", "p+gp", "+pgp"]
        values = ["", "yes", "Yes", "en", "e", "none", "NONE", "no", "off", "1", "0", "t", "x.asc", "sign", "s"]
        texts = []
        for space in spaces:
            texts += [f"{urllib.parse.quote(space + w + space)}={urllib.parse.quote(space + v + space)}"
                      for w, v in (("pgp", "yes"), ("pgpkey", "x"), ("version", "2"))]
        texts += [f"{w}={v}" for w in words for v in values]
        texts += ["pgp", "pgp=", "=yes", "", "pgp=%FFyes", "pgp%FF=yes", "pgp=%C2%A0yes%FF", "pgp=%E2%80yes",
                  "pgp=a=b", "%70gp=%20on%20", "pgp=%E1%A0%8Eyes", "pgp=%ED%A0%80yes", "pgp=%F0%9F%98yes"]
        # bytes that are no UTF-8, or only partly, decoded as Python decodes them
        chance = random.Random(0)
        for _ in range(500):
            junk = bytes(chance.choice([0x20, 0x79, 0x80, 0x9F, 0xA0, 0xBF, 0xC2, 0xE0, 0xED, 0xF0, 0xF4, 0xFF])
                         for _ in range(chance.randint(1, 6)))
            texts.append("pgp=" + urllib.parse.quote(junk + b"yes" + junk, safe=""))
        reader = os.path.join(tempfile.mkdtemp(), "reader.php")
        self.addCleanup(shutil.rmtree, os.path.dirname(reader))
        with open(reader, "w") as handle:
            handle.write(self.READER)
        bootstrap = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "..", "..", "tools", "tests", "bootstrap.php")
        # the bootstrap adds its count of checks after the answer
        found = json.JSONDecoder().raw_decode(subprocess.run(
            ["php", reader], input=json.dumps(texts), capture_output=True, text=True,
            env=dict(os.environ, BOOTSTRAP=bootstrap), check=True).stdout)[0]
        for text, (key, value, mode) in zip(texts, found):
            _, expected_key, expected_value = (notify.query_pairs(text) or [("", "", "")])[-1]
            expected = (expected_key if expected_key in names else None, expected_value)
            self.assertEqual((key if key in names else None, value), expected, text)
            self.assertEqual(mode, self.apprise1_pgp(expected_value), text)


class Overflow(unittest.TestCase):
    """What a service receives, through Apprise's own preparation; only the plugins' send is stubbed."""
    def sent(self, cls, url, body, report=None):
        from unittest import mock
        bodies: list = []
        with mock.patch.object(cls, "send", lambda this, body, title="", **kw: bodies.append(body) or True):
            ok, error = notify.deliver({"uuid": CHANNEL, "url": url}, "t", body, "info", report)
        self.assertTrue(ok, error)
        return bodies

    def test_the_sender_is_named_notify(self):
        # e.g. the author of a Discord embed, which Discord uses for Markdown
        from unittest import mock
        from apprise.plugins.discord import NotifyDiscord
        seen = []
        with mock.patch.object(NotifyDiscord, "_send", lambda this, payload, **kw: seen.append(payload) or True):
            ok, error = notify.deliver({"uuid": CHANNEL, "url": "discord://1/abc?format=markdown"}, "t", "b", "info")
        self.assertTrue(ok, error)
        self.assertEqual(seen[0]["embeds"][0]["author"]["name"], "Notify")

    def test_a_message_that_fits_is_sent_whole(self):
        # Apprise sizes Matrix anew for each send, and cutting to that size loses the end of Markdown
        from apprise.plugins.matrix.base import NotifyMatrix
        body = "Stopped since 12:04 or earlier."
        self.assertIn(body, self.sent(NotifyMatrix, "matrixs://user:pass@matrix.example.com/#ops?format=markdown", body)[0])

    def test_one_over_the_limit_is_cut_or_split(self):
        from apprise.plugins.telegram import NotifyTelegram
        url = "tgram://123456789:abcdefg_hijklmnop/1"
        self.assertEqual(len(self.sent(NotifyTelegram, url, "x" * 5000)), 1, "an alert cut")
        self.assertLessEqual(len(self.sent(NotifyTelegram, url, "x" * 5000)[0]), NotifyTelegram.body_maxlen)
        self.assertGreater(len(self.sent(NotifyTelegram, url, "x" * 5000, {"title": "s"})), 1, "a summary split")


class SummaryEmail(unittest.TestCase):
    REPORT = {"title": "Daily summary", "span": "a to b", "sections": [
        {"title": "Latest 1 of 1", "head": ["Time", "Event"], "rows": [["12:00", "Failed login for <b>x</b>"]],
         "lines": ["12:00 Failed login for <b>x</b>"],
         "graphs": [{"kind": "cpu", "key": "system", "title": "Processor", "name": "cpu-system.png", "start": 0, "end": 1}]}]}

    def setUp(self):
        import apprise
        self.apprise = apprise
        self.original = apprise.Apprise.notify
        self.draw = summary.draw_graph
        summary.GRAPHS.clear()
        self.calls = []
        apprise.Apprise.notify = lambda this, **kw: self.calls.append(kw) or True

    def tearDown(self):
        self.apprise.Apprise.notify = self.original
        summary.draw_graph = self.draw

    def test_a_late_summary_says_so(self):
        body = summary.summary_html(dict(self.REPORT, delayed="(Delayed: this happened at 07:00.)"), {})
        self.assertIn("<em>(Delayed: this happened at 07:00.)</em>", body)

    def test_escaped_with_graphs_in_their_section(self):
        body = summary.summary_html(self.REPORT, {"cpu-system.png": {"path": "/tmp/x", "legend": [("", "#4e79a7", "<peak>", "area")]}})
        self.assertIn("Failed login for &lt;b&gt;x&lt;/b&gt;", body)
        self.assertIn('<img src="cid:cpu-system.png"', body)
        self.assertIn("&#9632;</span>&nbsp;&lt;peak&gt;</small>", body)
        legend = {"path": "/tmp/x", "legend": [("In", "#4e79a7", "peak 2 bit/s, average 1 bit/s", "area"),
                                                               ("Out", "#e15759", "peak <1>, average 0", "line")]}
        body = summary.summary_html(self.REPORT, {"cpu-system.png": legend})
        self.assertIn(f'<span style="color:#4e79a7;opacity:{chart.AREA_SHADE}">&#9632;</span>&nbsp;In peak 2 bit/s', body)
        self.assertIn('<span style="color:#e15759">&#9473;</span>&nbsp;Out peak &lt;1&gt;', body,
                      "a line's swatch is a bar, kept with its label")
        self.assertNotIn("cid:", summary.summary_html(self.REPORT, {}), "a graph not drawn is left out")

    def test_html_only_for_email(self):
        summary.draw_graph = lambda spec, directory: None
        notify.deliver({"uuid": CHANNEL, "url": "mailto://127.0.0.1?from=a@example.com&to=b@example.com"},
                       "t", "text", "info", self.REPORT)
        notify.deliver({"uuid": CHANNEL, "url": "tgram://123456789:abcdefg_hijklmnop/1"}, "t", "text", "info", self.REPORT)
        notify.deliver({"uuid": CHANNEL, "url": "mailto://127.0.0.1?from=a@example.com&to=b@example.com&format=text"},
                       "t", "text", "info", self.REPORT)
        self.assertEqual([c["body_format"] for c in self.calls],
                         [self.apprise.NotifyFormat.HTML, self.apprise.NotifyFormat.TEXT, self.apprise.NotifyFormat.TEXT])
        self.assertEqual(self.calls[1]["body"], "text", "Telegram takes HTML, but only a few tags")
        page = self.calls[0]["body"]
        self.assertTrue(page.startswith("<!doctype html>"), "a whole document, so its style sheet is kept")
        self.assertIn("prefers-color-scheme:dark", page)
        self.assertIn('<body class="mail" style="margin:16px;', page)
        self.assertIn(".mail{margin:0!important}", page, "on a phone, the mail app pads it")
        self.assertNotIn("data:image", page, "graphs by reference in email")

    def test_narrow_screens(self):
        report = {"title": "Daily summary", "span": "a to b", "sections": [
            {"title": "Current status", "head": None, "graphs": [],
             "rows": [["WAN address", "2001:db8::1"], ["6 of 6 interface links up"]]}]}
        body = summary.summary_html(report, {})
        self.assertIn('<td class="label" style="', body)
        self.assertEqual(body.count("white-space:nowrap"), 1, "a line on its own may wrap")
        self.assertEqual(body.count("overflow-wrap:anywhere"), 3)

    def test_a_listing_keeps_its_times_whole(self):
        # a long event, e.g. several IPv6 addresses, wraps itself rather than the time beside it
        event = "WAN address is now 10.10.10.144, 2403:5810:78cd:10:1266:6aff:fea1:2987, fdfd:2553:8868:10:1266:6aff:fea1:2987"
        report = {"title": "Daily summary", "span": "a to b", "sections": [
            {"title": "Latest 1 of 1", "head": ["Time", "Event"], "keep": True, "graphs": [],
             "rows": [["2026-10-12 20:32", event]]},
            {"title": "Intrusion detection", "head": ["Signature", "Count"], "graphs": [],
             "rows": [["ET POLICY a long signature name", "3"]]}]}
        body = summary.summary_html(report, {})
        time_cell = re.search(r"<td[^>]*>2026-10-12 20:32</td>", body).group()
        self.assertIn("white-space:nowrap", time_cell)
        self.assertEqual(body.count("white-space:nowrap"), 1, "nor the event, nor another listing's first column")

    def test_the_short_text_links_to_the_report(self):
        folder = tempfile.mkdtemp()
        saved = summary.REPORTS_DIR
        summary.REPORTS_DIR = folder
        summary.draw_graph = lambda spec, directory: None
        try:
            item = dict(notify.message("summary", "info", "Daily summary", "fw · a to b"), uuid=CHANNEL,
                        report=self.REPORT)
            self.assertNotIn("link", notify.archived({"general": {}}, item, "daily", 0)["report"], "no address known")
            config = {"general": {}, "guiUrl": "https://fw.example.lan"}
            item = notify.archived(config, item, "daily", 0)
            self.assertEqual(item["body"], "fw · a to b", "added on delivery, after anything sent with it")
            self.assertEqual(item["report"]["link"], f"https://fw.example.lan/ui/notify/report/view/{item['archive']}")
            config["general"]["reportAddress"] = "https://vpn.example.net:8443/"
            self.assertTrue(notify.archived(config, item, "daily", 60)["report"]["link"]
                            .startswith("https://vpn.example.net:8443/ui/notify/report/view/"))
            notify.deliver({"uuid": CHANNEL, "url": "tgram://123456789:abcdefg_hijklmnop/1"}, "t", item["body"], "info",
                           item["report"])
        finally:
            summary.REPORTS_DIR = saved
            shutil.rmtree(folder)
        self.assertIsNone(self.calls[0].get("attach"), "a link, not a file")

    def test_the_link_is_a_link_in_the_format_sent(self):
        import apprise
        from apprise.conversion import convert_between
        text, markdown, html = apprise.NotifyFormat.TEXT, apprise.NotifyFormat.MARKDOWN, apprise.NotifyFormat.HTML
        link = "https://fw_main.example.lan/ui/notify/report/view/x_(1).html"
        body = "fw · *admin* logged in <b>"
        report = dict(self.REPORT, link=link)

        def sent(url, body=body):
            notify.deliver({"uuid": CHANNEL, "url": url}, "t", body, "info", report)
            return self.calls[-1]["body_format"], self.calls[-1]["body"]
        # bracketed: Apprise's Discord can append a ping right after the body
        self.assertEqual(sent("discord://1/abc"), (text, f"{body}\nFull report: <{link}>"))
        # escaped as Apprise would, where Apprise would escape the link too
        quoted = link.replace("(", "%28").replace(")", "%29")
        self.assertEqual(sent("gchat://workspace/key/token"),
                         (markdown, convert_between(text, markdown, body + "\n") + f"[Full report]({quoted})"))
        self.assertEqual(sent("tgram://123456789:abcdefg_hijklmnop/1"),
                         (html, convert_between(text, html, body + "\n") + f'Full report: <a href="{link}">{link}</a>'))
        # a service that sends HTML as text, e.g. Matrix to Slack, keeps the address
        from apprise.conversion import html_to_text
        self.assertIn(link, html_to_text(self.calls[-1]["body"]))
        # a note added on delivery, e.g. that it is late, comes before the link
        self.assertTrue(sent("gchat://workspace/key/token", body + "\n\n(Delayed.)")[1].endswith(f"\\(Delayed\\.\\)\n[Full report]({quoted})"))
        # emojis are read before the text is escaped, as Apprise reads them
        self.assertIn("\u2705 \U0001f44d", sent("gchat://workspace/key/token?emojis=yes", "fw :white_check_mark: :+1:")[1])
        # Telegram's legacy Markdown takes the link whole, underscores and all
        from apprise.plugins.telegram import NotifyTelegram
        self.assertIn(f"[Full report]({quoted})", NotifyTelegram._commonmark_to_telegram(
            sent("tgram://123456789:abcdefg_hijklmnop/1?format=markdown")[1], strict=False))


class Delivery(unittest.TestCase):
    def test_a_retry_is_taken_by_the_check_it_falls_on(self):
        # checks do not start to the second, so one due a moment after this one starts goes now
        sent = []
        saved = notify.deliver
        notify.deliver = lambda channel, title, body, ntype, report=None: sent.append(title) or (True, "")
        now = int(time_module.time())
        channel = {"uuid": CHANNEL, "events": ["config"], "description": "c"}
        try:
            pending = notify.send([channel], "", [], [
                dict(notify.message("config", "info", "due", ""), uuid=CHANNEL, time=now - 100, retry=now + 5),
                dict(notify.message("config", "info", "later", ""), uuid=CHANNEL, time=now - 100, retry=now + 60)])
        finally:
            notify.deliver = saved
        self.assertEqual((sent, [item["title"] for item in pending]), (["due"], ["later"]))

    def test_queued_digest_follows_the_subscription(self):
        found = [notify.message("gateway", "failure", "a", ""), notify.message("ids", "warning", "b", "")]
        item = notify.digest([dict(m, uuid=CHANNEL) for m in found], 2)[0]
        self.assertEqual(item["events"], ["gateway", "ids"])
        self.assertTrue(notify.wants({"events": ["ids"]}, item))
        self.assertFalse(notify.wants({"events": ["config"]}, item))
        self.assertTrue(notify.wants({"events": ["config"]}, {"event": "digest"}), "queued before events were kept")

    def test_unreadable_settings_keep_the_state(self):
        folder = tempfile.mkdtemp()
        saved = notify.STATE, notify.load_config
        try:
            notify.STATE = os.path.join(folder, "state.json")
            with open(notify.STATE, "w") as handle:
                handle.write("{}")
            reads = iter([None, {"general": {"enabled": "0"}, "channels": [], "hostname": ""}])
            notify.load_config = lambda: next(reads)
            notify.run_check()
            self.assertTrue(os.path.exists(notify.STATE), "a failed read is not a switch-off")
            notify.run_check()
            self.assertFalse(os.path.exists(notify.STATE), "switched off: start afresh")
        finally:
            notify.STATE, notify.load_config = saved
            shutil.rmtree(folder)


class Commands(unittest.TestCase):
    def tearDown(self):
        notify.interfaces.cache_clear()

    def test_stray_bytes_do_not_stop_a_command_being_read(self):
        self.assertEqual(notify.command_output(["/bin/sh", "-c", "printf 'caf\\351 ok'"]), "caf\ufffd ok")

    def test_the_repeat_hold_is_bounded(self):
        folder = tempfile.mkdtemp()
        saved = notify.SYSLOG_DIR
        try:
            notify.SYSLOG_DIR = folder
            os.makedirs(os.path.join(folder, "system"))
            path = os.path.join(folder, "system", f"system_{notify.time.strftime('%Y%m%d')}.log")
            with open(path, "w") as handle:
                handle.write("")
            state, _ = notify.check_syslog({"general": {}}, None)
            state["seen"] = {f"old\t{i}": notify.time.time() - 60 for i in range(notify.SEEN_MAX)}
            with open(path, "a") as handle:
                handle.write('<10>1 2026-09-27T10:00:00+10:00 fw kernel 1 - - disk failing\n')
            state, _ = notify.check_syslog({"general": {}}, state)
        finally:
            notify.SYSLOG_DIR = saved
            shutil.rmtree(folder)
        self.assertEqual(len(state["seen"]), notify.SEEN_MAX)
        self.assertIn("kernel\tdisk failing", state["seen"], "the newest are kept")

    def test_a_repeat_is_held_unless_more_severe(self):
        folder = tempfile.mkdtemp()
        saved = notify.SYSLOG_DIR
        config = {"general": {"logSeverity": "4"}}
        sent = []
        try:
            notify.SYSLOG_DIR = folder
            os.makedirs(os.path.join(folder, "system"))
            path = os.path.join(folder, "system", f"system_{notify.time.strftime('%Y%m%d')}.log")
            with open(path, "w") as handle:
                handle.write("")
            state, _ = notify.check_syslog(config, None)
            # critical then warning; warning then critical; 10 is critical, 12 a warning
            for priority, text in ((10, "disk failing"), (12, "disk failing"), (12, "fan slow"), (10, "fan slow"),
                                   (12, "fan slow")):
                with open(path, "a") as handle:
                    handle.write(f"<{priority}>1 2026-09-27T10:00:00+10:00 fw kernel 1 - - {text}\n")
                state, messages = notify.check_syslog(config, state)
                sent.append(len([m for m in messages if not m.get("quiet")]))
            state["levels"] = {}  # as saved before levels were kept
            with open(path, "a") as handle:
                handle.write("<10>1 2026-09-27T10:00:00+10:00 fw kernel 1 - - fan slow\n")
            state, messages = notify.check_syslog(config, state)
            sent.append(len([m for m in messages if not m.get("quiet")]))
        finally:
            notify.SYSLOG_DIR = saved
            shutil.rmtree(folder)
        self.assertEqual(sent, [1, 0, 1, 1, 0, 0])

    def test_only_a_command_that_succeeded_counts(self):
        self.assertEqual(notify.command_output(["/bin/sh", "-c", "echo ok"]), "ok\n")
        self.assertIsNone(notify.command_output(["/bin/sh", "-c", "echo partial; exit 1"]))
        self.assertEqual(notify.command_output(["/bin/sh", "-c", "echo partial; exit 1"], partial=True), "partial\n")
        self.assertIsNone(notify.command_output(["/nonexistent"]))

    def test_firmware_changes_as_the_firmware_page_lists_them(self):
        check = {"connection": "ok", "upgrade_packages": [{"name": "a", "current_version": "1", "new_version": "2"}],
                 "new_packages": [{"name": "b", "version": "3"}], "remove_packages": [{"name": "c", "version": "4"}],
                 "reinstall_packages": [{"name": "d", "version": "5"}]}
        saved = notify.read_firmware
        notify.read_firmware = lambda: check
        try:
            state, messages = notify.check_firmware({}, None)
            self.assertEqual(messages[0]["body"].splitlines(), ["a 1 -> 2", "b 3 (new)", "d 5 (reinstall)",
                                                                "c 4 (obsolete)"])
            self.assertIn('"a-2", "b-3"', state["key"], "keys as before for upgrades and new ones")
            self.assertEqual(notify.check_firmware({}, dict(state, checked=0))[1], [], "once")
            check["new_packages"].append({"name": "e", "version": "6"})
            self.assertEqual(notify.check_firmware({}, state)[1], [], "read at most every 5 minutes")
            self.assertEqual(len(notify.check_firmware({}, state["key"])[1]), 1, "a key saved before: read now")
        finally:
            notify.read_firmware = saved

    def test_state_table_as_the_widget_reads_it(self):
        saved = common.configctl
        try:
            common.configctl = lambda *args: "current 1234\nlimit 100000\n" if args == ("filter", "diag", "state_size") \
                else None
            notify.pf_states.cache_clear()
            self.assertEqual(notify.pf_states(), (1234, 100000))
            common.configctl = lambda *args: None
            notify.pf_states.cache_clear()
            self.assertIsNone(notify.pf_states())
        finally:
            common.configctl = saved
            notify.pf_states.cache_clear()

    def test_interfaces_as_core_reads_them(self):
        # core's `interface list ifconfig`, as pluginctl -D answers
        found = {"vtnet0": {"status": "active", "ipv4": [{"ipaddr": "192.0.2.1", "vhid": "1"}],
                            "ipv6": [{"ipaddr": "2001:db8::1", "deprecated": False, "link-local": False},
                                     {"ipaddr": "2001:db8::2", "deprecated": True, "link-local": False},
                                     {"ipaddr": "2001:db8::3", "deprecated": False, "link-local": False},
                                     {"ipaddr": "fe80::1", "link-local": True}],
                            "carp": {"1": {"status": "MASTER", "vhid": "1", "advbase": "1", "advskew": "0"}}},
                 "lo0": {"ipv4": [{"ipaddr": "127.0.0.1"}], "ipv6": []}}
        saved = common.configctl_json, common.command_output
        common.configctl_json = lambda *args: found if args == ("interface", "list", "ifconfig") else None
        # the listing has no flag for a privacy address, so ifconfig is read for that
        common.command_output = lambda command, timeout=30, partial=False: (
            "vtnet0: flags=8863<UP> metric 0 mtu 1500\n\tinet6 2001:db8::1 prefixlen 64 autoconf\n"
            "\tinet6 2001:db8::3 prefixlen 64 autoconf temporary pltime 86400 vltime 604800\n")
        notify.interfaces.cache_clear()
        common.temporary_addresses.cache_clear()
        try:
            self.assertEqual(notify.addresses(), {"vtnet0": ["192.0.2.1", "2001:db8::1"]}, "a temporary one left out")
            self.assertEqual(notify.link_states({"vtnet0": "WAN", "lo0": "lo"}), {"vtnet0": "active"})
            self.assertEqual(notify.carp_vhids(), [("vtnet0", "1", "MASTER")])
            _, messages = notify.check_carp({"interfaces": {"vtnet0": "WAN"}}, {"1@vtnet0": "BACKUP"})
            self.assertEqual([m["title"] for m in messages], ["CARP vhid 1 on WAN is now MASTER"])
        finally:
            common.configctl_json, common.command_output = saved
            common.temporary_addresses.cache_clear()

    def test_no_interfaces_reading_is_not_no_interfaces(self):
        saved = common.command_output
        common.command_output = lambda command, timeout=30, partial=False: None
        notify.interfaces.cache_clear()
        try:
            self.assertTrue(notify.is_carp_backup({"general": {"carpMasterOnly": "1"}}), "quiet when it cannot tell")
            self.assertFalse(notify.is_carp_backup({"general": {}}))
            self.assertFalse(notify.is_carp_backup({"general": {"carpMasterOnly": "1"}}, unknown=False),
                             "the startup notice is sent rather than lost")
        finally:
            common.command_output = saved

    def test_a_rotated_log_that_is_gone_starts_the_new_one(self):
        folder, elsewhere = tempfile.mkdtemp(), tempfile.mkdtemp()
        try:
            path = os.path.join(folder, "eve.json")
            with open(path, "w") as handle:
                handle.write("x\n")
            _, state, _ = notify.follow(path, {})
            # rotated and compressed: out of reach, and still holding its inode, as a file system
            # would otherwise hand it straight to the new log
            os.rename(path, os.path.join(elsewhere, "eve.json.0.gz"))
            with open(path, "w") as handle:
                handle.write('{"event_type":"alert"}\n')
            lines, _, (missed, _) = notify.follow(path, state, b'"event_type":"alert"')
        finally:
            shutil.rmtree(folder)
            shutil.rmtree(elsewhere)
        self.assertEqual((len(lines), missed), (1, 0), "no false alarm each rotation")

    def test_a_line_still_being_written_waits(self):
        folder = tempfile.mkdtemp()
        try:
            path = os.path.join(folder, "eve.json")
            for keep in (b'"event_type":"alert"', None):
                with open(path, "w") as handle:
                    handle.write('{"event_type":"alert","n":1}\n{"event_type":"alert","n":')
                lines, _, _, end = notify.read_new(path, 0, keep)
                self.assertEqual(len(lines), 1)
                with open(path, "a") as handle:
                    handle.write('2}\n')
                lines = notify.read_new(path, end, keep)[0]
                self.assertEqual([json.loads(line)["n"] for line in lines], [2], "read whole next time")
        finally:
            shutil.rmtree(folder)

    def test_marker_scan_finds_lines_across_blocks(self):
        folder = tempfile.mkdtemp()
        try:
            path = os.path.join(folder, "eve.json")
            filler = b'{"event_type":"flow"}' + b" " * 200 + b"\n"
            with open(path, "wb") as handle:
                for i in range(30000):  # about 6.6 MB: more than one block
                    handle.write(filler if i % 7000 else b'{"event_type":"alert","n":%d}\n' % i)
                handle.write(b'{"event_type":"alert","n":"last, no newline"}')
            lines = notify.read_new(path, 0, b'"event_type":"alert"')[0]
        finally:
            shutil.rmtree(folder)
        self.assertEqual([json.loads(line)["n"] for line in lines], [0, 7000, 14000, 21000, 28000],
                         "the unfinished last line waits")

    def test_a_malformed_alert_is_skipped(self):
        folder = tempfile.mkdtemp()
        saved = notify.IDS_LOG
        try:
            notify.IDS_LOG = os.path.join(folder, "eve.json")
            with open(notify.IDS_LOG, "w") as handle:
                handle.write("")
            state, _ = notify.check_ids({"general": {"idsSeverity": "3"}}, None)
            with open(notify.IDS_LOG, "a") as handle:
                handle.write('{"event_type":"alert","alert":{"severity":"high","signature":"bad"}}\n')
                handle.write('{"event_type":"alert","alert":{"severity":1,"signature":"ET SCAN"}}\n')
            state, messages = notify.check_ids({"general": {"idsSeverity": "3"}}, state)
        finally:
            notify.IDS_LOG = saved
            shutil.rmtree(folder)
        self.assertEqual([m["title"] for m in messages], ["ET SCAN"])


class LogMessages(unittest.TestCase):
    LINE = '<{pri}>1 2026-09-27T10:00:00+10:00 fw.example {prog} 123 - [meta sequenceId="1"] {text}\n'

    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.saved = notify.SYSLOG_DIR
        notify.SYSLOG_DIR = self.folder
        for name in ("system", "notify"):
            os.makedirs(os.path.join(self.folder, name))
        self.day = notify.time.strftime("%Y%m%d")

    def tearDown(self):
        notify.SYSLOG_DIR = self.saved
        shutil.rmtree(self.folder)

    def write(self, name, lines):
        with open(os.path.join(self.folder, name, f"{name}_{self.day}.log"), "a") as handle:
            handle.writelines(lines)

    def test_critical_and_above_once_an_hour(self):
        self.write("system", [self.LINE.format(pri=13, prog="x", text="start")])
        self.write("notify", [self.LINE.format(pri=11, prog="notify", text="could not send")])
        config = {"general": {"logSeverity": "2"}}
        state, messages = notify.check_syslog(config, None)
        self.assertEqual(messages, [], "the first pass sets the baseline")
        self.write("system", [self.LINE.format(pri=10, prog="kernel", text="disk failing"),     # 10 % 8 = critical
                              self.LINE.format(pri=10, prog="kernel", text="disk failing"),
                              self.LINE.format(pri=11, prog="unbound", text="error only"),      # error: below the level
                              self.LINE.format(pri=13, prog="cron", text="notice")])
        self.write("notify", [self.LINE.format(pri=10, prog="notify", text="its own log is not read")])
        state, messages = notify.check_syslog(config, state)
        self.assertEqual([m["title"] for m in messages], ["kernel: disk failing"])
        self.assertIn("Critical in the system log: disk failing", messages[0]["body"])
        self.assertIn("(Logged 2 times.)", messages[0]["body"])
        self.assertEqual(messages[0]["facts"], {"program": "kernel"})
        self.write("system", [self.LINE.format(pri=10, prog="kernel", text="disk failing")] * 3)
        _, messages = notify.check_syslog(config, state)
        self.assertEqual([(m.get("quiet"), m["count"]) for m in messages], [(True, 3)],
                         "held for an hour, but still counted")
        channel = {"uuid": CHANNEL, "events": ["syslog"], "summaryEvents": ["syslog"]}
        self.assertFalse(notify.wants(channel, messages[0]), "not sent")
        note = notify.left_out("syslog", "log messages", 5, 0)[0]
        period = summary.add_events({}, channel, messages + [note])
        self.assertEqual(period["events"], {"syslog": 3}, "the repeats count, the note does not")
        self.assertEqual(period["facts"]["syslog"]["program"], {"kernel": 3})
        self.assertEqual([(r["title"], r["count"]) for r in period["recent"]], [("kernel: disk failing", 3)],
                         "listed as counted")

    def test_a_repeat_is_listed_at_each_time_it_was_logged(self):
        self.write("system", [self.LINE.format(pri=13, prog="x", text="start")])
        config = {"general": {}}
        state, _ = notify.check_syslog(config, None)
        line = '<10>1 {at} fw.example dhclient 123 - [meta sequenceId="1"] exiting.\n'
        self.write("system", [line.format(at="2026-10-12T20:30:21+11:00"), line.format(at="2026-10-12T20:31:31+11:00"),
                              line.format(at="2026-10-12T20:31:31.250000+11:00"), line.format(at="garbled")])
        before = int(notify.time.time())
        _, messages = notify.check_syslog(config, state)
        self.assertEqual(len(messages), 1, "sent once")
        self.assertIn("(Logged 4 times.)", messages[0]["body"])
        channel = {"uuid": CHANNEL, "events": ["syslog"], "summaryEvents": ["syslog"]}
        recent = summary.add_events({}, channel, messages)["recent"]
        self.assertEqual([(r["time"], r["count"]) for r in recent[:2]], [(1791797421, 1), (1791797491, 2)],
                         "at the times logged, the same second together")
        self.assertGreaterEqual(recent[2]["time"], before, "a time it cannot read is when it was read")

    # from core 26.7.9, syslog-ng writes a message logged again within 30 s once, then this
    REPEATS = b"Last message '%s' repeated %d times, suppressed by syslog-ng on fw.example"

    def repeats(self, prog, text, count):
        line = self.LINE.format(pri=10, prog=prog, text="{}").encode()
        with open(os.path.join(self.folder, "system", f"system_{self.day}.log"), "ab") as handle:
            handle.write(line.replace(b"{}", self.REPEATS % (text.encode()[:20], count)))

    def test_a_repeat_syslog_ng_suppressed_counts_with_its_message(self):
        self.write("system", [])
        config = {"general": {}}
        state, _ = notify.check_syslog(config, None)
        self.write("system", [self.LINE.format(pri=10, prog="kernel", text="disk ada0 sector 5 ä failing")])
        self.repeats("kernel", "disk ada0 sector 5 ä failing", 4)  # cut inside the ä
        state, messages = notify.check_syslog(config, state)
        self.assertEqual([m["title"] for m in messages], ["kernel: disk ada0 sector 5 ä failing"])
        self.assertIn("(Logged 5 times.)", messages[0]["body"])
        self.repeats("kernel", "disk ada0 sector 5 ä failing", 2)
        _, messages = notify.check_syslog(config, state)
        self.assertEqual([(m["title"], m.get("quiet"), m["count"]) for m in messages],
                         [("kernel: disk ada0 sector 5 ä failing", True, 2)], "in a later check, held with it")

    def test_a_repeat_is_of_the_line_before_it(self):
        self.write("system", [])
        config = {"general": {}}
        state, _ = notify.check_syslog(config, None)
        self.write("system", [self.LINE.format(pri=10, prog="configd.py", text=f"action allowed firmware.{a}")
                              for a in ("check", "status")])
        self.repeats("configd.py", "action allowed firmware.status", 999999999)
        _, messages = notify.check_syslog(config, state)
        self.assertEqual(sorted((m["title"], m["count"]) for m in messages),
                         [("configd.py: action allowed firmware.check", 1),
                          ("configd.py: action allowed firmware.status", 1000000000)])

    def test_a_repeat_of_a_message_before_the_log_was_read_is_left_out(self):
        self.write("system", [self.LINE.format(pri=10, prog="kernel", text="disk failing")])
        config = {"general": {}}
        state, _ = notify.check_syslog(config, None)
        self.repeats("kernel", "disk failing", 4)
        _, messages = notify.check_syslog(config, state)
        self.assertEqual(messages, [])

    def test_the_not_checked_note_is_held(self):
        self.write("system", [])
        config = {"general": {}}
        state, _ = notify.check_syslog(config, None)
        saved = notify.LOG_LINES
        notify.LOG_LINES = 1
        try:
            notes = []
            for _ in range(2):
                self.write("system", [self.LINE.format(pri=10, prog="kernel", text=f"disk {i}") for i in range(3)])
                state, messages = notify.check_syslog(config, state)
                notes.append([m["title"] for m in messages if m.get("note")])
        finally:
            notify.LOG_LINES = saved
        self.assertEqual(notes, [["Some log messages were not checked"], []], "once an hour, like the messages")

    def test_error_level(self):
        self.write("system", [])
        config = {"general": {"logSeverity": "3"}}
        state, _ = notify.check_syslog(config, None)
        self.write("system", [self.LINE.format(pri=11, prog="unbound", text="error now")])
        _, messages = notify.check_syslog(config, state)
        self.assertEqual([m["type"] for m in messages], ["warning"])


class MonitFilter(unittest.TestCase):
    def test_a_deleted_service_matches_no_alert(self):
        # settings.php names a service deleted in Monit by its ID, so the filter is kept, matching nothing
        alert = {"event": "monit", "service": "nginx"}
        self.assertFalse(notify.monit_allowed({"monit": ["a1111111-2222-4333-8444-555555555555"]}, alert))
        self.assertTrue(notify.monit_allowed({"monit": ["nginx"]}, alert))
        self.assertTrue(notify.monit_allowed({"monit": []}, alert), "no filter")
        settings = open(os.path.join(SCRIPTS, "settings.php")).read()
        self.assertIn("$services[$ref] ?? $ref", settings)


class SummaryFacts(unittest.TestCase):
    def test_top_details_are_tallied_and_listed(self):
        channel = {"uuid": CHANNEL, "summary": "daily", "summaryEvents": ["ids", "vpn"], "summarySections": []}
        found = [summary.message("ids", "warning", "ET SCAN", "", {"signature": "ET SCAN", "source": "198.51.100.4"}),
                 summary.message("ids", "warning", "ET SCAN", "", {"signature": "ET SCAN", "source": "203.0.113.9"}),
                 summary.message("vpn", "warning", "wg is stale", "", {"peer": "WireGuard wg0 abc: stale"}),
                 summary.message("auth", "warning", "Failed login", "", {"outcome": "Failed"})]
        period = summary.add_events({"since": 0, "schedule": "daily"}, channel, found)
        self.assertEqual(period["facts"]["ids"]["signature"], {"ET SCAN": 2})
        self.assertNotIn("auth", period["facts"], "only the channel's summary events")
        item = summary.build_summary({"eventLabels": {}, "hostname": "fw.example"}, channel, period, 100)
        rows = {part["title"]: part["rows"] for part in item["report"]["sections"]}
        self.assertEqual(rows["Intrusion detection: top signatures"], [["ET SCAN", "2"]])
        self.assertIn("Intrusion detection: top sources", rows)
        self.assertEqual(rows["VPN peers"], [["WireGuard wg0 abc: stale", "1"]])
        self.assertTrue(item["body"].startswith("fw.example · "), "the host name says which firewall")

    def test_pies_color_their_rows(self):
        saved = summary.configctl_json
        summary.configctl_json = lambda *a: [{"id": f"r{i}", "descr": f"Rule {i}"} for i in range(7)]
        try:
            channel = {"uuid": CHANNEL, "summary": "daily", "summaryEvents": [], "summarySections": ["firewall", "traffic"]}
            totals = {"if a in_pass bytes": 300, "if b in_pass bytes": 100, "if a in_block packets": 5}
            totals.update({f"rule r{i}": 100 - i for i in range(7)})
            item = summary.build_summary({"interfaces": {"a": "WAN", "b": "LAN"}}, channel,
                                        {"since": 0, "schedule": "daily", "totals": totals}, 100)
        finally:
            summary.configctl_json = saved
        parts = {part["title"]: part for part in item["report"]["sections"]}
        self.assertNotIn("pie", parts["Firewall blocks"], "one interface is not a pie")
        rules = parts["Block rules matched most"]
        self.assertEqual(rules["rows"][-1], ["Other rules", "189"])
        self.assertEqual(rules["swatches"][-1], chart.PIE_OTHER)
        self.assertEqual([v for v, _ in rules["pie"]["slices"]], [100, 99, 98, 97, 96, 189])
        self.assertEqual(parts["Traffic"]["pie"]["slices"], [[300, chart.PIE_COLORS[0]], [100, chart.PIE_COLORS[1]]])
        body = summary.summary_html(item["report"], {"pie-traffic.png": {"path": "/x", "legend": []}})
        self.assertIn('<img src="cid:pie-traffic.png"', body)
        self.assertIn(f'<span style="color:{chart.PIE_COLORS[1]}">&#9632;</span>&nbsp;LAN', body)
        image = chart.donut_png([(3, "#4e79a7"), (1, "#bab0ac")])
        self.assertEqual(chart.struct.unpack(">II", image[16:24]), (chart.PIE_SIZE, chart.PIE_SIZE))

    def test_each_channel_gets_its_own_pie(self):
        summary.GRAPHS.clear()
        saved = summary.draw_graph
        summary.draw_graph = lambda spec, directory: {"path": os.path.join(directory, spec["name"]), "legend": []}
        try:
            one = summary.drawn_graph({"kind": "pie", "name": "pie-traffic.png", "slices": [[3, "#4e79a7"], [1, "#f28e2b"]],
                                       "start": 0, "end": 1, "title": "Traffic"})
            two = summary.drawn_graph({"kind": "pie", "name": "pie-traffic.png", "slices": [[1, "#4e79a7"], [1, "#f28e2b"]],
                                       "start": 0, "end": 1, "title": "Traffic"})
        finally:
            summary.draw_graph = saved
            summary.GRAPHS.clear()
        self.assertNotEqual(one["path"], two["path"])

    def test_addresses_are_not_figures(self):
        report = {"title": "t", "span": "s", "sections": [
            {"title": "Logins: top sources", "head": ["Source", "Count"], "rows": [["198.51.100.4", "3"]],
             "graphs": []},
            {"title": "Traffic", "head": ["Interface", "In"], "rows": [["WAN", "2.5 MB"]], "graphs": []}]}
        body = summary.summary_html(report, {})
        self.assertIn('text-align:left">198.51.100.4', body)
        self.assertIn('text-align:right">2.5 MB', body)

    def test_wireguard_as_core_names_it(self):
        now = int(notify.time.time())
        saved = notify.configctl_json
        records = [{"type": "peer", "if": "wg0", "public-key": "a" * 44, "latest-handshake": now - 30},
                   {"type": "peer", "if": "wg0", "public-key": "b" * 44, "latest-handshake": now - 900},
                   {"type": "peer", "if": "wg0", "public-key": "c" * 44, "latest-handshake": 0}]
        notify.configctl_json = lambda *a: {"records": records} if a[0] == "wireguard" else {}
        try:
            before = {f"WireGuard wg0 {k * 12}": "down" for k in "abc"}
            state, messages = notify.check_vpn({}, before)
        finally:
            notify.configctl_json = saved
        self.assertEqual(sorted(state.values()), ["offline", "online", "stale"])
        self.assertEqual([m["title"] for m in messages], [f"WireGuard wg0 {'a' * 12} is online"],
                         "down as recorded before 1.4 covered both stale and never connected")

    def test_a_peer_first_seen_down_is_a_baseline(self):
        now = int(notify.time.time())
        saved = notify.configctl_json
        records = [{"type": "peer", "if": "wg0", "public-key": "a" * 44, "latest-handshake": now - 30},
                   {"type": "peer", "if": "wg0", "public-key": "b" * 44, "latest-handshake": 0}]
        notify.configctl_json = lambda *a: {"records": records} if a[0] == "wireguard" else {}
        try:
            state, messages = notify.check_vpn({}, {f"WireGuard wg0 {'c' * 12}": "online"})
        finally:
            notify.configctl_json = saved
        self.assertEqual([m["title"] for m in messages],
                         [f"WireGuard wg0 {'a' * 12} is online", f"WireGuard wg0 {'c' * 12} is offline"],
                         "one first seen up has just connected; one first seen down is only recorded")
        self.assertEqual(state[f"WireGuard wg0 {'b' * 12}"], "offline")

    def test_an_unread_vpn_status_is_not_everyone_gone(self):
        saved = notify.configctl_json
        before = {"WireGuard wg0 aaaaaaaaaaaa": "online", "OpenVPN client 1": "up",
                  "OpenVPN server 2 alice": "up"}
        try:
            for failed in ("wireguard", "openvpn"):
                notify.configctl_json = lambda *a, failed=failed: None if a[0] == failed else {}
                state, messages = notify.check_vpn({}, before)
                self.assertEqual({k: v for k, v in state.items() if failed in k.lower()},
                                 {k: v for k, v in before.items() if failed in k.lower()}, failed)
                self.assertFalse([m for m in messages if failed in m["title"].lower()], failed)
        finally:
            notify.configctl_json = saved


class Services(unittest.TestCase):
    PATCHED = ("service_states", "carp_states", "booting_or_updating", "is_carp_backup", "time", "SERVICE_READ")

    def setUp(self):
        self.saved = {name: getattr(notify, name) for name in self.PATCHED}
        notify.SERVICE_READ = 0  # a read each check; how often they come is tested on its own
        self.folder = tempfile.mkdtemp()
        self.now, self.uptime, self.carp, self.busy, self.backup = 1_790_000_000, 100_000.0, [], False, False
        self.services = [["unbound/", "Unbound DNS", True]]
        notify.service_states = lambda: [tuple(x) for x in self.services]
        notify.carp_states = lambda: self.carp
        notify.booting_or_updating = lambda: self.busy
        notify.is_carp_backup = lambda config, unknown=True: self.backup
        notify.time = type("Clock", (), {"time": lambda _=None: self.now, "monotonic": lambda _=None: self.uptime,
                                         "strftime": time_module.strftime, "localtime": time_module.localtime})()

    def tearDown(self):
        for name, value in self.saved.items():
            setattr(notify, name, value)
        shutil.rmtree(self.folder)

    def run_checks(self, state, minutes, running=False):
        """Checks a minute apart with Unbound running or not: (state, messages)."""
        self.services[0][2] = running
        found = []
        for _ in range(minutes):
            self.now += 60
            self.uptime += 60
            state, messages = notify.check_service({}, state)
            found += messages
        return state, found

    def titles(self, messages):
        return [m["title"] for m in messages]

    def reboot(self):
        self.uptime = 30.0

    def test_read_every_other_check_and_still_reported_in_time(self):
        notify.SERVICE_READ = self.saved["SERVICE_READ"]
        reads = []
        listed = notify.service_states
        notify.service_states = lambda: reads.append(self.uptime) or listed()
        state, _ = notify.check_service({}, None)
        state, _ = self.run_checks(state, 6, running=True)
        self.assertEqual(len(reads), 4, "every other check a minute apart")
        reads.clear()
        for step in (60.2, 59.7) * 3:  # cron starts a check a little early or late
            self.now += step
            self.uptime += step
            state, _ = notify.check_service({}, state)
        self.assertEqual(len(reads), 3, "still every other check")
        # while a stop is open, every check reads, so its end is seen within a minute
        self.services[0][2] = False
        while not reads or not state["services"].get("unbound/", {}).get("down"):
            state, _ = self.run_checks(state, 1)
        reads.clear()
        state, _ = self.run_checks(state, 3)
        self.assertEqual(len(reads), 3, "every check while stopped")
        found = []
        while not found:
            state, found = self.run_checks(state, 1)
        self.assertTrue(found[0]["body"].endswith(" or earlier."), "first seen up to 2 minutes after it stopped")
        state, found = self.run_checks(state, 1, running=True)
        self.assertEqual(self.titles(found), ["Unbound DNS is running again"], "a minute after it is back")
        for late in range(2):  # stopped just before a read, and just after one
            self.services[0][2] = True
            state, _ = self.run_checks(state, 2 + late, running=True)
            stopped, found = self.uptime, []
            while not found:
                state, found = self.run_checks(state, 1)
            self.assertIn(self.uptime - stopped, range(240, 361), f"reported {self.uptime - stopped:.0f}s after")
            state, _ = self.run_checks(state, 3, running=True)

    def test_a_check_between_minutes_keeps_the_reads_in_step(self):
        # e.g. a gateway alarm: its read must not push the next ones later
        notify.SERVICE_READ = self.saved["SERVICE_READ"]
        reads = []
        listed = notify.service_states
        notify.service_states = lambda: reads.append(self.uptime) or listed()
        self.now -= self.now % 60
        state, _ = notify.check_service({}, None)
        state, _ = self.run_checks(state, 4, running=True)
        for offset in range(5, 60, 5):
            begin = dict(now=self.now, uptime=self.uptime)
            self.now += offset
            self.uptime += offset
            between, _ = notify.check_service({}, state)
            self.services[0][2] = False  # stopped just after it
            stopped, found, checked = self.uptime, [], between
            self.now, self.uptime = begin["now"], begin["uptime"]
            while not found:
                checked, found = self.run_checks(checked, 1)
            self.assertIn(self.uptime - stopped, range(240, 361), f"{offset}s in: reported {self.uptime - stopped:.0f}s after")
            seen = checked["services"]["unbound/"]["down"]
            gap = seen - max(r for r in reads if r < seen)
            checked, found = self.run_checks(checked, 1, running=True)
            # first seen over a minute and a half after the read before: timed from then, so at least
            self.assertEqual(found[0]["body"].startswith("Stopped for at least "), gap > 90, (gap, found[0]["body"]))
            self.services[0][2] = True

    def test_stopped_past_the_hold_and_back(self):
        state, messages = notify.check_service({}, None)
        self.assertEqual(messages, [], "the first sight only records")
        state, messages = self.run_checks(state, 1)
        state, more = self.run_checks(state, 1, running=True)
        self.assertEqual(messages + more, [], "a restart between checks")
        state, messages = self.run_checks(state, 4)
        self.assertEqual(messages, [], "within the hold")
        state, messages = self.run_checks(state, 3)
        self.assertEqual(self.titles(messages), ["Unbound DNS has stopped"], "once, past the hold")
        state, messages = self.run_checks(state, 1, running=True)
        self.assertEqual(self.titles(messages), ["Unbound DNS is running again"])
        self.assertTrue(messages[0].get("note"), "its end is sent, not counted as another stop")

    def test_first_sight_is_not_a_boot(self):
        self.services[0][2] = False
        state, _ = notify.check_service({}, None)
        state, messages = self.run_checks(state, 6)
        self.assertEqual(self.titles(messages), ["Unbound DNS has stopped"])
        self.assertTrue(messages[0]["body"].endswith(" or earlier."), "stopped before it was first seen")

    def test_the_hold_runs_on_uptime(self):
        state, _ = notify.check_service({}, None)
        state, _ = self.run_checks(state, 1)
        self.now += 7200  # stepped by NTP
        state, messages = self.run_checks(state, 1)
        self.assertEqual(messages, [], "a clock step does not end the hold")
        state, messages = self.run_checks(state, 4)
        self.assertEqual(self.titles(messages), ["Unbound DNS has stopped"])

    def test_after_a_reboot(self):
        state, _ = notify.check_service({}, None)
        state, messages = self.run_checks(state, 20)
        self.assertEqual(self.titles(messages), ["Unbound DNS has stopped"])
        self.reboot()
        state, messages = self.run_checks(state, 10)
        self.assertEqual(messages, [], "reported before the reboot, so not again")
        state, messages = self.run_checks(state, 1, running=True)
        self.assertEqual(self.titles(messages), ["Unbound DNS is running again"], "its end still comes")
        state, _ = self.run_checks(state, 1)
        self.reboot()
        state, messages = self.run_checks(state, 1)
        self.assertEqual(messages, [], "a reboot only records")
        state, messages = self.run_checks(state, 6)
        self.assertEqual(self.titles(messages), ["Unbound DNS is not running after boot"])

    def test_gone_from_one_read_is_not_closed(self):
        state, _ = notify.check_service({}, None)
        state, messages = self.run_checks(state, 7)
        self.assertEqual(self.titles(messages), ["Unbound DNS has stopped"])
        self.services.append(["dhcpd/", "DHCP", True])
        unbound = self.services.pop(0)
        state, messages = self.run_checks(state, 1, running=True)
        self.assertEqual(messages, [], "one read without it")
        self.services.insert(0, unbound)
        state, messages = self.run_checks(state, 7)
        self.assertEqual(messages, [], "still the stop already reported")
        self.services.pop(0)
        state, messages = self.run_checks(state, 2, running=True)
        self.assertEqual(self.titles(messages), ["Unbound DNS is no longer listed"])

    def test_running_after_boot_then_stopped(self):
        state, _ = notify.check_service({}, None)
        self.reboot()
        state, _ = self.run_checks(state, 2, running=True)
        state, messages = self.run_checks(state, 7)
        self.assertEqual(self.titles(messages), ["Unbound DNS has stopped"], "seen running since boot")

    def test_an_end_on_a_standby_is_sent(self):
        state, _ = notify.check_service({}, None)
        state, messages = self.run_checks(state, 7)
        self.assertEqual(self.titles(messages), ["Unbound DNS has stopped"])
        self.carp = ["BACKUP"]  # failed over; CARP master only is off, so this node still sends
        state, messages = self.run_checks(state, 1, running=True)
        self.assertEqual(self.titles(messages), ["Unbound DNS is running again"], "not held for the next promotion")
        state, messages = self.run_checks(state, 10)
        self.assertEqual(messages, [], "a standby reports no stop")

    def test_no_state_soon_after_boot_is_not_a_recent_check(self):
        self.uptime = 600.0
        self.services[0][2] = False
        state, _ = notify.check_service({}, None)
        self.assertTrue(state["services"]["unbound/"]["late"], "when it stopped is not known")

    def test_a_pause_times_a_stop_again(self):
        state, _ = notify.check_service({}, None)
        state, _ = self.run_checks(state, 1)
        self.now, self.uptime = self.now + 7200, self.uptime + 7200  # checks paused, no reboot
        state, messages = self.run_checks(state, 1)
        self.assertEqual(messages, [], "not long past its hold on one sight")
        state, messages = self.run_checks(state, 5)
        self.assertEqual(self.titles(messages), ["Unbound DNS has stopped"])
        self.assertTrue(messages[0]["body"].endswith(" or earlier."), "when it stopped is not known")

    def test_held_back_by_firmware_and_carp(self):
        state, _ = notify.check_service({}, None)
        self.busy = True
        state, messages = self.run_checks(state, 20)
        self.busy = False
        state, more = self.run_checks(state, 3)
        self.assertEqual(messages + more, [], "the hold starts over after an update")
        self.carp = ["MASTER"]
        state, messages = self.run_checks(state, 4)
        self.assertEqual(messages, [], "a role change holds reports back")
        state, messages = self.run_checks(state, 2)
        self.assertEqual(self.titles(messages), ["Unbound DNS has stopped"])
        at = state["services"]["unbound/"]["at"]
        self.busy = True
        self.carp = ["MASTER", "INIT"]
        state, _ = self.run_checks(state, 2)
        self.busy = False
        self.assertEqual((state["services"]["unbound/"]["at"], state["role"]), (at, "master"),
                         "once reported, how long is kept; a flapping address is no change of role")

    def test_quiet_on_a_standby(self):
        self.carp = ["BACKUP"]
        state, _ = notify.check_service({}, None)
        state, messages = self.run_checks(state, 20)
        self.assertEqual(messages, [], "a standby stops some services with its role")
        state, messages = self.run_checks(state, 1, running=True)
        self.assertEqual(messages, [], "so nothing to say it is back")
        self.carp = ["INIT"]
        state, _ = notify.check_service({}, None)
        state, messages = self.run_checks(state, 7)
        self.assertEqual(self.titles(messages), ["Unbound DNS has stopped"], "INIT alone is no standby")

    def test_a_five_minute_interval(self):
        state, _ = notify.check_service({}, None)
        self.services[0][2] = False
        self.now, self.uptime = self.now + 300, self.uptime + 300.9  # a slow service list
        state, _ = notify.check_service({}, state)
        self.now, self.uptime = self.now + 300, self.uptime + 299.5
        state, messages = notify.check_service({}, state)
        self.assertEqual(self.titles(messages), ["Unbound DNS has stopped"], "on the second check, not the third")

    def test_firmware_keeps_the_stop_time(self):
        state, _ = notify.check_service({}, None)
        state, _ = self.run_checks(state, 3)
        self.busy = True
        state, _ = self.run_checks(state, 1)
        self.busy = False
        state, messages = self.run_checks(state, 5)
        self.assertEqual(self.titles(messages), ["Unbound DNS has stopped"], "the hold started over")
        self.assertEqual(messages[0]["body"], f"Stopped since {notify.clock(self.now - 480)}.", "the stop kept its time")

    def test_not_asked_while_all_run(self):
        asked = []
        notify.booting_or_updating = lambda: asked.append(1) or False
        state, _ = notify.check_service({}, None)
        self.run_checks(state, 3, running=True)
        self.assertEqual(asked, [], "only asked while a stop is timed")

    def test_back_and_down_again_while_silent(self):
        state, _ = notify.check_service({}, None)
        state, _ = self.run_checks(state, 7)
        self.backup = True
        state, _ = self.run_checks(state, 10, running=True)
        state, messages = self.run_checks(state, 20)
        self.assertEqual(messages, [], "silent")
        self.backup = False
        state, messages = self.run_checks(state, 1)
        self.assertEqual([(m["title"], m["body"][:15]) for m in messages],
                         [("Unbound DNS is running again", "Stopped for 7m."), ("Unbound DNS has stopped", "Stopped since 2")],
                         "the first stop ends as it did, then the second, long past its hold, is its own")

    def test_an_end_kept_while_silent_reads_as_before(self):
        # a stop first seen late ends "at least"; the end is kept as release 1.5 kept it, so it can still read it
        state, _ = notify.check_service({}, None)
        self.now += 300
        self.uptime += 300  # no check for five minutes
        state, _ = self.run_checks(state, 7)
        self.backup = True
        state, _ = self.run_checks(state, 2, running=True)
        self.assertEqual([len(end) for end in state["ended"].values()], [2])
        self.assertEqual(state["late"], ["unbound/"])
        self.backup = False
        state, messages = self.run_checks(state, 1, running=True)
        self.assertEqual([m["body"] for m in messages], ["Stopped for at least 7m."])
        self.assertEqual((state["ended"], state["late"]), ({}, []))

    def test_an_end_held_is_sent_at_the_next_check(self):
        notify.SERVICE_READ = self.saved["SERVICE_READ"]
        state = {"role": "", "hold": 0.0, "uptime": self.uptime, "services": {"unbound/": {"running": True}},
                 "ended": {"unbound/": ["Unbound DNS", 420]}}
        self.now += 60 - self.now % 60 + 60 * (round(self.now / 60) % 2 == 0)  # an odd minute
        self.uptime += 30
        _, messages = notify.check_service({}, state)
        self.assertEqual(self.titles(messages), ["Unbound DNS is running again"])

    def test_an_end_kept_across_a_reboot(self):
        state, _ = notify.check_service({}, None)
        state, _ = self.run_checks(state, 7)
        self.backup = True
        state, _ = self.run_checks(state, 3, running=True)
        self.reboot()
        state, messages = self.run_checks(state, 2, running=True)
        self.assertEqual(messages, [], "still silent")
        self.backup = False
        state, messages = self.run_checks(state, 1, running=True)
        self.assertEqual([(m["title"], m["body"]) for m in messages], [("Unbound DNS is running again", "Stopped for 7m.")])

    def test_old_state_is_kept(self):
        folder = tempfile.mkdtemp()
        saved = notify.STATE
        try:
            notify.STATE = os.path.join(folder, "state.json")
            with open(notify.STATE, "w") as handle:
                json.dump({"stamp": 0, "service": {"services": {}}, "gateway": {}}, handle)
            self.assertEqual(notify.fresh_state(), {"service": {"services": {}}}, "what it sends later still wants it")
        finally:
            notify.STATE = saved
            shutil.rmtree(folder)

    def test_unlisted_while_silent(self):
        state, _ = notify.check_service({}, None)
        state, _ = self.run_checks(state, 7)
        self.backup = True
        notify.service_states = lambda: [("dhcpd/", "DHCP", True)]
        state, messages = notify.check_service({}, state)
        self.assertEqual((messages, state["services"]["unbound/"]["reported"]), ([], True), "kept until it can be said")
        self.backup = False
        state, messages = notify.check_service({}, state)
        self.assertEqual(messages, [], "one read without it")
        state, messages = notify.check_service({}, state)
        self.assertEqual(self.titles(messages), ["Unbound DNS is no longer listed"])

    def test_times_from_uptime(self):
        state, _ = notify.check_service({}, None)
        state, _ = self.run_checks(state, 7)
        self.now -= 86400  # stepped back a day
        state, messages = self.run_checks(state, 1, running=True)
        self.assertEqual(messages[0]["body"], "Stopped for 7m.", "not moved by the clock")

    def test_nothing_marked_while_not_sent(self):
        state, _ = notify.check_service({}, None)
        state, messages = self.run_checks(state, 7)
        self.assertEqual(self.titles(messages), ["Unbound DNS has stopped"])
        self.backup = True  # CARP master only, and now the backup: what it finds is not sent
        state, messages = self.run_checks(state, 2, running=True)
        self.assertEqual(messages, [], "silent")
        self.backup = False
        state, messages = self.run_checks(state, 1, running=True)
        self.assertEqual(self.titles(messages), ["Unbound DNS is running again"], "its end when sending again")
        self.backup = True
        state, messages = self.run_checks(state, 10)
        self.assertEqual((messages, state["services"]["unbound/"].get("reported")), ([], None),
                         "a stop found while silent is not marked sent")

    def test_removed_after_its_stop(self):
        state, _ = notify.check_service({}, None)
        state, _ = self.run_checks(state, 7)
        notify.service_states = lambda: [("dhcpd/", "DHCP", True)]
        state, messages = notify.check_service({}, state)
        self.assertEqual(messages, [], "one read without it")
        state, messages = notify.check_service({}, state)
        self.assertEqual(self.titles(messages), ["Unbound DNS is no longer listed"], "not left open")
        self.assertTrue(messages[0].get("note"))
        state, messages = notify.check_service({}, state)
        self.assertEqual(messages, [], "said once")

    def test_unread_or_gone(self):
        state, _ = notify.check_service({}, None)
        state, _ = self.run_checks(state, 3)
        notify.service_states = lambda: None
        self.assertEqual(notify.check_service({}, state), (state, []), "an unread list changes nothing")
        notify.service_states = lambda: []
        self.assertEqual(notify.check_service({}, state), (state, []), "nor an empty one")
        notify.service_states = lambda: [("dhcpd/", "DHCP", True)]
        state, messages = notify.check_service({}, state)
        self.assertEqual((list(state["services"]), messages), (["dhcpd/"], []), "disabled before it was reported: no word")

    def test_the_widget_rules(self):
        saved = common.configctl_json
        try:
            for answer, expected in [({}, []), (None, None), ([
                    {"name": "openvpn", "id": "1", "description": "OpenVPN client", "status": "openvpn is not running."},
                    {"name": "pf", "description": "Packet Filter", "nocheck": True, "status": "pf is running."},
                    {"name": "x", "description": "X", "status": "x is running."},
                    {"name": "x", "description": "X", "status": "x is not running."}],
                    [("openvpn/1", "OpenVPN client", False), ("x/", "X", True), ("x/#2", "X", False)])]:
                common.service_states.cache_clear()
                common.configctl_json = lambda *a, answer=answer: answer
                self.assertEqual(common.service_states(), expected, answer)
        finally:
            common.configctl_json = saved
            common.service_states.cache_clear()


class Hardening(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.saved = {name: getattr(notify, name) for name in ("STATE", "load_config", "interfaces", "is_carp_backup",
                                                               "update_summaries", "COLLECTORS")}
        notify.STATE = os.path.join(self.folder, "state.json")
        notify.load_config = lambda: {"general": {"enabled": "1"}, "channels": [
            {"uuid": CHANNEL, "enabled": "1", "events": [], "summary": "daily", "summaryEvents": [], "summarySections": []}],
            "hostname": "fw"}
        notify.COLLECTORS = ()

    def tearDown(self):
        for name, value in self.saved.items():
            setattr(notify, name, value)
        shutil.rmtree(self.folder)

    def test_the_status_names_events(self):
        notify.load_config = lambda: {"general": {"enabled": "1"}, "eventLabels": {"gateway": "Gateway status"},
                                      "channels": [{"uuid": CHANNEL, "enabled": "1", "url": "json://a/b",
                                                    "events": ["gateway", "carp"], "summary": "none"}]}
        self.assertEqual(notify.run_status()["events"], ["Gateway status", "carp"], "a label where there is one")

    def test_the_status_lists_what_the_next_check_sends(self):
        now = int(time_module.time())
        notify.load_config = lambda: {"general": {"enabled": "1"}, "channels": [
            {"uuid": CHANNEL, "enabled": "1", "description": "Discord", "events": ["config"], "summary": "none"},
            {"uuid": "off", "enabled": "0", "description": "Off", "events": ["config"], "summary": "none"}]}
        notify.save_state({"queue": [
            {"uuid": CHANNEL, "title": "due", "event": "config", "time": now - 200, "tries": 2, "retry": now + 10},
            {"uuid": CHANNEL, "title": "later", "event": "config", "time": now - 200, "tries": 3, "retry": now + 300},
            {"uuid": "off", "title": "disabled", "event": "config", "time": now, "retry": now},
            {"uuid": "gone", "title": "deleted", "event": "config", "time": now, "retry": now}]})
        from unittest import mock
        with mock.patch.object(notify.time, "time", return_value=now + 0.9):  # the same second as now
            queued = notify.run_status()["queued"]
        self.assertEqual([(q["title"], q["channel"], q["retry_in"]) for q in queued],
                         [("due", "Discord", "at the next check"), ("later", "Discord", "5m")],
                         "one due a moment after a check is taken by it; a channel gone is dropped")

    def test_a_held_lock_is_answered(self):
        import fcntl
        saved = notify.LOCK
        notify.LOCK = os.path.join(self.folder, "lock")
        try:
            with open(notify.LOCK, "a") as held:
                fcntl.flock(held, fcntl.LOCK_EX)
                self.assertIsNone(notify.with_lock(0.6, lambda: "ran"), "a check holds it")
            self.assertEqual(notify.with_lock(0.6, lambda: "ran"), "ran")
        finally:
            notify.LOCK = saved

    def test_a_standby_keeps_periods_until_due(self):
        now = int(notify.time.time())
        boundary = summary.last_boundary(now, "daily", 7, 1)
        periods = {CHANNEL: {"since": boundary + 1, "schedule": "daily"}}  # started after the last summary
        notify.save_state({"stamp": now, "summary": {"sampled": now, "channels": dict(periods)}})
        notify.interfaces = lambda: {}
        notify.is_carp_backup = lambda config, unknown=True: True
        notify.update_summaries = lambda *a: self.fail("counters are not due yet")
        notify.run_check()
        self.assertEqual(notify.load_state()["summary"]["channels"], periods, "a brief flap loses nothing")
        notify.save_state({"stamp": now, "summary": {"sampled": now, "channels": {CHANNEL: {"since": boundary - 1,
                                                                                        "schedule": "daily"}}}})
        notify.run_check()
        self.assertEqual(notify.load_state()["summary"]["channels"], {}, "due while standby: starts again")

    def test_archive_pruned_once_a_channel_is_gone_twice(self):
        kept = []
        saved = notify.prune_archive
        notify.prune_archive = kept.append
        notify.interfaces = lambda: {}
        notify.is_carp_backup = lambda config, unknown=True: True
        try:
            notify.run_check()
            self.assertEqual(kept, [], "nothing to compare with yet")
            notify.load_config = lambda: {"general": {"enabled": "1"}, "channels": [], "hostname": "fw"}
            notify.run_check()
            notify.run_check()
        finally:
            notify.prune_archive = saved
        self.assertEqual(kept, [{CHANNEL}, set()], "one read without it keeps its reports")

    def test_no_interfaces_reading_leaves_the_state(self):
        notify.save_state({"stamp": 1, "ids": {"inode": 5, "offset": 99}})
        notify.interfaces = lambda: None
        notify.run_check()
        self.assertEqual(notify.load_state(), {"stamp": 1, "ids": {"inode": 5, "offset": 99}},
                         "stamp stays the last good check, so a long outage still goes stale")

    def test_levels_survive_a_pause(self):
        notify.save_state({"stamp": 1, "gateway": {}, "status": {}, "certificate": {"items": {"cert:1": "9:expiring"}},
                           "firmware": {"key": "k"}})
        self.assertEqual(notify.fresh_state(), {"certificate": {"items": {"cert:1": "9:expiring"}}, "firmware": {"key": "k"}},
                         "transitions start afresh, but what was already told is not told again")

    def test_a_boot_is_not_continuous_with_the_check_before(self):
        notify.save_state({"stamp": int(notify.time.time()), "service": {"uptime": 100.0, "services": {}}})
        saved = notify.firmware_product, notify.send
        notify.firmware_product, notify.send = lambda: {}, lambda *a: []
        notify.is_carp_backup = lambda config, unknown=True: False
        try:
            notify.run_boot()
        finally:
            notify.firmware_product, notify.send = saved
        self.assertEqual(notify.load_state()["service"], {"services": {}}, "stops are timed afresh")

    def test_a_boot_after_services_were_never_read(self):
        # the first check found no services, so it kept nothing
        notify.save_state({"stamp": int(notify.time.time()), "service": None})
        saved = notify.firmware_product, notify.send
        sent = []
        notify.firmware_product, notify.send = lambda: {}, lambda *a: sent.append(a) or []
        notify.is_carp_backup = lambda config, unknown=True: False
        notify.load_config = lambda: {"general": {"enabled": "1"}, "channels": [], "hostname": "fw"}
        try:
            notify.run_boot()
        finally:
            notify.firmware_product, notify.send = saved
        self.assertEqual(len(sent), 1, "the startup notice still goes")

    def test_stale_state_files_go(self):
        stale = notify.STATE + ".123.tmp"
        open(stale, "w").close()
        os.utime(stale, (notify.time.time() - 7200,) * 2)
        notify.interfaces = lambda: {}
        notify.is_carp_backup = lambda config, unknown=True: True
        notify.update_summaries = lambda *a: ({}, [])
        notify.run_check()
        self.assertEqual(sorted(os.listdir(self.folder)), ["state.json"], "an interrupted write's leftover goes")

    def test_non_text_titles(self):
        self.assertEqual(notify.message("ids", "warning", None, "")["title"], "ids")
        self.assertEqual(notify.message("ids", "warning", 2019, "")["title"], "2019")

    def test_outside_text_pings_no_one_on_discord(self):
        text = "user @everyone from <@&123> <@456> a@b.example"
        from apprise.plugins.discord import USER_ROLE_DETECTION_RE
        self.assertEqual(USER_ROLE_DETECTION_RE.findall(common.quiet(text)), [], "nothing Apprise's Discord would ping")
        import apprise
        calls, original = [], apprise.Apprise.notify
        apprise.Apprise.notify = lambda this, **kw: calls.append(kw) or True
        try:
            notify.deliver({"uuid": CHANNEL, "url": "discord://1/abc"}, "t", text, "warning")
            notify.deliver({"uuid": CHANNEL, "url": "tgram://123456789:abcdefg_hijklmnop/1"}, "t", text, "warning")
        finally:
            apprise.Apprise.notify = original
        self.assertEqual([c["body"] for c in calls], [common.quiet(text), text], "only for Discord")
    def test_stale_temporary_files_go(self):
        os.makedirs(notify.KEY_DIR)
        for name, age in ((f"{CHANNEL}-template.1.tmp", 7200), (f"{CHANNEL}-template.2.tmp", 10)):
            path = os.path.join(notify.KEY_DIR, name)
            open(path, "w").close()
            os.utime(path, (notify.time.time() - age,) * 2)
        notify.prune_key_files([])
        self.assertEqual(os.listdir(notify.KEY_DIR), [f"{CHANNEL}-template.2.tmp"], "one still being written stays")

    def test_long_outside_text_is_cut(self):
        item = notify.message("syslog", "warning", "t" * 500, "b" * 9000, {"program": "p" * 500})
        self.assertEqual((len(item["title"]), len(item["body"]), len(item["facts"]["program"])),
                         (common.TITLE_MAX, common.BODY_MAX, common.FACT_MAX))
        self.assertTrue(item["body"].endswith("…"))

    def test_a_digest_fits_a_small_service(self):
        found = [dict(notify.message("ids", "warning", f"alert {i}", ""), uuid=CHANNEL) for i in range(137)]
        body = notify.digest(found, 5)[0]["body"].splitlines()
        self.assertEqual((len(body), body[-1]), (notify.DIGEST_LINES + 1, "- and 117 more"))
        found = [dict(notify.message("syslog", "warning", f"{i} " + "x" * 110, ""), uuid=CHANNEL) for i in range(30)]
        body = notify.digest(found, 5)[0]["body"]
        self.assertLess(len(body), 1024, "Pushover's limit")
        self.assertTrue(body.endswith(f"- and {30 - len(body.splitlines()) + 1} more"))

    def test_a_failed_configd_action_is_no_answer(self):
        saved = common.CONFIGCTL
        common.CONFIGCTL = os.path.join(self.folder, "configctl")
        with open(common.CONFIGCTL, "w") as handle:
            handle.write('#!/bin/sh\necho \'{"stale": true}\'\nexit 1\n')
        os.chmod(common.CONFIGCTL, 0o755)
        try:
            self.assertIsNone(common.configctl_json("interface", "gateways", "status"))
        finally:
            common.CONFIGCTL = saved


class Archive(unittest.TestCase):
    UUID = "0e3bfb1c-5c8e-4d1c-9a57-7b1f0c2d3e4f"
    REPORT = {"title": "Daily summary", "host": "fw", "span": "a to b", "sections": [
        {"title": "Events", "head": None, "rows": [["<b>x</b>"]], "graphs": []}]}

    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.saved = summary.REPORTS_DIR, notify.REPORTS_DIR, notify.load_config
        summary.REPORTS_DIR = notify.REPORTS_DIR = os.path.join(self.folder, "reports")
        notify.load_config = lambda: {"channels": [{"uuid": self.UUID, "description": "Mail"}]}

    def tearDown(self):
        summary.REPORTS_DIR, notify.REPORTS_DIR, notify.load_config = self.saved
        shutil.rmtree(self.folder)

    def test_kept_listed_and_opened(self):
        start = int(notify.time.mktime((2026, 9, 1, 7, 0, 0, 0, 0, -1)))
        for day in range(62):
            summary.archive_report(self.REPORT, self.UUID, "daily", start + day * 86400)
        listed = notify.run_reports()
        self.assertEqual(len(listed), summary.REPORTS_KEEP["daily"], "the oldest beyond the limit go")
        self.assertEqual((listed[0]["channel"], listed[0]["schedule"]), ("Mail", "Daily"))
        newest = notify.time.strftime("%Y%m%d-%H%M%S", notify.time.localtime(start + 61 * 86400))
        self.assertTrue(listed[0]["name"].endswith(f"-{newest}.html"), "newest first")
        page = notify.base64.b64decode(notify.run_report(listed[0]["name"])["payload"]).decode()
        self.assertIn("&lt;b&gt;x&lt;/b&gt;", page)
        self.assertEqual(os.stat(os.path.join(summary.REPORTS_DIR, listed[0]["name"])).st_mode & 0o777, 0o600)
        for second in range(12):
            summary.archive_report(self.REPORT, self.UUID, "daily", start + second, manual=True)
        listed = notify.run_reports()
        self.assertEqual(sum(r["schedule"] == "Daily (so far)" for r in listed), summary.REPORTS_MANUAL)
        self.assertEqual(sum(r["schedule"] == "Daily" for r in listed), summary.REPORTS_KEEP["daily"],
                         "sent by hand, they do not push out scheduled ones")

    def test_only_its_own_names_are_opened(self):
        for name in ("../state.json", "/etc/master.passwd", self.UUID + "-daily-20260927-0700.html/../x", ""):
            self.assertEqual(notify.run_report(name), {"status": "failed"}, name)

    def test_deleted_one_at_a_time(self):
        name = summary.archive_report(self.REPORT, self.UUID, "weekly", 0)
        for bad in ("../state.json", self.UUID + "-weekly-19700101-000000.html/../x", ""):
            self.assertEqual(notify.run_delete(bad), {"status": "failed"}, bad)
        self.assertEqual(notify.run_delete(name), {"status": "ok"})
        self.assertEqual(summary.archived_reports(), [])

    def test_a_deleted_channel_takes_its_reports(self):
        summary.archive_report(self.REPORT, self.UUID, "weekly", 0)
        other = "11111111-2222-3333-4444-555555555555"
        summary.archive_report(self.REPORT, other, "weekly", 60)
        summary.prune_archive({other})
        self.assertEqual([r["channel"] for r in summary.archived_reports()], [other])

    def test_a_failed_summary_by_hand_leaves_no_page(self):
        channel = {"uuid": self.UUID, "description": "Mail", "enabled": "1", "events": [], "summary": "daily",
                   "summaryEvents": [], "summarySections": []}
        saved = notify.load_config, notify.load_state, notify.deliver, notify.interfaces, notify.is_carp_backup
        notify.load_config = lambda: {"general": {"enabled": "1"}, "channels": [channel], "hostname": "fw"}
        notify.load_state = lambda: {"stamp": int(notify.time.time()),
                                     "summary": {"channels": {self.UUID: {"since": 0, "schedule": "daily"}}}}
        notify.deliver = lambda *a: self.delivered.append(a) or (False, "unreachable")
        self.delivered = []
        notify.interfaces = lambda: {}
        notify.is_carp_backup = lambda config, unknown=True: False
        try:
            self.assertEqual(notify.run_summary(self.UUID)["status"], "failed")
            self.assertEqual(len(self.delivered), 1, "delivery was tried")
            self.assertEqual(self.delivered[0][4]["title"], "Daily summary so far", "the page says so too")
            notify.load_state = lambda: {"stamp": int(notify.time.time()) - 900,
                                         "summary": {"channels": {self.UUID: {"since": 0, "schedule": "daily"}}}}
            self.assertIn("Checks have stopped", notify.run_summary(self.UUID)["message"], "stale figures refused")
            notify.load_state = lambda: {"stamp": int(notify.time.time()),
                                         "summary": {"channels": {self.UUID: {"since": 0, "schedule": "daily"}}}}
            notify.deliver = lambda *a: 1 / 0
            self.assertIn("could not be sent", notify.run_summary(self.UUID)["message"])
        finally:
            notify.load_config, notify.load_state, notify.deliver, notify.interfaces, notify.is_carp_backup = saved
        self.assertEqual(summary.archived_reports(), [])

    def test_a_summary_dropped_from_the_queue_takes_its_page(self):
        name = summary.archive_report(self.REPORT, self.UUID, "daily", 0)
        item = dict(notify.message("summary", "info", "Daily summary", "short"), uuid=self.UUID, report=self.REPORT,
                    archive=name)
        notify.send([{"uuid": self.UUID, "events": [], "summary": "none"}], "", [], [item])
        self.assertEqual(summary.archived_reports(), [], "its channel no longer has a summary")
        name = summary.archive_report(self.REPORT, self.UUID, "daily", 0)
        notify.send([], "", [], [dict(item, archive=name)])
        self.assertEqual(summary.archived_reports(), [], "its channel was disabled")

    def test_an_unsent_summary_leaves_the_archive(self):
        channel = {"uuid": self.UUID, "description": "Mail", "events": [], "summary": "daily"}
        item = notify.archived({"general": {}}, dict(notify.message("summary", "info", "Daily summary", "short"),
                                                     uuid=self.UUID, report=self.REPORT), "daily", 0)
        self.assertEqual(len(summary.archived_reports()), 1, "archived as built, for its link")
        saved = notify.deliver
        try:
            notify.deliver = lambda *a: (False, "unreachable")
            notify.send([channel], "", [], [dict(item, time=item["time"] - notify.RETRY_SECONDS - 1)])
        finally:
            notify.deliver = saved
        self.assertEqual(summary.archived_reports(), [], "given up on: never sent")

    def test_switching_off_takes_unsent_pages(self):
        name = summary.archive_report(self.REPORT, self.UUID, "daily", 0)
        saved = notify.STATE
        try:
            notify.STATE = os.path.join(self.folder, "state.json")
            notify.save_state({"stamp": 1, "queue": [dict(notify.message("summary", "info", "Daily summary", "s"),
                                                            uuid=self.UUID, archive=name)]})
            notify.load_config = lambda: {"general": {"enabled": "0"}, "channels": [], "hostname": ""}
            notify.run_check()
            self.assertFalse(os.path.exists(notify.STATE), "switched off: start afresh")
        finally:
            notify.STATE = saved
        self.assertEqual(summary.archived_reports(), [], "never sent")


if __name__ == "__main__":
    unittest.main()
