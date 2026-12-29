"""
Exercise FortiWeb collection and service evaluation without a Checkmk site.

Use simulated API responses to verify service discovery, states and metrics.
"""
from datetime import datetime, timezone
import json
from pathlib import Path
import runpy
import sys
from types import SimpleNamespace
import unittest
from unittest.mock import Mock, patch

ROOT = Path(__file__).resolve().parents[1] / "cmk_addons_plugins/fortiweb"
agent = runpy.run_path(str(ROOT / "libexec/agent_fortiweb"))
api = SimpleNamespace(
    AgentSection=SimpleNamespace, CheckPlugin=SimpleNamespace, Service=SimpleNamespace, HostLabel=Mock(side_effect=lambda k, v: (k, v)),
    State=SimpleNamespace(OK=0, WARN=1, CRIT=2, UNKNOWN=3), Result=SimpleNamespace,
    GetRateError=ValueError, get_rate=Mock(), get_value_store=Mock(return_value={}),
    Metric=Mock(), check_levels=Mock(return_value=[]), render=Mock(),
)
with patch.dict(sys.modules, {"cmk.agent_based.v2": api}):
    module = runpy.run_path(str(ROOT / "agent_based/fortiweb.py"))
    plugin = module["check_plugin_fortiweb"]
    parse = module["agent_section_fortiweb"].parse_function
    labels = module["agent_section_fortiweb"].host_label_function


class MonitoringTests(unittest.TestCase):
    def test_signature_age(self):
        """
        Check age boundaries and worst-state selection in a mixed signature inventory.

        Input:
            None.

        Output:
            None. Verifies thresholds, date handling and preservation of component details.

        """
        check = module["check_signatures"]
        today = datetime(2026, 12, 23).date()
        recent = ("GeoIP", "Signature version: 0044", "2026-12-23 09:30:00")
        old = ("Antivirus", "Engine version: 1", "2026-12-09")
        for date, state in (("2026-12-17", 0), ("2026-12-16", 1), ("2026-12-09", 2),
                            ("2026-12-24", 1), (None, 1), ("bad", 1), ("1969-12-31", 1)):
            result = check([recent, ("IPS", "Version: 2", date)], module["SIGNATURE_AGE"], today)
            self.assertEqual(result.state, state)
            self.assertIn("0044", result.details)
        mixed = [recent, old, ("IPS", "Version: 2", "2026-12-16")]
        result = check(mixed, module["SIGNATURE_AGE"], today)
        self.assertEqual(result.state, 2)
        self.assertIn("CRIT: Antivirus", result.summary)
        self.assertIn("WARN: IPS", result.summary)
        self.assertEqual(check(mixed, ("fixed", (15, 20)), today).state, 0)
        self.assertEqual(check(mixed, ("no_levels", None), today).state, 0)

    def test_collection(self):
        """
        Verify session and storage summaries, policy routing, pool discovery, field filtering and partial failures.

        Input:
            None.

        Output:
            None. Checks discovery without a separate operation mode service during a partial API failure.

        """
        responses = {
            "system/status.systemstatus": {"hostName": "lab", "vmLicense": "invalid"},
            "system/status.systemresource": {"cpu": 0, "mem": 52, "sessionCount": 0, "connCntPerSec": 0,
                                             "logDisk": "Available", "dbStatus": "Available"},
            "system/status.hastatus": {"cfg_sync_state": "Standalone"},
            "system/config.fortiguard": {"addon": {"is_valid": False, "expired": "1969-12-31"}},
            "system/certificate.local": [{"name": "unused", "q_ref": 0, "private": "secret"}],
            "cmdb/server-policy/policy": [{"name": "A & B", "deployment-mode": "server-pool",
                                          "vserver": "VIP", "server-pool": "web", "private": "secret"}],
            "policy/policystatus": [{"name": "A & B", "status": "enable", "sessionCount": 0,
                                     "connCntPerSec": 0, "client_rtt": 15, "server_rtt": 1, "app_response_time": 114}, {"name": "off", "status": "disable"}],
            "policy/policystatus.detail?policy_name=A+%26+B": [
                {"pool": "web", "ipDomainName": "example.org", "port": 443, "status": 0, "healthCheckStatus": "enable"}],
        }

        def get(path):
            """
            Return fixture responses and simulate a denied interface query.

            Input:
                path: Relative API request path.

            Output:
                Mock response dictionary or a permission error.

            """
            if path == "system/network.interface":
                raise PermissionError
            return {"results": responses[path]}

        data = agent["collect"](get)
        self.assertEqual(data["errors"], ["system/network.interface"])
        self.assertNotIn("secret", json.dumps(data))
        section = parse([[json.dumps(data)]])
        items = {s.item for s in plugin.discovery_function(section)}
        self.assertTrue(all(item.startswith("FortiWeb ") for item in items))
        self.assertEqual(items, {"FortiWeb System Summary", "FortiWeb System Version",
                                 "FortiWeb Uptime", "FortiWeb License VM", "FortiWeb API", "FortiWeb HA", "FortiWeb Resources",
                                 "FortiWeb Storage", "FortiWeb Sessions", "FortiWeb Policy A & B",
                                 "FortiWeb Backend A & B / web"})
        for item, expected in (("FortiWeb API", 1), ("FortiWeb HA", 0), ("FortiWeb License VM", 2),
                               ("FortiWeb Backend A & B / web", 2), ("missing", 3)):
            self.assertEqual(next(plugin.check_function(item, {}, section)).state, expected)

        for service, expected in (
            ("FortiWeb Sessions", ["Sessions: 0", "Connections/s: 0"]),
            ("FortiWeb Storage", ["Log disk: Available", "Database: Available"]),
        ):
            results = plugin.check_function(service, {}, section)
            self.assertEqual([r.summary for r in results if isinstance(r, SimpleNamespace)], expected)

        item = "FortiWeb Policy A & B"
        results = plugin.check_function(item, {}, section)
        self.assertEqual([r.summary for r in results if isinstance(r, SimpleNamespace)], [
            "Status: Enabled", "Deployment Mode: Server Pool", "Virtual Server: VIP", "Server Pool: web",
            "Sessions: 0", "Connections/s: 0", "Client RTT: 15", "Server RTT: 1", "Application response time: 114"])
        responses["cmdb/server-policy/policy"][0]["deployment-mode"] = "HTTP-content-routing"
        path = "cmdb/server-policy/policy/http-content-routing-list?mkey=A+%26+B"
        responses[path] = [{"content-routing-policy-name": name} for name in ("shop", "default")]
        section = parse([[json.dumps(agent["collect"](get))]])
        results = plugin.check_function(item, {}, section)
        summaries = [r.summary for r in results if isinstance(r, SimpleNamespace)]
        self.assertEqual(summaries[3], "HTTP Content Routing: shop, default")
        self.assertNotIn("Server Pool: web", summaries)
        del responses[path]
        data = agent["collect"](get)
        self.assertIn(path, data["errors"])
        self.assertEqual(data["backends"]["A & B"][0]["pool"], "web")

    def test_backend_pools(self):
        """
        Verify backend grouping, partial outage warnings, millisecond labels and unscaled metrics.

        Input:
            None.

        Output:
            None. Checks grouping, reported states without monitoring, aggregate metrics and incomplete data.

        """
        first = {"pool": "web", "ipDomainName": "10.43.102.10", "port": 443, "status": "1",
                 "healthCheckStatus": "enable", "sessionCount": 0, "server_rtt": 0, "app_response_time": 0}
        second = dict(first, ipDomainName="10.43.102.11", status=0, sessionCount=3, server_rtt=9, app_response_time=5)
        third = dict(first, ipDomainName="2001:db8::1", healthCheckStatus="disable", healthProbe="", sessionCount=2, server_rtt=4)
        data = {"system": {}, "errors": [], "backends": {
            "lab": [first, second, third, dict(first, pool="other")], "prod": [first]}}
        section = parse([[json.dumps(data)]])
        names = {s.item for s in plugin.discovery_function(section) if s.item.startswith("FortiWeb Backend")}
        self.assertEqual(names, {"FortiWeb Backend lab / web", "FortiWeb Backend lab / other",
                                 "FortiWeb Backend prod / web"})
        api.Metric.reset_mock()
        results = [r for r in plugin.check_function("FortiWeb Backend lab / web", {}, section)
                   if isinstance(r, SimpleNamespace)]
        self.assertEqual([r.state for r in results[:3]], [0, 1, 1])
        self.assertEqual(results[0].summary, "10.43.102.10:443 (Up, Health check: Enabled)")
        self.assertEqual(results[1].summary, "10.43.102.11:443 (Down, Health check: Enabled)")
        self.assertIn("Server RTT: 9 ms, Application response time: 5 ms", results[1].details)
        self.assertEqual([r.summary for r in results[3:]], [
            "Total sessions: 5", "Max Server RTT: 9 ms", "Max Application response time: 5 ms"])
        self.assertEqual(results[2].summary, "[2001:db8::1]:443 (Reported status: Up, Health check: Disabled)")
        self.assertEqual([c.args for c in api.Metric.call_args_list], [
            ("fortiweb_sessioncount", 5), ("fortiweb_server_rtt", 9), ("fortiweb_app_response_time", 5)])
        single = next(plugin.check_function("FortiWeb Backend prod / web", {}, section))
        self.assertEqual(single.summary, "10.43.102.10:443 (Up, Health check: Enabled), Sessions: 0, "
                         "Server RTT: 0 ms, Application response time: 0 ms")
        second.update(status="unexpected", sessionCount=None)
        for code, label in ((0, "Down"), (None, "Unknown")):
            result = next(module["check_backend_pool"]([dict(third, status=code)]))
            self.assertEqual(result.state, 1)
            self.assertIn(f"Reported status: {label}, Health check: Disabled", result.summary)
        third.pop("healthCheckStatus")
        third.pop("healthProbe")
        api.Metric.reset_mock()
        results = [r for r in module["check_backend_pool"]([first, second, third]) if isinstance(r, SimpleNamespace)]
        self.assertEqual([r.state for r in results[:3]], [0, 3, 3])
        self.assertIn("Reported status: Up, Health check: Unavailable", results[2].summary)
        self.assertEqual(api.Metric.call_count, 2)
        self.assertNotIn("fortiweb_sessioncount", [c.args[0] for c in api.Metric.call_args_list])

    def test_backend_partial_outage(self):
        """
        Distinguish partial outages from failures without a confirmed healthy peer.

        Input:
            None.

        Output:
            None. Checks both failure types and excludes disabled or unknown peers from availability.

        """
        down = {"healthCheckStatus": "enable", "status": "down"}
        up = dict(down, status="Up")
        failed = dict(up, healthCheckStatus="disable", healthProbe="HTTPS")
        for members, expected in (
            ([down, up], [1, 0]),
            ([failed, down, up], [1, 1, 0]),
            ([down, failed], [2, 2]),
            ([down, dict(failed, healthProbe="")], [2, 1]),
            ([down, dict(up, healthCheckStatus=None)], [2, 3]),
        ):
            with self.subTest(expected=expected):
                results = module["check_backend_pool"](members)
                self.assertEqual([result.state for result in results], expected)

    def test_inherited_health(self):
        """
        Verify that a runtime disable flag signals failure only for a configured probe.

        Input:
            None.

        Output:
            None. Checks failed inherited and explicit probes, recovery, missing configuration and filtering.

        """
        path = "cmdb/server-policy/server-pool"
        query = path + "/pserver-list?mkey=SP_EMS"
        server = {"ip": "10.43.105.11", "port": 443, "health-check-inherit": "enable", "private": "secret"}
        responses = {path: {"results": [{"name": "SP_EMS", "health": "HLTHCK_ICMP"}]},
                     query: {"results": [server]}}
        member = {"pool": "SP_EMS", "ipDomainName": server["ip"], "port": "443",
                  "status": 1, "healthCheckStatus": "disable"}
        for mode, probe in (("enable", "HLTHCK_ICMP"), ("disable", "HTTPS")):
            server.update({"health-check-inherit": mode, "health": "HTTPS"})
            data = {"backends": {"lab": [member.copy()]}, "errors": []}
            agent["resolve_health_checks"](responses.__getitem__, data)
            self.assertNotIn("secret", json.dumps(data))
            result = next(module["check_backend_pool"](data["backends"]["lab"]))
            self.assertEqual(result.state, 2)
            self.assertEqual(result.summary, f"10.43.105.11:443 (Down, Health check: {probe} failed)")
            resolved = data["backends"]["lab"][0]
            for flag, expected in (("enable", 0), ("unexpected", 3), (None, 3)):
                self.assertEqual(next(module["check_backend_pool"]([dict(resolved, healthCheckStatus=flag)])).state,
                                 expected)
            self.assertNotIn("Health check: Disabled", result.summary)
            data["backends"]["lab"][0]["status"] = 0
            self.assertEqual(next(module["check_backend_pool"](data["backends"]["lab"])).state, 2)
        del responses[query]
        data = {"backends": {"lab": [member]}, "errors": []}
        agent["resolve_health_checks"](responses.__getitem__, data)
        self.assertEqual(data["errors"], [query])
        result = next(module["check_backend_pool"]([member]))
        self.assertEqual(result.state, 3)
        self.assertIn("Health check: Unavailable", result.summary)

    def test_ha_summary_serials(self):
        """
        Check FortiWeb HA serial numbers from the status response.

        Input:
            None.

        Output:
            None. Verifies filtering and distinct serials in the summary and details.

        """
        responses = {
            "system/status.systemstatus": {"hostName": "node", "serialNumber": "LOCAL", "haStatus": "Active Passive"},
            "system/status.hastatus": {"cfg_sync_state": "sync", "members": [
                {"serialNumber": "LOCAL"}, {"serialNumber": "PEER", "password": "secret"}, {"serialNumber": "PEER"}]},
        }
        data = agent["collect"](lambda path: {"results": responses[path]})
        self.assertNotIn("secret", json.dumps(data))
        result, = plugin.check_function("FortiWeb System Summary", {}, parse([[json.dumps(data)]]))
        self.assertEqual(result.details.count("LOCAL"), 1)
        self.assertEqual(result.details.count("PEER"), 1)
        self.assertIn("HA SN: PEER", result.summary)

    def test_system_services(self):
        """
        Check serial number and operation mode in System Summary, firmware details, standalone Uptime and host labels.

        Input:
            None.

        Output:
            None. Verifies VM, hardware and incomplete snapshots and the old service hint.

        """
        system = {"hostName": "lab", "firmwareVersion": "FortiWeb-VM 7.6.8,build1128(GA.M),260602",
                  "serialNumber": "TEST123", "operationMode": "Reverse Proxy", "haStatus": "Standalone",
                  "up_days": "0", "up_hrs": "1", "up_mins": "45"}
        data = {"system": system, "errors": [], "backends": {}}
        section = parse([[json.dumps(data)]])
        self.assertEqual(dict(labels(section)), {
            "cmk/vendor": "fortinet", "fortinet/product": "fortiweb", "fortinet/model": "FWB-VM",
            "fortinet/deployment": "virtual", "fortinet/version": "7.6.8", "fortinet/ha_mode": "standalone"})
        overview, = plugin.check_function("FortiWeb System Summary", {}, section)
        self.assertEqual((overview.state, overview.summary), (0, "Hostname: lab, Platform Model: FortiWeb-VM, SN: TEST123, HA: Standalone, Operation Mode: Reverse Proxy"))
        self.assertIn("Serial Number: TEST123", overview.details)
        self.assertIn("Operation Mode: Reverse Proxy", overview.details)
        result, = plugin.check_function("FortiWeb System Version", {}, section)
        self.assertEqual((result.state, result.summary), (0, "7.6.8"))
        self.assertEqual(result.details, system["firmwareVersion"])
        list(plugin.check_function("FortiWeb Uptime", {}, section))
        api.Metric.assert_called_with("uptime", 6300)
        self.assertIn("discovery", next(plugin.check_function("System", {}, section)).summary)
        system.update(firmwareVersion="FortiWeb-600F v7.6.8,build1128", haStatus="Active Passive")
        hardware = dict(labels(parse([[json.dumps(data)]])))
        self.assertEqual(hardware["fortinet/model"], "FWB-600F")
        self.assertEqual(hardware["fortinet/deployment"], "hardware")
        self.assertEqual(hardware["fortinet/ha_mode"], "active-passive")
        data["system"] = {"hostName": "lab"}
        section = parse([[json.dumps(data)]])
        self.assertEqual(dict(labels(section)), {"cmk/vendor": "fortinet", "fortinet/product": "fortiweb"})
        overview, = plugin.check_function("FortiWeb System Summary", {}, section)
        self.assertEqual(overview.state, 3)
        self.assertEqual(overview.summary, "Hostname: lab, Platform Model: unavailable, SN: unavailable, HA: unavailable, Operation Mode: unavailable")
        for item in ("FortiWeb System Version", "FortiWeb Uptime", "FortiWeb System Platform Type"):
            self.assertEqual(next(plugin.check_function(item, {}, section)).state, 3)

    def test_thresholds(self):
        """
        Check combined resource metrics, partial readings and certificate expiration.

        Input:
            None.

        Output:
            None. Verifies zero values, invalid readings and expired certificates.

        """
        params = plugin.check_default_parameters
        row = {"cpu": 0, "mem": 17, "diskUsage": 4}
        section = {"FortiWeb Resources": ("Resources", row),
                   "cert": ("Certificate", {"status": "OK", "validTo": "2001-01-01 00:00:00  GMT"})}
        api.check_levels.reset_mock()
        list(plugin.check_function("FortiWeb Resources", params, section))
        calls = api.check_levels.call_args_list
        self.assertEqual([call.kwargs["metric_name"] for call in calls],
                         ["fortiweb_cpu_percent", "fortiweb_disk_percent", "fortiweb_memory_percent"])
        self.assertEqual([call.kwargs["label"] + ": " + call.kwargs["render_func"](call.args[0])
                          for call in calls], ["CPU usage: 0.00%", "Disk usage: 4.00%", "Memory usage: 17.00%"])
        for call in calls:
            self.assertEqual(call.kwargs["levels_upper"], ("fixed", (80.0, 90.0)))
        row["mem"] = 101
        del row["cpu"]
        api.check_levels.reset_mock()
        results = list(plugin.check_function("FortiWeb Resources", params, section))
        self.assertEqual([result.state for result in results], [3, 3])
        self.assertEqual(api.check_levels.call_args.kwargs["metric_name"], "fortiweb_disk_percent")
        self.assertIn(2, [r.state for r in plugin.check_function("cert", params, section)])
        self.assertEqual(api.check_levels.call_args.kwargs["levels_lower"], ("fixed", (30.0, 14.0)))

    def test_system_failure(self):
        """
        Reject missing system information.

        Input:
            None.

        Output:
            None. Asserts that collection fails on an API error.

        """
        with self.assertRaises(KeyError):
            agent["collect"](Mock(return_value={"errcode": "1"}))

    def test_interface(self):
        """
        Merge API records and calculate directional rates from port counters.

        Input:
            None.

        Output:
            None. Verifies discovery, rates, resets, missing counters and link failure.

        """
        port = {"id": "port1", "speedDuplex": "10000 Mbps/Full Duplex", "rx_bytes": "12345",
                "tx_bytes": "23456", "rx": "8", "tx": "9", "private": "excluded"}
        endpoints = {
            "system/status.systemstatus": {"hostName": "lab"},
            "system/network.interface": [{"name": "port2", "status": "up", "linkStatus": "down"},
                                         {"name": "port1", "status": "up", "linkStatus": "up", "de": "WAN"}],
            "system/status.systemoperation": {"network": [port]},
        }
        get = Mock(side_effect=lambda path: {"results": endpoints[path]})
        data = agent["collect"](get)
        self.assertNotIn("excluded", json.dumps(data))
        section = parse([[json.dumps(data)]])
        items = {s.item for s in plugin.discovery_function(section)}
        self.assertTrue(all(item.startswith("FortiWeb ") for item in items))
        self.assertIn("FortiWeb Interface port1", items)
        self.assertNotIn("FortiWeb Interface port2", items)
        self.assertEqual(plugin.service_name, "%s")
        api.Metric.reset_mock()
        with patch.dict(module["check_interface"].__globals__, get_rate=Mock(side_effect=[125000000, 0, 10, 20])) as env:
            list(plugin.check_function("FortiWeb Interface port1", {}, section))
            self.assertEqual(env["get_rate"].call_args_list[0].args[3], 12345)
        values = {c.args[0]: c.args[1] for c in api.Metric.call_args_list}
        self.assertEqual(values, {"fortiweb_if_in_bps": 1e9, "fortiweb_if_out_bps": 0,
                                  "fortiweb_in_usage": 10, "fortiweb_out_usage": 0,
                                  "fortiweb_rx_packets": 10, "fortiweb_tx_packets": 20})
        api.Metric.reset_mock()
        with patch.dict(module["check_interface"].__globals__, get_rate=Mock(side_effect=ValueError)):
            list(plugin.check_function("FortiWeb Interface port1", {}, section))
        api.Metric.assert_not_called()
        self.assertIn(2, [r.state for r in plugin.check_function("FortiWeb Interface port2", {}, section)])
        del endpoints["system/status.systemoperation"]
        data = agent["collect"](get)
        self.assertIn("system/status.systemoperation", data["errors"])
        results = list(plugin.check_function("FortiWeb Interface port1", {}, parse([[json.dumps(data)]])))
        self.assertIn("Traffic counters unavailable", [r.summary for r in results])
        api.Metric.assert_not_called()

    def test_certificate_service_name(self):
        """
        Verify the FortiWeb prefix and preserve the full certificate name.

        Input:
            None.

        Output:
            None. Checks the discovered service name and the certificate lookup.

        """
        data = {"system": {}, "errors": [], "backends": {},
                "certificates": [{"name": "example.org", "q_ref": 1}]}
        section = parse([[json.dumps(data)]])
        name = "FortiWeb Certificate example.org"
        self.assertIn(name, [service.item for service in plugin.discovery_function(section)])
        self.assertEqual(section[name], ("Certificate", data["certificates"][0]))

    def test_graph_coverage(self):
        """
        Load graphs and Perf-O-Meters and verify resource, port, application and RTT graphs.

        Input:
            None.

        Output:
            None. Verifies metric coverage, optional client RTT and utilization range.

        """
        graph_api = {
            "cmk.graphing.v1": SimpleNamespace(Title=str),
            "cmk.graphing.v1.graphs": SimpleNamespace(Graph=SimpleNamespace, MinimalRange=Mock()),
            "cmk.graphing.v1.metrics": SimpleNamespace(
                Color=Mock(), DecimalNotation=str, StrictPrecision=int, Metric=SimpleNamespace, Unit=Mock()),
            "cmk.graphing.v1.perfometers": SimpleNamespace(
                Closed=int, Open=int, FocusRange=Mock(), Perfometer=SimpleNamespace, Bidirectional=SimpleNamespace, Stacked=SimpleNamespace),
        }
        with patch.dict(sys.modules, graph_api):
            definitions = runpy.run_path(str(ROOT / "graphing/fortiweb.py"))
        metrics = {obj.name for key, obj in definitions.items() if key.startswith("metric_")}
        lines = {line for key, obj in definitions.items() if key.startswith("graph_") for line in obj.simple_lines}
        resources = {"fortiweb_cpu_percent", "fortiweb_disk_percent", "fortiweb_memory_percent"}
        self.assertEqual(set(definitions["graph_fortiweb_resources"].simple_lines), resources)
        for field in ("cpu", "memory", "disk"):
            self.assertEqual(definitions[f"graph_fortiweb_{field}"].simple_lines, [f"fortiweb_{field}_percent"])
        expected = resources | {"fortiweb_days"}
        for kind, fields in module["STATS"].items():
            api.Metric.reset_mock()
            list(plugin.check_function(kind, {}, {kind: (kind, dict.fromkeys(fields, 0))}))
            expected.update(call.args[0] for call in api.Metric.call_args_list)
        expected.update("fortiweb_" + key for key in (
            "if_in_bps", "if_out_bps", "in_usage", "out_usage", "rx_packets", "tx_packets",
            "rx_errors", "tx_errors"))
        self.assertEqual(metrics, expected)
        self.assertEqual(lines, expected)
        rtt = definitions["graph_fortiweb_rtt"]
        self.assertEqual(set(rtt.simple_lines) - set(rtt.optional), {"fortiweb_server_rtt"})
        graph_api["cmk.graphing.v1.graphs"].MinimalRange.assert_called_once_with(0, 100)
        self.assertEqual(definitions["perfometer_fortiweb_cpu"].segments, ["fortiweb_cpu_percent"])

    def test_fortiguard(self):
        """
        Check subscription thresholds, registration exclusion and combined signature details.

        Input:
            None.

        Output:
            None. Verifies UTC date math, thresholds, metadata filtering and registration exclusion.

        """
        license_data = {
            "registration": {"is_registered": False, "url": "excluded"},
            "securityService": {"is_valid": True, "expired": "2028-06-14", "buildNumber": "0.00271",
                                "engineVersion": "5.5.1", "lastUpdateTime": "2026-12-21"},
            "antivirusService": {"is_valid": False, "expired": "1969-12-31",
                                 "lastUpdateTime": "1969-12-31"},
        }
        endpoints = {"system/status.systemstatus": {"hostName": "lab"},
                     "system/config.fortiguard": license_data}
        data = agent["collect"](Mock(side_effect=lambda path: {"results": endpoints[path]}))
        self.assertNotIn("excluded", json.dumps(data))
        section = parse([[json.dumps(data)]])
        items = {s.item for s in plugin.discovery_function(section)}
        self.assertTrue(all(item.startswith("FortiWeb ") for item in items))
        self.assertNotIn("FortiWeb License FortiGuard Antivirus", items)
        self.assertNotIn("registered", data)
        self.assertNotIn("FortiWeb Registration", items)
        name = "FortiWeb License FortiGuard Web Security"
        self.assertIn(name, items)
        clock = Mock(wraps=datetime)
        clock.now.return_value = datetime(2026, 12, 22, 22, 30, tzinfo=timezone.utc)

        def levels(value, **options):
            """
            Render the remaining lifetime using the configured Checkmk formatter.

            Input:
                value: Remaining calendar days.
                options: Checkmk label, metric, thresholds and formatter.

            Output:
                Yields a simulated result for the remaining lifetime.

            """
            yield api.Result(state=0, summary=options["label"] + ": " + options["render_func"](value))

        with patch.dict(plugin.check_function.__globals__, datetime=clock, check_levels=Mock(side_effect=levels)) as env:
            results = list(plugin.check_function(name, plugin.check_default_parameters, section))
            env["check_levels"].assert_called_once_with(
                540, levels_lower=("fixed", (30.0, 14.0)), metric_name="fortiweb_days",
                label="Remaining days", render_func=module["render_remaining_days"])
        self.assertEqual(", ".join(r.summary for r in results),
                         "Status: Valid, Expiry: 2028-06-14, Remaining days: 540 days")
        signature = "FortiWeb Signatures"
        self.assertIn(signature, items)
        result, = plugin.check_function(signature, {}, section)
        self.assertIn("Engine version: 5.5.1", result.details)
        self.assertIn("Signature version: 0.00271, Last update: 2026-12-21", result.details)

    def test_unlicensed_signatures(self):
        """
        Verify one signature service and separate update reporting on an unregistered appliance.

        Input:
            None.

        Output:
            None. Verifies versions and dates without update methods, update states and license filtering.

        """
        inactive = {"is_valid": False, "expired": "1969-12-31", "lastUpdateTime": "1969-12-31",
                    "lastUpdateMethod": "Manual"}
        payload = {
            "securityService": dict(inactive, engineVersion="5.5.1", buildNumber="0.00271"),
            "antivirusService": dict(inactive, antivirusEnginVersion="7.00051",
                                     regularVirusDatabaseVersion="1.00000", exVirusDatabaseVersion="1.00000"),
            "geodbService": {"geodbVersion": "0044"},
            "SOCaaS": inactive, "updateStatus": "task_idle", "scheduled": True, "isUpdating": False,
            "address": "excluded",
        }
        endpoints = {"system/status.systemstatus": {"hostName": "lab"}, "system/config.fortiguard": payload}
        data = agent["collect"](Mock(side_effect=lambda path: {"results": endpoints[path]}))
        self.assertNotIn("excluded", json.dumps(data))
        section = parse([[json.dumps(data)]])
        items = {s.item for s in plugin.discovery_function(section)}
        self.assertFalse(any(name.startswith("FortiWeb License") for name in items))
        self.assertEqual({name for name in items if name.startswith("FortiWeb Signature")}, {"FortiWeb Signatures"})
        result, = plugin.check_function("FortiWeb Signatures", {}, section)
        self.assertEqual(result.state, 1)
        self.assertIn("Components: 6", result.summary)
        for text in ("Engine version: 7.00051", "Regular database: 1.00000", "Extended database: 1.00000",
                     "Web Security", "Signature version: 0.00271", "Last update: Never",
                     "GeoIP", "Signature version: 0044", "Last update: Unavailable"):
            self.assertIn(text, result.details)
        self.assertNotIn("Update method", result.details)
        item = "FortiWeb FortiGuard Update"
        self.assertIn(item, items)
        self.assertEqual([r.summary for r in plugin.check_function(item, {}, section)],
                         ["Status: Idle", "Scheduled updates: Enabled"])
        section[item][1].update(isUpdating=True, scheduled=False)
        self.assertEqual([r.summary for r in plugin.check_function(item, {}, section)],
                         ["Status: Updating", "Scheduled updates: Disabled"])
        section[item][1].update(isUpdating=False, updateStatus="task_failed")
        self.assertEqual(next(plugin.check_function(item, {}, section)).state, 2)

    def test_subscription_dates(self):
        """
        Exercise expired, missing and invalid dates independently of signature metadata.

        Input:
            None.

        Output:
            None. Verifies critical expiry, unknown dates and exclusion of signature details.

        """
        row = {"is_valid": True, "expired": "2000-01-01", "lastUpdateTime": "1969-12-31",
               "regularVirusDatabaseVersion": "1.00000", "exVirusDatabaseVersion": "2.00000"}
        check = module["check_subscription"]
        results = list(check(row, ("no_levels", None)))
        self.assertEqual(results[1].state, 2)
        self.assertEqual(len(results), 2)
        for date in ("1969-12-31", "1970-01-01", None, "bad"):
            row["expired"] = date
            self.assertEqual(list(check(row, ("no_levels", None)))[1].state, 3)
        row["is_valid"] = False
        self.assertEqual(next(check(row, ("no_levels", None))).state, 2)
