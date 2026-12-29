"""
Discover FortiWeb monitoring services from a filtered API snapshot.

Group backend members by policy and server pool. Report individual
health checks and aggregate session and timing metrics.
"""
from datetime import datetime, timezone
import json
import math
import re

from cmk.agent_based.v2 import GetRateError, get_rate, get_value_store
from cmk.agent_based.v2 import AgentSection, CheckPlugin, HostLabel, Metric, Result, Service, State, check_levels, render

LICENSE_NAMES = {
    "securityService": "FortiGuard Web Security",
    "antivirusService": "FortiGuard Antivirus",
    "reputationService": "FortiGuard IP Reputation",
    "credentialStuffingDefense": "FortiGuard Credential Stuffing Defense",
    "sbclService": "FortiGuard Sandbox Cloud",
    "dlpSignature": "FortiGuard DLP",
    "geodbService": "FortiGuard GeoIP",
    "fuzzyWebshellService": "FortiGuard Webshell Detection",
    "knownBotService": "FortiGuard Known Bots",
    "ThreatAnalytics": "FortiGuard Threat Analytics",
    "SOCaaS": "FortiGuard SOCaaS",
    "FAZCloud": "FortiAnalyzer Cloud",
    "AdvancedBotProtection": "Advanced Bot Protection",
}
SIGNATURE_FIELDS = {
    "engineVersion": "Engine version",
    "antivirusEnginVersion": "Engine version",
    "antivirusEngineVersion": "Engine version",
    "regularVirusDatabaseVersion": "Regular database",
    "exVirusDatabaseVersion": "Extended database",
    "buildNumber": "Signature version",
    "reputationBuildNumber": "Signature version",
    "databaseVersion": "Signature version",
    "geodbVersion": "Signature version",
    "fuzzyWebshellVersion": "Signature version",
    "knownBotVersion": "Signature version",
    "sandboxCloudVersion": "Sandbox version",
}
NO_DATE = (None, "", "1969-12-31", "1970-01-01")
SIGNATURE_AGE = ("fixed", (7.0, 14.0))
SYSTEM_FIELDS = {
    "FortiWeb System Version": "version",
}
RESOURCES = (
    ("CPU usage", "cpu", "fortiweb_cpu_percent"),
    ("Disk usage", "diskUsage", "fortiweb_disk_percent"),
    ("Memory usage", "mem", "fortiweb_memory_percent"),
)
TRAFFIC_LABELS = {
    "sessionCount": "Sessions",
    "connCntPerSec": "Connections/s",
    "client_rtt": "Client RTT",
    "server_rtt": "Server RTT",
    "app_response_time": "Application response time",
}
STATS = {
    "Connections": ("sessionCount", "connCntPerSec"),
    "Policy": ("sessionCount", "connCntPerSec", "client_rtt", "server_rtt", "app_response_time"),
}


def parse_fortiweb(string_table):
    """
    Index FortiWeb services, including sessions, storage and licenses, and group signature versions.

    Input:
        string_table: Single JSON line from the special agent.

    Output:
        Mapping of System Summary and other items to their category and monitoring data, including member lists for backend pools.

    """
    data = json.loads(string_table[0][0])
    system = data["system"]
    firmware = str(system.get("firmwareVersion") or "").strip()
    version = re.search(r"(?<!\S)[vV]?(\d+\.\d+(?:\.\d+)?)\b", firmware)
    if version:
        system["version"] = version[1]
        system["platform"] = firmware[:version.start()].strip()
    items = {"FortiWeb API": ("API", data["errors"]), "FortiWeb Uptime": ("Uptime", system)}
    items["FortiWeb System Summary"] = ("Overview", system)
    for item in SYSTEM_FIELDS:
        items[item] = ("System", system)
    if "vmLicense" in data["system"]:
        items["FortiWeb License VM"] = ("VM license", data["system"])
    for key, label, kind in (("ha", "HA", "HA"), ("resources", "Sessions", "Connections")):
        if key in data:
            items[f"FortiWeb {label}"] = (kind, data[key])
    if "resources" in data:
        items["FortiWeb Resources"] = ("Resources", data["resources"])
        items["FortiWeb Storage"] = ("Storage", data["resources"])
    for key, label in (("interfaces", "Interface"), ("policies", "Policy"), ("certificates", "Certificate")):
        for row in data.get(key, []):
            items[f"FortiWeb {label} {row['name']}"] = (label, row)
    for policy, rows in data["backends"].items():
        for row in rows:
            item = f"FortiWeb Backend {policy} / {row['pool']}"
            items.setdefault(item, ("Backend", []))[1].append(row)
    for name, row in data.get("licenses", {}).items():
        label = LICENSE_NAMES.get(name, f"FortiGuard {name}")
        if "is_valid" in row:
            items[f"FortiWeb License {label}"] = ("FortiGuard", row)
        versions = {title: row[key] for key, title in SIGNATURE_FIELDS.items() if row.get(key) not in (None, "")}
        if versions:
            name = label.removeprefix("FortiGuard ")
            entries = items.setdefault("FortiWeb Signatures", ("Signatures", []))[1]
            for title, version in versions.items():
                engine = title == "Engine version"
                component = name if title == "Signature version" else f"{name} {title.removesuffix(' version')}"
                date = row.get("lastUpdateTime")
                if engine:
                    date = row.get("engineLastUpdateTime", date)
                entries.append((component, f"{title}: {version}", date))
    if "fortiguard_update" in data:
        items["FortiWeb FortiGuard Update"] = ("Update", data["fortiguard_update"])
    return items


def host_labels_fortiweb(section):
    """
    Derive Fortinet host labels from the FortiWeb System Summary record.

    Input:
        section: Indexed FortiWeb snapshot.

    Output:
        Yields vendor, product and available model, deployment, version and HA labels.

    """
    yield HostLabel("cmk/vendor", "fortinet")
    yield HostLabel("fortinet/product", "fortiweb")
    system = section["FortiWeb System Summary"][1]
    platform = system.get("platform", "").upper()
    model = re.fullmatch(r"(?:FORTIWEB|FWB)[ -]?(VM(?:\d+)?|\d+[A-Z0-9-]*)", platform)
    if model:
        virtual = model[1].startswith("VM")
        yield HostLabel("fortinet/model", "FWB-VM" if virtual else "FWB-" + model[1])
        yield HostLabel("fortinet/deployment", "virtual" if virtual else "hardware")
    if system.get("version"):
        yield HostLabel("fortinet/version", system["version"])
    mode = "-".join(str(system.get("haStatus")).lower().split())
    modes = {"standalone": "standalone", "stand-alone": "standalone",
             "a-p": "active-passive", "active-passive": "active-passive",
             "a-a": "active-active", "active-active": "active-active"}
    if mode in modes:
        yield HostLabel("fortinet/ha_mode", modes[mode])


def discover_fortiweb(section):
    """
    Discover monitored services while ignoring unlicensed subscriptions with placeholder dates.

    Input:
        section: Indexed FortiWeb snapshot.

    Output:
        Yields services for system data and relevant objects.

    """
    for item, (kind, row) in section.items():
        if kind == "Certificate" and row.get("q_ref") in (0, "0"):
            continue
        if kind == "Interface" and str(row.get("linkStatus")).lower() != "up":
            continue
        if kind in ("Interface", "Policy") and row.get("status") in ("down", "disable"):
            continue
        if kind == "FortiGuard" and not row.get("is_valid") and row.get("expired") in NO_DATE:
            continue
        yield Service(item=item)


def status(label, value, good, bad):
    """
    Map known appliance states to Checkmk states.

    Input:
        label: Field description.
        value: Reported state.
        good: Healthy lowercase values.
        bad: Failed lowercase values.

    Output:
        Result with UNKNOWN for unrecognized values.

    """
    token = str(value).strip().lower()
    state = State.OK if token in good else State.CRIT if token in bad else State.UNKNOWN
    return Result(state=state, summary=f"{label}: {value}")


def check_interface(row):
    """
    Calculate traffic rates from successive FortiWeb API samples for one port.

    Input:
        row: Port state, speed, cumulative counters and sample time in Unix seconds.

    Output:
        Yields link details, bits per second, packet and error rates and utilization percentages.

    """
    yield status("Admin", row.get("status"), {"up"}, {"down"})
    yield status("Link", row.get("linkStatus"), {"up"}, {"down"})
    alias = row.get("alias") or row.get("de")
    for label, value in (("Alias", alias), ("Type", row.get("type")), ("Address", row.get("ipv4Netmask")),
                         ("MAC", row.get("mac")), ("Speed", row.get("speedDuplex"))):
        if value:
            yield Result(state=State.OK, summary=f"{label}: {value}")
    if str(row.get("linkStatus")).lower() != "up":
        return
    match = re.match(r"\s*(\d+(?:\.\d+)?)\s*([kmgt]?)bps", str(row.get("speedDuplex")), re.I)
    factors = {"": 1, "k": 1e3, "m": 1e6, "g": 1e9, "t": 1e12}
    speed = float(match[1]) * factors[match[2].lower()] if match else None
    if "sampled" not in row or any(not str(row.get(k)).isdigit() for k in ("rx_bytes", "tx_bytes")):
        yield Result(state=State.OK, summary="Traffic counters unavailable")
        return
    store = get_value_store()
    for field, metric, label in (
        ("rx_bytes", "if_in_bps", "In"), ("tx_bytes", "if_out_bps", "Out"),
        ("rx", "rx_packets", "RX packets"), ("tx", "tx_packets", "TX packets"),
        ("rx_errors", "rx_errors", "RX errors"), ("tx_errors", "tx_errors", "TX errors"),
    ):
        counter = row.get(field)
        if not str(counter).isdigit():
            continue
        try:
            rate = get_rate(store, field, row["sampled"], int(counter), raise_overflow=True)
        except GetRateError:
            if field == "rx_bytes":
                yield Result(state=State.OK, summary="Waiting for next traffic sample")
            continue
        if field.endswith("_bytes"):
            bits = rate * 8
            yield Metric("fortiweb_" + metric, bits, boundaries=(0, speed))
            summary = f"{label}: {render.networkbandwidth(rate)}"
            if speed:
                usage = 100 * bits / speed
                yield Metric("fortiweb_" + label.lower() + "_usage", usage, boundaries=(0, 100))
                summary += f" ({usage:.2f}%)"
        else:
            yield Metric("fortiweb_" + metric, rate, boundaries=(0, None))
            summary = f"{label}: {rate:.2f}/s"
        yield Result(state=State.OK, summary=summary)


def render_resource_percent(value):
    """
    Format resource utilization with two decimal places.

    Input:
        value: Utilization in percent.

    Output:
        Percentage string for the service summary.

    """
    return f"{value:.2f}%"


def check_backend_pool(members):
    """
    Evaluate backend failures against confirmed availability in the same policy and pool.

    Input:
        members: Nonempty list of backend records from the policy status detail endpoint.

    Output:
        Yields WARN for failures when another monitored member is up, otherwise CRIT.
        Absent probes yield WARN and unresolved health yields UNKNOWN.
        Displays member and peak timing values in milliseconds and yields unscaled metrics.

    """
    has_up_member = any(
        str(member.get("healthCheckStatus")).strip().lower() == "enable"
        and str(member.get("status")).strip().lower() in ("1", "up")
        for member in members
    )
    down_state = State.WARN if has_up_member else State.CRIT
    readings = {"sessionCount": [], "server_rtt": [], "app_response_time": []}
    for member in members:
        host = str(member.get("ipDomainName") or "?")
        if ":" in host and not host.startswith("["):
            host = f"[{host}]"
        endpoint = f"{host}:{member.get('port', '?')}"
        health = str(member.get("healthCheckStatus", "")).strip().lower()
        code = str(member.get("status")).strip().lower()
        if code in ("1", "up"):
            state, label = State.OK, "Up"
        elif code in ("0", "down"):
            state, label = down_state, "Down"
        else:
            state, label = State.UNKNOWN, "Unknown"
        probe = member.get("healthProbe")
        if health == "enable":
            summary = f"{endpoint} ({label}, Health check: Enabled)"
        elif health == "disable" and probe:
            state = down_state
            summary = f"{endpoint} (Down, Health check: {probe} failed)"
        elif health == "disable" and probe == "":
            state = State.WARN
            summary = f"{endpoint} (Reported status: {label}, Health check: Disabled)"
        else:
            state = State.UNKNOWN
            summary = f"{endpoint} (Reported status: {label}, Health check: Unavailable)"
        values = []
        for field, samples in readings.items():
            value = member.get(field)
            if type(value) in (int, float) and math.isfinite(value) and value >= 0:
                samples.append(value)
                unit = "" if field == "sessionCount" else " ms"
                values.append(f"{TRAFFIC_LABELS[field]}: {value}{unit}")
        if len(members) == 1:
            yield Result(state=state, summary=", ".join([summary, *values]))
        else:
            yield Result(state=state, summary=summary, details=", ".join([summary, *values]))

    for field, samples in readings.items():
        if len(samples) != len(members):
            continue
        total = field == "sessionCount"
        value = sum(samples) if total else max(samples)
        yield Metric("fortiweb_" + field.lower(), value)
        if len(members) > 1:
            label = "Total sessions" if total else "Max " + TRAFFIC_LABELS[field]
            unit = "" if total else " ms"
            yield Result(state=State.OK, summary=f"{label}: {value}{unit}")


def check_signatures(entries, levels, today):
    """
    Evaluate signature and engine ages together using UTC calendar dates.

    Input:
        entries: Component names, version descriptions and update timestamps.
        levels: Fixed upper warning and critical ages in days or disabled age levels.
        today: Current UTC date used to calculate elapsed calendar days.

    Output:
        One result with the worst state, affected component names and all versions and dates.

    """
    warnings = []
    critical = []
    details = []
    for name, version, timestamp in sorted(entries):
        date = str(timestamp or "Unavailable")
        if date[:10] in ("1969-12-31", "1970-01-01"):
            date = "Never"
        try:
            updated = datetime.fromisoformat(date)
        except ValueError:
            reason = date if date in ("Never", "Unavailable") else "Invalid date"
            warnings.append(name)
            status = f"WARN ({reason})"
        else:
            if updated.tzinfo:
                updated = updated.astimezone(timezone.utc)
            age = (today - updated.date()).days
            if age < 0:
                warnings.append(name)
                status = "WARN (future date)"
            elif levels[0] == "fixed" and age >= levels[1][1]:
                critical.append(name)
                status = f"CRIT ({age} days)"
            elif levels[0] == "fixed" and age >= levels[1][0]:
                warnings.append(name)
                status = f"WARN ({age} days)"
            else:
                status = f"OK ({age} days)"
        details.append(f"{name} — {version}, Last update: {date}, {status}")
    summary = [f"Components: {len(entries)}"]
    for label, names in (("CRIT", critical), ("WARN", warnings)):
        if names:
            suffix = f" (+{len(names) - 3})" if len(names) > 3 else ""
            summary.append(f"{label}: {', '.join(names[:3])}{suffix}")
    state = State.CRIT if critical else State.WARN if warnings else State.OK
    return Result(state=state, summary=", ".join(summary), details="\n".join(details))


def check_fortiweb(item, params, section):
    """
    Evaluate FortiWeb services, including license validity, signature age and update status.

    Input:
        item: Service item selected during discovery.
        params: Upper utilization limits in percent, maximum signature age and minimum lifetime in days.
        section: Indexed FortiWeb snapshot.

    Output:
        Yields System Summary with operation mode and local and HA serial numbers or other results and metrics.
        A missing operation mode sets System Summary to UNKNOWN.

    """
    if item == "System":
        yield Result(state=State.UNKNOWN, summary="System services have changed. Run service discovery.")
        return
    if item not in section:
        yield Result(state=State.UNKNOWN, summary="Object missing from API snapshot")
        return
    kind, row = section[item]
    if kind == "API":
        yield Result(state=State.WARN if row else State.OK,
                     summary="Failed queries: " + ", ".join(row) if row else "All queries succeeded")
    elif kind == "Overview":
        values = []
        for field in ("hostName", "platform", "serialNumber", "haStatus"):
            value = row.get(field)
            values.append(value.strip() if isinstance(value, str) and value.strip() else "unavailable")
        hostname, platform, serial, mode = values
        if all(value == "unavailable" for value in values):
            yield Result(state=State.UNKNOWN, summary="System information unavailable")
            return
        details = f"Hostname: {hostname}\nPlatform Model: {platform}\nSerial Number: {serial}\nHA Mode: {mode}"
        operation = str(row.get("operationMode") or "").strip()
        state = State.OK if operation else State.UNKNOWN
        operation = operation or "unavailable"
        details += f"\nOperation Mode: {operation}"
        summary = f"Hostname: {hostname}, Platform Model: {platform}, SN: {serial}, HA: {mode}, Operation Mode: {operation}"
        normalized = mode.lower().replace("-", "").replace(" ", "")
        if normalized not in ("standalone", "disabled", "0") and (mode != "unavailable" or row.get("ha_peer_serials")):
            peers = ", ".join(row.get("ha_peer_serials", [])) or "unavailable"
            if row.get("ha_peer_serials"):
                summary += f", HA SN: {peers}"
            details += f"\nHA peer serial numbers: {peers}"
        yield Result(state=state, summary=summary, details=details)
    elif kind == "System":
        value = str(row.get(SYSTEM_FIELDS[item]) or "").strip()
        if not value:
            yield Result(state=State.UNKNOWN, summary=f"Missing field: {item}")
        else:
            yield Result(state=State.OK, summary=value, details=row["firmwareVersion"])
    elif kind == "Uptime":
        try:
            seconds = sum(int(row[k]) * factor for k, factor in
                          (("up_days", 86400), ("up_hrs", 3600), ("up_mins", 60)))
        except (KeyError, ValueError, TypeError):
            yield Result(state=State.UNKNOWN, summary="Invalid uptime")
        else:
            yield Result(state=State.OK, summary=render.timespan(seconds))
            yield Metric("uptime", seconds)
    elif kind == "Resources":
        for label, field, metric in RESOURCES:
            value = row.get(field)
            if type(value) not in (int, float) or not 0 <= value <= 100:
                yield Result(state=State.UNKNOWN, summary=f"{label}: invalid or missing")
                continue
            yield from check_levels(value, levels_upper=params["levels"], metric_name=metric,
                                    label=label, render_func=render_resource_percent, boundaries=(0, 100))
    elif kind == "Storage":
        for field, label in (("logDisk", "Log disk"), ("dbStatus", "Database")):
            yield status(label, row.get(field), {"available", "ok"}, {"failed", "unavailable", "not available", "error"})
    elif kind == "HA":
        yield status("Configuration sync", row.get("cfg_sync_state"),
                     {"standalone", "synchronized", "in sync", "in-sync", "synced"},
                     {"out of sync", "out-of-sync", "not synchronized", "failed"})
    elif kind == "VM license":
        yield status("License", row.get("vmLicense"), {"valid"}, {"invalid", "expired"})
    elif kind == "Interface":
        yield from check_interface(row)
    elif kind == "Signatures":
        yield check_signatures(row, params.get("signature_age", SIGNATURE_AGE), datetime.now(timezone.utc).date())
    elif kind == "Update":
        raw = row.get("updateStatus")
        if row.get("isUpdating") is True:
            yield Result(state=State.OK, summary="Status: Updating")
        elif isinstance(raw, str) and raw.strip():
            label = raw.strip().lower().removeprefix("task_").replace("_", " ").capitalize()
            state = State.CRIT if label in ("Error", "Failed", "Failure") else State.OK
            yield Result(state=state, summary=f"Status: {label}")
        else:
            yield Result(state=State.UNKNOWN, summary="Status: Unknown")
        if type(row.get("scheduled")) is bool:
            schedule = "Enabled" if row["scheduled"] else "Disabled"
            yield Result(state=State.OK, summary=f"Scheduled updates: {schedule}")
    elif kind == "FortiGuard":
        yield from check_subscription(row, params["days"])
    elif kind == "Certificate":
        yield status("Certificate", row.get("status"), {"ok"}, {"expired", "invalid", "revoked"})
        date, fmt = row.get("validTo"), "%Y-%m-%d %H:%M:%S GMT"
        try:
            expiry = datetime.strptime(date, fmt).replace(tzinfo=timezone.utc)
        except (ValueError, TypeError):
            yield Result(state=State.UNKNOWN, summary="Invalid expiration date")
        else:
            days = (expiry - datetime.now(timezone.utc)).total_seconds() / 86400
            if days <= 0:
                yield Result(state=State.CRIT, summary=f"Expired: {date}")
            yield from check_levels(days, levels_lower=params["days"], metric_name="fortiweb_days",
                                    label="Remaining", render_func=render_days)
    elif kind == "Backend":
        yield from check_backend_pool(row)
    elif kind in STATS:
        if kind == "Policy":
            token = str(row.get("status")).strip().lower()
            label = {"enable": "Enabled", "disable": "Disabled"}.get(token, token)
            yield status("Status", label, {"enabled"}, {"disabled"})
            mode = str(row.get("deployment-mode", "unavailable")).lower()
            title = "HTTP Content Routing" if mode == "http-content-routing" else mode.replace("-", " ").title()
            yield Result(state=State.OK, summary=f"Deployment Mode: {title}")
            yield Result(state=State.OK, summary=f"Virtual Server: {row.get('vserver', 'unavailable')}")
            if mode == "server-pool":
                yield Result(state=State.OK, summary=f"Server Pool: {row.get('server-pool', 'unavailable')}")
            elif mode == "http-content-routing":
                routes = ", ".join(str(route) for route in row.get("routes", []) if route)
                yield Result(state=State.OK, summary=f"HTTP Content Routing: {routes or 'unavailable'}")
        for field in STATS[kind]:
            value = row.get(field)
            label = TRAFFIC_LABELS[field]
            if type(value) in (float, int) and math.isfinite(value):
                yield Metric("fortiweb_" + field.lower(), value)
                yield Result(state=State.OK, summary=f"{label}: {value}")
            elif kind == "Connections":
                yield Result(state=State.UNKNOWN, summary=f"{label}: invalid or missing")


def render_remaining_days(value):
    """
    Format subscription lifetime as whole calendar days.

    Input:
        value: Remaining lifetime in days.

    Output:
        Formatted day count.

    """
    return f"{value:.0f} days"


def check_subscription(row, levels):
    """
    Evaluate FortiGuard subscription validity and remaining lifetime.

    Input:
        row: Filtered subscription record from the FortiWeb Monitor API.
        levels: Lower warning and critical thresholds in days.

    Output:
        Yields validity, expiry and remaining lifetime results and the lifetime metric when available.

    """
    valid = row.get("is_valid")
    if type(valid) is bool:
        yield Result(state=State.OK if valid else State.CRIT,
                     summary="Status: Valid" if valid else "Status: Invalid")
    else:
        yield Result(state=State.UNKNOWN, summary="Status: Unknown")
    expiry = row.get("expired")
    if expiry in NO_DATE:
        if valid is not False:
            yield Result(state=State.UNKNOWN, summary="Expiry: unavailable")
    else:
        try:
            date = datetime.strptime(expiry, "%Y-%m-%d").date()
        except (TypeError, ValueError):
            yield Result(state=State.UNKNOWN, summary="Expiry: invalid date")
        else:
            days = (date - datetime.now(timezone.utc).date()).days
            yield Result(state=State.CRIT if days <= 0 else State.OK, summary=f"Expiry: {date}")
            yield from check_levels(days, levels_lower=levels, metric_name="fortiweb_days",
                                    label="Remaining days", render_func=render_remaining_days)


def render_days(value):
    """
    Format remaining lifetime.

    Input:
        value: Remaining lifetime in days.

    Output:
        Text with one decimal place and a day unit.

    """
    return f"{value:.1f} days"


agent_section_fortiweb = AgentSection(name="fortiweb", parse_function=parse_fortiweb,
                                     host_label_function=host_labels_fortiweb)
check_plugin_fortiweb = CheckPlugin(
    name="fortiweb", service_name="%s", discovery_function=discover_fortiweb,
    check_function=check_fortiweb, check_ruleset_name="fortiweb",
    check_default_parameters={"signature_age": SIGNATURE_AGE, "levels": ("fixed", (80.0, 90.0)), "days": ("fixed", (30.0, 14.0))},
)
