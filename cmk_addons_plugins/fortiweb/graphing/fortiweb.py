"""
FortiWeb performance metrics, historical graphs and utilization bar.

Define graphs for resource usage, interface traffic and remaining lifetime.
"""
from cmk.graphing.v1 import Title
from cmk.graphing.v1.graphs import Graph, MinimalRange
from cmk.graphing.v1.metrics import Color, DecimalNotation, Metric, StrictPrecision, Unit
from cmk.graphing.v1.perfometers import Bidirectional, Closed, FocusRange, Open, Perfometer, Stacked

COUNT = Unit(DecimalNotation(""), StrictPrecision(0))
# The monitor schema does not specify timing units.
RAW = Unit(DecimalNotation(""), StrictPrecision(2))

PERCENT = Unit(DecimalNotation("%"), StrictPrecision(2))
metric_fortiweb_cpu_percent = Metric(
    name="fortiweb_cpu_percent", title=Title("CPU usage"), unit=PERCENT, color=Color.BLUE)
metric_fortiweb_memory_percent = Metric(
    name="fortiweb_memory_percent", title=Title("Memory usage"), unit=PERCENT, color=Color.PURPLE)
metric_fortiweb_disk_percent = Metric(
    name="fortiweb_disk_percent", title=Title("Disk usage"), unit=PERCENT, color=Color.GREEN)
metric_fortiweb_days = Metric(
    name="fortiweb_days", title=Title("Remaining lifetime"),
    unit=Unit(DecimalNotation("days"), StrictPrecision(1)), color=Color.ORANGE)
metric_fortiweb_sessioncount = Metric(
    name="fortiweb_sessioncount", title=Title("Active sessions"), unit=COUNT, color=Color.BLUE)
metric_fortiweb_conncntpersec = Metric(
    name="fortiweb_conncntpersec", title=Title("New connections per second"),
    unit=Unit(DecimalNotation("/s"), StrictPrecision(1)), color=Color.GREEN)
metric_fortiweb_client_rtt = Metric(
    name="fortiweb_client_rtt", title=Title("Client RTT"), unit=RAW, color=Color.BLUE)
metric_fortiweb_server_rtt = Metric(
    name="fortiweb_server_rtt", title=Title("Server RTT"), unit=RAW, color=Color.GREEN)
metric_fortiweb_app_response_time = Metric(
    name="fortiweb_app_response_time", title=Title("Application response time"), unit=RAW, color=Color.PURPLE)

RESOURCE_RANGE = MinimalRange(0, 100)
graph_fortiweb_resources = Graph(
    name="fortiweb_resources", title=Title("FortiWeb utilization"),
    simple_lines=["fortiweb_cpu_percent", "fortiweb_memory_percent", "fortiweb_disk_percent"],
    minimal_range=RESOURCE_RANGE)
graph_fortiweb_cpu = Graph(
    name="fortiweb_cpu", title=Title("FortiWeb CPU usage"),
    simple_lines=["fortiweb_cpu_percent"], minimal_range=RESOURCE_RANGE)
graph_fortiweb_memory = Graph(
    name="fortiweb_memory", title=Title("FortiWeb Memory usage"),
    simple_lines=["fortiweb_memory_percent"], minimal_range=RESOURCE_RANGE)
graph_fortiweb_disk = Graph(
    name="fortiweb_disk", title=Title("FortiWeb Disk usage"),
    simple_lines=["fortiweb_disk_percent"], minimal_range=RESOURCE_RANGE)
perfometer_fortiweb_resources = Stacked(
    name="fortiweb_resources",
    upper=Perfometer(name="fortiweb_resources_cpu", focus_range=FocusRange(Closed(0), Closed(100)),
                     segments=["fortiweb_cpu_percent"]),
    lower=Perfometer(name="fortiweb_resources_memory", focus_range=FocusRange(Closed(0), Closed(100)),
                     segments=["fortiweb_memory_percent"]),
)
perfometer_fortiweb_cpu = Perfometer(
    name="fortiweb_cpu", focus_range=FocusRange(Closed(0), Closed(100)), segments=["fortiweb_cpu_percent"])
graph_fortiweb_days = Graph(
    name="fortiweb_days", title=Title("FortiWeb remaining lifetime"), simple_lines=["fortiweb_days"])
graph_fortiweb_sessions = Graph(
    name="fortiweb_sessions", title=Title("FortiWeb active sessions"), simple_lines=["fortiweb_sessioncount"])
graph_fortiweb_connections = Graph(
    name="fortiweb_connections", title=Title("FortiWeb new connections per second"),
    simple_lines=["fortiweb_conncntpersec"])
graph_fortiweb_rtt = Graph(
    name="fortiweb_rtt", title=Title("FortiWeb round-trip time (API values)"),
    simple_lines=["fortiweb_client_rtt", "fortiweb_server_rtt"], optional=["fortiweb_client_rtt"])
graph_fortiweb_response = Graph(
    name="fortiweb_response", title=Title("FortiWeb application response time (API values)"),
    simple_lines=["fortiweb_app_response_time"])

metric_fortiweb_if_in_bps = Metric(
    name="fortiweb_if_in_bps", title=Title("Inbound traffic"),
    unit=Unit(DecimalNotation("bit/s"), StrictPrecision(2)), color=Color.BLUE)

metric_fortiweb_if_out_bps = Metric(
    name="fortiweb_if_out_bps", title=Title("Outbound traffic"),
    unit=Unit(DecimalNotation("bit/s"), StrictPrecision(2)), color=Color.GREEN)
graph_fortiweb_interface_bandwidth = Graph(
    name="fortiweb_interface_bandwidth", title=Title("Interface bandwidth"),
    simple_lines=["fortiweb_if_in_bps", "fortiweb_if_out_bps"])

metric_fortiweb_in_usage = Metric(
    name="fortiweb_in_usage", title=Title("Inbound utilization"),
    unit=Unit(DecimalNotation("%"), StrictPrecision(2)), color=Color.BLUE)

metric_fortiweb_out_usage = Metric(
    name="fortiweb_out_usage", title=Title("Outbound utilization"),
    unit=Unit(DecimalNotation("%"), StrictPrecision(2)), color=Color.GREEN)
graph_fortiweb_interface_link_utilization = Graph(
    name="fortiweb_interface_link_utilization", title=Title("Interface link utilization"),
    simple_lines=["fortiweb_in_usage", "fortiweb_out_usage"])

metric_fortiweb_rx_packets = Metric(
    name="fortiweb_rx_packets", title=Title("Received packets"),
    unit=Unit(DecimalNotation("/s"), StrictPrecision(2)), color=Color.BLUE)

metric_fortiweb_tx_packets = Metric(
    name="fortiweb_tx_packets", title=Title("Transmitted packets"),
    unit=Unit(DecimalNotation("/s"), StrictPrecision(2)), color=Color.GREEN)
graph_fortiweb_interface_packets = Graph(
    name="fortiweb_interface_packets", title=Title("Interface packets"),
    simple_lines=["fortiweb_rx_packets", "fortiweb_tx_packets"])

metric_fortiweb_rx_errors = Metric(
    name="fortiweb_rx_errors", title=Title("Receive errors"),
    unit=Unit(DecimalNotation("/s"), StrictPrecision(2)), color=Color.BLUE)

metric_fortiweb_tx_errors = Metric(
    name="fortiweb_tx_errors", title=Title("Transmit errors"),
    unit=Unit(DecimalNotation("/s"), StrictPrecision(2)), color=Color.GREEN)
graph_fortiweb_interface_errors = Graph(
    name="fortiweb_interface_errors", title=Title("Interface errors"),
    simple_lines=["fortiweb_rx_errors", "fortiweb_tx_errors"])

perfometer_fortiweb_memory_percent = Perfometer(
    name="fortiweb_memory_percent", focus_range=FocusRange(Closed(0), Closed(100)), segments=["fortiweb_memory_percent"],
)
perfometer_fortiweb_disk_percent = Perfometer(
    name="fortiweb_disk_percent", focus_range=FocusRange(Closed(0), Closed(100)), segments=["fortiweb_disk_percent"],
)
perfometer_fortiweb_days = Perfometer(
    name="fortiweb_days", focus_range=FocusRange(Open(0), Open(365)), segments=["fortiweb_days"],
)
perfometer_fortiweb_sessioncount = Perfometer(
    name="fortiweb_sessioncount", focus_range=FocusRange(Closed(0), Open(100)), segments=["fortiweb_sessioncount"],
)
perfometer_fortiweb_conncntpersec = Perfometer(
    name="fortiweb_conncntpersec", focus_range=FocusRange(Closed(0), Open(100)), segments=["fortiweb_conncntpersec"],
)
perfometer_fortiweb_client_rtt = Perfometer(
    name="fortiweb_client_rtt", focus_range=FocusRange(Closed(0), Open(100)), segments=["fortiweb_client_rtt"],
)
perfometer_fortiweb_server_rtt = Perfometer(
    name="fortiweb_server_rtt", focus_range=FocusRange(Closed(0), Open(100)), segments=["fortiweb_server_rtt"],
)
perfometer_fortiweb_app_response_time = Perfometer(
    name="fortiweb_app_response_time", focus_range=FocusRange(Closed(0), Open(100)), segments=["fortiweb_app_response_time"],
)
perfometer_fortiweb_in_usage_pair = Bidirectional(
    name="fortiweb_in_usage_pair",
    left=Perfometer(name="fortiweb_in_usage_pair_left", focus_range=FocusRange(Closed(0), Closed(100)),
                    segments=["fortiweb_in_usage"]),
    right=Perfometer(name="fortiweb_in_usage_pair_right", focus_range=FocusRange(Closed(0), Closed(100)),
                     segments=["fortiweb_out_usage"]),
)
perfometer_fortiweb_if_in_bps_pair = Bidirectional(
    name="fortiweb_if_in_bps_pair",
    left=Perfometer(name="fortiweb_if_in_bps_pair_left", focus_range=FocusRange(Closed(0), Open(1000000)),
                    segments=["fortiweb_if_in_bps"]),
    right=Perfometer(name="fortiweb_if_in_bps_pair_right", focus_range=FocusRange(Closed(0), Open(1000000)),
                     segments=["fortiweb_if_out_bps"]),
)
