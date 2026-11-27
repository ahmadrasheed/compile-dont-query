
"""cdq_decoders: deterministic NetFlow v3 value decoders for 'Compile, Don't Query' (no LLM)."""
import json

VERSION = "1.3"
CHANGELOG = {"1.0": "initial decoders (TCP flags, protocol, ports, nDPI, ICMP, DNS, FTP, units, wrap-around, degenerate flows)",
             "1.1": "singular units: '1 byte', '1 packet'",
             "1.2": "singular rate unit: '1 byte/s'",
             "1.3": "kB below 1,000 kB, then MB (was kB up to 10 MB); same for kB/s and kbit/s"}

_IAT = [(f"{d}_IAT_{s}", d) for d in ("SRC_TO_DST", "DST_TO_SRC") for s in ("MIN", "MAX", "AVG", "STDDEV")]
FD = {
    "L4_DST_PORT": ("Destination transport-layer port (the service being contacted)", "port"),
    "PROTOCOL": ("IP protocol number of the flow", "code"),
    "L7_PROTO": ("Application-layer protocol detected by deep packet inspection (nDPI)", "code"),
    "IN_BYTES": ("Total bytes sent from the source (client) to the destination (server)", "bytes"),
    "OUT_BYTES": ("Total bytes sent from the destination (server) back to the source (client)", "bytes"),
    "IN_PKTS": ("Number of packets sent from source to destination", "packets"),
    "OUT_PKTS": ("Number of packets sent from destination to source", "packets"),
    "TCP_FLAGS": ("All TCP flags seen in the flow in either direction (cumulative OR)", "TCP flags"),
    "CLIENT_TCP_FLAGS": ("All TCP flags sent by the client (source)", "TCP flags"),
    "SERVER_TCP_FLAGS": ("All TCP flags sent by the server (destination)", "TCP flags"),
    "FLOW_DURATION_MILLISECONDS": ("Total duration of the flow", "ms"),
    "DURATION_IN": ("Duration of the client-to-server direction of the flow", "ms"),
    "DURATION_OUT": ("Duration of the server-to-client direction of the flow", "ms"),
    "MIN_TTL": ("Smallest IP time-to-live (TTL) value seen in the flow", "TTL"),
    "MAX_TTL": ("Largest IP time-to-live (TTL) value seen in the flow", "TTL"),
    "LONGEST_FLOW_PKT": ("Length of the longest packet in the flow", "bytes"),
    "SHORTEST_FLOW_PKT": ("Length of the shortest packet in the flow", "bytes"),
    "MIN_IP_PKT_LEN": ("Smallest IP packet length in the flow", "bytes"),
    "MAX_IP_PKT_LEN": ("Largest IP packet length in the flow", "bytes"),
    "SRC_TO_DST_SECOND_BYTES": ("Bytes per second sent from source to destination", "bytes/s"),
    "DST_TO_SRC_SECOND_BYTES": ("Bytes per second sent from destination to source", "bytes/s"),
    "RETRANSMITTED_IN_BYTES": ("TCP bytes retransmitted from source to destination", "bytes"),
    "RETRANSMITTED_IN_PKTS": ("TCP packets retransmitted from source to destination", "packets"),
    "RETRANSMITTED_OUT_BYTES": ("TCP bytes retransmitted from destination to source", "bytes"),
    "RETRANSMITTED_OUT_PKTS": ("TCP packets retransmitted from destination to source", "packets"),
    "SRC_TO_DST_AVG_THROUGHPUT": ("Average throughput from source to destination", "bits/s"),
    "DST_TO_SRC_AVG_THROUGHPUT": ("Average throughput from destination to source", "bits/s"),
    "NUM_PKTS_UP_TO_128_BYTES": ("Number of packets with IP size up to 128 bytes", "packets"),
    "NUM_PKTS_128_TO_256_BYTES": ("Number of packets with IP size between 128 and 256 bytes", "packets"),
    "NUM_PKTS_256_TO_512_BYTES": ("Number of packets with IP size between 256 and 512 bytes", "packets"),
    "NUM_PKTS_512_TO_1024_BYTES": ("Number of packets with IP size between 512 and 1024 bytes", "packets"),
    "NUM_PKTS_1024_TO_1514_BYTES": ("Number of packets with IP size between 1024 and 1514 bytes", "packets"),
    "TCP_WIN_MAX_IN": ("Largest TCP window advertised in the source-to-destination direction", "bytes"),
    "TCP_WIN_MAX_OUT": ("Largest TCP window advertised in the destination-to-source direction", "bytes"),
    "ICMP_TYPE": ("ICMP type and code encoded as type*256+code (0 is also used for non-ICMP flows)", "code"),
    "ICMP_IPV4_TYPE": ("ICMP type (0 is also used for non-ICMP flows)", "code"),
    "DNS_QUERY_TYPE": ("DNS query type requested (0 = no DNS query)", "code"),
    "DNS_TTL_ANSWER": ("TTL of the first DNS answer record", "seconds"),
    "FTP_COMMAND_RET_CODE": ("FTP server reply code (0 = no FTP reply)", "code"),
}
for _f, _d in _IAT:
    _w = "source to destination" if _d == "SRC_TO_DST" else "destination to source"
    _s = {"MIN": "Minimum", "MAX": "Maximum", "AVG": "Average", "STDDEV": "Standard deviation of"}[_f.rsplit("_", 1)[1]]
    FD[_f] = (f"{_s} inter-arrival time between consecutive packets from {_w}", "ms")

BITMASK = {"TCP_FLAGS", "CLIENT_TCP_FLAGS", "SERVER_TCP_FLAGS"}
TCP_BITS = [(1, "FIN"), (2, "SYN"), (4, "RST"), (8, "PSH"), (16, "ACK"), (32, "URG"), (64, "ECE"), (128, "CWR")]
PROTO = {1: "ICMP", 2: "IGMP", 6: "TCP", 17: "UDP", 47: "GRE", 50: "ESP", 58: "ICMPv6", 132: "SCTP"}
PORTS = {20: "FTP-data", 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 67: "DHCP server", 68: "DHCP client",
         69: "TFTP", 80: "HTTP", 110: "POP3", 123: "NTP", 135: "MS-RPC", 137: "NetBIOS name", 138: "NetBIOS datagram",
         139: "NetBIOS session", 143: "IMAP", 161: "SNMP", 162: "SNMP trap", 389: "LDAP", 443: "HTTPS", 445: "SMB",
         502: "Modbus", 514: "Syslog", 993: "IMAPS", 995: "POP3S", 1433: "MS-SQL", 1880: "Node-RED (IoT flow editor)",
         1883: "MQTT", 1900: "SSDP", 3306: "MySQL", 3389: "RDP", 5353: "mDNS", 5355: "LLMNR", 5432: "PostgreSQL",
         5900: "VNC", 6379: "Redis", 8080: "HTTP alternate", 8443: "HTTPS alternate", 8883: "MQTT over TLS",
         27017: "MongoDB"}
ICMP_T = {0: "echo reply", 3: "destination unreachable", 4: "source quench", 5: "redirect", 8: "echo request",
          11: "time exceeded", 12: "parameter problem", 13: "timestamp request", 14: "timestamp reply"}
UNREACH = {0: "network unreachable", 1: "host unreachable", 2: "protocol unreachable", 3: "port unreachable",
           9: "network administratively prohibited", 10: "host administratively prohibited",
           13: "communication administratively prohibited"}
DNS_QT = {1: "A", 2: "NS", 5: "CNAME", 6: "SOA", 12: "PTR", 15: "MX", 16: "TXT", 28: "AAAA", 33: "SRV", 65: "HTTPS", 255: "ANY"}
FTP_RC = {125: "data connection already open", 150: "opening data connection", 200: "command OK", 220: "service ready",
          221: "closing control connection", 226: "transfer complete", 230: "user logged in", 250: "file action OK",
          331: "user name OK, password needed", 421: "service not available", 425: "cannot open data connection",
          500: "syntax error", 501: "syntax error in parameters", 502: "command not implemented",
          530: "not logged in", 550: "file unavailable"}
IAT_S2D = {f for f, d in _IAT if d == "SRC_TO_DST"}
IAT_D2S = {f for f, d in _IAT if d == "DST_TO_SRC"}
RATE = {"SRC_TO_DST_AVG_THROUGHPUT", "DST_TO_SRC_AVG_THROUGHPUT", "SRC_TO_DST_SECOND_BYTES", "DST_TO_SRC_SECOND_BYTES"}
DURATION = {"FLOW_DURATION_MILLISECONDS", "DURATION_IN", "DURATION_OUT"}

_NDPI = {}
def load_ndpi(path):
    global _NDPI
    _NDPI = {int(k): v for k, v in json.load(open(path)).items()}

def _ndpi_name(i):
    return _NDPI.get(int(i), f"id {int(i)}")

def tcp_flags(v, flow=None):
    v = int(v)
    if flow is not None and int(flow.get("PROTOCOL", 6)) != 6:
        return "no TCP flags (not a TCP flow)"
    if v == 0:
        return "no TCP flags"
    return "+".join(n for b, n in TCP_BITS if v & b)

def protocol(v):
    v = int(v)
    return f"{PROTO.get(v, 'IP protocol')} ({v})"

def port(v):
    v = int(v)
    if v == 0:
        return "0 (no transport port, e.g. ICMP or other non-TCP/UDP traffic)"
    if v in PORTS:
        return f"{v} ({PORTS[v]})"
    rng = "well-known" if v < 1024 else "registered" if v < 49152 else "dynamic/ephemeral"
    return f"{v} ({rng} range, no common service)"

def l7(v):
    s = f"{float(v):g}"
    if "." in s:
        m, a = s.split(".")
        return f"{_ndpi_name(m)}.{_ndpi_name(a)} (nDPI {s})"
    return f"{_ndpi_name(s)} (nDPI {s})"

def _is_icmp(flow):
    return flow is None or int(flow.get("PROTOCOL", 1)) in (1, 58)

def icmp_combined(v, flow=None):
    if not _is_icmp(flow):
        return f"not an ICMP flow (ICMP field holds artifact value {int(v)})" if int(v) else "not an ICMP flow"
    t, c = divmod(int(v), 256)
    name = ICMP_T.get(t, f"ICMP type {t}")
    if t == 3:
        name += f" / {UNREACH.get(c, f'code {c}')}"
    note = " (0 is also used for non-ICMP flows)" if flow is None and int(v) == 0 else ""
    return f"{name} (type {t}, code {c}){note}"

def icmp_type(v, flow=None):
    if not _is_icmp(flow):
        return f"not an ICMP flow (ICMP field holds artifact value {int(v)})" if int(v) else "not an ICMP flow"
    t = int(v)
    note = " (0 is also used for non-ICMP flows)" if flow is None and t == 0 else ""
    return f"{ICMP_T.get(t, f'ICMP type {t}')} (type {t}){note}"

def dns_qtype(v):
    v = int(v)
    return "no DNS query" if v == 0 else f"{DNS_QT.get(v, 'type')} query ({v})"

def ftp_code(v):
    v = int(v)
    return "no FTP reply" if v == 0 else f"FTP {v} ({FTP_RC.get(v, 'other reply')})"

def fmt(v, unit):
    v = float(v)
    if unit == "bytes":
        return (f"{v:,.0f} byte" + ("" if v == 1 else "s")) if v < 1e4 else f"{v / 1e3:,.1f} kB" if v < 9.9995e5 else f"{v / 1e6:,.1f} MB"
    if unit == "bytes/s":
        return (f"{v:,.0f} byte" + ("" if v == 1 else "s") + "/s") if v < 1e4 else f"{v / 1e3:,.1f} kB/s" if v < 9.9995e5 else f"{v / 1e6:,.1f} MB/s"
    if unit == "bits/s":
        return f"{v:,.0f} bit/s" if v < 1e4 else f"{v / 1e3:,.1f} kbit/s" if v < 9.9995e5 else f"{v / 1e6:,.1f} Mbit/s"
    if unit == "ms":
        return f"{v:,.0f} ms" if v < 1e4 else f"{v / 1e3:,.1f} s"
    if unit == "packets":
        return f"{v:,.0f} packet" + ("" if v == 1 else "s")
    if unit == "seconds":
        return f"{v:,.0f} s"
    if unit == "TTL":
        return f"TTL {v:.0f}"
    return f"{v:g}"

def collapsed(flow):
    return (flow["IN_PKTS"] + flow["OUT_PKTS"] <= 1) or flow["FLOW_DURATION_MILLISECONDS"] == 0

def degenerate(f, flow):
    """True if the feature value is not meaningful for this flow (single packet / zero duration)."""
    if f in IAT_S2D:
        return flow["IN_PKTS"] <= 1
    if f in IAT_D2S:
        return flow["OUT_PKTS"] <= 1
    if f in RATE:
        return flow["FLOW_DURATION_MILLISECONDS"] == 0
    return False

def decode(f, v, flow=None):
    if f == "L4_DST_PORT": return port(v)
    if f == "PROTOCOL": return protocol(v)
    if f == "L7_PROTO": return l7(v)
    if f in BITMASK: return tcp_flags(v, flow)
    if f == "ICMP_TYPE": return icmp_combined(v, flow)
    if f == "ICMP_IPV4_TYPE": return icmp_type(v, flow)
    if f == "DNS_QUERY_TYPE": return dns_qtype(v)
    if f == "FTP_COMMAND_RET_CODE": return ftp_code(v)
    if f in DURATION and float(v) >= 2 ** 31:
        return "invalid (32-bit counter wrap-around)"
    s = fmt(v, FD[f][1])
    if flow is not None and degenerate(f, flow):
        s += " (not meaningful: single-packet or zero-duration flow)"
    return s
