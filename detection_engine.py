stats_history = []
from config import HIGH_TRAFFIC_THRESHOLD, PORT_SCAN_THRESHOLD

traffic_count = {}
port_scan = {}
alerts = []
alerted_ips = set()

stats_history = []
total_packets = 0


def analyze_packet(src_ip, port):

    global total_packets
    total_packets += 1

    # High Traffic Detection
    if src_ip in traffic_count:
        traffic_count[src_ip] += 1
    else:
        traffic_count[src_ip] = 1

    if traffic_count[src_ip] > HIGH_TRAFFIC_THRESHOLD:
        if src_ip not in alerted_ips:
            alert = f"High Traffic Detected from {src_ip}"
            alerts.append((alert, "High"))
            alerted_ips.add(src_ip)

    # Port Scan Detection
    if port is not None:
        if src_ip not in port_scan:
            port_scan[src_ip] = set()

        port_scan[src_ip].add(port)

        if len(port_scan[src_ip]) > PORT_SCAN_THRESHOLD:
            alert = f"Possible Port Scan from {src_ip}"
            alerts.append((alert, "Medium"))

    # Graph history
    stats_history.append(total_packets)

    if len(stats_history) > 50:
        stats_history.pop(0)

    return alerts


def get_stats():
    high_count = 0
    medium_count = 0
    

    for alert, risk in alerts:
        if risk == "High":
            high_count += 1
        elif risk == "Medium":
            medium_count += 1

    return {
        "total_packets": total_packets,
        "unique_ips": len(traffic_count),
        "high_alerts": high_count,
        "medium_alerts": medium_count
        
    }
