from scapy.all import sniff
from scapy.layers.inet import IP, TCP, UDP
from detection_engine import analyze_packet

def packet_callback(packet):
    if packet.haslayer(IP):
        src_ip = packet[IP].src

        port = None
        if packet.haslayer(TCP):
            port = packet[TCP].dport
        elif packet.haslayer(UDP):
            port = packet[UDP].dport

        analyze_packet(src_ip, port)

def start_sniffing():
    sniff(prn=packet_callback, store=False)
