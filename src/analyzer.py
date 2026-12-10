from scapy.all import rdpcap, IP, TCP
from collections import defaultdict
import argparse

def analyze_pcap(filepath):
    packets = rdpcap(filepath)
    print(f"Loaded {len(packets)} packets from {filepath}\n")

    syn_tracker = defaultdict(set)       # src_ip -> set of dst_ports (port scan detection)
    conn_tracker = defaultdict(list)     # (src_ip, dst_ip, dst_port) -> list of timestamps (brute force detection)
    ip_pair_traffic = defaultdict(int)   # (src, dst) -> packet count

    for pkt in packets:
        if IP in pkt and TCP in pkt:
            src = pkt[IP].src
            dst = pkt[IP].dst
            dport = pkt[TCP].dport
            flags = pkt[TCP].flags
            ip_pair_traffic[(src, dst)] += 1

            # SYN packet with no ACK = potential scan probe
            if flags == "S":
                syn_tracker[src].add(dport)

            # Track repeated connections to same port (brute force signature)
            conn_tracker[(src, dst, dport)].append(float(pkt.time))

    print("=" * 60)
    print("PORT SCAN DETECTION")
    print("=" * 60)
    for src, ports in syn_tracker.items():
        if len(ports) > 10:  # threshold: scanning many ports = suspicious
            print(f"[ALERT] {src} sent SYN probes to {len(ports)} different ports")
            print(f"        Ports: {sorted(ports)[:20]}{'...' if len(ports) > 20 else ''}")

    print("\n" + "=" * 60)
    print("BRUTE FORCE / REPEATED CONNECTION DETECTION")
    print("=" * 60)
    for (src, dst, port), timestamps in conn_tracker.items():
        if len(timestamps) >= 5:
            duration = max(timestamps) - min(timestamps)
            print(f"[ALERT] {src} -> {dst}:{port}")
            print(f"        {len(timestamps)} connection attempts in {duration:.2f} seconds")

    print("\n" + "=" * 60)
    print("TOP TALKERS (most packets exchanged)")
    print("=" * 60)
    sorted_pairs = sorted(ip_pair_traffic.items(), key=lambda x: x[1], reverse=True)
    for (src, dst), count in sorted_pairs[:5]:
        print(f"{src} -> {dst}: {count} packets")

def main():
    parser = argparse.ArgumentParser(description="Packet Analysis Tool - Port Scan & Brute Force Detection")
    parser.add_argument("pcap_file", help="Path to the .pcap file to analyze")
    args = parser.parse_args()
    analyze_pcap(args.pcap_file)

if __name__ == "__main__":
    main()