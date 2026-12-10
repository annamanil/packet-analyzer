from scapy.all import sniff, IP, TCP
import argparse

def packet_callback(pkt):
    if IP in pkt and TCP in pkt:
        print(f"{pkt[IP].src}:{pkt[TCP].sport} -> {pkt[IP].dst}:{pkt[TCP].dport}  Flags: {pkt[TCP].flags}")

def main():
    parser = argparse.ArgumentParser(description="Live packet sniffer")
    parser.add_argument("-i", "--interface", default="eth0", help="Network interface")
    parser.add_argument("-c", "--count", type=int, default=20, help="Number of packets to capture")
    args = parser.parse_args()

    print(f"Sniffing on {args.interface}, capturing {args.count} packets...")
    sniff(iface=args.interface, prn=packet_callback, count=args.count)

if __name__ == "__main__":
    main()