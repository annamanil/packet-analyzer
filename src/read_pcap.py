from scapy.all import rdpcap, IP, TCP

def read_packets(filepath):
    packets = rdpcap(filepath)
    print(f"Total packets: {len(packets)}\n")

    for i, pkt in enumerate(packets[:10]):  # just first 10 to start
        if IP in pkt:
            src = pkt[IP].src
            dst = pkt[IP].dst
            proto = pkt[IP].proto
            print(f"[{i}] {src} -> {dst}  Protocol: {proto}")

if __name__ == "__main__":
    read_packets("sample_pcaps/hydra_capture.pcap")