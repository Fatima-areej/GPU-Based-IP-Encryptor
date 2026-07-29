import logging
import os
import random

from scapy.all import wrpcap, IP, UDP, Ether

logging.basicConfig(level=logging.INFO, format='%(asctime)s | %(levelname)s | %(message)s')


def generate_pcap(filename="test_traffic.pcap", packet_count=20000):
    """Generates a pcap file filled with random test packets."""
    logging.info(f"Generating {packet_count} packets for {filename}...")
    packets = []

    for i in range(packet_count):
        src_ip = f"127.0.0.{random.randint(1, 254)}"
        dst_ip = "127.0.0.1"

        sport = random.randint(1024, 65535)
        dport = 12345

        payload_size = random.randint(16, 128)
        payload = os.urandom(payload_size)

        pkt = Ether() / IP(src=src_ip, dst=dst_ip) / UDP(sport=sport, dport=dport) / payload
        packets.append(pkt)

    wrpcap(filename, packets)
    logging.info(f"Successfully generated {filename} with {len(packets)} packets.")


if __name__ == "__main__":
    generate_pcap()
