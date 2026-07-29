import hashlib
import hmac
import logging
import os
import secrets
import socket
import sys

from scapy.all import IP

from gpu_aes import AESGpu
from keys import load_master_key, derive_keys
from net_batch import run_batched_udp_server

logging.basicConfig(level=logging.INFO, format='%(asctime)s | %(levelname)s | %(message)s')

# These default to loopback addresses so the project runs on one machine
# with no setup. Set these environment variables to real IP addresses to
# run the encrypter and decrypter on two separate machines.
HOST = os.environ.get("ENCRYPTER_HOST", "127.0.0.100")
PORT = int(os.environ.get("ENCRYPTER_PORT", "9999"))
DECRYPTER_IP = os.environ.get("DECRYPTER_HOST", "127.0.0.200")
DECRYPTER_PORT = int(os.environ.get("DECRYPTER_PORT", "9999"))

NONCE_LEN = 12
TAG_LEN = 32  # HMAC SHA256 output size


def ip_to_bytes(ip):
    return socket.inet_aton(ip)


def make_batch_handler(aes, mac_key):
    def handle_batch(batch, sock):
        items = []
        meta = []
        for data, addr in batch:
            try:
                pkt = IP(data)
                blob = ip_to_bytes(pkt.src) + ip_to_bytes(pkt.dst) + bytes(pkt.payload)
                items.append((secrets.token_bytes(NONCE_LEN), blob))
                meta.append((pkt.src, pkt.dst))
            except Exception as e:
                logging.error(f"Failed to parse packet from {addr}: {e}")

        if not items:
            return

        ciphertexts = aes.process_ctr_batch(items)

        for (nonce, _), ciphertext, (src_ip, dst_ip) in zip(items, ciphertexts, meta):
            # This encrypts, then authenticates. The tag covers the nonce
            # and the ciphertext, so if a packet is tampered with or sent
            # again with a different nonce, the decrypter will reject it
            # instead of decrypting bad data.
            tag = hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()
            sock.sendto(nonce + ciphertext + tag, (DECRYPTER_IP, DECRYPTER_PORT))

        logging.info(f"Encrypted and forwarded {len(ciphertexts)} packets to {DECRYPTER_IP}:{DECRYPTER_PORT}")

    return handle_batch


def start_encrypter():
    master_key = load_master_key()
    enc_key, mac_key = derive_keys(master_key)

    try:
        aes = AESGpu(enc_key)
        logging.info("GPU AES initialized.")
    except Exception as e:
        logging.error(f"Failed to init GPU AES: {e}")
        sys.exit(1)

    run_batched_udp_server(HOST, PORT, make_batch_handler(aes, mac_key))


if __name__ == "__main__":
    start_encrypter()
