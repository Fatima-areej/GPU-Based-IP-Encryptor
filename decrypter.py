import hashlib
import hmac
import logging
import os
import socket
import struct
import sys

from gpu_aes import AESGpu
from keys import load_master_key, derive_keys
from net_batch import run_batched_udp_server

logging.basicConfig(level=logging.INFO, format='%(asctime)s | %(levelname)s | %(message)s')

# These default to loopback addresses so the project runs on one machine
# with no setup. Set DECRYPTER_HOST to this machine's real IP address to
# run the encrypter and decrypter on two separate machines.
HOST = os.environ.get("DECRYPTER_HOST", "127.0.0.200")
PORT = int(os.environ.get("DECRYPTER_PORT", "9999"))

NONCE_LEN = 12
TAG_LEN = 32  # HMAC SHA256 output size


def bytes_to_ip(b):
    return socket.inet_ntoa(b)


def make_batch_handler(aes, mac_key):
    def handle_batch(batch, sock):
        items = []
        addrs = []
        for data, addr in batch:
            if len(data) < NONCE_LEN + TAG_LEN:
                logging.warning(f"Packet from {addr} too short ({len(data)} bytes), dropping.")
                continue

            nonce = data[:NONCE_LEN]
            tag = data[-TAG_LEN:]
            ciphertext = data[NONCE_LEN:-TAG_LEN]

            expected_tag = hmac.new(mac_key, nonce + ciphertext, hashlib.sha256).digest()
            if not hmac.compare_digest(tag, expected_tag):
                logging.warning(f"HMAC check failed for packet from {addr}, dropping it.")
                continue

            items.append((nonce, ciphertext))
            addrs.append(addr)

        if not items:
            return

        decrypted_list = aes.process_ctr_batch(items)

        for decrypted, addr in zip(decrypted_list, addrs):
            try:
                if len(decrypted) < 8:
                    logging.error(f"Decrypted data from {addr} too short.")
                    continue

                original_src = bytes_to_ip(decrypted[:4])
                original_dst = bytes_to_ip(decrypted[4:8])
                original_payload = decrypted[8:]

                if len(original_payload) < 8:
                    logging.warning("Payload too short for a UDP header, dropping.")
                    continue

                # UDP header layout: source port, dest port, length, checksum,
                # 2 bytes each.
                src_port, dst_port, length, checksum = struct.unpack("!HHHH", original_payload[:8])
                real_payload = original_payload[8:]

                # The source IP still cannot be spoofed without a raw
                # socket, so this packet will appear to come from the
                # decrypter itself, not from the original sender.
                sock.sendto(real_payload, (original_dst, dst_port))
                logging.info(f"Forwarded {len(real_payload)} bytes to {original_dst}:{dst_port}, original source {original_src}:{src_port}")
            except Exception as e:
                logging.error(f"Failed to process decrypted packet from {addr}: {e}")

    return handle_batch


def start_decrypter():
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
    start_decrypter()
