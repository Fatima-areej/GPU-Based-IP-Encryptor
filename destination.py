import logging
import socket

logging.basicConfig(level=logging.INFO, format='%(asctime)s | %(levelname)s | %(message)s')

HOST = "127.0.0.1"
PORT = 12345


def start_server():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.bind((HOST, PORT))
        logging.info(f"Destination listening on {HOST}:{PORT}")

        while True:
            data, addr = sock.recvfrom(65535)
            logging.info(f"Received {len(data)} bytes from {addr}")
            logging.info(f"Payload: {data[:20]}...")

    except Exception as e:
        logging.error(f"Error: {e}")
    finally:
        sock.close()


if __name__ == "__main__":
    start_server()
