import logging
import queue
import socket
import threading
import time


def run_batched_udp_server(host, port, handle_batch, batch_max=64, batch_window=0.005, recv_buf=65535):
    """
    Binds a UDP socket and passes received packets to handle_batch in
    small groups instead of one at a time. This lets a single GPU kernel
    call encrypt or decrypt many packets at once.

    A background thread only reads the socket and puts (data, addr) pairs
    on a queue. It never touches the GPU, so there is no issue with using
    the CUDA context from more than one thread. The main thread waits for
    the first packet of a group, then keeps collecting more packets for
    up to batch_window seconds or until batch_max is reached, then calls
    handle_batch(batch, sock).
    """
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((host, port))
    logging.info(f"Listening on {host}:{port}")

    q = queue.Queue()

    def reader():
        while True:
            data, addr = sock.recvfrom(recv_buf)
            q.put((data, addr))

    threading.Thread(target=reader, daemon=True).start()

    try:
        while True:
            batch = [q.get()]
            deadline = time.time() + batch_window
            while len(batch) < batch_max:
                remaining = deadline - time.time()
                if remaining <= 0:
                    break
                try:
                    batch.append(q.get(timeout=remaining))
                except queue.Empty:
                    break

            try:
                handle_batch(batch, sock)
            except Exception as e:
                logging.error(f"Batch processing failed ({len(batch)} packets): {e}")
    finally:
        sock.close()
