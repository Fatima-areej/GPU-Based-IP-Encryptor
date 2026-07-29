# GPU Based IP Encryptor

<p align="center">
  <img src="parallel-crypt-poster.png" alt="Parallel Crypt poster" width="100%">
</p>

This project encrypts network traffic using AES, but the AES math runs on
the GPU (through CUDA) instead of the CPU. The idea is that a GPU can
encrypt many packets faster than a CPU can, which matters on a busy
network link.

Everything currently runs at the application layer over UDP, using
Python sockets. Nothing here touches the real IP stack, so it can be
tested entirely on one machine using loopback addresses, or across two
machines on the same network.

## How the pipeline works

There are five programs, meant to run at the same time, usually as
separate processes:

1. `pcap_gen.py` creates a file of network traffic (`test_traffic.pcap`)
   for testing. Each packet has a random source address and a small
   random payload.

2. `injector.py` reads that pcap file and sends each packet, one at a
   time, to the encrypter. This stands in for a real traffic source.

3. `encrypter.py` receives packets, pulls out the original source
   address, destination address, and payload, encrypts all of that on
   the GPU, and sends the result to the decrypter.

4. `decrypter.py` receives the encrypted data, checks that it has not
   been tampered with, decrypts it on the GPU, and forwards the original
   payload to the original destination address and port.

5. `destination.py` is a simple server that stands in for the real
   final destination. It just receives and logs what arrives.

So the flow looks like this:

```
pcap_gen.py produces test_traffic.pcap

injector.py sends to encrypter.py
encrypter.py sends to decrypter.py
decrypter.py sends to destination.py
```

## Files

* `gpu_aes.py`: The AES implementation. Builds the AES lookup tables and
  round keys on the CPU, then runs the actual encryption on the GPU
  using a CUDA kernel.
* `keys.py`: Loads the shared secret key, either from an environment
  variable or from a local key file, and splits it into a separate
  encryption key and authentication key.
* `net_batch.py`: A small helper that groups incoming packets together
  so the GPU can encrypt or decrypt several of them in one call instead
  of one at a time.
* `encrypter.py`: Listens for packets, encrypts them, and forwards them
  to the decrypter.
* `decrypter.py`: Listens for encrypted packets, checks and decrypts
  them, and forwards the result to the real destination.
* `injector.py`: Sends test packets from a pcap file into the
  encrypter.
* `destination.py`: A simple server that receives and logs the final
  decrypted payload.
* `pcap_gen.py`: Generates the test pcap file used by `injector.py`.
* `requirements.txt`: Python packages needed to run this project.

## Encryption details

* AES 128 is used in CTR mode. CTR mode turns the AES block cipher into
  a stream cipher, so it can encrypt data of any length without padding,
  and it does not have the pattern leaking weakness that comes with using
  AES in ECB mode.

* Every packet gets a new random nonce, so the same payload never
  produces the same ciphertext twice.

* After encrypting, the encrypter also computes an HMAC SHA256 tag over
  the nonce and ciphertext. The decrypter checks this tag before doing
  anything else. If a packet was changed in transit, or is not genuine,
  the tag will not match and the decrypter drops the packet instead of
  decrypting it.

* Together, this gives confidentiality (the payload is encrypted),
  integrity (any change to the packet is detected), and authenticity
  (only someone with the shared key could have produced a valid tag).

## The shared key

Both the encrypter and the decrypter need the same secret key. On
startup, each one looks for the key in this order:

1. The `GPU_IP_ENCRYPTOR_KEY` environment variable, as a hex string.
2. A `secret.key` file in the project folder.
3. If neither exists, a new random key is generated and saved to
   `secret.key`.

## Running on one machine

1. Install the required Python packages:

   ```
   pip install -r requirements.txt
   ```

2. Make sure you have an NVIDIA GPU, the CUDA toolkit, and a working
   MSVC compiler installed (needed once, the first time the CUDA code
   is compiled).

3. In separate terminals, start these in order:

   ```
   python destination.py
   python decrypter.py
   python encrypter.py
   ```

4. Generate test traffic and send it through the pipeline:

   ```
   python pcap_gen.py
   python injector.py
   ```

5. Watch the `destination.py` terminal. It should log a payload for
   every packet sent by the injector.

## Running on two machines

Set these environment variables before starting each program, using
the real IP address of each machine instead of the loopback defaults:

* On the encrypter machine: `ENCRYPTER_HOST`, `DECRYPTER_HOST`
* On the decrypter machine: `DECRYPTER_HOST`

Both machines need a CUDA capable GPU, since both the encrypter and the
decrypter run AES on the GPU. Both machines also need the UDP port
(9999 by default) open in their firewall.

## Known limits

* Only UDP payloads are handled correctly right now. TCP packets are
  not parsed.
* The decrypter cannot spoof the original source address without a raw
  socket, so the final destination sees the packet as coming from the
  decrypter, not from the real original sender.
* This is a demonstration setup. A real deployment would need to work
  at the IP layer directly instead of tunneling over UDP sockets.
