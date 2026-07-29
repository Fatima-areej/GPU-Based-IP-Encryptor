import os
import sys

if sys.platform == "win32":
    # Some CUDA installs keep runtime DLLs in a bin\x64 folder instead of
    # bin. That folder is not always on PATH, so pycuda can fail to load.
    # This adds both folders before the import so it works either way.
    cuda_path = os.environ.get("CUDA_PATH")
    if cuda_path:
        for sub in ("bin", os.path.join("bin", "x64")):
            candidate = os.path.join(cuda_path, sub)
            if os.path.isdir(candidate):
                os.add_dll_directory(candidate)

import pycuda.driver as cuda
import pycuda.autoinit
from pycuda.compiler import SourceModule
import numpy as np


def make_sbox():
    # Builds the AES lookup table used by SubBytes.
    sbox = [0] * 256
    p = 1
    q = 1

    def rotl8(x, shift):
        return ((x << shift) | (x >> (8 - shift))) & 0xff

    while True:
        p_times_2 = (p << 1) ^ (0x1b if (p & 0x80) else 0)
        p = (p ^ p_times_2) & 0xff

        q ^= q << 1
        q ^= q << 2
        q ^= q << 4
        if q & 0x80: q ^= 0x09
        q &= 0xff

        x = q ^ rotl8(q, 1) ^ rotl8(q, 2) ^ rotl8(q, 3) ^ rotl8(q, 4) ^ 0x63
        sbox[p] = x
        if p == 1: break
    sbox[0] = 0x63
    return np.array(sbox, dtype=np.uint8)


def make_rcon():
    # Builds the round constants used during key expansion.
    rcon = [0] * 11
    rcon[1] = 1
    for i in range(2, 11):
        rcon[i] = rcon[i-1] << 1
        if rcon[i-1] & 0x80:
            rcon[i] ^= 0x11b
        rcon[i] &= 0xff
    return np.array(rcon, dtype=np.uint8)


def key_expansion(key, sbox, rcon):
    # Turns the 16 byte AES key into 11 round keys (176 bytes total).
    w = [0] * 44

    def sub_word(word):
        return (int(sbox[(word >> 24) & 0xff]) << 24) | \
               (int(sbox[(word >> 16) & 0xff]) << 16) | \
               (int(sbox[(word >> 8) & 0xff]) << 8) | \
               (int(sbox[word & 0xff]))

    def rot_word(word):
        return ((word << 8) & 0xffffffff) | (word >> 24)

    for i in range(4):
        w[i] = (key[4*i] << 24) | (key[4*i+1] << 16) | (key[4*i+2] << 8) | key[4*i+3]

    for i in range(4, 44):
        temp = w[i-1]
        if i % 4 == 0:
            temp = sub_word(rot_word(temp)) ^ (int(rcon[i//4]) << 24)
        w[i] = w[i-4] ^ temp

    round_keys = []
    for word in w:
        round_keys.append((word >> 24) & 0xff)
        round_keys.append((word >> 16) & 0xff)
        round_keys.append((word >> 8) & 0xff)
        round_keys.append(word & 0xff)

    return np.array(round_keys, dtype=np.uint8)


# CTR mode only ever needs the forward AES round. Encrypting a counter
# block produces a keystream, and that same keystream is XORed with the
# data to encrypt or decrypt it. Because of this, only one kernel is
# needed instead of separate encrypt and decrypt kernels.
CUDA_CODE = """
__device__ unsigned char mul2(unsigned char a) {
    return (a & 0x80) ? ((a << 1) ^ 0x1b) : (a << 1);
}

__global__ void aes_encrypt(unsigned char *out, const unsigned char *in, const unsigned char *roundKeys, const unsigned char *sbox, int num_blocks) {
    int idx = blockIdx.x * blockDim.x + threadIdx.x;
    if (idx >= num_blocks) return;

    unsigned char state[16];
    int offset = idx * 16;

    for (int i = 0; i < 16; i++) state[i] = in[offset + i];

    for (int i = 0; i < 16; i++) state[i] ^= roundKeys[i];

    for (int round = 1; round <= 9; round++) {
        for (int i = 0; i < 16; i++) state[i] = sbox[state[i]];

        unsigned char tmp;
        tmp = state[1]; state[1] = state[5]; state[5] = state[9]; state[9] = state[13]; state[13] = tmp;
        tmp = state[2]; state[2] = state[10]; state[10] = tmp;
        tmp = state[6]; state[6] = state[14]; state[14] = tmp;
        tmp = state[15]; state[15] = state[11]; state[11] = state[7]; state[7] = state[3]; state[3] = tmp;

        unsigned char t[4];
        for (int c = 0; c < 4; c++) {
            int i = c * 4;
            t[0] = state[i]; t[1] = state[i+1]; t[2] = state[i+2]; t[3] = state[i+3];
            state[i]   = mul2(t[0] ^ t[1]) ^ t[1] ^ t[2] ^ t[3];
            state[i+1] = mul2(t[1] ^ t[2]) ^ t[2] ^ t[3] ^ t[0];
            state[i+2] = mul2(t[2] ^ t[3]) ^ t[3] ^ t[0] ^ t[1];
            state[i+3] = mul2(t[3] ^ t[0]) ^ t[0] ^ t[1] ^ t[2];
        }

        for (int i = 0; i < 16; i++) state[i] ^= roundKeys[round * 16 + i];
    }

    for (int i = 0; i < 16; i++) state[i] = sbox[state[i]];

    unsigned char tmp;
    tmp = state[1]; state[1] = state[5]; state[5] = state[9]; state[9] = state[13]; state[13] = tmp;
    tmp = state[2]; state[2] = state[10]; state[10] = tmp;
    tmp = state[6]; state[6] = state[14]; state[14] = tmp;
    tmp = state[15]; state[15] = state[11]; state[11] = state[7]; state[7] = state[3]; state[3] = tmp;

    for (int i = 0; i < 16; i++) state[i] ^= roundKeys[10 * 16 + i];

    for (int i = 0; i < 16; i++) out[offset + i] = state[i];
}
"""

# Each 16 byte counter block is a 12 byte nonce followed by a 4 byte
# counter written in big endian order.
NONCE_LEN = 12
BLOCK_LEN = 16


class AESGpu:
    def __init__(self, key):
        self.sbox = make_sbox()
        self.rcon = make_rcon()
        self.round_keys = key_expansion(key, self.sbox, self.rcon)

        self.mod = SourceModule(CUDA_CODE)
        self.encrypt_kernel = self.mod.get_function("aes_encrypt")

        self.sbox_gpu = cuda.mem_alloc(self.sbox.nbytes)
        cuda.memcpy_htod(self.sbox_gpu, self.sbox)

        self.round_keys_gpu = cuda.mem_alloc(self.round_keys.nbytes)
        cuda.memcpy_htod(self.round_keys_gpu, self.round_keys)

    def _encrypt_blocks(self, blocks_np):
        # Runs the AES kernel once over every 16 byte block in blocks_np.
        num_blocks = len(blocks_np) // BLOCK_LEN
        out_np = np.zeros_like(blocks_np)

        in_gpu = cuda.mem_alloc(blocks_np.nbytes)
        out_gpu = cuda.mem_alloc(out_np.nbytes)
        try:
            cuda.memcpy_htod(in_gpu, blocks_np)

            block_size = 256
            grid_size = (num_blocks + block_size - 1) // block_size
            self.encrypt_kernel(out_gpu, in_gpu, self.round_keys_gpu, self.sbox_gpu, np.int32(num_blocks),
                                 block=(block_size, 1, 1), grid=(grid_size, 1))

            cuda.memcpy_dtoh(out_np, out_gpu)
        finally:
            in_gpu.free()
            out_gpu.free()

        return out_np

    def process_ctr_batch(self, items):
        """
        Takes a list of (nonce, data) pairs and returns a list of output
        bytes, one per item, each XORed with its own CTR keystream.

        CTR mode is symmetric, so this same function is used to both
        encrypt plaintext and decrypt ciphertext.

        Every counter block for every item is collected first, so the
        whole batch is encrypted in a single GPU kernel call instead of
        one call per packet.
        """
        if not items:
            return []

        counter_chunks = []
        block_counts = []
        for nonce, data in items:
            if len(nonce) != NONCE_LEN:
                raise ValueError(f"Nonce must be {NONCE_LEN} bytes, got {len(nonce)}")
            n_blocks = (len(data) + BLOCK_LEN - 1) // BLOCK_LEN
            block_counts.append(n_blocks)
            for ctr in range(n_blocks):
                counter_chunks.append(nonce + ctr.to_bytes(4, "big"))

        if counter_chunks:
            counter_np = np.frombuffer(b"".join(counter_chunks), dtype=np.uint8)
            keystream = self._encrypt_blocks(counter_np).tobytes()
        else:
            keystream = b""

        results = []
        offset = 0
        for (nonce, data), n_blocks in zip(items, block_counts):
            ks = keystream[offset:offset + n_blocks * BLOCK_LEN][:len(data)]
            offset += n_blocks * BLOCK_LEN

            data_np = np.frombuffer(data, dtype=np.uint8)
            ks_np = np.frombuffer(ks, dtype=np.uint8)
            results.append(np.bitwise_xor(data_np, ks_np).tobytes())

        return results
