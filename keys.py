import hashlib
import hmac
import logging
import os
import secrets

# The encrypter and decrypter must both load the same master key.
# It looks for the key in this order: the environment variable, then the
# key file, then it generates a new key and saves it to the key file.
KEY_ENV_VAR = "GPU_IP_ENCRYPTOR_KEY"
KEY_FILE = os.path.join(os.path.dirname(os.path.abspath(__file__)), "secret.key")
MASTER_KEY_LEN = 32


def load_master_key():
    env_val = os.environ.get(KEY_ENV_VAR)
    if env_val:
        key = bytes.fromhex(env_val.strip())
        if len(key) != MASTER_KEY_LEN:
            raise ValueError(f"{KEY_ENV_VAR} must decode to {MASTER_KEY_LEN} bytes, got {len(key)}")
        return key

    if os.path.exists(KEY_FILE):
        with open(KEY_FILE, "r") as f:
            key = bytes.fromhex(f.read().strip())
        if len(key) != MASTER_KEY_LEN:
            raise ValueError(f"{KEY_FILE} must decode to {MASTER_KEY_LEN} bytes, got {len(key)}")
        return key

    key = secrets.token_bytes(MASTER_KEY_LEN)
    with open(KEY_FILE, "w") as f:
        f.write(key.hex())
    logging.warning(
        f"No key found in {KEY_ENV_VAR} or {KEY_FILE}. Generated a new random key and saved it "
        f"to {KEY_FILE}. To run the encrypter and decrypter on separate machines, copy this file "
        f"to both machines using a secure method. Do not commit it or send it as plain text."
    )
    return key


def derive_keys(master_key):
    # Splits the master key into two separate keys, one for AES and one
    # for HMAC, so the same key bytes are never reused for two purposes.
    enc_key = hmac.new(master_key, b"gpu_ip_encryptor_enc_key", hashlib.sha256).digest()[:16]
    mac_key = hmac.new(master_key, b"gpu_ip_encryptor_mac_key", hashlib.sha256).digest()
    return enc_key, mac_key
