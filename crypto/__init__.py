"""
Cryptographic primitives: AES-256 block cipher and GCM authenticated encryption.

All implementations are from scratch for educational purposes.
DO NOT use in production -- vulnerable to side-channel attacks.
"""

from .aes import AES
from .galois import GaloisField
from .gcm import AESGCM
from .dh import DiffieHellman
