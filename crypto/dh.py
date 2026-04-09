"""
Diffie-Hellman Key Exchange over a MODP group (RFC 3526 Group 14).

Each party generates a private key, computes a public key, and then
derives a shared secret from the other party's public key.  The
shared secret is hashed with SHA-256 to produce a 256-bit AES key.

Only uses Python standard library (os, hashlib).
"""

import hashlib
import os


class DiffieHellman:
    """
    Educational Diffie-Hellman key agreement.

    Math
    ----
    * Public key  = g^private  mod p
    * Shared secret = other_public^private  mod p
    * AES key = SHA-256(shared_secret_bytes)

    Both parties arrive at the same shared secret because
    (g^a)^b mod p == (g^b)^a mod p == g^(ab) mod p.
    """

    # RFC 3526 Group 14 -- 2048-bit MODP prime
    P = int(
        "FFFFFFFF FFFFFFFF C90FDAA2 2168C234 C4C6628B 80DC1CD1"
        "29024E08 8A67CC74 020BBEA6 3B139B22 514A0879 8E3404DD"
        "EF9519B3 CD3A431B 302B0A6D F25F1437 4FE1356D 6D51C245"
        "E485B576 625E7EC6 F44C42E9 A637ED6B 0BFF5CB6 F406B7ED"
        "EE386BFB 5A899FA5 AE9F2411 7C4B1FE6 49286651 ECE45B3D"
        "C2007CB8 A163BF05 98DA4836 1C55D39A 69163FA8 FD24CF5F"
        "83655D23 DCA3AD96 1C62F356 208552BB 9ED52907 7096966D"
        "670C354E 4ABC9804 F1746C08 CA18217C 32905E46 2E36CE3B"
        "E39E772C 180E8603 9B2783A2 EC07A28F B5C55DF0 6F4C52C9"
        "DE2BCBF6 95581718 3995497C EA956AE5 15D22618 98FA0510"
        "15728E5A 8AACAA68 FFFFFFFF FFFFFFFF".replace(" ", ""),
        16,
    )

    G = 2  # generator

    # ----------------------------------------------------------------- #

    def __init__(self, private_key: int | None = None):
        """
        Create a DH key pair.

        Args:
            private_key: if *None* a random key in [2, P-2] is generated.
        """
        if private_key is not None:
            self._private = private_key
        else:
            # Generate a random integer in [2, P-2]
            nbytes = (self.P.bit_length() + 7) // 8      # 256 bytes
            raw = int.from_bytes(os.urandom(nbytes), "big")
            self._private = raw % (self.P - 3) + 2

        self._public = pow(self.G, self._private, self.P)

    # ----------------------------------------------------------------- #
    #  Properties                                                        #
    # ----------------------------------------------------------------- #

    @property
    def private_key(self) -> int:
        return self._private

    @property
    def public_key(self) -> int:
        return self._public

    # ----------------------------------------------------------------- #
    #  Shared secret and key derivation                                  #
    # ----------------------------------------------------------------- #

    def compute_shared_secret(self, other_public: int) -> int:
        """Compute the raw shared secret: other_public^private mod P."""
        return pow(other_public, self._private, self.P)

    @staticmethod
    def derive_aes_key(shared_secret: int) -> bytes:
        """
        Hash the shared secret with SHA-256 to get a 32-byte AES-256 key.

        SHA-256 is from Python's ``hashlib`` (standard library).
        It is used here *only* as a key-derivation function, not as part
        of the AES-GCM cipher itself.
        """
        nbytes = (DiffieHellman.P.bit_length() + 7) // 8
        raw = shared_secret.to_bytes(nbytes, "big")
        return hashlib.sha256(raw).digest()

    # ----------------------------------------------------------------- #
    #  Display helpers                                                   #
    # ----------------------------------------------------------------- #

    @staticmethod
    def format_key(n: int, limit: int = 0) -> str:
        """Return *n* as a hex string, optionally truncated."""
        h = format(n, "x")
        if limit and len(h) > limit:
            return h[:limit] + "..."
        return h
