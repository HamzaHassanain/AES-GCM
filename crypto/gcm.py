"""
AES-256-GCM Authenticated Encryption (NIST SP 800-38D).

Combines AES-256 in counter mode (confidentiality) with GHASH
(authenticity) to provide authenticated encryption with associated data.
"""

from .aes import AES
from .galois import GaloisField


class AESGCM:
    """
    AES-256 in Galois/Counter Mode.

    Provides ``encrypt`` and ``decrypt`` with optional *details* dicts
    that capture every intermediate value for educational display.
    """

    def __init__(self, key: bytes):
        """
        Args:
            key: 32-byte AES-256 key.
        """
        self._aes = AES(key)

        # Pre-compute hash sub-key  H = AES_K(0^128)
        self._h_rounds: list[dict] = []
        self._h: bytes = self._aes.encrypt_block(b'\x00' * 16,
                                                  round_details=self._h_rounds)
        self._h_int: int = GaloisField.bytes_to_int(self._h)

    def encrypt(self, nonce: bytes, plaintext: bytes, aad: bytes,
                details: dict | None = None) -> tuple[bytes, bytes]:
        """
        Encrypt *plaintext* and authenticate *aad* under the stored key.

        Args:
            nonce: 12-byte initialisation vector (must be unique per message).
            plaintext: data to encrypt.
            aad: additional authenticated data (integrity-protected, not encrypted).
            details: if a dict is passed, it is populated with intermediate
                values (hash key, counter blocks, GHASH steps, etc.).

        Returns:
            ``(ciphertext, tag)`` where *tag* is 16 bytes.
        """
        if len(nonce) != 12:
            raise ValueError("Nonce must be 12 bytes for GCM")

        # J0 = IV || 0x00000001
        j0 = nonce + b'\x00\x00\x00\x01'

        # Encrypt plaintext:  C = GCTR_K(inc32(J0), P)
        aes_blocks: list[dict] | None = [] if details is not None else None
        ciphertext = self._gctr(self._inc32(j0), plaintext,
                                aes_blocks=aes_blocks)

        # GHASH over (padded AAD || padded C || len_A || len_C)
        ghash_input = self._build_ghash_input(aad, ciphertext)
        ghash_steps: list[dict] | None = [] if details is not None else None
        s = self._ghash(ghash_input, steps=ghash_steps)

        # Tag = MSB_128( GCTR_K(J0, S) )  ==  S XOR AES_K(J0)
        encrypted_j0 = self._aes.encrypt_block(j0)
        tag = bytes(a ^ b for a, b in zip(s, encrypted_j0))

        # Fill details dict for the trace UI
        if details is not None:
            details['hash_key_h'] = self._h.hex(' ')
            details['hash_key_rounds'] = self._h_rounds
            details['j0'] = j0.hex(' ')
            details['aes_blocks'] = aes_blocks
            details['ghash_input'] = ghash_input.hex(' ')
            details['ghash_steps'] = ghash_steps
            details['ghash_result'] = s.hex(' ')
            details['encrypted_j0'] = encrypted_j0.hex(' ')
            details['ciphertext'] = ciphertext.hex(' ')
            details['tag'] = tag.hex(' ')
            details['round_keys'] = self._aes.get_round_keys_hex()

        return ciphertext, tag

    def decrypt(self, nonce: bytes, ciphertext: bytes, tag: bytes,
                aad: bytes, details: dict | None = None) -> bytes:
        """
        Verify and decrypt.

        Args:
            nonce: same 12-byte IV used for encryption.
            ciphertext: encrypted data.
            tag: 16-byte authentication tag.
            aad: additional authenticated data.
            details: optional dict for intermediate values.

        Returns:
            Decrypted plaintext bytes.

        Raises:
            ValueError: if the authentication tag does not match.
        """
        if len(nonce) != 12:
            raise ValueError("Nonce must be 12 bytes for GCM")

        j0 = nonce + b'\x00\x00\x00\x01'

        # Recompute GHASH for verification
        ghash_input = self._build_ghash_input(aad, ciphertext)
        ghash_steps: list[dict] | None = [] if details is not None else None
        s = self._ghash(ghash_input, steps=ghash_steps)

        encrypted_j0 = self._aes.encrypt_block(j0)
        computed_tag = bytes(a ^ b for a, b in zip(s, encrypted_j0))

        tags_match = (computed_tag == tag)

        if details is not None:
            details['computed_tag'] = computed_tag.hex(' ')
            details['received_tag'] = tag.hex(' ')
            details['tags_match'] = tags_match
            details['ghash_steps'] = ghash_steps

        if not tags_match:
            raise ValueError("Authentication failed: tag mismatch")

        # Decrypt:  P = GCTR_K(inc32(J0), C)
        aes_blocks: list[dict] | None = [] if details is not None else None
        plaintext = self._gctr(self._inc32(j0), ciphertext,
                               aes_blocks=aes_blocks)

        if details is not None:
            details['aes_blocks'] = aes_blocks
            details['plaintext'] = plaintext.hex(' ')

        return plaintext

    # ------------------------------------------------------------------ #
    #  Internal helpers                                                  #
    # ------------------------------------------------------------------ #

    def _gctr(self, icb: bytes, data: bytes,
              aes_blocks: list[dict] | None = None) -> bytes:
        """
        GCTR function (NIST SP 800-38D, Algorithm 3).

        Encrypts / decrypts *data* using AES in counter mode starting
        from initial counter block *icb*.
        """
        if not data:
            return b''

        result = bytearray()
        cb = icb
        block_num = 0

        for i in range(0, len(data), 16):
            block = data[i:i + 16]

            # Optionally capture per-block AES round details
            round_details: list | None = [] if aes_blocks is not None else None
            encrypted_cb = self._aes.encrypt_block(cb, round_details=round_details)

            # XOR data block with encrypted counter (handles partial last block)
            out_block = bytes(b ^ e for b, e in zip(block, encrypted_cb))
            result.extend(out_block)

            if aes_blocks is not None:
                aes_blocks.append({
                    'block_index': block_num,
                    'counter_block': cb.hex(' '),
                    'encrypted_counter': encrypted_cb[:len(block)].hex(' '),
                    'data_block': block.hex(' '),
                    'result_block': out_block.hex(' '),
                    'rounds': round_details,
                })

            cb = self._inc32(cb)
            block_num += 1

        return bytes(result)

    def _ghash(self, data: bytes,
               steps: list[dict] | None = None) -> bytes:
        """
        GHASH function (NIST SP 800-38D, Algorithm 2).

        Iteratively computes Y_i = (Y_{i-1} XOR X_i) * H in GF(2^128).
        """
        y = 0
        step_num = 0
        for i in range(0, len(data), 16):
            block_bytes = data[i:i + 16]
            block_int = GaloisField.bytes_to_int(block_bytes)

            y_before = y

            y = GaloisField.multiply(y ^ block_int, self._h_int)

            if steps is not None:
                steps.append({
                    'step': step_num,
                    'block': block_bytes.hex(' '),
                    'y_before': GaloisField.int_to_bytes(y_before).hex(' '),
                    'xor_result': GaloisField.int_to_bytes(
                        y_before ^ block_int).hex(' '),
                    'y_after': GaloisField.int_to_bytes(y).hex(' '),
                })
            step_num += 1

        return GaloisField.int_to_bytes(y)

    @staticmethod
    def _build_ghash_input(aad: bytes, ciphertext: bytes) -> bytes:
        """Build the padded GHASH input:  A||pad||C||pad||len(A)||len(C)."""
        aad_padded = aad + b'\x00' * ((-len(aad)) % 16)
        ct_padded = ciphertext + b'\x00' * ((-len(ciphertext)) % 16)
        lengths = ((len(aad) * 8).to_bytes(8, 'big')
                   + (len(ciphertext) * 8).to_bytes(8, 'big'))
        return aad_padded + ct_padded + lengths

    @staticmethod
    def _inc32(block: bytes) -> bytes:
        """Increment the rightmost 32 bits of a 16-byte block."""
        counter = int.from_bytes(block[12:16], 'big')
        counter = (counter + 1) & 0xFFFFFFFF
        return block[:12] + counter.to_bytes(4, 'big')
