"""
AES-256 Block Cipher (FIPS 197).

Pure-Python implementation for educational use.
Encrypts / decrypts a single 128-bit block with a 256-bit key (14 rounds).
"""


class AES:
    """
    AES-256 block cipher.

    The internal state is a 4x4 matrix ``state[row][col]`` of bytes,
    filled **column-major** from the input block.
    """

    # Number of rounds for AES-256
    NR = 14
    # Key length in 32-bit words
    NK = 8

    # ------------------------------------------------------------------ #
    #  Lookup tables (from FIPS 197)                                      #
    # ------------------------------------------------------------------ #

    S_BOX = [
        0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5,
        0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
        0xCA, 0x82, 0xC9, 0x7D, 0xFA, 0x59, 0x47, 0xF0,
        0xAD, 0xD4, 0xA2, 0xAF, 0x9C, 0xA4, 0x72, 0xC0,
        0xB7, 0xFD, 0x93, 0x26, 0x36, 0x3F, 0xF7, 0xCC,
        0x34, 0xA5, 0xE5, 0xF1, 0x71, 0xD8, 0x31, 0x15,
        0x04, 0xC7, 0x23, 0xC3, 0x18, 0x96, 0x05, 0x9A,
        0x07, 0x12, 0x80, 0xE2, 0xEB, 0x27, 0xB2, 0x75,
        0x09, 0x83, 0x2C, 0x1A, 0x1B, 0x6E, 0x5A, 0xA0,
        0x52, 0x3B, 0xD6, 0xB3, 0x29, 0xE3, 0x2F, 0x84,
        0x53, 0xD1, 0x00, 0xED, 0x20, 0xFC, 0xB1, 0x5B,
        0x6A, 0xCB, 0xBE, 0x39, 0x4A, 0x4C, 0x58, 0xCF,
        0xD0, 0xEF, 0xAA, 0xFB, 0x43, 0x4D, 0x33, 0x85,
        0x45, 0xF9, 0x02, 0x7F, 0x50, 0x3C, 0x9F, 0xA8,
        0x51, 0xA3, 0x40, 0x8F, 0x92, 0x9D, 0x38, 0xF5,
        0xBC, 0xB6, 0xDA, 0x21, 0x10, 0xFF, 0xF3, 0xD2,
        0xCD, 0x0C, 0x13, 0xEC, 0x5F, 0x97, 0x44, 0x17,
        0xC4, 0xA7, 0x7E, 0x3D, 0x64, 0x5D, 0x19, 0x73,
        0x60, 0x81, 0x4F, 0xDC, 0x22, 0x2A, 0x90, 0x88,
        0x46, 0xEE, 0xB8, 0x14, 0xDE, 0x5E, 0x0B, 0xDB,
        0xE0, 0x32, 0x3A, 0x0A, 0x49, 0x06, 0x24, 0x5C,
        0xC2, 0xD3, 0xAC, 0x62, 0x91, 0x95, 0xE4, 0x79,
        0xE7, 0xC8, 0x37, 0x6D, 0x8D, 0xD5, 0x4E, 0xA9,
        0x6C, 0x56, 0xF4, 0xEA, 0x65, 0x7A, 0xAE, 0x08,
        0xBA, 0x78, 0x25, 0x2E, 0x1C, 0xA6, 0xB4, 0xC6,
        0xE8, 0xDD, 0x74, 0x1F, 0x4B, 0xBD, 0x8B, 0x8A,
        0x70, 0x3E, 0xB5, 0x66, 0x48, 0x03, 0xF6, 0x0E,
        0x61, 0x35, 0x57, 0xB9, 0x86, 0xC1, 0x1D, 0x9E,
        0xE1, 0xF8, 0x98, 0x11, 0x69, 0xD9, 0x8E, 0x94,
        0x9B, 0x1E, 0x87, 0xE9, 0xCE, 0x55, 0x28, 0xDF,
        0x8C, 0xA1, 0x89, 0x0D, 0xBF, 0xE6, 0x42, 0x68,
        0x41, 0x99, 0x2D, 0x0F, 0xB0, 0x54, 0xBB, 0x16,
    ]

    INV_S_BOX = [
        0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38,
        0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB,
        0x7C, 0xE3, 0x39, 0x82, 0x9B, 0x2F, 0xFF, 0x87,
        0x34, 0x8E, 0x43, 0x44, 0xC4, 0xDE, 0xE9, 0xCB,
        0x54, 0x7B, 0x94, 0x32, 0xA6, 0xC2, 0x23, 0x3D,
        0xEE, 0x4C, 0x95, 0x0B, 0x42, 0xFA, 0xC3, 0x4E,
        0x08, 0x2E, 0xA1, 0x66, 0x28, 0xD9, 0x24, 0xB2,
        0x76, 0x5B, 0xA2, 0x49, 0x6D, 0x8B, 0xD1, 0x25,
        0x72, 0xF8, 0xF6, 0x64, 0x86, 0x68, 0x98, 0x16,
        0xD4, 0xA4, 0x5C, 0xCC, 0x5D, 0x65, 0xB6, 0x92,
        0x6C, 0x70, 0x48, 0x50, 0xFD, 0xED, 0xB9, 0xDA,
        0x5E, 0x15, 0x46, 0x57, 0xA7, 0x8D, 0x9D, 0x84,
        0x90, 0xD8, 0xAB, 0x00, 0x8C, 0xBC, 0xD3, 0x0A,
        0xF7, 0xE4, 0x58, 0x05, 0xB8, 0xB3, 0x45, 0x06,
        0xD0, 0x2C, 0x1E, 0x8F, 0xCA, 0x3F, 0x0F, 0x02,
        0xC1, 0xAF, 0xBD, 0x03, 0x01, 0x13, 0x8A, 0x6B,
        0x3A, 0x91, 0x11, 0x41, 0x4F, 0x67, 0xDC, 0xEA,
        0x97, 0xF2, 0xCF, 0xCE, 0xF0, 0xB4, 0xE6, 0x73,
        0x96, 0xAC, 0x74, 0x22, 0xE7, 0xAD, 0x35, 0x85,
        0xE2, 0xF9, 0x37, 0xE8, 0x1C, 0x75, 0xDF, 0x6E,
        0x47, 0xF1, 0x1A, 0x71, 0x1D, 0x29, 0xC5, 0x89,
        0x6F, 0xB7, 0x62, 0x0E, 0xAA, 0x18, 0xBE, 0x1B,
        0xFC, 0x56, 0x3E, 0x4B, 0xC6, 0xD2, 0x79, 0x20,
        0x9A, 0xDB, 0xC0, 0xFE, 0x78, 0xCD, 0x5A, 0xF4,
        0x1F, 0xDD, 0xA8, 0x33, 0x88, 0x07, 0xC7, 0x31,
        0xB1, 0x12, 0x10, 0x59, 0x27, 0x80, 0xEC, 0x5F,
        0x60, 0x51, 0x7F, 0xA9, 0x19, 0xB5, 0x4A, 0x0D,
        0x2D, 0xE5, 0x7A, 0x9F, 0x93, 0xC9, 0x9C, 0xEF,
        0xA0, 0xE0, 0x3B, 0x4D, 0xAE, 0x2A, 0xF5, 0xB0,
        0xC8, 0xEB, 0xBB, 0x3C, 0x83, 0x53, 0x99, 0x61,
        0x17, 0x2B, 0x04, 0x7E, 0xBA, 0x77, 0xD6, 0x26,
        0xE1, 0x69, 0x14, 0x63, 0x55, 0x21, 0x0C, 0x7D,
    ]

    # Round constants for key expansion (AES-256 needs indices 0..6)
    RCON = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40]

    # ------------------------------------------------------------------ #
    #  Construction                                                       #
    # ------------------------------------------------------------------ #

    def __init__(self, key: bytes):
        """
        Initialise AES-256 with a 32-byte key.

        Raises ValueError if key length is not 32.
        """
        if len(key) != 32:
            raise ValueError("AES-256 requires a 32-byte (256-bit) key")
        self._round_keys = self._key_expansion(key)

    # ------------------------------------------------------------------ #
    #  Public API                                                         #
    # ------------------------------------------------------------------ #

    def encrypt_block(self, block: bytes, round_details: list | None = None) -> bytes:
        """
        Encrypt a single 16-byte block.

        Args:
            block: 16 bytes of plaintext.
            round_details: if provided (list), round-by-round state
                snapshots are appended for educational display.

        Returns:
            16 bytes of ciphertext.
        """
        if len(block) != 16:
            raise ValueError("Block must be 16 bytes")

        state = self._bytes_to_state(block)

        # Round 0: AddRoundKey only
        if round_details is not None:
            rd = {'round': 0, 'input': self._format_state(state)}

        state = self._add_round_key(state, self._round_keys[0])

        if round_details is not None:
            rd['after_add_round_key'] = self._format_state(state)
            round_details.append(rd)

        # Rounds 1 .. NR-1  (SubBytes, ShiftRows, MixColumns, AddRoundKey)
        for r in range(1, self.NR):
            rd = {'round': r} if round_details is not None else None

            state = self._sub_bytes(state)
            if rd is not None:
                rd['after_sub_bytes'] = self._format_state(state)

            state = self._shift_rows(state)
            if rd is not None:
                rd['after_shift_rows'] = self._format_state(state)

            state = self._mix_columns(state)
            if rd is not None:
                rd['after_mix_columns'] = self._format_state(state)

            state = self._add_round_key(state, self._round_keys[r])
            if rd is not None:
                rd['after_add_round_key'] = self._format_state(state)
                round_details.append(rd)

        # Final round (no MixColumns)
        rd = {'round': self.NR} if round_details is not None else None

        state = self._sub_bytes(state)
        if rd is not None:
            rd['after_sub_bytes'] = self._format_state(state)

        state = self._shift_rows(state)
        if rd is not None:
            rd['after_shift_rows'] = self._format_state(state)

        state = self._add_round_key(state, self._round_keys[self.NR])
        if rd is not None:
            rd['after_add_round_key'] = self._format_state(state)
            round_details.append(rd)

        return self._state_to_bytes(state)

    def decrypt_block(self, block: bytes, round_details: list | None = None) -> bytes:
        """
        Decrypt a single 16-byte block.

        Args:
            block: 16 bytes of ciphertext.
            round_details: optional list for state snapshots.

        Returns:
            16 bytes of plaintext.
        """
        if len(block) != 16:
            raise ValueError("Block must be 16 bytes")

        state = self._bytes_to_state(block)

        if round_details is not None:
            rd = {'round': self.NR, 'input': self._format_state(state)}

        state = self._add_round_key(state, self._round_keys[self.NR])

        if round_details is not None:
            rd['after_add_round_key'] = self._format_state(state)
            round_details.append(rd)

        for r in range(self.NR - 1, 0, -1):
            rd = {'round': r} if round_details is not None else None

            state = self._inv_shift_rows(state)
            if rd is not None:
                rd['after_inv_shift_rows'] = self._format_state(state)

            state = self._inv_sub_bytes(state)
            if rd is not None:
                rd['after_inv_sub_bytes'] = self._format_state(state)

            state = self._add_round_key(state, self._round_keys[r])
            if rd is not None:
                rd['after_add_round_key'] = self._format_state(state)

            state = self._inv_mix_columns(state)
            if rd is not None:
                rd['after_inv_mix_columns'] = self._format_state(state)
                round_details.append(rd)

        # Final inverse round (no InvMixColumns)
        rd = {'round': 0} if round_details is not None else None

        state = self._inv_shift_rows(state)
        if rd is not None:
            rd['after_inv_shift_rows'] = self._format_state(state)

        state = self._inv_sub_bytes(state)
        if rd is not None:
            rd['after_inv_sub_bytes'] = self._format_state(state)

        state = self._add_round_key(state, self._round_keys[0])
        if rd is not None:
            rd['after_add_round_key'] = self._format_state(state)
            round_details.append(rd)

        return self._state_to_bytes(state)

    def get_round_keys_hex(self) -> list[str]:
        """Return every round key as a flat hex string (for display)."""
        result = []
        for rk in self._round_keys:
            key_bytes = self._state_to_bytes(rk)
            result.append(key_bytes.hex(' '))
        return result

    # ------------------------------------------------------------------ #
    #  Key expansion                                                      #
    # ------------------------------------------------------------------ #

    def _key_expansion(self, key: bytes) -> list:
        """
        Expand a 32-byte key into 15 round keys (AES-256 = 14 rounds + 1).

        Each round key is a 4x4 state matrix ``rk[row][col]``.
        """
        # Split key into 8 words of 4 bytes each
        words: list[list[int]] = []
        for i in range(self.NK):
            words.append(list(key[4 * i: 4 * i + 4]))

        # Expand to 60 words
        for i in range(self.NK, 4 * (self.NR + 1)):
            temp = list(words[i - 1])
            if i % self.NK == 0:
                # RotWord + SubWord + Rcon
                temp = temp[1:] + temp[:1]
                temp = [self.S_BOX[b] for b in temp]
                temp[0] ^= self.RCON[i // self.NK - 1]
            elif i % self.NK == 4:
                temp = [self.S_BOX[b] for b in temp]
            words.append([w ^ t for w, t in zip(words[i - self.NK], temp)])

        # Pack every 4 consecutive words into a 4x4 round-key state
        round_keys = []
        for r in range(self.NR + 1):
            rk = [[0] * 4 for _ in range(4)]
            for col in range(4):
                word = words[r * 4 + col]
                for row in range(4):
                    rk[row][col] = word[row]
            round_keys.append(rk)
        return round_keys

    # ------------------------------------------------------------------ #
    #  AES round transformations                                          #
    # ------------------------------------------------------------------ #

    @classmethod
    def _sub_bytes(cls, state):
        return [[cls.S_BOX[b] for b in row] for row in state]

    @classmethod
    def _inv_sub_bytes(cls, state):
        return [[cls.INV_S_BOX[b] for b in row] for row in state]

    @staticmethod
    def _shift_rows(state):
        return [
            state[0][:],
            state[1][1:] + state[1][:1],
            state[2][2:] + state[2][:2],
            state[3][3:] + state[3][:3],
        ]

    @staticmethod
    def _inv_shift_rows(state):
        return [
            state[0][:],
            state[1][-1:] + state[1][:-1],   # right shift 1
            state[2][2:]  + state[2][:2],     # right shift 2 == left shift 2
            state[3][-3:] + state[3][:-3],    # right shift 3 == left shift 1
        ]

    def _mix_columns(self, state):
        result = [[0] * 4 for _ in range(4)]
        for col in range(4):
            s0, s1, s2, s3 = (state[r][col] for r in range(4))
            result[0][col] = self._gf_mul(2, s0) ^ self._gf_mul(3, s1) ^ s2 ^ s3
            result[1][col] = s0 ^ self._gf_mul(2, s1) ^ self._gf_mul(3, s2) ^ s3
            result[2][col] = s0 ^ s1 ^ self._gf_mul(2, s2) ^ self._gf_mul(3, s3)
            result[3][col] = self._gf_mul(3, s0) ^ s1 ^ s2 ^ self._gf_mul(2, s3)
        return result

    def _inv_mix_columns(self, state):
        result = [[0] * 4 for _ in range(4)]
        for col in range(4):
            s0, s1, s2, s3 = (state[r][col] for r in range(4))
            result[0][col] = (self._gf_mul(14, s0) ^ self._gf_mul(11, s1)
                              ^ self._gf_mul(13, s2) ^ self._gf_mul(9, s3))
            result[1][col] = (self._gf_mul(9, s0) ^ self._gf_mul(14, s1)
                              ^ self._gf_mul(11, s2) ^ self._gf_mul(13, s3))
            result[2][col] = (self._gf_mul(13, s0) ^ self._gf_mul(9, s1)
                              ^ self._gf_mul(14, s2) ^ self._gf_mul(11, s3))
            result[3][col] = (self._gf_mul(11, s0) ^ self._gf_mul(13, s1)
                              ^ self._gf_mul(9, s2) ^ self._gf_mul(14, s3))
        return result

    @staticmethod
    def _add_round_key(state, round_key):
        return [[state[r][c] ^ round_key[r][c] for c in range(4)] for r in range(4)]

    # ------------------------------------------------------------------ #
    #  GF(2^8) helpers for MixColumns                                     #
    # ------------------------------------------------------------------ #

    @staticmethod
    def _gf_mul(a: int, b: int) -> int:
        """Multiply *a* and *b* in GF(2^8) with polynomial x^8+x^4+x^3+x+1."""
        p = 0
        for _ in range(8):
            if b & 1:
                p ^= a
            hi = a & 0x80
            a = (a << 1) & 0xFF
            if hi:
                a ^= 0x1B
            b >>= 1
        return p

    # ------------------------------------------------------------------ #
    #  State <-> bytes conversion                                        #
    # ------------------------------------------------------------------ # 

    @staticmethod
    def _bytes_to_state(data: bytes) -> list[list[int]]:
        """Convert 16 bytes to a 4x4 state (column-major fill)."""
        state = [[0] * 4 for _ in range(4)]
        for col in range(4):
            for row in range(4):
                state[row][col] = data[col * 4 + row]
        return state

    @staticmethod
    def _state_to_bytes(state) -> bytes:
        """Convert a 4x4 state back to 16 bytes (column-major read)."""
        out = bytearray(16)
        for col in range(4):
            for row in range(4):
                out[col * 4 + row] = state[row][col]
        return bytes(out)

    @staticmethod
    def _format_state(state) -> str:
        """Pretty-print a 4x4 state as a hex grid (for tracing)."""
        return '\n'.join(
            ' '.join(f'{state[row][col]:02x}' for col in range(4))
            for row in range(4)
        )
