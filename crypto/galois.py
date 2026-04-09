"""
Galois Field GF(2^128) arithmetic for GHASH in AES-GCM.

The irreducible polynomial is P(x) = x^128 + x^7 + x^2 + x + 1.
Elements are represented as 128-bit integers (big-endian byte order).
"""


class GaloisField:
    """Operations in GF(2^128) used by the GHASH function in GCM mode."""

    # Reduction constant R = 11100001 || 0^120  (the x^7+x^2+x+1 part)
    _R = 0xE1 << 120

    @classmethod
    def multiply(cls, x: int, y: int) -> int:
        """
        Multiply two elements in GF(2^128).

        Uses the shift-and-XOR algorithm from NIST SP 800-38D, Algorithm 1.
        Bit ordering follows the GCM convention: bit 0 is the MSB of the
        first byte, bit 127 is the LSB of the last byte.

        Args:
            x: first 128-bit operand (as int)
            y: second 128-bit operand (as int)

        Returns:
            Product x * y in GF(2^128) (as int).
        """
        z = 0
        v = y
        for i in range(128):
            # If bit i of x is set (MSB-first ordering)
            if (x >> (127 - i)) & 1:
                z ^= v
            # Multiply v by the polynomial variable (right-shift with reduction)
            carry = v & 1
            v >>= 1
            if carry:
                v ^= cls._R
        return z

    @staticmethod
    def bytes_to_int(data: bytes) -> int:
        """Convert a 16-byte block to a 128-bit integer (big-endian)."""
        return int.from_bytes(data, 'big')

    @staticmethod
    def int_to_bytes(n: int) -> bytes:
        """Convert a 128-bit integer to a 16-byte block (big-endian)."""
        return n.to_bytes(16, 'big')
