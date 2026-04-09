"""
Application models: Users, Messages, MessageServer, and AttackSimulator.

Shared AES-256 keys are derived via Diffie-Hellman key exchange
(each user holds a private/public key pair).
"""

from __future__ import annotations

import os
import time
from dataclasses import dataclass, field
from typing import Any

from crypto import AESGCM, DiffieHellman


# ===================================================================== #
#  User model                                                            #
# ===================================================================== #

@dataclass
class User:
    id: int
    name: str
    password: str
    dh: DiffieHellman = field(default_factory=DiffieHellman, repr=False)


USERS: dict[int, User] = {
    1: User(id=1, name="Alice",   password="alice123"),
    2: User(id=2, name="Bob",     password="bob123"),
    3: User(id=3, name="Charlie", password="charlie123"),
    4: User(id=4, name="Diana",   password="diana123"),
}


def authenticate(user_id: int, password: str) -> User | None:
    user = USERS.get(user_id)
    if user and user.password == password:
        return user
    return None


# ===================================================================== #
#  Diffie-Hellman key derivation (replaces hardcoded keys)               #
# ===================================================================== #

def get_shared_key(id1: int, id2: int) -> bytes:
    """Derive a 256-bit shared AES key via Diffie-Hellman."""
    u1, u2 = USERS[id1], USERS[id2]
    shared_secret = u1.dh.compute_shared_secret(u2.dh.public_key)
    return DiffieHellman.derive_aes_key(shared_secret)


def get_dh_trace(id1: int, id2: int) -> dict[str, Any]:
    """Return all DH intermediate values for educational display."""
    u1, u2 = USERS[id1], USERS[id2]
    shared_secret = u1.dh.compute_shared_secret(u2.dh.public_key)
    aes_key = DiffieHellman.derive_aes_key(shared_secret)
    fmt = DiffieHellman.format_key
    return {
        'user1_name':       u1.name,
        'user1_private':    fmt(u1.dh.private_key),
        'user1_public':     fmt(u1.dh.public_key),
        'user2_name':       u2.name,
        'user2_private':    fmt(u2.dh.private_key),
        'user2_public':     fmt(u2.dh.public_key),
        'shared_secret':    fmt(shared_secret),
        'aes_key':          aes_key.hex(' '),
        'prime':            fmt(DiffieHellman.P),
        'generator':        DiffieHellman.G,
    }


# ===================================================================== #
#  Message model                                                         #
# ===================================================================== #

@dataclass
class Message:
    sender_id: int
    receiver_id: int
    nonce: bytes
    ciphertext: bytes
    tag: bytes
    aad: bytes
    plaintext: str
    timestamp: float
    trace: list[dict[str, Any]] = field(default_factory=list)


# ===================================================================== #
#  Message server                                                        #
# ===================================================================== #

class MessageServer:
    """In-memory store that routes encrypted messages between users."""

    def __init__(self):
        self._messages: list[Message] = []

    def send_message(self, sender: User, receiver: User,
                     text: str) -> Message:
        key = get_shared_key(sender.id, receiver.id)
        gcm = AESGCM(key)
        nonce = os.urandom(12)
        plaintext_bytes = text.encode('utf-8')
        aad = f"sender={sender.id},receiver={receiver.id}".encode()

        trace: list[dict[str, Any]] = []

        # ---- Step 0: Diffie-Hellman Key Agreement ---- #
        dh = get_dh_trace(sender.id, receiver.id)
        fmt = DiffieHellman.format_key
        trace.append({
            'step': 0,
            'title': 'Key Agreement (Diffie-Hellman)',
            'location': f"{sender.name}'s App  <-->  {receiver.name}'s App",
            'description': (
                f'{sender.name} and {receiver.name} each hold a private '
                'key and a public key.  They exchange public keys and '
                'compute the same shared secret:\n'
                '  Public  = g ^ private  mod p\n'
                '  Secret  = other_public ^ private  mod p\n'
                'The secret is hashed (SHA-256) to produce the AES-256 '
                'key.\n\n'
                'NOTE: this is "static DH" (keys are fixed per session). '
                'Real protocols (TLS 1.3) use ephemeral DH for forward '
                'secrecy.'),
            'data': {
                'Prime p (2048-bit, RFC 3526)':
                    fmt(DiffieHellman.P, 64),
                'Generator g':
                    str(DiffieHellman.G),
                f"{sender.name}'s private key":
                    fmt(sender.dh.private_key, 64),
                f"{sender.name}'s public key":
                    fmt(sender.dh.public_key, 64),
                f"{receiver.name}'s public key":
                    fmt(receiver.dh.public_key, 64),
                'Shared secret':
                    dh['shared_secret'][:64] + '...',
                'SHA-256(secret) = AES-256 key':
                    dh['aes_key'],
            },
        })

        # ---- Step 1: Prepare Plaintext ---- #
        trace.append({
            'step': 1, 'title': 'Prepare Plaintext',
            'location': f"{sender.name}'s App",
            'description': (
                f'{sender.name} types "{text}". The string is '
                'converted into a byte array (the Plaintext).'),
            'data': {
                'Original message': text,
                'Byte array': str(list(plaintext_bytes)),
                'Hex': plaintext_bytes.hex(' '),
                'Length': f'{len(plaintext_bytes)} bytes',
            },
        })

        # ---- Step 2: Generate Nonce ---- #
        j0 = nonce + b'\x00\x00\x00\x01'
        trace.append({
            'step': 2, 'title': 'Generate Nonce (IV)',
            'location': f"{sender.name}'s App",
            'description': (
                'A random 12-byte Nonce (IV) is generated. '
                'This must NEVER be reused with the same key.'),
            'data': {
                'Nonce (12 bytes)': nonce.hex(' '),
                'Initial counter J0': j0.hex(' '),
                'J0 construction': 'Nonce || 0x00000001',
            },
        })

        # ---- Step 3: Set AAD ---- #
        trace.append({
            'step': 3, 'title': 'Set Additional Authenticated Data (AAD)',
            'location': f"{sender.name}'s App",
            'description': (
                f'AAD = "{aad.decode()}". It includes the sender and '
                'receiver IDs. It is NOT encrypted but IS tamper-proof.'),
            'data': {
                'AAD string': aad.decode(),
                'AAD hex': aad.hex(' '),
                'Sender': f'{sender.name} (ID {sender.id})',
                'Receiver': f'{receiver.name} (ID {receiver.id})',
            },
        })

        # ---- Step 4: Encrypt & Authenticate ---- #
        enc_details: dict[str, Any] = {}
        ciphertext, tag = gcm.encrypt(nonce, plaintext_bytes, aad,
                                       details=enc_details)
        trace.append({
            'step': 4, 'title': 'Encrypt & Authenticate (AES-256-GCM)',
            'location': f"{sender.name}'s App",
            'description': (
                'The AES-256-GCM algorithm runs. It outputs:\n'
                '  1) Ciphertext (encrypted message)\n'
                '  2) Authentication Tag (16-byte digital "seal")'),
            'data': {
                'Hash sub-key H': enc_details['hash_key_h'],
                'Ciphertext': enc_details['ciphertext'],
                'Auth Tag (16 B)': enc_details['tag'],
                'GHASH result S': enc_details['ghash_result'],
                'AES(J0) for tag': enc_details['encrypted_j0'],
            },
            'aes_blocks': enc_details.get('aes_blocks', []),
            'ghash_steps': enc_details.get('ghash_steps', []),
            'round_keys': enc_details.get('round_keys', []),
        })

        # ---- Step 5: Transmit Payload ---- #
        total = len(nonce) + len(ciphertext) + len(tag) + len(aad)
        trace.append({
            'step': 5, 'title': 'Transmit Payload',
            'location': 'The Network',
            'description': (
                f'{sender.name} sends a bundle to the server: '
                '{IV, Ciphertext, Tag, AAD}.'),
            'data': {
                'IV (Nonce)': nonce.hex(' '),
                'Ciphertext': ciphertext.hex(' '),
                'Tag': tag.hex(' '),
                'AAD': aad.hex(' '),
                'Total payload': f'{total} bytes',
            },
        })

        # ---- Step 6: Server Relay ---- #
        trace.append({
            'step': 6, 'title': 'Server Relay',
            'location': 'The Server',
            'description': (
                'The server reads the AAD metadata to route the message. '
                'It CANNOT read the ciphertext.'),
            'data': {
                'AAD (readable)': aad.decode(),
                'Routing': (f'{sender.name} (ID {sender.id}) -> '
                            f'{receiver.name} (ID {receiver.id})'),
                'Ciphertext visible?':
                    'No -- encrypted, unreadable without key',
            },
        })

        # ---- Steps 7-8: Receiver side ---- #
        dec_details: dict[str, Any] = {}
        decrypted = gcm.decrypt(nonce, ciphertext, tag, aad,
                                 details=dec_details)

        trace.append({
            'step': 7, 'title': 'Receive & Verify (Tag Check)',
            'location': f"{receiver.name}'s App",
            'description': (
                f"{receiver.name}'s app re-runs GHASH with the secret key "
                "and compares the computed tag against the received tag."),
            'data': {
                'Received tag': dec_details['received_tag'],
                'Computed tag': dec_details['computed_tag'],
                'Match': str(dec_details['tags_match']),
            },
            'ghash_steps': dec_details.get('ghash_steps', []),
        })

        trace.append({
            'step': 8, 'title': 'Final Reveal (Decryption)',
            'location': f"{receiver.name}'s App",
            'description': (
                'The tags match -- the message is authentic. '
                f"{receiver.name}'s app decrypts the ciphertext."),
            'data': {
                'Ciphertext': ciphertext.hex(' '),
                'Decrypted hex': decrypted.hex(' '),
                'Decrypted message': decrypted.decode('utf-8'),
            },
            'aes_blocks': dec_details.get('aes_blocks', []),
        })

        msg = Message(
            sender_id=sender.id, receiver_id=receiver.id,
            nonce=nonce, ciphertext=ciphertext, tag=tag, aad=aad,
            plaintext=text, timestamp=time.time(), trace=trace,
        )
        self._messages.append(msg)
        return msg

    def get_conversation(self, id_a: int, id_b: int) -> list[Message]:
        msgs = [m for m in self._messages
                if {m.sender_id, m.receiver_id} == {id_a, id_b}]
        msgs.sort(key=lambda m: m.timestamp)
        return msgs


# ===================================================================== #
#  Attack simulator                                                      #
# ===================================================================== #

class AttackSimulator:
    """Simulates common attacks on AES-GCM messages (educational)."""

    @staticmethod
    def run_tamper_ciphertext(msg: Message, key: bytes) -> list[dict]:
        gcm = AESGCM(key)
        pos = len(msg.ciphertext) // 2
        orig = msg.ciphertext[pos]
        bad = bytearray(msg.ciphertext); bad[pos] ^= 0xFF

        secs = [
            {'heading': 'ATTACK: Ciphertext Tampering (Bit-Flip)',
             'body': (
                 'The attacker intercepts the message in transit and '
                 f'flips byte {pos} of the ciphertext.\n'
                 f'  Original byte : 0x{orig:02X}\n'
                 f'  Tampered byte : 0x{bad[pos]:02X}')},
            {'heading': 'Original ciphertext',
             'body': msg.ciphertext.hex(' ')},
            {'heading': 'Tampered ciphertext',
             'body': bytes(bad).hex(' ')},
        ]
        try:
            gcm.decrypt(msg.nonce, bytes(bad), msg.tag, msg.aad)
            secs.append({'heading': 'RESULT',
                         'body': 'Decrypted (unexpected!)'})
        except ValueError:
            secs.append({
                'heading': 'RESULT:  ATTACK BLOCKED',
                'body': (
                    'Authentication FAILED -- tag mismatch!\n\n'
                    'WHY: GCM computes GHASH over the ciphertext. Any '
                    'modification changes the hash, so the recomputed tag '
                    'no longer matches. The receiver rejects the '
                    'tampered message.')})
        return secs

    @staticmethod
    def run_tamper_aad(msg: Message, key: bytes) -> list[dict]:
        gcm = AESGCM(key)
        fake = (f"sender={msg.receiver_id},"
                f"receiver={msg.sender_id}").encode()
        secs = [
            {'heading': 'ATTACK: AAD / Metadata Tampering',
             'body': (
                 'The attacker swaps sender/receiver IDs in the AAD.\n'
                 f'  Original AAD : {msg.aad.decode()}\n'
                 f'  Tampered AAD : {fake.decode()}')},
        ]
        try:
            gcm.decrypt(msg.nonce, msg.ciphertext, msg.tag, fake)
            secs.append({'heading': 'RESULT',
                         'body': 'Decrypted (unexpected!)'})
        except ValueError:
            secs.append({
                'heading': 'RESULT:  ATTACK BLOCKED',
                'body': (
                    'Authentication FAILED -- tag mismatch!\n\n'
                    'WHY: GHASH covers the AAD alongside the ciphertext. '
                    'Any AAD change invalidates the tag. GCM makes '
                    'metadata tamper-proof without encrypting it.')})
        return secs

    @staticmethod
    def run_forge_tag(msg: Message, key: bytes) -> list[dict]:
        gcm = AESGCM(key)
        bad_ct = bytearray(msg.ciphertext); bad_ct[0] ^= 0x42
        fake_tag = bytes((b + 1) & 0xFF for b in msg.tag)
        secs = [
            {'heading': 'ATTACK: Tag Forgery (without the key)',
             'body': (
                 'The attacker modifies the ciphertext AND tries to '
                 'craft a matching tag (no key access).\n'
                 f'  Forged tag : {fake_tag.hex(" ")}')},
        ]
        try:
            gcm.decrypt(msg.nonce, bytes(bad_ct), fake_tag, msg.aad)
            secs.append({'heading': 'RESULT',
                         'body': 'Decrypted (unexpected!)'})
        except ValueError:
            secs.append({
                'heading': 'RESULT:  ATTACK BLOCKED',
                'body': (
                    'Authentication FAILED -- forged tag rejected!\n\n'
                    'WHY: A valid tag requires the secret key (used in '
                    'AES and GHASH sub-key H). Without the key the '
                    'attacker must guess a 128-bit tag -- probability '
                    '1/2^128, effectively zero.')})
        return secs

    @staticmethod
    def run_replay(msg: Message, key: bytes) -> list[dict]:
        gcm = AESGCM(key)
        secs = [
            {'heading': 'ATTACK: Replay Attack',
             'body': (
                 'The attacker records a valid message bundle and '
                 're-sends it unchanged.')},
        ]
        try:
            p = gcm.decrypt(msg.nonce, msg.ciphertext, msg.tag, msg.aad)
            secs.append({
                'heading': 'Cryptographic verification',
                'body': (
                    f'Tag matches -- decrypts to: "{p.decode()}".\n'
                    'GCM alone cannot detect a replay.')})
        except ValueError:
            pass
        secs.append({
            'heading': 'RESULT:  REQUIRES PROTOCOL-LEVEL DEFENSE',
            'body': (
                'GCM guarantees authenticity of a single message but '
                'does NOT track ordering or duplicates.\n\n'
                'DEFENSE: Real protocols (TLS, Signal) add sequence '
                'numbers / timestamps inside the AAD.  The receiver '
                'tracks seen nonces and rejects duplicates.')})
        return secs

    @staticmethod
    def run_nonce_reuse(msg: Message, key: bytes) -> list[dict]:
        gcm = AESGCM(key)
        p1 = msg.plaintext.encode()
        p2 = b"Attack at dawn!!"
        c1, _ = gcm.encrypt(msg.nonce, p1, msg.aad)
        c2, _ = gcm.encrypt(msg.nonce, p2, msg.aad)
        n = min(len(c1), len(c2))
        xor_ct = bytes(a ^ b for a, b in zip(c1[:n], c2[:n]))
        xor_pt = bytes(a ^ b for a, b in zip(p1[:n], p2[:n]))
        return [
            {'heading': 'DANGER: Nonce Reuse Vulnerability',
             'body': 'If the same nonce is used twice with the same key, '
                     'GCM security COMPLETELY breaks down.'},
            {'heading': 'Setup',
             'body': (f'Message 1: "{msg.plaintext}"\n'
                      f'Message 2: "{p2.decode()}"\n'
                      f'Nonce (shared!): {msg.nonce.hex(" ")}')},
            {'heading': 'Ciphertext 1', 'body': c1.hex(' ')},
            {'heading': 'Ciphertext 2', 'body': c2.hex(' ')},
            {'heading': 'C1 XOR C2  (keystream cancels!)',
             'body': xor_ct.hex(' ')},
            {'heading': 'P1 XOR P2  (attacker recovers this)',
             'body': xor_pt.hex(' ')},
            {'heading': 'Match?',
             'body': f'C1^C2 == P1^P2 : {xor_ct == xor_pt}'},
            {'heading': 'RESULT:  VULNERABLE',
             'body': (
                 'Both messages share the SAME keystream (KS):\n'
                 '  C1=P1^KS   C2=P2^KS  =>  C1^C2 = P1^P2\n\n'
                 'This leaks the relationship between plaintexts and '
                 'often reveals both entirely.  Worse, the attacker can '
                 'forge tags.\n\n'
                 'LESSON: Nonce uniqueness is the #1 requirement of GCM. '
                 'Our app uses os.urandom(12) per message.')},
        ]

    @staticmethod
    def run_brute_force() -> list[dict]:
        return [
            {'heading': 'INFO: AES-256 Brute-Force Resistance',
             'body': '2^256 possible keys = ~1.16 x 10^77.'},
            {'heading': 'Scale',
             'body': ('Atoms in the observable universe: ~10^80.\n'
                      'The key space rivals the number of atoms.')},
            {'heading': 'Computation',
             'body': (
                 'At 10^18 keys/sec (far beyond any hardware):\n'
                 '  Time = 2^256 / 10^18 = 3.67 x 10^51 years.\n'
                 '  Age of the universe: ~1.4 x 10^10 years.\n'
                 '  That is ~10^41 universe-lifetimes.')},
            {'heading': 'RESULT:  COMPUTATIONALLY INFEASIBLE',
             'body': ('No known technology can brute-force AES-256. '
                      'Even quantum (Grover) only halves effective key '
                      'length to 128 bits -- still unreachable.')},
        ]
