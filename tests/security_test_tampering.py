"""
security_test_tampering.py
simulates an attacker who intercepts a valid encrypted message and flips one bit before it reaches the receiver. 
Confirms decrypt_message correctly rejects it.
"""

#Python doesn't search sibling directories by default
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from protocol.secure_message import (encrypt_message , decrypt_message , nonce_from_sequence_number , SecureMessageError)

key = b'\x42' * 32
sequence_number = 0
nonce = nonce_from_sequence_number(sequence_number)

#Simulate a legitimate message being created
wire_bytes = encrypt_message(key = key , nonce = nonce , sender_id = b"alice" , sequence_number = sequence_number , message_type = 1 , plaintext = b"Transfer $10 to Bob")
print(f"Original message (on the wire): {wire_bytes.hex()}")

#Simulate an attacker intercepting and flipping ONE bit, somewhere in the middle of the message 
#(this could land in the header OR the ciphertext, depending on byte position, both should be detected).
attack_position = len(wire_bytes) // 2
tampered_bytes = bytearray(wire_bytes)
tampered_bytes[attack_position] ^= 0x01
tampered_bytes = bytes(tampered_bytes)

print(f"Tampered message (on the wire): {tampered_bytes.hex()}")
print(f"(single bit flipped at byte position {attack_position})")

print("\nAttempting to decrypt the tampered message...")
try :
    header_fields , plaintext = decrypt_message(key , nonce , tampered_bytes)
    print(f"!! SECURITY FAILURE: decryption succeeded with plaintext: {plaintext}")
except SecureMessageError as e :
    print(f"CORRECTLY REJECTED: {e}")