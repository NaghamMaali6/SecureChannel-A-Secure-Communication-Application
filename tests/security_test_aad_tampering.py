"""
security_test_aad_tampering.py
tampers with the HEADER (the AAD - associated data) of a message, NOT the ciphertext, and confirms decrypt_message correctly rejects it.

This is distinct from security_test_tampering.py (which flips a byte at an arbitrary position that might land anywhere) 
here we deliberately target a byte we KNOW is inside the header, to clearly demonstrate the specific property the project spec calls out: "any tampering with the header must cause decryption to fail."
"""

#Python doesn't search sibling directories by default
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from protocol.secure_message import (encrypt_message , decrypt_message , nonce_from_sequence_number , SecureMessageError)

key = b'\x42' * 32
sender_id = b"alice"
sequence_number = 3
nonce = nonce_from_sequence_number(sequence_number)

wire_bytes = encrypt_message(key = key , nonce = nonce , sender_id = sender_id , sequence_number = sequence_number , message_type = 1 , plaintext = b"This is the encrypted message body")

# Recall the header layout from secure_message.py's _build_header:
# byte 0 : protocol version
# byte 1 : length of sender_id
# bytes 2..N : sender_id itself
# next 8 bytes : sequence number (big-endian)
# next 1 byte : message_type
# Everything AFTER that is ciphertext, then the final 16 bytes are the tag.
#
# Here we deliberately target a byte we know sits INSIDE the sequence number field, which is part of the plaintext header/AAD NOT the ciphertext.
sequence_number_field_offset = 2 + len(sender_id)

print("=" * 70)
print("SECURITY TEST: AAD / Header tampering")
print("=" * 70)
print()
print(f"Original wire message (hex): {wire_bytes.hex()}")
print(f"Header portion targeted: sequence number field, "
      f"starting at byte offset {sequence_number_field_offset}")
print(f"Original sequence number value: {sequence_number}")
print()

#Flip one bit inside that specific header field
#This changes the transmitted sequence number, while leaving the actual ciphertext and tag completely untouched 
#
#simulating an attacker who tries to alter just the header metadata (e.g. to make an old message look "newer," or to spoof which sender it claims to be from), without needing to break the encryption itself.

tampered_list = bytearray(wire_bytes)
tampered_list[sequence_number_field_offset] ^= 0x01
tampered_bytes = bytes(tampered_list)

print(f"Tampered wire message (hex): {tampered_bytes.hex()}")
print("(single bit flipped INSIDE the header's sequence number field; "
      "ciphertext and tag bytes are completely unchanged)")
print()

print("Attempting to decrypt the header-tampered message...")
try :
    header_fields , plaintext = decrypt_message(key , nonce , tampered_bytes)
    print(f"!! SECURITY FAILURE: decryption succeeded.")
    print(f"   Tampered header was trusted as: {header_fields}")
    print(f"   Plaintext returned: {plaintext}")
except SecureMessageError as e :
    print(f"CORRECTLY REJECTED: {e}")
    print()
    print("This confirms that even though the header is sent as PLAINTEXT (unencrypted), it is still covered by the AEAD authentication tag") 
    print("because it is passed as the 'aad' parameter into chacha20_poly1305_encrypt/decrypt")
    print("Any change to header bytes changes what the receiver's tag verification computes, causing the check to fail.")

print("=" * 70)