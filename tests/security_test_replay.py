"""
security_test_replay.py
simulates an attacker who records a valid, never-tampered-with message, and resends the EXACT same bytes again later. 
Confirms ReplayGuard correctly rejects the second delivery, even though the AEAD tag verifies perfectly correctly both times (since nothing about the bytes changed).
"""

#Python doesn't search sibling directories by default
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from protocol.secure_message import (encrypt_message , decrypt_message , nonce_from_sequence_number)
from protocol.replay_guard import ReplayGuard , ReplayError

key = b'\x42' * 32
replay_guard = ReplayGuard()

sequence_number = 7
nonce = nonce_from_sequence_number(sequence_number)

wire_bytes = encrypt_message(key = key , nonce = nonce , sender_id = b"alice" , sequence_number = sequence_number , message_type = 1 , plaintext = b"Confirm purchase")

print("First delivery (legitimate):")
header_fields , plaintext = decrypt_message(key , nonce , wire_bytes)
print(f"  Decrypted successfully: {plaintext}")
replay_guard.check_and_update(header_fields['sequence_number'])
print(f"  Accepted by ReplayGuard (sequence number {header_fields['sequence_number']})")

print("\nSecond delivery (attacker replays the EXACT same bytes):")
header_fields_2 , plaintext_2 = decrypt_message(key , nonce , wire_bytes)
print(f"  AEAD tag still verifies correctly! Decrypted: {plaintext_2}")
print("this proves AEAD alone does NOT stop replays , it only proves the bytes weren't tampered with, which they weren't")

print("  Now checking against ReplayGuard...")
try :
    replay_guard.check_and_update(header_fields_2['sequence_number'])
    print("  !! SECURITY FAILURE: replay was accepted")
except ReplayError as e :
    print(f"  CORRECTLY REJECTED by ReplayGuard: {e}")