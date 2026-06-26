"""
test_x25519.py
Tests my from-scratch x25519() function against the official test vectors published in RFC 7748 (https://datatracker.ietf.org/doc/html/rfc7748).
"""

#Python doesn't search sibling directories by default
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from crypto.x25519 import x25519 , x25519_generate_public_key

"""
     test 2: a specific pair (scalar, u-coordinate) and the exact expected output u-coordinate after one X25519 operation from RFC 7748.
"""
def test_rfc7748_section_5_2_test_vector_1() :
    scalar = bytes.fromhex(
    "a546e36bf0527c9d3b16154b82465edd"
    "62144c0ac1fc5a18506a2244ba449ac4")

    u_in = bytes.fromhex(
    "e6db6867583030db3594c1a424b15f7c"
    "726624ec26b3353b10a903a6d0ab1c4c")

    result = x25519(scalar , u_in)

    expected_output = (
    "c3da55379de9c6908e94ea4df28d084f"
    "32eccf03491c71f754b4075577a28552")

    print("Expected:")
    print(expected_output)
    print()
    print("Got:")
    print(result.hex())
    
    assert len(result) == 32
    assert result.hex() == expected_output , f"Got {result.hex()}"

"""
    test 2: a SECOND pair (scalar, u-coordinate) with a different expected output from RFC 7748
"""
def test_rfc7748_section_5_2_test_vector_2() :
    scalar = bytes.fromhex(
    "4b66e9d4d1b4673c5ad22691957d6af5"
    "c11b6421e0ea01d42ca4169e7918ba0d")
    u_in = bytes.fromhex(
    "e5210f12786811d3f4b7959d0538ae2c"
    "31dbe7106fc03c3efc4cd549c715a493")

    result = x25519(scalar , u_in)

    expected_output = (
    "95cbde9476e8907d7aade45cb4b873f8"
    "8b595a68799fa152e6f8f7647aac7957")
    
    print("Expected:")
    print(expected_output)
    print()
    print("Got:")
    print(result.hex())

    assert len(result) == 32
    assert result.hex() == expected_output , f"Got {result.hex()}"

"""
    test 3: The most important STRUCTURAL test for this whole file: 
    simulate two parties (Alice and Bob), each generating a private/public keypair, exchanging public keys, and confirm BOTH arrive at the EXACT SAME shared secret. 
    This is the actual property the handshake protocol depends on 
    if this test fails, our handshake will never work, regardless of what the official RFC test vectors say.
"""
def test_diffie_hellman_round_trip() :
    alice_private = bytes([0x01] + [0x00] * 31)  #arbitrary valid-looking private key
    bob_private = bytes([0x02] + [0x00] * 31)     #a different one for Bob

    alice_public = x25519_generate_public_key(alice_private)
    bob_public = x25519_generate_public_key(bob_private)

    alice_shared_secret = x25519(alice_private , bob_public)
    bob_shared_secret = x25519(bob_private , alice_public)

    assert alice_shared_secret == bob_shared_secret , (
        "Alice and Bob computed DIFFERENT shared secrets - "
        "the Diffie-Hellman exchange is broken!")

"""
    test 4: two different private keys must produce two different public keys 
    otherwise something is fundamentally wrong (e.g. the private key isn't actually being used in the computation).
"""
def test_different_private_keys_give_different_public_keys() :
    private_key_a = bytes([0x01] * 32)
    private_key_b = bytes([0x02] * 32)

    public_a = x25519_generate_public_key(private_key_a)
    public_b = x25519_generate_public_key(private_key_b)

    assert public_a != public_b

if __name__ == "__main__" :
    test_rfc7748_section_5_2_test_vector_1()
    print("PASS")
    print()
    test_rfc7748_section_5_2_test_vector_2()
    print("PASS")
    print()
    
    
# ---------------------------
# WHAT THIS TEST FILE DOES
# ---------------------------
#
# Two OFFICIAL tests against the real RFC 7748 test vectors
# plus the MOST IMPORTANT structural test for this entire file:
# test_diffie_hellman_round_trip, which directly simulates the actual use case the protocol needs (two parties independently arriving at the same shared secret). 
