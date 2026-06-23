"""
test_poly1305.py
Tests my from-scratch poly1305_mac() function against the official test vector published in RFC 8439 (https://datatracker.ietf.org/doc/html/rfc8439).

IMPORTANT: just like the ChaCha20 tests, the exact key/message/expected-
tag hex values below are placeholders. You must copy the EXACT values
from RFC 8439 Section 2.5.2 yourself before trusting these tests.
"""

#Python doesn't search sibling directories by default
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from crypto.poly1305 import poly1305_mac

"""
    test 1: a specific 32-byte one-time key, a specific ASCII message ("Cryptographic Forum Research Group"), and the exact resulting 16-byte tag from RFC 8439 Section 2.5.2.
"""
def test_rfc8439_poly1305_example() :
    key = bytes.fromhex(
    "85d6be7857556d337f4452fe42d506a8"
    "0103808afb0db2fd4abff6af4149f51b")

    message = b"Cryptographic Forum Research Group"

    result = poly1305_mac(key , message)

    expected_tag = "a8061dc1305136c6c22b8baf0c0127a9"

    assert len(result) == 16 , "Poly1305 tag must always be exactly 16 bytes"
    
    print("\nRFC 8439 Poly1305 Test")
    print("Expected:")
    print(expected_tag)
    print()

    print("Got:")
    print(result.hex())
    print()

    assert result.hex() == expected_tag , f"Got {result.hex()}"

"""
    test 2: regardless of key or message content/length, the output tag must always be exactly 16 bytes.
"""
def test_tag_is_always_16_bytes() :
    key = b'\x00' * 32
    assert len(poly1305_mac(key , b"")) == 16
    assert len(poly1305_mac(key , b"short")) == 16
    assert len(poly1305_mac(key , b"a" * 1000)) == 16

"""
    test 3: changing even a single byte of the message (with the same key) should produce a completely different tag.
    """
def test_different_messages_give_different_tags() :
    key = b'\x01' * 32

    tag_a = poly1305_mac(key , b"This is message A")
    tag_b = poly1305_mac(key , b"This is message B")

    assert tag_a != tag_b

"""
    test 4: the same message with two DIFFERENT keys should produce different tags 
    confirming the key actually affects the computation not just the message.
"""
def test_different_keys_give_different_tags_for_same_message() :
    message = b"Same message, different keys"

    tag_a = poly1305_mac(b'\x01' * 32 , message)
    tag_b = poly1305_mac(b'\x02' * 32 , message)

    assert tag_a != tag_b


if __name__ == "__main__" :
    test_rfc8439_poly1305_example()
    print("[PASS] RFC 8439 Poly1305 Example Test")

# --------------------------
# WHAT THIS TEST FILE DOES 
# --------------------------
# one OFFICIAL test (test_rfc8439_poly1305_example) that proves we match the actual published specification exactly 
# plus a few structural sanity checks that catch obvious wiring mistakes quickly during development.
