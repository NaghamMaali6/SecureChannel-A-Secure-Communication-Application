"""
test_chacha20.py
Tests my from-scratch chacha20_block() and chacha20_encrypt() functions
against the official test vectors published in RFC 8439 (https://datatracker.ietf.org/doc/html/rfc8439?__cf_chl_tk=rMVxLG0p6B5P3OVQ5U3OXujEEWfgtDYJzGdGpvAJd2k-1782108470-1.0.1.1-a52sFUJPuQAZ1J1DgPaCSmRVLayud.G7ZMSFRrvYkHw).
"""

#Python doesn't search sibling directories by default
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from crypto.chacha20 import chacha20_block , chacha20_encrypt

"""
    test 1: a complete worked example of the block function with a specific key, 
    nonce, and counter, and the resulting 64-byte keystream block from RFC 8439 Section 2.3.2.
"""
def test_rfc8439_block_function() :
    key = bytes(range(0 , 32))  #The key: 32 bytes, counting up from 0x00 to 0x1f.

    nonce = bytes.fromhex("000000090000004a00000000")  #The nonce value 

    counter = 1  #The counter

    result = chacha20_block(key , counter , nonce)

    expected_keystream = (
    "10f1e7e4d13b5915500fdd1fa32071c4"
    "c7d1f4c733c068030422aa9ac3d46c4e"
    "d2826446079faa0914c2d705d98b02a2"
    "b5129cd1de164eb9cbd083e8a2503c4e")

    assert len(result) == 64 , "Block function must always output exactly 64 bytes"
    
    print("\nRFC 8439 Block Function")
    print("Expected:")
    print(expected_keystream)
    print()

    print("Got:")
    print(result.hex())
    print()
    
    assert result.hex() == expected_keystream , f"Got {result.hex()}"

"""
    Test 2: a complete worked example of encrypting an actual plaintext (the famous "sunscreen" message) with a specific key, 
    nonce, and STARTING counter of 1, and the exact resulting ciphertext from RFC 8439 Section 2.4.2.
    """
def test_rfc8439_full_encryption() :
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
    nonce = bytes.fromhex("000000000000004a00000000")
    counter = 1

    plaintext = (
    b"Ladies and Gentlemen of the class of '99: "
    b"If I could offer you only one tip for the future, sunscreen would be it.")

    result = chacha20_encrypt(key , counter , nonce , plaintext)

    expected_ciphertext = (
    "6e2e359a2568f98041ba0728dd0d6981"
    "e97e7aec1d4360c20a27afccfd9fae0b"
    "f91b65c5524733ab8f593dabcd62b357"
    "1639d624e65152ab8f530c359f0861d8"
    "07ca0dbf500d6a6156a38e088a22b65e"
    "52bc514d16ccf806818ce91ab7793736"
    "5af90bbf74a35be6b40b8eedf2785e42"
    "874d")
    
    print("\nRFC 8439 Encryption Test")
    print("Expected:")
    print(expected_ciphertext)
    print()

    print("Got:")
    print(result.hex())
    print()

    assert result.hex() == expected_ciphertext , f"Got {result.hex()}"

"""
    test 3:
    encrypting then decrypting with the SAME key/nonce/counter should always give back the original plaintext exactly. 
    This works because XOR is its own inverse
"""
def test_encrypt_decrypt_round_trip() :
    key = b'\x00' * 32
    nonce = b'\x00' * 12
    counter = 0

    original = b"This is a test message for ChaCha20 round-trip checking."

    ciphertext = chacha20_encrypt(key , counter , nonce , original)
    decrypted = chacha20_encrypt(key , counter , nonce , ciphertext)
    
    print("\nRound Trip Test")
    print("Original : " , original)
    print("Ciphertext:" , ciphertext.hex())
    print("Decrypted : " , decrypted)

    assert decrypted == original

"""
    test 4: 
    using two DIFFERENT nonces with the same key and counter must produce completely different keystream output. 
    If this test ever failed, it would indicate a serious bug (e.g. the nonce isn't actually being mixed into the state correctly),
    which would be a critical security flaw if shipped (reused keystreams leak information).
"""
def test_different_nonces_give_different_keystreams() :
    key = b'\x01' * 32
    counter = 0

    keystream_a = chacha20_block(key , counter , b'\x00' * 12)
    keystream_b = chacha20_block(key , counter , b'\x01' * 12)
    
    print("\nDifferent Nonces Test")
    print("Nonce A keystream:")
    print(keystream_a.hex())
    print()

    print("Nonce B keystream:")
    print(keystream_b.hex())

    assert keystream_a != keystream_b

"""
    test 5: incrementing the counter (with the same key and nonce) must also produce a different keystream block.
"""
def test_different_counters_give_different_keystreams() :
    key = b'\x01' * 32
    nonce = b'\x02' * 12

    keystream_block_0 = chacha20_block(key , 0 , nonce)
    keystream_block_1 = chacha20_block(key , 1 , nonce)
    
    print("\nDifferent Counters Test")
    print("Counter 0:")
    print(keystream_block_0.hex())
    print()

    print("Counter 1:")
    print(keystream_block_1.hex())

    assert keystream_block_0 != keystream_block_1

if __name__ == "__main__" :
    test_rfc8439_block_function()
    print("[PASS] RFC 8439 Block Function Test")

    test_rfc8439_full_encryption()
    print("[PASS] RFC 8439 Full Encryption Test")

    test_encrypt_decrypt_round_trip()
    print("[PASS] Encrypt/Decrypt Round Trip Test")

    test_different_nonces_give_different_keystreams()
    print("[PASS] Different Nonces Test")

    test_different_counters_give_different_keystreams()
    print("[PASS] Different Counters Test")

    print()
    print("All ChaCha20 tests passed successfully.")
    

# --------------------------
# WHAT THIS TEST FILE DOES
# --------------------------
# We have two CATEGORIES of tests here:
# 1. OFFICIAL SPEC TESTS (test_rfc8439_block_function, test_rfc8439_full_encryption): 
#    These check our output against EXACT values published in RFC 8439. 
#    These are the ones that actually PROVE correctness against the standard. 
#
# 2. STRUCTURAL/SANITY TESTS (round-trip, different-nonces, different-counters): 
#    These don't prove we match the OFFICIAL spec, but they catch obvious wiring bugs fast (e.g. "did I forget to actually use the nonce", "is XOR actually reversible in my code"). 
#    These are useful for quick iteration but are NOT a substitute for the official test vectors.
