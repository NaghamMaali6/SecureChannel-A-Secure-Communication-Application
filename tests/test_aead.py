"""
test_aead.py
Tests my from-scratch chacha20_poly1305_encrypt() and chacha20_poly1305_decrypt() against the official AEAD test vector published in RFC 8439 (https://datatracker.ietf.org/doc/html/rfc8439).
"""

#Python doesn't search sibling directories by default
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from crypto.aead import chacha20_poly1305_encrypt , chacha20_poly1305_decrypt

"""
    test 1: 
    from RFC 8439 Section 2.8.:
    a complete worked AEAD example: 
    a specific key, nonce, plaintext (the "sunscreen" message), and AAD, along with the exact expected ciphertext and tag.
"""
def test_rfc8439_aead_example() :
    key = bytes.fromhex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
    nonce = bytes.fromhex("070000004041424344454647")

    aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")

    plaintext = (
    b"Ladies and Gentlemen of the class of '99: "
    b"If I could offer you only one tip for the future, sunscreen would be it.")

    ciphertext, tag = chacha20_poly1305_encrypt(key , nonce , plaintext , aad)

    expected_ciphertext = (
    "d31a8d34648e60db7b86afbc53ef7ec2"
    "a4aded51296e08fea9e2b5a736ee62d6"
    "3dbea45e8ca9671282fafb69da92728b"
    "1a71de0a9e060b2905d6a5b67ecd3b36"
    "92ddbd7f2d778b8c9803aee328091b58"
    "fab324e4fad675945585808b4831d7bc"
    "3ff4def08e4b7a9de576d26586cec64b"
    "6116")

    expected_tag = ("1ae10b594f09e26a7e902ecbd0600691")
    assert len(tag) == 16
    print("Expected:")
    print("ciphertext:")
    print(expected_ciphertext)
    print("tag:")
    print(expected_tag)
    print()
    print("Got:")
    print("ciphertext:")
    print(ciphertext.hex())
    print("tag:")
    print(tag.hex())
    
    assert ciphertext.hex() == expected_ciphertext, f"Got {ciphertext.hex()}"
    assert tag.hex() == expected_tag , f"Got {tag.hex()}"

"""
    test 2: encrypting then decrypting with the SAME key, nonce, and aad should recover the exact original plaintext.
"""
def test_encrypt_then_decrypt_round_trip() :
    key = b'\x01' * 32
    nonce = b'\x02' * 12
    plaintext = b"This is a secret message that needs protecting."
    aad = b"public-header-info"

    ciphertext, tag = chacha20_poly1305_encrypt(key , nonce , plaintext , aad)
    decrypted = chacha20_poly1305_decrypt(key , nonce , ciphertext , tag , aad)

    assert decrypted == plaintext

""" 
    test 3: If even ONE byte of the ciphertext is flipped after encryption, decryption must raise an error.
"""
def test_tampered_ciphertext_is_rejected() :
    key = b'\x01' * 32
    nonce = b'\x02' * 12
    plaintext = b"Don't tamper with me!"
    aad = b"header"

    ciphertext, tag = chacha20_poly1305_encrypt(key, nonce, plaintext, aad)

    #Flip one bit in the first byte of the ciphertext.
    tampered_ciphertext = bytes([ciphertext[0] ^ 0x01]) + ciphertext[1:]

    try:
        chacha20_poly1305_decrypt(key , nonce , tampered_ciphertext , tag , aad)
        assert False , "Decryption should have raised an error for tampered ciphertext"
    except ValueError :
        pass  

"""
    test 4: Even though the header is not encrypted, changing it should cause authentication failure
"""
def test_tampered_aad_is_rejected() :
    key = b'\x01' * 32
    nonce = b'\x02' * 12
    plaintext = b"The message body"
    aad = b"sequence_number=5"

    ciphertext , tag = chacha20_poly1305_encrypt(key , nonce , plaintext , aad)

    tampered_aad = b"sequence_number=6"  #attacker tries to change the header

    try:
        chacha20_poly1305_decrypt(key , nonce , ciphertext , tag , tampered_aad)
        assert False , "Decryption should have raised an error for tampered AAD"
    except ValueError :
        pass  

"""
    test 5: If the tag itself is corrupted (e.g. one bit flipped), decryption must also fail, even if both ciphertext and aad are untouched.
"""
def test_tampered_tag_is_rejected() :
    key = b'\x01' * 32
    nonce = b'\x02' * 12
    plaintext = b"message"
    aad = b"aad"

    ciphertext , tag = chacha20_poly1305_encrypt(key , nonce , plaintext , aad)
    tampered_tag = bytes([tag[0] ^ 0x01]) + tag[1:]

    try:
        chacha20_poly1305_decrypt(key , nonce , ciphertext , tampered_tag , aad)
        assert False , "Decryption should have raised an error for tampered tag"
    except ValueError :
        pass

if __name__ == "__main__" :
    print("\nRFC 8439 AEAD Test")
    test_rfc8439_aead_example()
    print("\nPASS")
    
    
# ---------------------------
# WHAT THIS TEST FILE DOES
# ---------------------------
# One OFFICIAL test against the real RFC 8439 AEAD vector proves that I match the spec exactly 
# plus four structural tests that specifically verify the SECURITY PROPERTIES:
#  - round trip works at all (basic correctness)
#  - tampering with the ciphertext is caught
#  - tampering with the AAD (Associated data) is caught
#  - tampering with the tag itself is caught
#
