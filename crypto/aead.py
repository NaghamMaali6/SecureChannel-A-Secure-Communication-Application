"""
aead.py
Implements ChaCha20-Poly1305 AEAD (Authenticated Encryption with Associated Data) from scratch, following RFC 8439 (https://datatracker.ietf.org/doc/html/rfc8439).

This file combines my chacha20.py and poly1305.py into one construction that provides BOTH confidentiality (encryption) and authenticity (tamper detection) for a message
ALSO authenticates a separate piece of "associated data" that is NOT encrypted but IS protected against tampering.
"""

#Python doesn't search sibling directories by default
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from crypto.chacha20 import chacha20_block, chacha20_encrypt
from crypto.poly1305 import poly1305_mac

"""
    this function generates a fresh, one-time 32-byte Poly1305 key from the ChaCha20 key and nonce.

    The trick: run the ChaCha20 block function with counter = 0, which produces 64 bytes of output. 
    We only need 32 bytes for the Poly1305 key, so we just take the FIRST 32 bytes and discard the rest.

    This guarantees a fresh, unique Poly1305 key every single time this function is called with a different nonce 
"""
def _poly1305_key_gen(key: bytes , nonce: bytes) -> bytes :
    block = chacha20_block(key , counter = 0 , nonce = nonce)
    return block[:32]  #first 32 bytes only; the rest of the 64 is discarded

"""
    RFC 8439 requires padding certain fields with zero bytes up to the next multiple of 16 bytes, before they go into the Poly1305 computation. 
    If data is ALREADY a multiple of 16 bytes long, NO padding is added.
"""
def _pad16(data: bytes) -> bytes :
    remainder = len(data) % 16
    if remainder == 0 :
        return b''  # already aligned - no padding needed
    return b'\x00' * (16 - remainder)

"""
    RFC 8439 specifies an EXACT byte layout that gets fed into Poly1305 . This layout is:
        AAD
        padding to next multiple of 16 bytes
        ciphertext
        padding to next multiple of 16 bytes
        length of AAD, as an 8-byte little-endian integer
        length of ciphertext, as an 8-byte little-endian integer

    Building it in exactly this order, with exactly this padding, is what makes the resulting tag depend on BOTH the AAD and the ciphertext, AND on their exact lengths so an attacker can't, for example, move bytes from the end of the AAD to the start of the ciphertext (or vice versa) and still get a matching tag, even though the raw concatenated bytes might look similar.
"""
def _build_mac_data(aad: bytes , ciphertext: bytes) -> bytes :
    mac_data = aad
    mac_data += _pad16(aad)
    mac_data += ciphertext
    mac_data += _pad16(ciphertext)
    mac_data += len(aad).to_bytes(8 , byteorder='little')
    mac_data += len(ciphertext).to_bytes(8 , byteorder='little')
    return mac_data

"""
    chacha20_poly1305_encrypt Encrypts 'plaintext' and authenticates both 'plaintext' and 'aad' (associated data).

    key: 32 bytes
    nonce: 12 bytes (must be UNIQUE for every message encrypted under this key) 
    plaintext: the actual secret message to encrypt
    aad: associated data , travels alongside the ciphertext UNENCRYPTED, but is still protected against tampering by the tag 

    Returns a tuple: (ciphertext , tag)
    ciphertext is the same length as plaintext .
    tag is always exactly 16 bytes.
"""
def chacha20_poly1305_encrypt(key: bytes , nonce: bytes , plaintext: bytes , aad: bytes = b'') -> tuple[bytes , bytes] :
    #Step 1: generate a fresh, one-time Poly1305 key for THIS message, using counter = 0.
    poly_key = _poly1305_key_gen(key , nonce)

    #Step 2: actually encrypt the plaintext using ChaCha20, but starting the counter at 1 (NOT 0) 
    #this guarantees the keystream used for encryption never overlaps with the 64 bytes we already "spent" on generating the Poly1305 key in Step 1.
    ciphertext = chacha20_encrypt(key , counter = 1 , nonce = nonce , plaintext = plaintext)

    #Step 3: build the exact mac_data layout the spec requires (AAD, padding, ciphertext, padding, lengths).
    mac_data = _build_mac_data(aad , ciphertext)

    #Step 4: compute the actual Poly1305 tag over that mac_data, using the one-time key from Step 1.
    tag = poly1305_mac(poly_key , mac_data)

    return ciphertext , tag

"""
    chacha20_poly1305_decrypt Decrypts 'ciphertext' and VERIFIES the tag against both 'ciphertext' and 'aad' before returning anything.

    Raises a ValueError if the tag doesn't match, meaning either the ciphertext, the AAD, or the tag itself was tampered with (or the wrong key/nonce was used). 
    This is the critical security check:
    we MUST verify the tag BEFORE trusting/using the decrypted plaintext for anything.
"""
def chacha20_poly1305_decrypt(key: bytes , nonce: bytes , ciphertext: bytes , tag: bytes , aad: bytes = b'') -> bytes :
    #Step 1: regenerate the SAME one-time Poly1305 key the sender would have used.
    poly_key = _poly1305_key_gen(key , nonce)

    #Step 2: rebuild the mac_data exactly as the sender would have, using the RECEIVED ciphertext and aad.
    mac_data = _build_mac_data(aad , ciphertext)

    #Step 3: compute what the tag SHOULD be, and compare it against the tag we actually received.
    expected_tag = poly1305_mac(poly_key , mac_data)

    #we use a constant-time comparison here, not a plain "==" on bytes. 
    #A naive "==" comparison can leak timing information about WHERE the first mismatching byte is  
    #Python's built-in 'hmac.compare_digest' is the standard safe way to do this comparison 
    import hmac as _stdlib_hmac_for_safe_compare_only
    if not _stdlib_hmac_for_safe_compare_only.compare_digest(tag , expected_tag) :
        raise ValueError("Authentication failed: tag does not match. "
                          "Message or associated data may have been "
                          "tampered with, or wrong key/nonce was used.")

    #Step 4: only NOW, after successful verification, do we actually decrypt. 
    #Since ChaCha20 encryption and decryption are the identical XOR operation, this uses the exact same function and counter starting point (1) as encryption did.
    plaintext = chacha20_encrypt(key , counter = 1 , nonce = nonce , plaintext = ciphertext)

    return plaintext


# ----------------------
# WHAT THIS FILE DOES
# ----------------------
# This file's job is to combine chacha20.py and poly1305.py so that ONE function call gives you both encryption AND tamper-detection together, while ALSO protecting a separate piece of unencrypted "associated data" (AAD) from tampering.
#
# The trickiest design problem this solves is that Poly1305 needs its own 32-byte one-time key, completely separate from the ChaCha20 key used for the actual encryption. 
# Where does THAT key come from, without making the caller manage yet another secret?
# The answer (_poly1305_key_gen): we just run ChaCha20 itself, with counter = 0, and use the first 32 of the resulting 64 keystream bytes as the Poly1305 key. 
# Since this is fully determined by the (key, nonce) pair, BOTH sender and receiver can independently compute the exact same Poly1305 key without ever transmitting it. 
# And since we then use counter = 1 (not 0) for the ACTUAL plaintext encryption, the 64 bytes "spent" on the Poly1305 key and the keystream used for encryption never overlap 
#
# The second tricky design problem is that how do we make the tag depend on BOTH the ciphertext AND the associated data, in a way that's unambiguous (can't be confused by shifting bytes between the two)?
# The answer (_build_mac_data): lay out AAD, then pad it to a 16-byte boundary, then ciphertext, then pad THAT to a 16-byte boundary, then explicitly write down the exact lengths of both AAD and ciphertext as fixed 8-byte fields at the very end. 
# Poly1305 then runs over this WHOLE constructed blob. 
# Because the lengths are explicitly included, there's no ambiguity about where AAD ends and ciphertext begins, even though both got padded with zero bytes that could otherwise be confused with "real" zero-valued message bytes.
#
# ENCRYPT: generate poly key -> encrypt plaintext with ChaCha20 (counter=1) -> build mac_data from (aad, ciphertext) -> compute tag -> return (ciphertext, tag)
#
# DECRYPT: regenerate the SAME poly key -> rebuild mac_data from the RECEIVED (aad, ciphertext) -> compute what the tag SHOULD be -> compare against the RECEIVED tag (safely, in constant time) -> only if they match, decrypt and return the plaintext; otherwise, raise an error and return NOTHING usable.
#
# References:
# 1- https://datatracker.ietf.org/doc/html/rfc8439
# 2- https://docs.kernel.org/crypto/api-aead.html
# 3- https://github.com/rustcrypto/aeads
# 4- https://medium.com/@rushikajayasinghe/what-is-aead-authenticated-encryption-with-associated-data-17a5b2f42404
# 5- https://docs.cloud.google.com/bigquery/docs/aead-encryption-concepts
# 6- https://crypto.stanford.edu/~dabo/cryptobook/BonehShoup_0_4.pdf
# 7- https://drive.google.com/file/d/1bZ8QvLLyxKW4pxCCn6ywks5K5JYz46nV/view?usp=drive_link - Chapter 14
