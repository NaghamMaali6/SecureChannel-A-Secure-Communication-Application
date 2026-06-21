"""
hmac.py
Implements HMAC (Hash-based Message Authentication Code) from scratch,
following RFC 2104, 
using our own sha256() implementation as the underlying hash function.

HMAC proves a message was created by someone who knows a shared secret key, 
without ever sending that key over the wire.
"""

#Python doesn't search sibling directories by default
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from crypto.sha256 import sha256

#SHA-256 processes data in 64-byte (512-bit) blocks. 
#HMAC needs to know this block size because it pads/truncates the key to match it.
BLOCK_SIZE = 64

#These are the fixed padding bytes defined by RFC 2104 (https://datatracker.ietf.org/doc/html/rfc2104).
IPAD = 0x36
OPAD = 0x5c

"""
    RFC 2104 requires the key to be exactly BLOCK_SIZE bytes long before we can XOR it with ipad/opad. 
    This function makes sure that's true:

    - If the key is LONGER than the block size, hash it first to shrink it down to a fixed 32-byte digest.
    - If the key is SHORTER than the block size, pad it with zero bytes on the right until it reaches exactly BLOCK_SIZE bytes.
    - If it's already exactly BLOCK_SIZE bytes, leave it as is.
"""
def _adjust_key_length(key: bytes) -> bytes :
    if len(key) > BLOCK_SIZE :
        key = sha256(key)  #shrink long keys down via hashing

    if len(key) < BLOCK_SIZE :
        
        key = key + b'\x00' * (BLOCK_SIZE - len(key))  #pad with zero bytes until it's exactly BLOCK_SIZE long

    return key

"""
    XORs every byte in data against the single repeated byte pad_byte

    Example: if pad_byte is 0x36, every byte of the key gets XORed with 0x36, individually.
"""
def _xor_with_byte(data: bytes , pad_byte: int) -> bytes :
    return bytes(b ^ pad_byte for b in data)

"""
    The main HMAC function. 
    Implements exactly the formula from RFC 2104: HMAC(K, m) = H( (K' XOR opad) || H( (K' XOR ipad) || m ) )
    where H is our sha256(), K' is the length-adjusted key, and || means "concatenate bytes together."
    Returns a 32-byte authentication tag.
"""
def hmac_sha256(key: bytes , message: bytes) -> bytes :
    #Step 1: make sure the key is exactly BLOCK_SIZE bytes.
    key_prime = _adjust_key_length(key)

    #Step 2: build the two masked versions of the key.
    inner_key = _xor_with_byte(key_prime , IPAD)
    outer_key = _xor_with_byte(key_prime , OPAD)

    #Step 3: the INNER hash (hash the inner-masked key glued to the actual message) - first pass
    inner_hash = sha256(inner_key + message)

    #Step 4: the OUTER hash (hash the outer-masked key glued to the result of the inner hash) - second pass
    outer_hash = sha256(outer_key + inner_hash)

    return outer_hash

"""
    Convenience function: same as hmac_sha256, but returns the result as a lowercase hex string instead of raw bytes 
"""
def hmac_sha256_hexdigest(key: bytes , message: bytes) -> str :
    return hmac_sha256(key , message).hex()


# -----------------------
# WHAT THIS FILE DOES
# -----------------------
#
# The goal of HMAC: 
# if Alice and Bob share a secret key, Alice can send Bob a message PLUS an HMAC tag. 
# Bob recomputes the HMAC himself using the same key and message, and if his tag matches the one Alice sent,
# he knows two things: 
# (1) the message wasn't altered in transit, 
# and (2) whoever sent it must know the shared secret key 
# (since computing a correct HMAC without the key is computationally infeasible).
#
# 1. KEY LENGTH ADJUSTMENT (_adjust_key_length): SHA-256 works on the key by XORing it against a fixed-size pad,
#    so the key MUST be exactly one block (64 bytes) long for that XOR to even make sense.
#    If your key is too short, we pad with zeros. 
#    If it's too long, we shrink it down by hashing it first  
#    this is safe because the output is still effectively "derived from the secret key" and nobody can reverse a hash to recover the original key.
#
# 2. TWO DIFFERENT MASKS (ipad, opad): we don't just hash the key and message together once. 
#    We deliberately create TWO different masked versions of the same key (XORed with two different fixed patterns).
#    This matters because of a known weakness in naive constructions like H(key || message): 
#    such constructions can sometimes be attacked using a property of hash functions called "length extension". 
#    HMAC's two-pass structure with different masks is specifically designed to close that gap.
#    (https://drive.google.com/file/d/14-YhleSTWmuGAXXwcy74CuLAUMKtNDh7/view?usp=drive_link - Chapter 13)
#
# 3. INNER HASH (first pass): we hash (inner-masked key + the actual message). 
#    This binds the message to a key-derived value.
#
# 4. OUTER HASH (second pass): we hash (outer-masked key + the result of step 3). 
#    This "wraps" the inner result in another layer that ALSO depends on the secret key, 
#    which is the part that specifically protects against attacks that try to exploit the hash function's internal structure.
#
# References:
# 1- https://datatracker.ietf.org/doc/html/rfc2104
# 2- https://datatracker.ietf.org/doc/html/rfc4231
# 3- https://nutbutterfly.medium.com/how-to-sign-your-message-with-hmac-sha256-in-python-and-java-e7d8d055087e
# 4- https://www.geeksforgeeks.org/python/hmac-keyed-hashing-message-authentication/
# 5- https://github.com/micropython/micropython-lib/blob/master/python-stdlib/hmac/hmac.py
# 6- https://drive.google.com/file/d/14-YhleSTWmuGAXXwcy74CuLAUMKtNDh7/view?usp=drive_link - Chapter 13
