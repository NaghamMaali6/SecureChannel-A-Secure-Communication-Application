"""
hkdf.py
Implements HKDF (HMAC-based Key Derivation Function) from scratch,
following RFC 5869 (https://datatracker.ietf.org/doc/html/rfc5869), 
using our own hmac_sha256() as the underlying pseudorandom function.

HKDF takes a secret (e.g. a Diffie-Hellman shared secret) and turns it into one or more clean, uniformly random keys, suitable for direct use as encryption/auth keys.
"""

#Python doesn't search sibling directories by default
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from crypto.hmac import hmac_sha256

HASH_LEN = 32  #SHA-256 produces 32-byte outputs, so that's HKDF's underlying hash length.

def hkdf_extract(salt: bytes , ikm: bytes) -> bytes :
    """
    The "Extract" stage of HKDF :
    Takes an input keying material 'ikm' and a 'salt', 
    and condenses them into a single fixed-length 32-byte "pseudorandom key" (PRK).

    The formula is simply:
        PRK = HMAC(salt, ikm)
    Uses the SALT as the HMAC key, and the actual secret (ikm) as the HMAC "message". 
    Here HMAC isn't being used to authenticate a message, it's being used purely as a strong mixing function.
    """
    if salt is None or len(salt) == 0 :
        #RFC 5869 says: if no salt is provided, use a string of HASH_LEN zero bytes instead. 
        #This guarantees the HMAC key length is well-defined even when the caller doesn't supply one.
        salt = b'\x00' * HASH_LEN

    return hmac_sha256(salt , ikm)

"""
    The "Expand" stage of HKDF :
    Takes the PRK (from hkdf_extract) and stretches it out into 'length' bytes of actual output key material (OKM), using a repeated HMAC construction. 
    'info' is a context/label string (e.g. b"client key") that lets you derive MULTIPLE DIFFERENT keys from the same PRK, just by using different info values 

    The formula, per the spec, is iterative:
        T(0) = empty string
        T(1) = HMAC(PRK, T(0) | info | 0x01)
        T(2) = HMAC(PRK, T(1) | info | 0x02)
        T(3) = HMAC(PRK, T(2) | info | 0x03)
        ...
        OKM = T(1) | T(2) | T(3) | ... truncated to 'length' bytes
"""
def hkdf_expand(prk: bytes , info: bytes , length: int) -> bytes :
    #RFC 5869 specifies a hard limit: you can't ask for more than 255 times the hash length. 
    max_length = 255 * HASH_LEN
    if length > max_length :
        raise ValueError(f"Cannot expand to more than {max_length} bytes")

    #n = how many HMAC rounds we need to produce enough bytes.
    #Round UP because even a partial last block still requires one full extra round.
    n = -(-length // HASH_LEN)  #this is "ceiling division" without using math.ceil

    t_blocks = []
    previous_t = b''  #this is T(0) (the empty string per the spec)

    for i in range(1 , n + 1):
        #build T(i) = HMAC(PRK , T(i-1) | info | single_byte_counter)
        counter_byte = i.to_bytes(1 , byteorder='big')  #the spec requires this to be exactly one byte, so i must stay below 256 (which the max_length check above guarantees)
        data = previous_t + info + counter_byte
        current_t = hmac_sha256(prk , data)

        t_blocks.append(current_t)
        previous_t = current_t  #this becomes T(i-1) for the NEXT round

    okm = b''.join(t_blocks)

    #we might have generated slightly more bytes than asked for (since we always produce whole 32-byte blocks), so trim down to exactly 'length'.
    return okm[:length]

"""
    Convenience function that runs both stages back to back: extract, then expand. 
"""
def hkdf(salt: bytes , ikm: bytes , info: bytes , length: int) -> bytes :
    prk = hkdf_extract(salt , ikm)
    return hkdf_expand(prk , info , length)


# ----------------------
# WHAT THIS FILE DOES
# ----------------------
# Why do we need HKDF at all, instead of just using the Diffie-Hellman shared secret directly as an encryption key?
# Two reasons:
#  1. A raw Diffie-Hellman shared secret isn't necessarily "uniformly random" in the way a good encryption key needs to be
#     it has mathematical structure tied to the curve/group it came from.
#     The EXTRACT stage's job is to condense it through HMAC and produce a clean, uniform-looking 32-byte value (the PRK) with that structure washed out.
#  2. We usually need MULTIPLE different keys from one shared secret
#     The EXPAND stage's job is to stretch the single PRK into as much key material as needed, and the 'info' parameter is how we make each derived key DIFFERENT and tied to a specific purpose 
#
# EXTRACT: take a maybe-weak secret and a public salt, and condense them into one strong, uniform 32-byte key 
# - via a single HMAC call where the salt is the HMAC key and the secret is the message.
#
# EXPAND: take that one strong key and stretch it into as many purpose-labeled output bytes as I need
# - via repeated HMAC calls, where each round's output feeds into the next round's input, and the purpose-label (info) and a round counter keep every round's output different from every other round's, even though they all start from the same PRK.
#
# Both stages are built ENTIRELY out of my hmac_sha256() function  
# HKDF doesn't introduce any new cryptographic primitive of its own, it's purely a clever, standardized way of REUSING HMAC for a different job (key derivation, instead of message authentication).
#
# References:
# 1- https://datatracker.ietf.org/doc/html/rfc5869
# 2- https://eprint.iacr.org/2010/264.pdf?ref=sambent.com
# 3- https://en.wikipedia.org/wiki/HKDF
