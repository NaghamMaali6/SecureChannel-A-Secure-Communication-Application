"""
poly1305.py
Implements the Poly1305 message authentication code from scratch, following RFC 8439 (https://datatracker.ietf.org/doc/html/rfc8439).

Poly1305 produces a 16-byte authentication tag for a message, given a 32-byte one-time key. 
Unlike HMAC (which is built from a hash function), Poly1305 is built from arithmetic over a large prime number.
"""

#The prime modulus used throughout Poly1305: 2^130 - 5.
#This specific prime is chosen by the spec for its mathematical properties (it makes the modular reduction step fast to implement).
P = (1 << 130) - 5

MASK128 = (1 << 128) - 1  #used for masking 128-bit values where needed

"""
    this function Converts a byte string into an integer, reading it as LITTLE-ENDIAN.
"""
def _le_bytes_to_int(data: bytes) -> int :
    return int.from_bytes(data , byteorder='little')

"""
    this function Converts an integer back into a little-endian byte string of exactly 'length' bytes.
"""
def _int_to_le_bytes(value: int , length: int) -> bytes :
    return value.to_bytes(length , byteorder='little')

"""
    the first 16 bytes of the one-time key (called 'r') must be clamped (meaning certain specific bits are forced to zero before use). 
    This isn't optional or a detail we can skip; the spec defines an EXACT bitmask for this: r &= 0x0ffffffc0ffffffc0ffffffc0fffffff

    The reason this clamping exists is to keep the internal multiplication arithmetic constrained to values that are fast and safe to compute (it limits which bits of r can be set).
"""
def _clamp_r(r_bytes: bytes) -> int :
    r = _le_bytes_to_int(r_bytes)
    clamp_mask = 0x0ffffffc0ffffffc0ffffffc0fffffff
    return r & clamp_mask

"""
    poly1305_mac function Computes the Poly1305 authentication tag for 'message' using a 32-byte 'key'.

    The key is split into two 16-byte halves:
      - r (the first 16 bytes) : clamped per _clamp_r above
      - s (the last 16 bytes) : used as a final additive mask

    this 32-byte key must be a FRESH, UNIQUE value for every
    different message  
    reusing it would let an attacker recover 'r' and forge tags.
"""
def poly1305_mac(key: bytes , message: bytes) -> bytes :
    if len(key) != 32 :
        raise ValueError("Poly1305 key must be exactly 32 bytes")

    r = _clamp_r(key[0:16])
    s = _le_bytes_to_int(key[16:32])

    accumulator = 0  #The accumulator represents the running total of the polynomial evaluation. It starts at 0.

    #Process the message in 16-byte chunks. 
    #The LAST chunk may be shorter than 16 bytes, and the spec requires special handling for that (is_last_block_short function).
    for offset in range(0 , len(message) , 16) :
        chunk = message[offset:offset + 16]

        #read chunk as a little-endian integer, but FIRST append a single 0x01 byte after the actual chunk bytes.
        #(this acts as an explicit "this block ends here" marker, which matters most for the final, possibly-shorter-than-16-byte chunk , it lets Poly1305 distinguish).
        chunk_with_marker = chunk + b'\x01'
        block_value = _le_bytes_to_int(chunk_with_marker)

        #Add this block's value into the running accumulator, then multiply by r, then reduce modulo P. 
        #This is the core "polynomial evaluation" step: each block becomes one term of a polynomial, evaluated at the secret point r.
        accumulator = (accumulator + block_value) % P
        accumulator = (accumulator * r) % P

    #After processing every block, add s (the second half of the key) as a final mask, and reduce modulo 2^128 
    #(the final addition of s happens AFTER reducing into the 128-bit output range, not before).
    tag_value = (accumulator + s) & MASK128

    return _int_to_le_bytes(tag_value , 16)


# ---------------------
# WHAT THIS FILE DOES
# ---------------------
# Poly1305's whole idea: treat the message as a sequence of numbers (16 bytes at a time), and evaluate them as a polynomial at a secret, random point 'r'. 
# Concretely, if the message has blocks m1, m2, m3, the core computation is mathematically equivalent to:
# ((m1 * r^3) + (m2 * r^2) + (m3 * r^1)) mod P,  then add s
#
# (my loop computes this incrementally:
# multiply-then-add each round rather than computing all the powers of r up front, but it lands on the same mathematical result.
#
# Why does this work as a MAC? 
# Because without knowing the secret key (r and s), an attacker can't predict what polynomial value any CHANGED message would evaluate to. 
# If they flip even one bit of the message, the polynomial's value at the secret point r changes in a way that's unpredictable without knowing r so they can't produce a tag that still matches, even though they can SEE the original message and its tag.
#
# 1. CLAMPING (_clamp_r): the spec forces certain bits of r to be zero before it's used. 
#    it keeps the multiply-and-reduce arithmetic fast and well-behaved.
#
# 2. THE 0x01 MARKER BYTE appended to every chunk before converting to an integer: 
#    this means even the LAST, possibly-shorter-than-16-byte chunk gets an unambiguous "end of this block" signal baked into its numeric value, so two different messages can never accidentally evaluate to colliding numbers just because of how padding/length was handled.
#
# the 32-byte key passed into poly1305_mac() must NEVER be reused across two different messages 
#
# References:
# 1- https://datatracker.ietf.org/doc/html/rfc8439
# 2- https://xilinx.github.io/Vitis_Libraries/security/2019.2/guide_L1/internals/poly1305.html
# 3- https://en.wikipedia.org/wiki/Poly1305
# 4- https://github.com/Varbin/python-poly1305/blob/master/poly1305.py
# 5- https://github.com/Varbin/python-poly1305
#
