"""
x25519.py
Implements X25519 (Elliptic Curve Diffie-Hellman over Curve25519) from scratch, following RFC 7748 (https://datatracker.ietf.org/doc/html/rfc7748).

X25519 lets two parties compute a shared secret over an insecure channel each generates a private scalar and a corresponding public u-coordinate, exchanges public values, and each combines their OWN private scalar with the OTHER party's public u-coordinate to arrive at the SAME shared secret  
all without ever transmitting their private scalar.
"""

P = (1 << 255) - 19  #The prime that defines the finite field all arithmetic happens in 2^255 - 19. 

# The curve constant 'a24' = (486662 - 2) / 4, used in the Montgomery ladder's doubling formula. 
# This comes directly from Curve25519's defining equation and RFC 7748's specified ladder formulas.
A24 = 121665


# ---------------------------------------------------------------------------
# STEP 1: Field arithmetic helpers (all arithmetic is done modulo P)
# ---------------------------------------------------------------------------

"""Addition in the field, reduced mod P."""
def _field_add(a: int , b: int) -> int :
    return (a + b) % P

"""Subtraction in the field, reduced mod P."""
def _field_sub(a: int , b: int) -> int :
    return (a - b) % P

"""Multiplication in the field, reduced mod P."""
def _field_mul(a: int , b: int) -> int :
    return (a * b) % P

"""
    Modular exponentiation: base^exponent mod P. 
    I use Python's built-in three-argument pow(), which does fast modular exponentiation 
"""
def _field_pow(base: int , exponent: int) -> int :
    return pow(base , exponent , P)

"""
    Computes the modular multiplicative inverse of 'a' modulo P (the value x such that (a * x) % P == 1).

    since P is prime, we can compute this using Fermat's Little Theorem: 
    a^(P-2) mod P is the inverse of a
"""
def _field_invert(a: int) -> int :
    return _field_pow(a , P - 2)

"""
    a constant-time conditional swap:
    if swap == 1, return (b, a); 
    if swap == 0, return (a, b) 
    WITHOUT using a normal "if" statement that would take different amounts of time depending on the swap value 
"""
def _conditional_swap(swap: int , a: int , b: int) :
    #This bit trick avoids an if/else: when swap=1, mask is all 1-bits;
    #when swap=0, mask is all 0-bits. XOR-ing with the mask either
    #swaps a and b or leaves them unchanged.
    mask = (-swap) & ((1 << 256) - 1)  #mask is 0 or all-1s, matching swap
    a , b = a ^ (mask & (a ^ b)) , b ^ (mask & (a ^ b))
    return a , b


# --------------------------------------------
# STEP 2: Decoding scalars and u-coordinates
# --------------------------------------------
"""
    this function Decodes a 32-byte little-endian u-coordinate into an integer
    The spec requires masking off the top bit of the LAST byte before interpreting it 
    (since Curve25519 field elements only need 255 bits, not the full 256 bits that 32 bytes can hold).
"""
def _decode_u_coordinate(u_bytes: bytes) -> int :
    u_list = bytearray(u_bytes)
    u_list[31] &= 0x7f  #mask off the top bit (255th bit) of the last byte
    return int.from_bytes(bytes(u_list) , byteorder='little')

"""
    this function Encodes a field element back into 32 bytes, little-endian
"""
def _encode_u_coordinate(u: int) -> bytes :
    return (u % P).to_bytes(32 , byteorder='little')

"""
    this function Decodes a 32-byte scalar (private key), applying the specific bit clamping that RFC 7748 requires for X25519:
    - clear bit 0, 1, 2 of the FIRST byte (forces the scalar to be a multiple of 8 (this relates to the curve's cofactor and is a deliberate))
    - clear bit 7 (the top bit) of the LAST byte
    - set bit 6 of the LAST byte
"""
def _decode_scalar(scalar_bytes: bytes) -> int :
    scalar_list = bytearray(scalar_bytes)
    scalar_list[0] &= 248      #0b11111000 : clear lowest 3 bits
    scalar_list[31] &= 127     #0b01111111 : clear the top bit
    scalar_list[31] |= 64      #0b01000000 : set bit 6
    return int.from_bytes(bytes(scalar_list) , byteorder='little')


# ----------------------------------------
# STEP 3: The Montgomery ladder itself 
# ----------------------------------------
"""
    montgomery_ladder function Computes scalar * u on the curve, using ONLY the u-coordinate (never needing the y-coordinate)

    I maintain two pairs of values throughout: (x_2, z_2) and (x_3, z_3)
    representing two points in "projective" coordinates

    The scalar is processed one bit at a time, from the MOST significant bit (bit 254, since the clamping in _decode_scalar guarantees bit 255 is always 0) down to bit 0.
"""
def _montgomery_ladder(scalar: int , u: int) -> int :
    x_1 = u
    x_2 , z_2 = 1 , 0   #represents the "point at infinity" in projective form
    x_3 , z_3 = u , 1   #represents the point u itself

    swap = 0

    #Process bits from position 254 down to 0 (255 bits total, but the very top bit, position 255, is always 0 after clamping, so RFC 7748 explicitly starts the loop at bit 254).
    for t in reversed(range(255)) :
        k_t = (scalar >> t) & 1
        swap ^= k_t

        #Conditionally swap (x_2, x_3) and (z_2, z_3) based on the current bit, exactly as the spec's pseudocode requires.
        x_2 , x_3 = _conditional_swap(swap , x_2 , x_3)
        z_2 , z_3 = _conditional_swap(swap , z_2 , z_3)
        swap = k_t

        #--- The core "double-and-add" style formulas from RFC 7748 ---
        A = _field_add(x_2 , z_2)
        AA = _field_mul(A , A)
        B = _field_sub(x_2 , z_2)
        BB = _field_mul(B , B)
        E = _field_sub(AA , BB)
        C = _field_add(x_3 , z_3)
        D = _field_sub(x_3 , z_3)
        DA = _field_mul(D , A)
        CB = _field_mul(C , B)

        x_3 = _field_pow(_field_add(DA , CB) , 2)
        z_3 = _field_mul(x_1 , _field_pow(_field_sub(DA , CB) , 2))
        x_2 = _field_mul(AA , BB)
        z_2 = _field_mul(E , _field_add(AA , _field_mul(A24 , E)))

    #After the loop, do one final conditional swap (the spec requires this exact final swap based on the LAST bit processed).
    x_2 , x_3 = _conditional_swap(swap , x_2 , x_3)
    z_2 , z_3 = _conditional_swap(swap , z_2 , z_3)

    #Convert back from projective coordinates (x_2, z_2) to a normal affine u-coordinate by computing x_2 * (z_2 inverse) 
    return _field_mul(x_2 , _field_invert(z_2))

# ---------------------------------------
# STEP 4: The public X25519 function
# ---------------------------------------
"""
    this function Computes the X25519 shared value.

    private_key: 32 bytes : private scalar
    public_u: 32 bytes : the OTHER party's public u-coordinate

    Returns: 32 bytes : the shared secret 
    (both parties will compute the SAME value, as long as they each call this with their own private key and the other's public value).
"""
def x25519(private_key: bytes , public_u: bytes) -> bytes :
    if len(private_key) != 32 :
        raise ValueError("X25519 private key must be exactly 32 bytes")
    if len(public_u) != 32 :
        raise ValueError("X25519 public u-coordinate must be exactly 32 bytes")

    scalar = _decode_scalar(private_key)
    u = _decode_u_coordinate(public_u)

    result_u = _montgomery_ladder(scalar , u)

    return _encode_u_coordinate(result_u)


#The fixed base point for generating public keys
#The constant 9, encoded as 32 little-endian bytes
#This is PUBLIC and FIXED (every X25519 user in the world starts from this exact same base point)
BASE_POINT_U = (9).to_bytes(32 , byteorder='little')

"""
    Convenience function: derives your public key from your private key, by running x25519() against the fixed, public BASE_POINT_U.
"""
def x25519_generate_public_key(private_key: bytes) -> bytes :
    return x25519(private_key , BASE_POINT_U)


# ----------------------
# WHAT THIS FILE DOES
# ----------------------
# The big picture: 
# Alice picks a random 32-byte private key, and runs it through x25519_generate_public_key() against the fixed, public base point to get her public key. 
# She sends this public key to Bob. 
# Bob does the same independently, gets HIS OWN public key, and sends it to Alice. 
# Now:
#   Alice computes: x25519(alice_private_key, bobs_public_key)
#   Bob computes: x25519(bob_private_key, alices_public_key)
#
# Both computations land on the EXACT SAME 32-byte shared secret 
# this is the mathematical magic of Diffie-Hellman: combining "my private + their public" gives the same result as "their private + my public" 
# but an eavesdropper who only sees the two PUBLIC keys being exchanged can't feasibly compute that shared secret themselves
#
# the actual computation work, step by step:
#
# 1. CLAMPING (_decode_scalar): before using the raw private key bytes as a scalar, we force specific bits to specific values. 
#    it ensures the scalar always has certain mathematical properties that the rest of the algorithm depends on.
#
# 2. THE MONTGOMERY LADDER (_montgomery_ladder): this is the actual "multiply this point by this big scalar" operation, but specially designed to work using ONLY the u-coordinate (never the y-coordinate) of points on the curve. 
#    It processes the scalar one bit at a time, from the most significant bit down to the least, and at every single bit 
#    REGARDLESS of whether that bit is 0 or 1  it does the EXACT SAME sequence of field operations 
#    the conditional swap trick is what makes this possible: 
#    instead of branching into different code for a 0 bit versus a 1 bit, we always run identical operations, and just swap WHICH variables hold which values beforehand. 
#    This consistent, non-branching structure is specifically designed to resist timing-based side-channel attacks
#    if a 0 bit took less time to process than a 1 bit, an attacker who could measure timing might be able to recover bits of your PRIVATE key one at a time.
#
# 3. PROJECTIVE COORDINATES: rather than computing a full division (field inversion) at every single step of the ladder 
#    which would be slow 
#    we track points as a RATIO (x, z) and only do ONE division at the very end, after the entire ladder has finished, to convert back to a normal coordinate. 
#
# 4. ENCODING/DECODING: since everything we send over the network has to be raw bytes, _decode_u_coordinate/_encode_u_coordinate and _decode_scalar handle converting between the 32-byte wire format and the actual integers used in the field arithmetic.
#
# The single most important security property: 
# an eavesdropper who sees BOTH public keys exchanged over the network cannot feasibly compute the shared secret, because doing so would require reversing the Montgomery ladder computation 
# which is believed to be computationally infeasible for the same reason breaking elliptic curve cryptography in general is infeasible (the elliptic curve discrete logarithm problem)
#
# References:
# 1- https://datatracker.ietf.org/doc/html/rfc7748
# 2- https://cryptography.io/en/latest/hazmat/primitives/asymmetric/x25519/
# 3- https://www.cl.cam.ac.uk/teaching/2122/Crypto/curve25519.pdf
# 4- https://www.cube.exchange/what-is/x25519
# 5- https://drive.google.com/file/d/14-YhleSTWmuGAXXwcy74CuLAUMKtNDh7/view?usp=drive_link - Chapter 9
# 6- https://drive.google.com/file/d/1bZ8QvLLyxKW4pxCCn6ywks5K5JYz46nV/view?usp=drive_link - chapter 10
#
