"""
sha256.py
Implements the SHA-256 hash function from scratch, following FIPS 180-4 (the official NIST specification).
"""

# -------------------------
# STEP 0: Fixed constants 
# -------------------------
# The 8 initial hash values (h0 through h7).
# These come from the first 32 bits of the fractional parts of the square roots of the first 8 prime numbers (2, 3, 5, 7, 11, 13, 17, 19).
H_INIT = [0x6a09e667 , 0xbb67ae85 , 0x3c6ef372 , 0xa54ff53a , 0x510e527f , 0x9b05688c , 0x1f83d9ab , 0x5be0cd19]

# The 64 round constants (K[0] through K[63]).
# These come from the first 32 bits of the fractional parts of the cube roots of the first 64 prime numbers.
K = [0x428a2f98 , 0x71374491 , 0xb5c0fbcf , 0xe9b5dba5 , 0x3956c25b , 0x59f111f1 , 0x923f82a4 , 0xab1c5ed5 , 0xd807aa98 , 0x12835b01 , 0x243185be , 0x550c7dc3 , 0x72be5d74 , 0x80deb1fe , 0x9bdc06a7 , 0xc19bf174 , 0xe49b69c1 , 0xefbe4786 , 0x0fc19dc6 , 0x240ca1cc , 0x2de92c6f , 0x4a7484aa , 0x5cb0a9dc , 0x76f988da , 0x983e5152 , 0xa831c66d , 0xb00327c8 , 0xbf597fc7 , 0xc6e00bf3 , 0xd5a79147 , 0x06ca6351 , 0x14292967 , 0x27b70a85 , 0x2e1b2138 , 0x4d2c6dfc , 0x53380d13 , 0x650a7354 , 0x766a0abb , 0x81c2c92e , 0x92722c85 , 0xa2bfe8a1 , 0xa81a664b , 0xc24b8b70 , 0xc76c51a3 , 0xd192e819 , 0xd6990624 , 0xf40e3585 , 0x106aa070 , 0x19a4c116 , 0x1e376c08 , 0x2748774c , 0x34b0bcb5 , 0x391c0cb3 , 0x4ed8aa4a , 0x5b9cca4f , 0x682e6ff3 , 0x748f82ee , 0x78a5636f , 0x84c87814 , 0x8cc70208 , 0x90befffa , 0xa4506ceb , 0xbef9a3f7 , 0xc67178f2]

# SHA-256 works with 32-bit unsigned integers. 
# Python ints don't naturally wrap around at 32 bits like a real CPU register would, 
# so we have to manually force every addition back into the 32-bit range using this mask.
MASK32 = 0xFFFFFFFF

# ---------------------------------------------------------------------------
# STEP 1: Small helper functions used inside the compression function.
# ---------------------------------------------------------------------------
"""
    Rotate the 32-bit integer x to the right by n bits.
    Rotation means bits that fall off the right end wrap back around to the left end.
"""
def _rotr(x , n) :
    return ((x >> n) | (x << (32 - n))) & MASK32

"""
    Shift the 32-bit integer x to the right by n bits (plain logical shift).
    Unlike rotation, bits that fall off the right end are just discarded (zeros are filled in on the left). 
"""
def _shr(x , n) :
    return x >> n

"""
    The Choose function : Ch(x , y , z) = (x AND y) XOR (NOT x AND z)
    It chooses between y and z based on x.
    for each bit position, if x's bit is 1, take y's bit and if x's bit is 0, take z's bit. 
"""
def _ch(x , y , z) :
    return ((x & y) ^ (~x & z)) & MASK32

"""
    The Majority function: Maj(x, y, z) = (x AND y) XOR (x AND z) XOR (y AND z)
    for each bit position, output whichever value (0 or 1) appears in at least 2 of the 3 inputs. 
"""
def _maj(x , y , z) :
    return (x & y) ^ (x & z) ^ (y & z)

"""
    big sigma 0 function used on working variable 'a'.
    Combination of three rotations, XORed together. 
    This is one of the operations that gives SHA-256 its diffusion strength.
"""
def _big_sigma0(x) :
    return _rotr(x , 2) ^ _rotr(x , 13) ^ _rotr(x , 22)

"""
    big sigma 1 function used on working variable 'e'.
    Same idea as big sigma 0 but with different rotation amounts.
"""
def _big_sigma1(x) :
    return _rotr(x , 6) ^ _rotr(x , 11) ^ _rotr(x , 25)

"""
    small sigma 0 function used only in the message schedule. Mixes rotations and a plain shift.
"""
def _small_sigma0(x) :
    return _rotr(x , 7) ^ _rotr(x , 18) ^ _shr(x , 3)

"""
    small sigma 1 function also only used in the message schedule.
"""
def _small_sigma1(x) :
    return _rotr(x , 17) ^ _rotr(x , 19) ^ _shr(x , 10)

# -----------------------------
# STEP 2: Padding the message 
# -----------------------------
"""
    pad_message function Takes the raw input message and pads it so its total length becomes a multiple of 512 bits (64 bytes).

    The padding rule is exactly:
      1. Append a single '1' bit. 
      (Since we work in whole bytes (not individual bits) in Python, 
      step 1 is done by appending the byte 0x80 
      (which is exactly a '1' bit followed by seven '0' bits - 10000000 in binary).)
      2. Append '0' bits until the length is 448 bits (mod 512).
      3. Append the ORIGINAL message length (before padding) as a 64-bit big-endian integer.
"""
def _pad_message(message: bytes) -> bytes :
    original_bit_length = len(message) * 8  #length of original msg in bits

    padded = message + b'\x80'  #Step 1: append the 0x80 byte (the '1' bit followed by zero bits).

    #Step 2: append 0x00 bytes until length (in bytes) is 56 mod 64.
    #56 Because 56 bytes = 448 bits
    while len(padded) % 64 != 56 :
        padded += b'\x00'

    padded += original_bit_length.to_bytes(8 , byteorder='big')  #Step 3: append the original bit-length as an 8-byte big-endian integer.

    return padded

# ----------------------------------------------------------------
# STEP 3: Splitting padded message into 512-bit (64-byte) blocks
# ----------------------------------------------------------------
"""
    split_into_blocks function Splits the already-padded message into a list of 64-byte chunks.
    After padding, the message length is guaranteed to be a clean multiple of 64 bytes.
"""
def _split_into_blocks(padded_message: bytes) :
    return [padded_message[i:i + 64] for i in range(0 , len(padded_message) , 64)]

# ------------------------------------------------------
# STEP 4: Building the message schedule for one block 
# ------------------------------------------------------
"""
    this function Takes one 64-byte block and expands it into 64 32-bit words (W[0..63]).

    The first 16 words (W[0]..W[15]) are just the block itself, split into 16 chunks of 4 bytes each, read as big-endian integers.
    The remaining 48 words (W[16]..W[63]) are generated using a formula that mixes earlier words together with the small sigma functions.
    This spreads out the original 16 words across all 64.
"""
def _message_schedule(block: bytes) :
    w = []

    #First 16 words: directly read from the block (4 bytes (32 bits) at a time).
    for i in range(16) :
        word = int.from_bytes(block[i * 4:i * 4 + 4] , byteorder='big')
        w.append(word)

    #Remaining 48 words: built from a fixed recurrence relation given by the spec: W[t] = sigma1(W[t-2]) + W[t-7] + sigma0(W[t-15]) + W[t-16] (mod 2^32)
    for t in range(16 , 64) :
        term1 = _small_sigma1(w[t - 2])
        term2 = w[t - 7]
        term3 = _small_sigma0(w[t - 15])
        term4 = w[t - 16]
        new_word = (term1 + term2 + term3 + term4) & MASK32
        w.append(new_word)

    return w

# ---------------------------------------------------------------------------
# STEP 5: The compression function - the core 64-round mixing loop
# ---------------------------------------------------------------------------
"""
    this function Runs the 64-round compression function on one block.

    h: the current 8-word hash state, e.g. [h0, h1, ..., h7]
    w: the 64-word message schedule for the CURRENT block (from Step 4)

    it Returns the new 8-word hash state after processing this block.
"""
#Why do we need MASK32 everywhere? 
#Because real hardware doing this in,
#say, C, uses actual 32-bit registers, so addition naturally "overflows"
#and wraps around back to 0 once it passes 2^32 - 1. 
#Python integers don't do this automatically (they just keep growing), 
#so we simulate that hardware behavior manually with "& MASK32" after every addition, 
#to force the result back into the 32-bit range, exactly matching what a real 32-bit machine would do.
def _compress(h , w) :
    a , b , c , d , e , f , g , hh = h  #Load the current hash state into 8 working variables a through h.

    #Run exactly 64 rounds, each one updating all 8 working variables
    for t in range(64) :
        t1 = (hh + _big_sigma1(e) + _ch(e , f , g) + K[t] + w[t]) & MASK32
        t2 = (_big_sigma0(a) + _maj(a , b , c)) & MASK32

        #Shift all variables "down" one slot:
        #the new 'h' becomes the old 'g', new 'g' becomes old 'f', etc.
        #Only 'a' and 'e' get genuinely new computed values (t1 + t2, and d + t1) 
        #everything else is just a relabeling/shift.
        hh = g
        g = f
        f = e
        e = (d + t1) & MASK32
        d = c
        c = b
        b = a
        a = (t1 + t2) & MASK32

    #After all 64 rounds add the working variables back onto the ORIGINAL hash state (the "feed-forward" step) 
    new_h = [(h[0] + a) & MASK32 , (h[1] + b) & MASK32 , (h[2] + c) & MASK32 , (h[3] + d) & MASK32 , (h[4] + e) & MASK32 , (h[5] + f) & MASK32 , (h[6] + g) & MASK32 , (h[7] + hh) & MASK32]
    
    return new_h

# ---------------------------------------------------------------------------
# STEP 6: The public function - ties everything above together
# ---------------------------------------------------------------------------
"""
    sha256 Takes raw bytes, returns the 32-byte SHA-256 digest.

    This function just runs the pipeline in order:
    pad -> split into blocks -> for each block: build schedule, compress -> after the last block, the hash state IS the digest.
"""
def sha256(message: bytes) -> bytes :
    padded = _pad_message(message)
    blocks = _split_into_blocks(padded)

    #Start with the fixed initial hash values 
    h = H_INIT[:]  #[:] makes a copy so we never accidentally modify the constant

    #Process every block in order, each one updating the running hash state
    for block in blocks :
        w = _message_schedule(block)
        h = _compress(h , w)

    #Convert the final 8 words (each a 32-bit int) into a single 32-byte big-endian byte string
    digest = b''.join(word.to_bytes(4 , byteorder='big') for word in h)
    return digest

"""
    Convenience function sha256_hexdigest returns the digest as a lowercase hex string
"""
def sha256_hexdigest(message: bytes) -> str :
    return sha256(message).hex()

# ---------------------------------------------------------------------------
# WHAT THIS FILE DOES
# ---------------------------------------------------------------------------
#
# SHA-256 takes a message of ANY length and produces a fixed 32-byte "fingerprint" of it. 
# Change even one bit of the input, and the output fingerprint should look completely different and unpredictable.
#
# Here's the journey one message takes through this file:
#
# 1. PADDING (_pad_message): SHA-256 can only process data in fixed-size 64-byte chunks. 
#    Real messages are rarely a clean multiple of 64 bytes,
#    so we add an end marker (a single 1-bit, shown as the byte 0x80),
#    then pad with zero bytes, then glue on the ORIGINAL message length (in bits) as the very last 8 bytes. 
#    This makes the total length always land on a 64-byte boundary, AND it lets the algorithm know where the real message ended versus where padding began.
#    
# 2. SPLITTING (_split_into_blocks): once padded, we just chop the message into a list of 64-byte pieces. 
#    Each piece will be processed one at a time, in order.
#
# 3. MESSAGE SCHEDULE (_message_schedule): for EACH 64-byte block, we don't just use its 16 raw 32-bit words directly. 
#    We expand them into 64 words using a mixing formula (the "sigma" functions). 
#    This means information from every part of the original 16 words gets blended into later words, so the final hash depends on the ENTIRE block, not just isolated pieces of it.
#
# 4. COMPRESSION (_compress): this is the actual "engine." 
#    We take 8 running "state" values (a through h) and put them through 64 rounds of mixing, using the message schedule words and 64 fixed constants (K) as ingredients each round. 
#    The Ch and Maj functions add nonlinearity (they behave unpredictably).
#    After 64 rounds, we add the scrambled values back onto the ORIGINAL state (feed-forward step).
#    this "feed-forward" step is important for security 
#
# 5. CHAINING ACROSS BLOCKS (sha256, the main loop): if the message has multiple blocks, the output hash state of block 1 becomes the STARTING hash state for block 2, and so on. 
#    This is why the final hash depends on the ENTIRE message, not just the last block (every block's influence carries forward into the next one's starting point).
#
# 6. FINAL OUTPUT: once every block has been compressed, whatever the 8-word hash state currently holds IS the answer. 
#    We just convert those 8 numbers into a single 32-byte string and that's the digest.
#
# References:
# 1- https://github.com/keanemind/python-sha-256
# 2- https://medium.com/@domspaulo/python-implementation-of-sha-256-from-scratch-924f660c5d57
# 3- https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf
# 4- https://drive.google.com/file/d/14-YhleSTWmuGAXXwcy74CuLAUMKtNDh7/view?usp=drive_link - Chapter 11
