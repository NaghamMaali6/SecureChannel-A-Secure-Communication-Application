"""
chacha20.py
Implements the ChaCha20 stream cipher from scratch, following RFC 8439 (https://datatracker.ietf.org/doc/html/rfc8439).

ChaCha20 doesn't encrypt the message directly, it generates a stream of pseudorandom bytes (the "keystream") from a key, 
nonce, and counter, and the caller XORs that keystream against the plaintext.
"""

MASK32 = 0xFFFFFFFF

# ------------------------------------------------------------------
# STEP 1: The quarter round (the single core mixing operation)
# ------------------------------------------------------------------
"""
    this function Rotate a 32-bit integer LEFT by n bits 
"""
def _rotl32(x , n) :
    x &= MASK32
    return ((x << n) | (x >> (32 - n))) & MASK32

"""
    The basic mixing operation, applied to 4 of the 16 state words at a time.
    the exact sequence is from RFC 8439:
        a += b; d ^= a; d <<<= 16;
        c += d; b ^= c; b <<<= 12;
        a += b; d ^= a; d <<<= 8;
        c += d; b ^= c; b <<<= 7;
    ("<<<=" means "rotate left by, and assign back")

    This uses only addition (mod 2^32), XOR, and rotation.
    no multiplication, no lookup tables. 
    it's exactly why ChaCha20 is fast even on CPUs without special crypto hardware acceleration.

    Returns the new (a, b, c, d) after all four mini-steps.
"""
def _quarter_round(a , b , c , d) :
    a = (a + b) & MASK32
    d = d ^ a
    d = _rotl32(d , 16)

    c = (c + d) & MASK32
    b = b ^ c
    b = _rotl32(b , 12)

    a = (a + b) & MASK32
    d = d ^ a
    d = _rotl32(d , 8)

    c = (c + d) & MASK32
    b = b ^ c
    b = _rotl32(b , 7)

    return a , b , c , d

# ---------------------------------------------
# STEP 2: Building the initial 16-word state
# ---------------------------------------------

# These 4 constant words never change 
# they're the ASCII bytes of the string "expand 32-byte k", split into four 32-bit little-endian words.
# This is a fixed, public value defined directly by the spec (not a secret).
CONSTANTS = [0x61707865 , 0x3320646e , 0x79622d32 , 0x6b206574]

"""
    words_from_bytes function Splits a byte string into a list of 32-bit words, reading each 4-byte chunk as LITTLE-ENDIAN 
"""
def _words_from_bytes(data: bytes) :
    words = []
    for i in range(0 , len(data) , 4) :
        word = int.from_bytes(data[i:i + 4] , byteorder='little')
        words.append(word)
    return words

"""
    Builds the 16-word (4x4) ChaCha20 state:
        constant  constant  constant  constant
        key       key       key       key
        key       key       key       key
        counter   nonce     nonce     nonce

    key must be exactly 32 bytes (256 bits).
    nonce must be exactly 12 bytes (96 bits).
    counter is a single 32-bit integer.
"""
def _build_initial_state(key: bytes , counter: int , nonce: bytes) :
    if len(key) != 32 :
        raise ValueError("ChaCha20 key must be exactly 32 bytes")
    if len(nonce) != 12 :
        raise ValueError("ChaCha20 nonce must be exactly 12 bytes")

    key_words = _words_from_bytes(key)  #8 words
    nonce_words = _words_from_bytes(nonce)  #3 words

    state = []
    state.extend(CONSTANTS)          #words 0-3
    state.extend(key_words)          #words 4-11
    state.append(counter & MASK32)   #word 12
    state.extend(nonce_words)        #words 13-15

    return state  #a flat list of 16 32-bit integers

# ------------------------------------------
# STEP 3: The full ChaCha20 block function 
# ------------------------------------------
"""
    One "double round" = one column round + one diagonal round.
    RFC 8439 runs 10 double rounds total = 20 single rounds 

    We treat the 16-word state as a conceptual 4x4 grid (even though we store it as a flat list of 16):
        0   1   2   3
        4   5   6   7
        8   9  10  11
       12  13  14  15

    COLUMN round: apply quarter_round to each of the 4 COLUMNS:
        (0, 4,  8, 12), (1, 5,  9, 13), (2, 6, 10, 14), (3, 7, 11, 15)

    DIAGONAL round: apply quarter_round to each of the 4 DIAGONALS:
        (0, 5, 10, 15), (1, 6, 11, 12), (2, 7,  8, 13), (3, 4,  9, 14)

    Alternating between columns and diagonals is what makes sure every word eventually influences every other word,
    spreading changes across the entire state (diffusion: getting every input bit to affect many output bits).
"""
def _double_round(state) :
    s = state  #just a shorter alias to keep the lines below readable

    #--- column round ---
    s[0] , s[4] , s[8] , s[12] = _quarter_round(s[0] , s[4] , s[8] , s[12])
    s[1] , s[5] , s[9] , s[13] = _quarter_round(s[1] , s[5] , s[9] , s[13])
    s[2] , s[6] , s[10] , s[14] = _quarter_round(s[2] , s[6] , s[10] , s[14])
    s[3] , s[7] , s[11] , s[15] = _quarter_round(s[3] , s[7] , s[11] , s[15])

    #--- diagonal round ---
    s[0] , s[5] , s[10] , s[15] = _quarter_round(s[0] , s[5] , s[10] , s[15])
    s[1] , s[6] , s[11] , s[12] = _quarter_round(s[1] , s[6] , s[11] , s[12])
    s[2] , s[7] , s[8] , s[13] = _quarter_round(s[2] , s[7] , s[8] , s[13])
    s[3] , s[4] , s[9] , s[14] = _quarter_round(s[3] , s[4] , s[9] , s[14])

    return s

"""
    chacha20_block function: 
    builds the initial state,
    runs 10 double rounds (20 rounds total), 
    adds the ORIGINAL initial state back onto the result (feed-forward step), 
    and serializes the result into 64 bytes.

    Returns exactly 64 bytes of keystream output for this specific (key, nonce, counter) combination.
"""
def chacha20_block(key: bytes , counter: int , nonce: bytes) -> bytes :
    initial_state = _build_initial_state(key , counter , nonce)

    #Work on a COPY, because we need the original initial_state later for the feed-forward addition step.
    working_state = initial_state[:]

    for _ in range(10) :  #10 double rounds = 20 single rounds total
        working_state = _double_round(working_state)

    #Feed-forward: add the original initial state back onto the scrambled working state, word by word, mod 2^32. 
    #Without this step, the block function would be trivially invertible 
    #adding the original state back in is what makes it a proper one-way-feeling keystream generator instead of just a reversible shuffle.
    output_state = [
        (working_state[i] + initial_state[i]) & MASK32
        for i in range(16)
    ]

    #Serialize the 16 words back into 64 bytes, little-endian
    output_bytes = b''.join(word.to_bytes(4 , byteorder='little') for word in output_state)
    
    return output_bytes


# ---------------------------------------------------------------------------
# STEP 4: The stream cipher wrapper :
# generates as much keystream as needed and XORs it against the plaintext 
# ---------------------------------------------------------------------------

"""
    This function Encrypts an arbitrary-length plaintext.

    'counter' is the STARTING block counter

    The process:
      1. Split the plaintext conceptually into 64-byte chunks.
      2. For each chunk, generate a fresh 64 bytes of keystream using chacha20_block() with an incrementing counter.
      3. XOR each chunk of plaintext against its corresponding keystream chunk (the LAST chunk may be shorter than 64 bytes).
"""
def chacha20_encrypt(key: bytes , counter: int , nonce: bytes , plaintext: bytes) -> bytes :
    output = bytearray()
    block_count = counter

    for offset in range(0 , len(plaintext) , 64) :
        plaintext_chunk = plaintext[offset:offset + 64]
        keystream_chunk = chacha20_block(key , block_count , nonce)

        #XOR this chunk of plaintext with the matching keystream bytes.
        #zip() stops at the shorter of the two, which correctly handles the final, possibly-shorter-than-64-bytes chunk.
        encrypted_chunk = bytes(p ^ k for p , k in zip(plaintext_chunk , keystream_chunk))
        output.extend(encrypted_chunk)

        block_count += 1  #move to the next 64-byte block

    return bytes(output)


#ChaCha20 encryption and decryption are IDENTICAL operations 
#they're the SAME operation for ChaCha20 ( because it's a stream cipher), since XOR is its own inverse
chacha20_decrypt = chacha20_encrypt

# ---------------------
# WHAT THIS FILE DOES
# ---------------------
# ChaCha20 never touches your actual message data inside its core math
# it ONLY ever uses the key, nonce, and a counter to produce 64 bytes of pseudorandom-looking output, called a "keystream block" 
# The actual encryption is just XORing your plaintext against that keystream, exactly like a one-time pad (except the "pad" here is generated on-demand from a short key instead of needing to be truly random and message-length-long).
#
# Step by step, for ONE 64-byte block:
# 1. BUILD THE STATE (_build_initial_state): lay out 16 32-bit words in a fixed arrangement (4 fixed constants, 8 words of key, 1 word counter, 3 words nonce). 
#    The counter is what makes each 64-byte block's keystream DIFFERENT from every other block's, even though they all share the same key and nonce  
#    this is exactly how we can generate keystream that's longer than 64 bytes, just increment the counter and rebuild the state.
#
# 2. SCRAMBLE IT (_double_round, run 10 times = 20 rounds): repeatedly apply a simple mixing operation (the quarter round: add, XOR, rotate) to different groupings of 4 words at a time, alternating between "columns" and "diagonals" of the conceptual 4x4 grid. 
#    This spreads the influence of every input word across the entire state, so by the end, EVERY output word depends on the key, nonce, AND counter in a way that's computationally infeasible to reverse.
#
# 3. FEED-FORWARD (the addition in chacha20_block): add the scrambled state back onto the ORIGINAL (pre-scrambling) state. 
#    without this step, since every single operation inside the quarter round is individually reversible, the entire 20-round scramble would ALSO be perfectly reversible on its own, which would be a serious weakness. 
#    Adding the original state back in breaks that direct reversibility.
#
# 4. SERIALIZE: turn the final 16 words into a 64-byte string (little-endian) - this is the actual keystream block.
#
# For a LONGER message (chacha20_encrypt): just repeat the above process with an incrementing counter for every additional 64 bytes you need,
# and XOR each resulting keystream chunk against the matching chunk of your real plaintext.
#
# One critical security rule: 
# the SAME (key, nonce) pair must NEVER be reused to encrypt two different messages. 
# If it were, both messages would be XORed against the EXACT SAME keystream, and XORing the two ciphertexts together would cancel out the keystream entirely and leak the XOR of the two plaintexts. 
#
# References:
# 1- https://datatracker.ietf.org/doc/html/rfc8439?__cf_chl_tk=rMVxLG0p6B5P3OVQ5U3OXujEEWfgtDYJzGdGpvAJd2k-1782108470-1.0.1.1-a52sFUJPuQAZ1J1DgPaCSmRVLayud.G7ZMSFRrvYkHw
# 2- https://xilinx.github.io/Vitis_Libraries/security/2019.2/guide_L1/internals/chacha20.html
# 3- https://drive.google.com/file/d/14-YhleSTWmuGAXXwcy74CuLAUMKtNDh7/view?usp=drive_link - Chapter 2
