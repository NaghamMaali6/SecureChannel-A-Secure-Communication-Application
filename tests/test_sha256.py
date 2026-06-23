"""
test_sha256.py
Tests my from-scratch sha256() implementation
"""

#Python doesn't search sibling directories by default
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from crypto.sha256 import sha256 , sha256_hexdigest

"""
    SHA-256 of an empty input. 
    This is one of the most commonly cited test vectors and is useful as a sanity check since it exercises the padding logic with the smallest possible input (0 bytes).
"""
def test_empty_string() :
    result = sha256_hexdigest(b"")
    expected = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    print("Expected:")
    print(expected)
    
    print("Got:")
    print(result)
    print()
    assert result == expected , f"Expected {expected} , got {result}"

"""
    The official FIPS 180-4 test vector for the 3-byte input "abc".
"""
def test_fips_abc() :   
    result = sha256_hexdigest(b"abc")
    expected = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    print("Expected:")
    print(expected)
    
    print("Got:")
    print(result)
    print()
    assert result == expected , f"Expected {expected} , got {result}"

"""
    The official FIPS 180-4 test vector for a longer message that spans TWO 512-bit blocks after padding. This is important to test separately from the "abc" case because it exercises the multi-block chaining logic in sha256() 

    The message is:
    "abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
"""
def test_fips_two_block_message():
    message = b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
    result = sha256_hexdigest(message)
    expected = "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1"
    print("Expected:")
    print(expected)
    
    print("Got:")
    print(result)
    print()
    assert result == expected , f"Expected {expected} , got {result}"

"""
    Regardless of input length, sha256() must always return exactly 32 bytes (256 bits). 
"""
def test_output_length_is_always_32_bytes() :
    assert len(sha256(b"")) == 32
    assert len(sha256(b"a")) == 32
    assert len(sha256(b"a" * 1000)) == 32


if __name__ == "__main__" :
    print("\nFIPS 180-4 SHA-256 Test")
    test_empty_string()
    print("PASS")
    print()
    test_fips_abc()
    print("PASS")
    print()
    test_fips_two_block_message()
    print("PASS")
    print()
    
    
    

# --------------------------
# WHAT THIS TEST FILE DOES
# --------------------------
#
# Each test feeds a known input into our sha256() function and checks the
# output against a value that the OFFICIAL specification 
# (FIPS 180-4: https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.180-4.pdf) 
# says is correct for that exact input. 
# If even a single bit of our implementation is wrong (wrong rotation amount, wrong constant, off-by-one in padding, etc.), 
# the output will be completely different from the expected value 
#
# We test:
#  - the empty string (smallest possible input - good for catching padding bugs)
#  - "abc" (the standard, most commonly cited official test vector)
#  - a longer message that spans two 512-bit blocks (catches bugs in how we chain the hash state from one block to the next)
#  - that the output is always exactly 32 bytes, no matter the input
#
# If all of these pass, we have strong confidence the implementation matches the official specification exactly.


    
