"""
test_hmac.py
Tests my from-scratch hmac_sha256() implementation against official test vectors. 
RFC 2104 itself (https://datatracker.ietf.org/doc/html/rfc2104) uses MD5 in its original examples so for HMAC-SHA256 specifically I use the standard test vectors published in RFC 4231 (https://datatracker.ietf.org/doc/html/rfc4231)
"""

import hmac
import hashlib

#Python doesn't search sibling directories by default
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from crypto.hmac import hmac_sha256_hexdigest

"""
    RFC 4231 Test Case 1: a 20-byte key of repeated 0x0b bytes, and the message "Hi There".
"""
def test_rfc4231_case_1() :
    key = bytes.fromhex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
    message = b"Hi There"
    result = hmac_sha256_hexdigest(key, message)
    expected = "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7"
    
    print("Expected:")
    print(expected)
    
    print("Got:")
    print(result)
    print()
    
    assert result == expected , f"Expected {expected} , got {result}"

"""
    RFC 4231 Test Case 2: key is the ASCII text "Jefe", message is "what do ya want for nothing?". 
    This case specifically tests a key that's SHORTER than the block size (64 bytes), which exercises the zero-padding branch of _adjust_key_length.
"""
def test_rfc4231_case_2() :
    key = b"Jefe"
    message = b"what do ya want for nothing?"
    result = hmac_sha256_hexdigest(key , message)
    expected = "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
    
    print("Expected:")
    print(expected)
    
    print("Got:")
    print(result)
    print()
    
    assert result == expected , f"Expected {expected} , got {result}"

"""
    RFC 4231 Test Case 6: uses a key LONGER than the SHA-256 block size (131 bytes of 0xaa). 
    This specifically exercises the branch in _adjust_key_length where the key gets hashed down first, which Test Cases 1 and 2 above don't cover.
"""
def test_rfc4231_case_6_long_key() :
    key = bytes.fromhex("aa" * 131)
    message = b"Test Using Larger Than Block-Size Key - Hash Key First"
    result = hmac_sha256_hexdigest(key , message)
    expected = "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
    
    print("Expected:")
    print(expected)
    
    print("Got:")
    print(result)
    print()
    
    assert result == expected , f"Expected {expected} , got {result}"

"""
    Regardless of key or message length, HMAC-SHA256 must always produce exactly 32 bytes of output.
"""
def test_output_length_is_always_32_bytes() :
    from crypto.hmac import hmac_sha256
    tag = hmac_sha256(b"some key" , b"some message")
    assert len(tag) == 32
    
if __name__ == "__main__" :
    print("test using the Python's standard library:")
    key = b"nice"
    message = b"everyone you meet is fighting a battle you know nothing about, so be always kind"
    print("message: ")
    print(message.decode())
    print("in hexadecimal:")
    print(message.hex())
    print("key: ")
    print(key.decode())
    print("in hexadecimal:")
    print(key.hex())
    print("HMAC:" , hmac_sha256_hexdigest(key , message))    
    print("HMAC using Python's standard library: " , hmac.new(key , message , hashlib.sha256).hexdigest())  #using the Python's standard library to compare
    
    print("\nRFC 4231 HMAC Test")
    test_rfc4231_case_1()
    print("PASS")
    print()
    test_rfc4231_case_2()
    print("PASS")
    print()
    test_rfc4231_case_6_long_key()    
    print("PASS")
    
# ----------------------------
# WHAT THIS TEST FILE DOES
# ----------------------------
# We test three official RFC 4231 cases:
#  - Case 1: a key roughly the same size as the block (catches general correctness of the basic ipad/opad/double-hash formula)
#  - Case 2: a key SHORTER than 64 bytes (catches bugs in the zero-padding branch of _adjust_key_length)
#  - Case 6: a key LONGER than 64 bytes (catches bugs in the "hash the key down first" branch of _adjust_key_length)
#
