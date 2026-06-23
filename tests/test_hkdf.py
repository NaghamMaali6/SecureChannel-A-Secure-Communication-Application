"""
test_hkdf.py
Tests my from-scratch hkdf_extract(), hkdf_expand(), and hkdf() functions
against the official test vectors published in RFC 5869 (https://datatracker.ietf.org/doc/html/rfc5869).
"""

#Python doesn't search sibling directories by default
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from crypto.hkdf import hkdf_extract , hkdf_expand, hkdf

"""
    Standard-length IKM, salt, and info; 42 bytes of output requested.
"""
def test_rfc5869_case_1_basic() :
    ikm = bytes.fromhex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
    salt = bytes.fromhex("000102030405060708090a0b0c")
    info = bytes.fromhex("f0f1f2f3f4f5f6f7f8f9")
    length = 42

    expected_prk = "077709362c2e32df0ddc3f0dc47bba6390b6c73bb50f9c3122ec844ad7c2b3e5"
    expected_okm = ("3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf3"
                     "4007208d5b887185865")
    prk = hkdf_extract(salt , ikm)
    okm_direct = hkdf(salt , ikm , info , length)
    okm = hkdf_expand(prk , info , length)
    
    print("prk:\nExpected:")
    print(expected_prk)
    
    print("Got:")
    print(prk.hex())
    print()
    
    print("okm:\nExpected:")
    print(expected_okm)
    
    print("Got:")
    print(okm.hex())
    print()
    
    assert prk.hex() == expected_prk , f"PRK mismatch: got {prk.hex()}"
    assert okm.hex() == expected_okm , f"OKM mismatch: got {okm.hex()}"
    assert okm_direct == okm

"""
    Test with SHA-256 and longer inputs/outputs:
    Uses much longer IKM, salt, and info (80 bytes each), and requests 82 bytes of output
"""
def test_rfc5869_case_2_longer_inputs() :
    ikm = bytes.fromhex(
        "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
        "202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f"
        "404142434445464748494a4b4c4d4e4f")
    salt = bytes.fromhex(
        "606162636465666768696a6b6c6d6e6f707172737475767778797a7b7c7d7e7f"
        "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f"
        "a0a1a2a3a4a5a6a7a8a9aaabacadaeaf")
    info = bytes.fromhex(
        "b0b1b2b3b4b5b6b7b8b9babbbcbdbebfc0c1c2c3c4c5c6c7c8c9cacbcccdcecf"
        "d0d1d2d3d4d5d6d7d8d9dadbdcdddedfe0e1e2e3e4e5e6e7e8e9eaebecedeeef"
        "f0f1f2f3f4f5f6f7f8f9fafbfcfdfeff")
    length = 82

    expected_okm_prefix_check_length = 82
    expected_okm = (
    "b11e398dc80327a1c8e7f78c596a4934"
    "4f012eda2d4efad8a050cc4c19afa97c"
    "59045a99cac7827271cb41c65e590e09"
    "da3275600c2f09b8367793a9aca3db71"
    "cc30c58179ec3e87c14c01d5c1f3434f"
    "1d87")
    
    expected_prk = (
    "06a6b88c5853361a06104c9ceb35b45c"
    "ef760014904671014a193f40c15fc244")
    
    okm = hkdf(salt , ikm , info , length)
    assert len(okm) == expected_okm_prefix_check_length
    assert okm.hex() == expected_okm
    prk = hkdf_extract(salt , ikm)
    
    assert prk.hex() == expected_prk

"""
    Test with SHA-256 and zero-length salt/info:
    This specifically exercises the "no salt provided" branch in hkdf_extract (where it substitutes HASH_LEN zero bytes)
"""
def test_rfc5869_case_3_zero_length_salt_and_info() :
    ikm = bytes.fromhex("0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b")
    salt = b""
    info = b""
    length = 42

    expected_okm = (
    "8da4e775a563c18f715f802a063c5a31"
    "b8a11f5c5ee1879ec3454e5f3c738d2d"
    "9d201395faa4b61a96c8")

    okm = hkdf(salt , ikm , info , length)
    
    print("okm:\nExpected:")
    print(expected_okm)
    
    print("Got:")
    print(okm.hex())
    print("size: " )
    print(len(okm))
    print()

    assert okm.hex() == expected_okm
    assert len(okm) == length

"""
    A basic sanity check independent of any specific test vector:
    whatever length you ask hkdf_expand/hkdf for, you should get back exactly that many bytes, never more or less.
"""
def test_output_length_matches_request() :
    prk = b'\x01' * 32
    for requested_length in [16 , 32 , 48 , 64 , 100] :
        okm = hkdf_expand(prk , b"some-info" , requested_length)
        assert len(okm) == requested_length

if __name__ == "__main__" :
    print("\nRFC 5869 HKDF Test")
    test_rfc5869_case_1_basic()
    print("PASS")
    print()
    test_rfc5869_case_3_zero_length_salt_and_info()
    print("PASS")
    print()
    


# ---------------------------
# WHAT THIS TEST FILE DOES
# ---------------------------
# We test three official RFC 5869 cases, each chosen to exercise a DIFFERENT scenario:
#  - Case 1: the standard "everything normal-sized" case : basic correctness check of both extract and expand together
#  - Case 2: much longer inputs/outputs, requiring MULTIPLE rounds inside hkdf_expand's loop (catches bugs that only appear when chaining T(1) -> T(2) -> T(3), not just a single round)
#  - Case 3: empty salt AND empty info, which exercises the "substitute zero bytes for missing salt" branch in hkdf_extract
#
# Plus a general structural check that the output length always exactly matches what was requested, regardless of the specific values involved.
#
