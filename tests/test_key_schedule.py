"""
test_key_schedule.py
Tests derive_session_keys() 
confirms that two simulated sides who independently arrive at the SAME shared secret and PSK also derive IDENTICAL session keys, and that the two directional keys are genuinely different from each other.
"""

#Python doesn't search sibling directories by default
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from protocol.key_schedule import derive_session_keys

from pprint import pprint

def print_keys_hex(title: str , keys: dict) :
    print(title)
    for name , value in keys.items() :
        print(f"  {name}: {value.hex()}")

"""
    test 1: 
    simulate both sides having already arrived at the same shared secret (e.g. from a completed handshake)
    and confirm calling derive_session_keys() on each side independently produces the EXACT SAME pair of keys
"""
def test_both_sides_derive_identical_keys() :
    shared_secret = b'\x42' * 32  #simulated shared secret (same on both sides)
    psk = b"the-shared-pre-shared-key"

    keys_side_a = derive_session_keys(shared_secret , psk)
    keys_side_b = derive_session_keys(shared_secret , psk)

    assert keys_side_a['client_to_server_key'] == keys_side_b['client_to_server_key']
    assert keys_side_a['server_to_client_key'] == keys_side_b['server_to_client_key']
    
    print_keys_hex("keys_side_a:" , keys_side_a)
    print_keys_hex("keys_side_b:" , keys_side_b)
    print("Test 1 : simulate both sides having already arrived at the same shared secret (e.g. from a completed handshake) and confirm calling derive_session_keys() on each side independently produces the EXACT SAME pair of keys \nPASS")

"""
    test 2: 
    The two derived keys (client -> server vs server -> client) must NOT be identical to each other 
    if they were, we'd effectively be reusing one key for both directions, defeating the purpose of deriving them separately
"""
def test_directional_keys_are_different_from_each_other() :
    shared_secret = b'\x42' * 32
    psk = b"some-psk"

    keys = derive_session_keys(shared_secret , psk)

    assert keys['client_to_server_key'] != keys['server_to_client_key']
    
    print("Test 2: The two derived keys (client -> server vs server -> client) must NOT be identical to each other \nPASS")

"""
    test 3: 
    changing the shared secret (e.g. simulating a completely different handshake session) must produce completely different derived keys.
"""
def test_different_shared_secrets_give_different_keys() :
    psk = b"same-psk-both-times"

    keys_session_1 = derive_session_keys(b'\x01' * 32 , psk)
    keys_session_2 = derive_session_keys(b'\x02' * 32 , psk)

    assert keys_session_1['client_to_server_key'] != keys_session_2['client_to_server_key']
    
    print_keys_hex("keys_session_1:" , keys_session_1)
    print_keys_hex("keys_session_2:" , keys_session_2)
    print("Test 3: changing the shared secret (e.g. simulating a completely different handshake session) must produce completely different derived keys \nPASS")

"""
    test 4:
    even with the SAME shared secret, a different PSK (used as the HKDF salt) must produce different derived keys 
    this confirms the PSK is actually being mixed into the derivation, not just ignored.
"""
def test_different_psk_gives_different_keys() :
    shared_secret = b'\x99' * 32

    keys_psk_a = derive_session_keys(shared_secret , b"psk-one")
    keys_psk_b = derive_session_keys(shared_secret , b"psk-two")

    assert keys_psk_a['client_to_server_key'] != keys_psk_b['client_to_server_key']
    
    print_keys_hex("keys_psk_a:" , keys_psk_a)
    print_keys_hex("keys_psk_b:" , keys_psk_b)
    print("Test 4: even with the SAME shared secret, a different PSK (used as the HKDF salt) must produce different derived keys \nPASS")

if __name__ == "__main__" :
    test_both_sides_derive_identical_keys()
    print()
    test_directional_keys_are_different_from_each_other()
    print()
    test_different_shared_secrets_give_different_keys()
    print()
    test_different_psk_gives_different_keys()
    

# ---------------------------
# WHAT THIS TEST FILE DOES 
# ---------------------------
# Four checks, each confirming a different property the key schedule needs to have:
#  - same inputs on both sides -> same derived keys 
#  - the two directional keys are different from EACH OTHER (proves we're not accidentally using one key for both directions)
#  - changing the shared secret changes the output (proves the shared secret is actually being used, not ignored)
#  - changing the PSK changes the output (proves the PSK is actually being mixed in via the salt, not ignored)
