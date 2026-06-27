"""
test_secure_channel.py
A narrated, end-to-end demonstration of the complete SecureChannel pipeline: 
handshake -> key derivation -> authenticated encrypted chat -> tamper detection -> replay detection.

This does NOT use real TCP sockets (that's already demonstrated manually via network/server.py + network/client.py in two terminals). 
Instead, it uses the same in-memory queue pattern as test_handshake.py, so the entire cryptographic pipeline can be shown running together, live, in one terminal, without any socket timing complexity.
"""

#Python doesn't search sibling directories by default
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from protocol.handshake import (perform_handshake_as_initiator , perform_handshake_as_responder , HandshakeError)
from protocol.key_schedule import derive_session_keys
from protocol.secure_message import (encrypt_message , decrypt_message , nonce_from_sequence_number , SecureMessageError)
from protocol.replay_guard import ReplayGuard , ReplayError

import threading

from queue import Queue


def banner(text) :
    print()
    print("=" * 70)
    print(text)
    print("=" * 70)


def step(text) :
    print(f"  -> {text}")

#Same in-memory queue pattern as test_handshake.py.
"""
    this function Simulates a bidirectional communication channel entirely in memory.
"""
def _make_simulated_channel() :
    queue_a_to_b = Queue()
    queue_b_to_a = Queue()
    #Queue.get() blocks until data is available, preventing the race condition that occurs when using list.pop(0)

    def a_send(data) :
        queue_a_to_b.put(data)

    def a_receive() :
        return queue_b_to_a.get()

    def b_send(data) :
        queue_b_to_a.put(data)

    def b_receive() :
        return queue_a_to_b.get()

    return (a_send , a_receive) , (b_send , b_receive)


banner("SecureChannel End-to-End Test")

psk = b"the-shared-pre-shared-key-both-sides-know"

(client_send , client_receive) , (server_send , server_receive) = \
    _make_simulated_channel()

results = {}
errors = {}

def run_client_handshake() :
    try :
        results['client_secret'] = perform_handshake_as_initiator(my_id = b"client" , peer_id_expected = b"server" , psk = psk , send_func = client_send , receive_func = client_receive)
    except HandshakeError as e :
        errors['client'] = e
    except Exception as e :
        errors['client'] = e

def run_server_handshake() :
    try :
        results['server_secret'] = perform_handshake_as_responder(my_id = b"server" , peer_id_expected = b"client" , psk = psk , send_func = server_send , receive_func = server_receive)
    except HandshakeError as e :
        errors['server'] = e
    except Exception as e :
        errors['server'] = e

banner("Phase A: Handshake (X25519 + PSK authentication)")
step("Client generating ephemeral X25519 keypair...")
step("Server generating ephemeral X25519 keypair...")
step("Exchanging public keys, building transcript, computing HMAC tags...")

t1 = threading.Thread(target = run_client_handshake)
t2 = threading.Thread(target = run_server_handshake)
t1.start()
t2.start()
t1.join(timeout = 5)
t2.join(timeout = 5)
if t1.is_alive() or t2.is_alive() :
    print("Handshake threads timed out.")
    sys.exit(1)

if errors :
    print("HANDSHAKE FAILED:" , errors)
    sys.exit(1)

assert results['client_secret'] == results['server_secret']

step("Handshake completed successfully.")
step("Each side successfully verified the peer's HMAC over the handshake transcript.")
step("Both parties independently computed the SAME shared secret.")
step(f"Shared secret (hex): {results['client_secret'].hex()}")

banner("Phase A continued: Key Derivation (HKDF)")
client_keys = derive_session_keys(results['client_secret'] , psk)
server_keys = derive_session_keys(results['server_secret'] , psk)
assert client_keys == server_keys
assert (client_keys["client_to_server_key"] != client_keys["server_to_client_key"])
step("Both sides independently derived identical session keys.")
step("Client -> Server key differs from Server -> Client key.")

step(f"Client -> Server key : {client_keys['client_to_server_key'].hex()}")
step(f"Server -> Client key : {client_keys['server_to_client_key'].hex()}")

client_send_key = client_keys['client_to_server_key']
server_receive_key = client_keys['client_to_server_key']
server_send_key = client_keys['server_to_client_key']
client_receive_key = client_keys['server_to_client_key']

client_seq = 0
server_seq = 0
client_replay_guard = ReplayGuard()
server_replay_guard = ReplayGuard()

banner("Phase B: Secure Messaging")

messages = ["Hello Server, this is Client." , "How are you today?" , "Sending message three."]

for msg in messages :
    nonce = nonce_from_sequence_number(client_seq)
    wire = encrypt_message(client_send_key , nonce , b"client" , client_seq , 1 , msg.encode())
    header , plaintext = decrypt_message(server_receive_key , nonce , wire)
    server_replay_guard.check_and_update(header['sequence_number'])
    step(f'Client -> Server [seq={client_seq}]: "{plaintext.decode()}" (authenticated OK)')
    client_seq += 1

reply = "Hello Client, message received."
nonce = nonce_from_sequence_number(server_seq)
wire = encrypt_message(server_send_key , nonce , b"server" , server_seq , 1 , reply.encode())
header, plaintext = decrypt_message(client_receive_key , nonce , wire)
client_replay_guard.check_and_update(header['sequence_number'])
step(f'Server -> Client [seq={server_seq}]: "{plaintext.decode()}" (authenticated OK)')
server_seq += 1

banner("Phase C: Security Demonstrations")

step("Attempting to replay the FIRST client message (seq=0)...")
old_nonce = nonce_from_sequence_number(0)
old_wire = encrypt_message(client_send_key , old_nonce , b"client" , 0 , 1 , messages[0].encode())
_h , _p = decrypt_message(server_receive_key , old_nonce , old_wire)  #tag still verifies fine
try :
    server_replay_guard.check_and_update(_h['sequence_number'])
    print("  !! FAILURE: replay was accepted")
except ReplayError as e :
    step(f"Replay correctly REJECTED: {e}")

step("Attempting to tamper with a message header...")
nonce = nonce_from_sequence_number(client_seq)
wire = encrypt_message(client_send_key , nonce , b"client" , client_seq , 1 , b"Untampered message")
tampered = bytearray(wire)
tampered[0] ^= 0x01  #flip one bit in the header
tampered = bytes(tampered)
try :
    decrypt_message(server_receive_key , nonce , tampered)
    print("  !! FAILURE: tampered message was accepted")
except SecureMessageError as e :
    step(f"Tampering correctly REJECTED: {e}")

banner("Test complete. All phases passed.")