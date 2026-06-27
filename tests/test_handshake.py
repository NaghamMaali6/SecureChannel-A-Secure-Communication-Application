"""
test_handshake.py
Tests the full handshake protocol IN-PROCESS by simulating two sides communicating through simple in-memory queues (no real network sockets yet)
"""

#Python doesn't search sibling directories by default
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from protocol.handshake import (perform_handshake_as_initiator , perform_handshake_as_responder , HandshakeError)

from queue import Queue

"""
    this function Creates a pair of (send, receive) function pairs that let two "sides" hand bytes directly to each other in-process, via two simple Python lists acting as queues 
    one queue for each direction of traffic
    This stands in for a real network connection for testing purposes, exactly matching the spec's instruction to test "in-process (no network yet)."
"""
def _make_simulated_channel() :
    queue_initiator_to_responder = Queue()
    queue_responder_to_initiator = Queue()

    def initiator_send(data: bytes) :
        queue_initiator_to_responder.put(data)

    def initiator_receive() -> bytes :
        return queue_responder_to_initiator.get()

    def responder_send(data: bytes) :
        queue_responder_to_initiator.put(data)

    def responder_receive() -> bytes :
        return queue_initiator_to_responder.get()

    return (initiator_send , initiator_receive) , (responder_send , responder_receive)

"""
    test 1: simulate both sides completing a handshake with the SAME correct PSK, and confirm they both end up with the IDENTICAL shared secret, with no errors raised.
"""
def test_successful_handshake_produces_matching_shared_secret() :
    """
        run this using THREADS because each handshake function both sends AND receives in an interleaved order 
        if we tried to call them one after the other in a single thread, the first one would block forever waiting to receive something the second one hasn't sent yet.
    """
    import threading

    psk = b"this-is-a-shared-secret-password"

    (initiator_send , initiator_receive) , (responder_send , responder_receive) = \
        _make_simulated_channel()

    results = {}
    errors = {}

    def run_initiator() :
        try :
            results['initiator_secret'] = perform_handshake_as_initiator(my_id = b"alice" , peer_id_expected = b"bob" , psk = psk , send_func = initiator_send , receive_func = initiator_receive)
        except Exception as e:
            errors['initiator'] = e

    def run_responder() :
        try :
            results['responder_secret'] = perform_handshake_as_responder(my_id = b"bob" , peer_id_expected = b"alice" , psk = psk , send_func = responder_send , receive_func=responder_receive)
        except Exception as e :
            errors['responder'] = e

    thread_a = threading.Thread(target = run_initiator)
    thread_b = threading.Thread(target = run_responder)

    thread_a.start()
    thread_b.start()
    thread_a.join(timeout = 5)
    thread_b.join(timeout = 5)

    assert not errors , f"Handshake raised unexpected errors: {errors}"
    assert results['initiator_secret'] == results['responder_secret'] , ("Initiator and responder computed DIFFERENT shared secrets!")
    assert len(results['initiator_secret']) == 32
    print("test 1: simulate both sides completing a handshake with the SAME correct PSK, and confirm they both end up with the IDENTICAL shared secret, with no errors raised \nPASS")

"""
    test 2: If the two sides use DIFFERENT PSKs (simulating either a configuration mistake, or an attacker who doesn't know the real PSK trying to complete a handshake), the authentication MUST fail with HandshakeError 
"""
def test_mismatched_psk_causes_handshake_failure() :
    import threading

    (initiator_send , initiator_receive) , (responder_send , responder_receive) = \
        _make_simulated_channel()

    results = {}
    errors = {}

    def run_initiator() :
        try :
            results['initiator_secret'] = perform_handshake_as_initiator(
                my_id = b"alice" , peer_id_expected = b"bob" , psk = b"correct-psk" , send_func = initiator_send , receive_func = initiator_receive)
        except Exception as e :
            errors['initiator'] = e

    def run_responder() :
        try :
            results['responder_secret'] = perform_handshake_as_responder(my_id = b"bob" , peer_id_expected = b"alice" , psk = b"WRONG-psk" , send_func = responder_send , receive_func = responder_receive)
        except Exception as e :
            errors['responder'] = e

    thread_a = threading.Thread(target = run_initiator)
    thread_b = threading.Thread(target = run_responder)

    thread_a.start()
    thread_b.start()
    thread_a.join(timeout = 5)
    thread_b.join(timeout = 5)

    #At least one side (likely both) should have raised HandshakeError
    all_errors = list(errors.values())
    assert len(all_errors) > 0 , "Expected at least one HandshakeError, got none"
    assert any(isinstance(e , HandshakeError) for e in all_errors) , (f"Expected a HandshakeError, got: {all_errors}")
    print("test 2: If the two sides use DIFFERENT PSKs (simulating either a configuration mistake, or an attacker who doesn't know the real PSK trying to complete a handshake), the authentication MUST fail with HandshakeError\nPASS")

if __name__ == "__main__" :
    test_successful_handshake_produces_matching_shared_secret()
    print()
    
    test_mismatched_psk_causes_handshake_failure()
    

# ---------------------------
# WHAT THIS TEST FILE DOES
# ---------------------------
# test_successful_handshake_produces_matching_shared_secret : 
# it simulates two sides (using two threads and simple in-memory queues instead of real network sockets) completing a full handshake, and confirms they reach the SAME shared secret with no errors.
#
# test_mismatched_psk_causes_handshake_failure :
# proves the authentication actually DOES something 
# if we only tested the happy path, a buggy implementation that, say, never actually checked the tag at all could still pass the first test (since it would happily compute a shared secret regardless), while being completely insecure. 
# This test specifically forces a PSK mismatch and confirms the handshake correctly refuses to complete.
#
# Why threads? 
# Because perform_handshake_as_initiator and perform_handshake_as_responder both send AND receive, interleaved 
# calling them one after another in a single thread would deadlock (the first call would block forever on receive_func(), waiting for data the second call hasn't sent yet, since it hasn't even started running)
# Using two threads lets both functions run "at the same time" (cooperatively, since Python threads don't run truly in parallel for CPU-bound work)
