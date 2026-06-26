"""
replay_guard.py
Implements replay protection: 
tracking the highest sequence number seen so far PER DIRECTION, and rejecting any incoming message whose sequence number is not strictly greater than the last one accepted.

This is NOT a cryptographic primitive ,it's simple bookkeeping. 
But it's essential
AEAD authentication (chacha20_poly1305_decrypt) proves a message wasn't TAMPERED WITH
but it does nothing to stop an attacker from simply RECORDING a valid, never-tampered-with ciphertext and sending it again later (a "replay attack") 
the tag would still verify perfectly correctly the second time, since nothing about the bytes changed 
Sequence number tracking is what catches this DIFFERENT class of attack
"""

"""
    Raised when a message's sequence number indicates a replay (or an out-of-order/duplicate delivery) and must be rejected.
"""
class ReplayError(Exception) :
    pass

"""
    Tracks the last accepted sequence number for ONE direction of traffic 
"""
class ReplayGuard :
    def __init__(self) :
        #start at -1 so that the very first valid message (with sequence_number == 0) is correctly accepted, since 0 > -1.
        self._last_accepted_sequence_number = -1
    
    """
        the function Checks whether 'sequence_number' is acceptable (strictly greater than the last one we've accepted), and if so, UPDATES our internal state to remember it.

        Raises ReplayError if the sequence number is NOT strictly greater than the last accepted one 
        this rejects:
        - exact replays (same sequence number sent again)
        - any out-of-order/duplicate delivery where the number is less than or equal to one we've already seen
    """
    def check_and_update(self , sequence_number: int) -> None :
        if sequence_number <= self._last_accepted_sequence_number :
            raise ReplayError(
                f"Rejected message with sequence number {sequence_number}: "
                f"last accepted was {self._last_accepted_sequence_number}. "
                f"This message is a replay, duplicate, or out of order.")

        self._last_accepted_sequence_number = sequence_number


# ----------------------
# WHAT THIS FILE DOES
# ----------------------
# Why is this a SEPARATE concern from AEAD authentication (chacha20_poly1305_decrypt)? 
# Because AEAD and replay protection solve TWO DIFFERENT problems:
#  - AEAD answers: "has this specific message been tampered with since it was created?"
#  - Replay protection answers: "have I already processed this exact message before (or one with an equal-or-lower sequence number)?"
#
# A message can be PERFECTLY authentic (the AEAD tag verifies
# correctly, because nothing in it was changed) and STILL be an attack if it's simply a recording of a legitimate older message being resent by an attacker who intercepted it earlier. 
# For example: 
# if Alice sends Bob an authenticated message saying "transfer $10," an attacker who recorded that exact ciphertext could resend it to Bob multiple times. 
# Each time, the AEAD tag would verify PERFECTLYsince it's the literal same, untampered bytes
# but Bob should still only act on it ONCE S
#
# How does ReplayGuard solve this? 
# It just remembers the highest sequence number it has ever ACCEPTED, and refuses anything that isn't STRICTLY GREATER than that. 
# This means:
#  - the exact same message resent later: REJECTED (equal sequence number)
#  - an older message resent out of order: REJECTED (lower sequence number)
#  - a genuinely new message: ACCEPTED (and the tracked "last accepted" value moves forward)
#
# this design REQUIRES that legitimate messages always arrive in increasing sequence order. 
# If your transport could deliver messages out of order (which a single TCP connection generally won't, since TCP itself guarantees in-order delivery within one connection) , a legitimate but out-of-order message would be incorrectly rejected as if it were a replay. 
# Since this project explicitly uses TCP sockets (which guarantee in-order, reliable delivery within a single connection), this strict "must be strictly increasing" rule is a safe and correct choice here.
#
# References: 
# 1- https://datatracker.ietf.org/doc/html/rfc8446
# 2- https://www.wallarm.com/what/replay-attacks
