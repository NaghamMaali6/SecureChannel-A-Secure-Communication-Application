"""
handshake.py
Implements the SecureChannel handshake protocol: 
ephemeral X25519 key exchange, authenticated via a pre-shared key (PSK)

The core security idea: 
the X25519 exchange alone is NOT authenticated
anyone can generate a keypair and claim to be "Bob." 
We fix this by having both sides separately compute HMAC(PSK, transcript) over a transcript that includes BOTH parties' ephemeral public keys, and exchanging/verifying those HMAC tags. 
Since only someone who knows the PSK can produce a matching tag, and the tag covers the actual exchanged keys, this defeats man-in-the-middle attacks where an attacker tries to substitute their own ephemeral key.
"""

#Python doesn't search sibling directories by default
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from crypto.x25519 import x25519 , x25519_generate_public_key
from crypto.hmac import hmac_sha256

import os

PROTOCOL_VERSION = b"SecureChannel-v1"  #A fixed version identifier for this protocol
#Including this in the transcript means that if we ever introduce a SecureChannel v2 with different semantics, a v1 and v2 handshake can never be confused with each other or accidentally authenticate against one another.

"""
    Raised whenever the handshake fails 
    either because the received authentication tag doesn't match, or because some received data is malformed. 
"""
class HandshakeError(Exception) :
    pass

"""
    generate_ephemeral_keypair function generates a fresh, random X25519 keypair to use for ONE handshake only ("ephemeral" means single-use, not a long-term identity key).

    Returns (private_key, public_key), both 32 bytes.

    Using a FRESH random keypair for every single handshake is what gives this protocol forward secrecy in spirit 
    even if a private key from one session were somehow later exposed, it cannot be used to decrypt a DIFFERENT session's traffic, since each session has its own, independently random, ephemeral key.
"""
def generate_ephemeral_keypair() -> tuple[bytes , bytes] :
    private_key = os.urandom(32)
    public_key = x25519_generate_public_key(private_key)
    return private_key , public_key

"""
    this function builds the exact byte sequence that both sides will authenticate via HMAC. 
    This MUST be deterministic and unambiguous 
    both sides need to compute byte-for-byte the same transcript independently.

    if we just concatenated fields directly (version + client_id + server_id + ...), a clever attacker might be able to find two DIFFERENT sets of field values that concatenate to the SAME bytes (e.g. by shifting a byte from the end of one field to the start of the next) 
"""
def build_transcript(client_id: bytes , server_id: bytes , client_pubkey: bytes , server_pubkey: bytes) -> bytes :
    def _with_length_prefix(data: bytes) -> bytes :
        #2-byte length prefix is plenty 
        #none of the fields will ever be remotely close to 65535 bytes (identities and public keys are all small, fixed-size or short human-readable strings).
        return len(data).to_bytes(2 , byteorder='big') + data

    transcript = b''
    transcript += _with_length_prefix(PROTOCOL_VERSION)
    transcript += _with_length_prefix(client_id)
    transcript += _with_length_prefix(server_id)
    transcript += _with_length_prefix(client_pubkey)
    transcript += _with_length_prefix(server_pubkey)
    return transcript

"""
    this function Computes the authentication tag for the handshake: 
    a straightforward HMAC over the transcript, keyed by the pre-shared key.

    Both sides will compute this TWICE: 
    once for the tag THEY send (proving they know the PSK and agree on this exact transcript), 
    and once for the tag they EXPECT to receive from the other side (to verify it).
"""
def compute_handshake_tag(psk: bytes , transcript: bytes) -> bytes :
    return hmac_sha256(psk , transcript)

"""
    the function verify_handshake_tag Verifies a received handshake tag against what is expect, given my own copy of the PSK and transcript.

    Raises HandshakeError if it doesn't match 
    this should cause the caller to ABORT the connection entirely, not proceed with a "maybe it's fine" attitude. 
    An invalid tag here means either the other party doesn't know the PSK, or the transcript was tampered with in transit (e.g. someone swapped in a different public key)
    both are reasons to refuse to continue.
"""
def verify_handshake_tag(psk: bytes , transcript: bytes , received_tag: bytes) -> None :
    import hmac as _stdlib_hmac_for_safe_compare_only

    expected_tag = compute_handshake_tag(psk , transcript)

    if not _stdlib_hmac_for_safe_compare_only.compare_digest(received_tag , expected_tag):
        raise HandshakeError(
            "Handshake authentication failed: HMAC tag mismatch. "
            "Either the PSK is wrong, or the handshake transcript was "
            "tampered with (possible man-in-the-middle attempt).")

"""
    this function Runs the FULL handshake from the perspective of whichever side initiates it.

    send_func: a function we call to send bytes to the peer 
               in the simulated/unit-test version, this can just append to a list; in the real network version, this will wrap a socket .send() call
    receive_func: a function we call to receive bytes from the peer

    Returns: the raw 32-byte X25519 shared secret, on success.
    Raises HandshakeError on any authentication failure.

    this function deliberately does NOT do any actual network I/O itself , it only calls the send_func/receive_func it's given.
"""
def perform_handshake_as_initiator(my_id: bytes , peer_id_expected: bytes , psk: bytes , send_func , receive_func) -> bytes :
    my_private_key, my_public_key = generate_ephemeral_keypair()

    #Send our identity and public key to the peer
    send_func(my_id + b'|' + my_public_key)

    #Receive the peer's identity and public key
    peer_message = receive_func()
    peer_id, peer_public_key = peer_message.split(b'|' , 1)

    if peer_id != peer_id_expected :
        raise HandshakeError(
            f"Unexpected peer identity: expected {peer_id_expected!r} , "
            f"got {peer_id!r}")

    #Build the transcript 
    #(client/server ordering must be CONSISTENT on both sides)
    transcript = build_transcript(client_id = my_id , server_id = peer_id , client_pubkey = my_public_key , server_pubkey = peer_public_key)

    #Compute and send our authentication tag.
    my_tag = compute_handshake_tag(psk , transcript)
    send_func(my_tag)

    #Receive and verify the peer's authentication tag.
    peer_tag = receive_func()
    verify_handshake_tag(psk , transcript , peer_tag)

    #Authentication succeeded , now compute the actual shared secret.
    shared_secret = x25519(my_private_key , peer_public_key)
    return shared_secret

"""
    this function Runs the full handshake from the perspective of the responding side (the "server" role). 
    This mirrors perform_handshake_as_initiator, but RECEIVES first instead of sending first, and is careful to build the transcript with the SAME client_id/server_id field ASSIGNMENT as the initiator does (the initiator is always "client_id", the responder is always "server_id", regardless of which physical side of the connection you're running on) 
    this consistency is critical, since if the two sides built the transcript with fields in different roles, they'd compute different transcripts and the HMAC tags would never match even with a correct PSK.
"""
def perform_handshake_as_responder(my_id: bytes , peer_id_expected: bytes , psk: bytes , send_func , receive_func) -> bytes :
    #Receive the peer's (initiator's) identity and public key FIRST.
    peer_message = receive_func()
    peer_id , peer_public_key = peer_message.split(b'|' , 1)

    if peer_id != peer_id_expected :
        raise HandshakeError(
            f"Unexpected peer identity: expected {peer_id_expected!r} , "
            f"got {peer_id!r}")

    my_private_key, my_public_key = generate_ephemeral_keypair()

    #Send our own identity and public key.
    send_func(my_id + b'|' + my_public_key)

    #Build the transcript with the SAME field roles as the initiator:
    #the PEER (who spoke first) is "client", WE are "server"
    transcript = build_transcript(client_id = peer_id , server_id = my_id , client_pubkey = peer_public_key , server_pubkey = my_public_key)

    #Receive and verify the peer's tag FIRST 
    #(since they computed and can send theirs as soon as they have both public keys).
    peer_tag = receive_func()

    #Compute and send OUR tag immediately.
    my_tag = compute_handshake_tag(psk , transcript)
    send_func(my_tag)

    #Now verify the peer's tag.
    verify_handshake_tag(psk , transcript , peer_tag)

    shared_secret = x25519(my_private_key , peer_public_key)
    return shared_secret


# -----------------------
# WHAT THIS FILE DOES 
# -----------------------
# This file's job: 
# let two parties (an "initiator"/client and a "responder"/server) each end up with the SAME X25519 shared secret, while being CONFIDENT that the exchange wasn't tampered with by a man-in-the-middle attacker.
#
# The flow, in order:
# 1. EPHEMERAL KEYPAIR GENERATION: 
#    each side generates a FRESH random X25519 keypair just for this one handshake. 
#    Fresh, per-session keys (rather than reusing one long-term key) is what gives the protocol forward secrecy in spirit.
#
# 2. EXCHANGE IDENTITIES AND PUBLIC KEYS: 
#    both sides send their (identity, public_key) pair to each other and check the peer's identity matches who they expected to be talking to.
#
# 3. BUILD A SHARED TRANSCRIPT: 
#    both sides independently build the EXACT SAME byte sequence (build_transcript) out of the version, both identities, and BOTH public keys. 
#    The use of explicit length prefixes for every field prevents ambiguity about where one field ends and the next begins.
#
# 4. AUTHENTICATE THE TRANSCRIPT: 
#    both sides compute HMAC(PSK, transcript) and send their tag to the other side. 
#    Since only someone who knows the PSK can produce a tag that matches what the other side independently computes 
#
# 5. VERIFY BEFORE TRUSTING: 
#    if EITHER side's received tag doesn't match, the program raises HandshakeError immediately and the WHOLE handshake is aborted 
#
# 6. ONLY AFTER successful mutual authentication, compute the actual X25519 shared secret (each side combining their own private key with the peer's public key).
#
# WHY does the transcript need to include BOTH public keys, not just the identities? 
# imagine an attacker (Mallory) sitting between Alice and Bob. 
# If the transcript only included identities ("Alice", "Bob") and NOT the actual exchanged public keys, Mallory could intercept Alice's real public key, substitute her OWN public key when forwarding to Bob, and vice versa 
# all while the identity strings stay completely unchanged
# The HMAC tags would still match (since they never depended on which public key was used) 
# but Alice and Bob would each actually be doing a key exchange WITH MALLORY, not with each other 
# By including both ACTUAL exchanged public keys inside the authenticated transcript, any such substitution changes the transcript bytes, which changes the resulting HMAC, which causes verification to fail and the handshake to abort.
#
# Reference: http://noiseprotocol.org/
