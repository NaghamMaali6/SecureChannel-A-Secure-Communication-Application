"""
key_schedule.py
Takes the raw X25519 shared secret from the handshake and derives the actual session keys used for secure messaging, via HKDF.

the raw X25519 shared secret is NEVER used directly as an encryption key. 
Instead, it run through HKDF (with the PSK mixed in as the salt) to get clean, independent, purpose-specific keys.
"""

#Python doesn't search sibling directories by default
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from crypto.hkdf import hkdf

#How many bytes of key material is needed for each derived key (ChaCha20-Poly1305 needs a 32-byte key).
KEY_LENGTH = 32

#Fixed, distinct "info" labels for HKDF's expand step. 
#Using DIFFERENT info strings for each derived key is what guarantees the client-to-server key and server-to-client key come out looking completely unrelated, even though they're both derived from the exact same underlying PRK.
INFO_CLIENT_TO_SERVER = b"SecureChannel-v1-client-to-server"
INFO_SERVER_TO_CLIENT = b"SecureChannel-v1-server-to-client"

"""
    derive_session_keys function Derives the two directional session keys from the X25519 shared secret, using the PSK as the HKDF salt.

    Why use the PSK as the salt ? 
    Per RFC 5869's design (https://datatracker.ietf.org/doc/html/rfc5869), the salt's job is to add extra, independent randomness/secrecy into the extraction step.
    Using the PSK here means that even if an attacker somehow learned the X25519 shared secret WITHOUT knowing the PSK (which shouldn't be possible if X25519 and the handshake are both sound, but defense in depth is good practice), they'd still need the PSK to derive the SAME session keys we derive 

    Returns a dict with:
      'client_to_server_key': 32 bytes, used to encrypt messages FROM the client TO the server
      'server_to_client_key': 32 bytes, used to encrypt messages FROM the server TO the client

    Using SEPARATE keys per direction means a weakness or compromise affecting traffic in one direction doesn't automatically expose traffic in the other direction.
"""
def derive_session_keys(shared_secret: bytes , psk: bytes) -> dict :
    client_to_server_key = hkdf(salt = psk , ikm = shared_secret , info=INFO_CLIENT_TO_SERVER , length = KEY_LENGTH)

    server_to_client_key = hkdf(salt = psk , ikm = shared_secret , info = INFO_SERVER_TO_CLIENT , length = KEY_LENGTH)

    return {'client_to_server_key': client_to_server_key , 'server_to_client_key': server_to_client_key}

# ----------------------
# WHAT THIS FILE DOES
# ----------------------
# After the handshake (handshake.py) finishes, both sides have the SAME raw 32-byte X25519 shared secret. 
# But we don't want to use that raw value directly as an encryption key, for two reasons:
# 1. A raw Diffie-Hellman shared secret isn't guaranteed to look perfectly uniform/random the way a good cipher key should
#    HKDF's extract step is specifically designed to clean this up.
#
# 2. We need TWO different keys:
#    one for each DIRECTION of traffic (client-to-server, server-to-client). 
#    If both directions used the SAME key, that would mean reusing key material between two different message streams, which weakens some of the nonce-uniqueness guarantees the AEAD construction depends on, and also means a vulnerability affecting one direction's messages could potentially affect the other direction too.
#
# So this file's whole job is just: 
# call hkdf() TWICE, with the SAME shared secret and PSK-as-salt both times, but with TWO DIFFERENT "info" label strings (one labeled for client-to-server traffic, one for server-to-client). 
# Because HKDF's expand step mixes the info string into every round of its computation, two different info strings reliably produce two completely different-looking, unrelated derived keys 
# even though they both ultimately come from the exact same PRK underneath.
#
# Why is the PSK used as the SALT here (not as the IKM)? 
# Per RFC 5869's design, the "salt" slot is meant for a value that adds extra entropy/context into the extraction step
# while "IKM" (input keying material) is meant for the actual potentially-weak secret being cleaned up
# Here, the X25519 shared secret plays the role of IKM (since it's the value that needs "cleaning"), and the PSK plays the role of salt 
# which adds an extra layer of secrecy tied to something the attacker would also need to know, on top of breaking X25519 itself.
#
# References:
# 1- https://datatracker.ietf.org/doc/html/rfc5869
# 2- https://datatracker.ietf.org/doc/html/rfc8446
# 3- http://noiseprotocol.org/
