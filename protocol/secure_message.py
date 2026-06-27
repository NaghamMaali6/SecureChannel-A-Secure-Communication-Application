"""
secure_message.py
Defines the actual application message format used after the handshake: 
a plaintext header (the Associated Data) + AEAD-encrypted body.

Message layout (conceptually):
    [ HEADER (plaintext, but authenticated) ]
    [ CIPHERTEXT ]
    [ TAG ]

The header includes the sequence number, which is ALSO what replay_guard.py will check against.
"""

#Python doesn't search sibling directories by default
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from crypto.aead import chacha20_poly1305_encrypt , chacha20_poly1305_decrypt

PROTOCOL_VERSION = 1  #a single byte (matches the handshake's protocol notion)

"""
    Raised when a message fails to decrypt/verify, or is malformed.
"""
class SecureMessageError(Exception) :
    pass

"""
    this function Builds the plaintext header, which becomes the AEAD's "associated data" (AAD). 
    This header is sent UNENCRYPTED so the receiving side can read the sequence number and sender before even attempting decryption, but it IS covered by the authentication tag
    meaning any tampering with it will cause decryption to fail

    all fixed-width fields:
    1 byte  : protocol version
    1 byte  : length of sender_id
    N bytes : sender_id itself
    8 bytes : sequence number (big-endian unsigned integer)
    1 byte  : message type
"""
def _build_header(version: int , sender_id: bytes , sequence_number: int , message_type: int) -> bytes :
    if len(sender_id) > 255 :
        raise ValueError("sender_id must be 255 bytes or fewer")

    header = bytes([version])
    header += bytes([len(sender_id)])
    header += sender_id
    header += sequence_number.to_bytes(8 , byteorder='big')
    header += bytes([message_type])
    return header

"""
    the function parse_header Parses a received header back into its fields. 
    Used by the receiving side BEFORE decryption, so it can extract the sequence number for replay checking and know who claims to have sent this.

    at this point, we have NOT yet verified the AEAD tag, so the receiving side should treat these parsed fields as UNVERIFIED/UNTRUSTED until decryption (which checks the tag) succeeds. 
    We still need to parse it first, though, because the header bytes themselves are exactly what get passed into the AEAD decrypt function as the 'aad' argument.
"""
def _parse_header(header: bytes) -> dict :
    if len(header) < 11:  #minimum possible size(1 + 1 + 0 + 8 + 1)
        raise SecureMessageError("Header too short to be valid")

    version = header[0]
    sender_id_length = header[1]
    sender_id = header[2:2 + sender_id_length]

    offset = 2 + sender_id_length
    sequence_number = int.from_bytes(header[offset:offset + 8] , byteorder='big')
    message_type = header[offset + 8]

    return {'version' : version , 'sender_id' : sender_id , 'sequence_number' : sequence_number , 'message_type' : message_type}

"""
    this function Encrypts one application message, returning the FULL wire-format bytes: header + ciphertext + tag , all concatenated
"""
def encrypt_message(key: bytes , nonce: bytes , sender_id: bytes , sequence_number: int , message_type: int , plaintext: bytes) -> bytes :
    header = _build_header(PROTOCOL_VERSION , sender_id , sequence_number , message_type)

    ciphertext , tag = chacha20_poly1305_encrypt(key = key , nonce = nonce , plaintext = plaintext , aad = header)
    """
    nonce: 12 bytes 
    MUST be unique for every message ever encrypted under this 'key'. 
    the natural choice is to DERIVE the nonce directly from the sequence number (sequence_number encoded as bytes, padded to 12 bytes) 
    since sequence numbers are already required to be strictly increasing and never reused.
    This neatly solves nonce-uniqueness and replay-detection using the SAME underlying counter.
    """

    return header + ciphertext + tag

"""
    this function Decrypts and verifies a full wire-format message (as produced by encrypt_message). 
    Returns (header_fields, plaintext) on success.

    Raises SecureMessageError if the tag doesn't match (the message or its header was tampered with) 
"""
def decrypt_message(key: bytes , nonce: bytes , wire_bytes: bytes) -> tuple[dict , bytes] :
    #The tag is always exactly the last 16 bytes (per aead.py, which always produces 16-byte tags).
    if len(wire_bytes) < 16 :
        raise SecureMessageError("Message too short to contain a valid tag")

    tag = wire_bytes[-16:]
    header_and_ciphertext = wire_bytes[:-16]

    #We need to know where the header ends and ciphertext begins. 
    #We parse the header first to find its own length (1 + 1 + sender_id_length + 8 + 1 bytes).
    try :
        header_fields = _parse_header(header_and_ciphertext)
    except SecureMessageError :
        raise SecureMessageError("Malformed header - cannot parse")

    header_length = 2 + len(header_fields['sender_id']) + 8 + 1
    header = header_and_ciphertext[:header_length]
    ciphertext = header_and_ciphertext[header_length:]

    try :
        plaintext = chacha20_poly1305_decrypt(key = key , nonce = nonce , ciphertext = ciphertext , tag = tag , aad = header)
    except ValueError as e :
        raise SecureMessageError(
            f"Message authentication failed - header or ciphertext "
            f"may have been tampered with: {e}") from e

    return header_fields , plaintext

"""
    nonce_from_sequence_number function Derives a 12-byte ChaCha20-Poly1305 nonce directly from a sequence number. 
    Since sequence numbers are required to never repeat for a given (key, direction), this guarantees nonce uniqueness for free 
    we don't need any separate random nonce generation or nonce exchange mechanism

    then left-pad with zero bytes since sequence_number will be far smaller than 2^96 in any practical chat session.
"""
def nonce_from_sequence_number(sequence_number: int) -> bytes :
    return sequence_number.to_bytes(12 , byteorder = 'big')


# ----------------------
# WHAT THIS FILE DOES
# ----------------------
# This file defines what an actual chat message looks like "on the wire" and how to turn a plaintext message into that wire format (encrypt_message) and back (decrypt_message).
# The HEADER is the key design element here
# it contains the protocol version, who's sending it, the sequence number, and a message type all in PLAINTEXT (unencrypted)
# because the receiving side needs to be able to read at least the sequence number WITHOUT first decrypting anything 
#
# Even though the header is UNENCRYPTED, it is NOT unprotected
# it's passed as the 'aad' (associated data) parameter into our AEAD functions, which means the authentication tag covers it. 
# If ANY byte of the header is changed after the message was created including the sequence number, the sender ID, anything, the tag will no longer match, and decrypt_message will raise SecureMessageError. 
#
# The NONCE for each message is derived directly from the sequence number (nonce_from_sequence_number) rather than being randomly generated and sent alongside the message. 
# since AEAD nonces must NEVER repeat under the same key, and sequence numbers are already guaranteed never to repeat, reusing the sequence number AS the nonce source kills two birds with one stone 
# (get guaranteed nonce uniqueness for free, with no extra bytes needing to be transmitted just to carry a nonce)
#
# WHY do we parse the header BEFORE attempting decryption, even though we haven't verified it yet? 
# because we need to know the header's exact LENGTH (since sender_id has a variable length) in order to correctly split the rest of the message into "header" vs "ciphertext" for the AEAD decrypt call. 
# This parsing step does NOT mean we TRUST the header's contents yet 
# the actual trust decision only happens when chacha20_poly1305_decrypt's internal tag check succeeds or fails. 
# If parsing reveals a header that's malformed in a way that breaks the byte-splitting logic entirely, we fail early with a clear error rather than passing garbage into the AEAD layer.
#
# References:
# 1- https://datatracker.ietf.org/doc/html/rfc8439
# 2- https://crypto.stanford.edu/~dabo/cryptobook/BonehShoup_0_4.pdf
#
