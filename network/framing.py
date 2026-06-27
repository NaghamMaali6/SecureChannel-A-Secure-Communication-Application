"""
framing.py
Implements simple length-prefixed message framing over a TCP socket.

TCP is a STREAM protocol (it doesn't preserve message boundaries)

If we just call socket.send() once per message, the receiving side's socket.recv() might return less than a full message, or might return multiple messages glued together, depending on network timing. 
To make message boundaries unambiguous, we prefix every message with a fixed-size 4-byte length field before the actual payload.

This file has ZERO cryptographic content 
it only moves raw bytes around correctly
"""

import socket

"""
    send_framed function Sends 'data' over 'sock', prefixed with its own length as a 4-byte big-endian unsigned integer.

    sock.sendall() is used because send() is allowed to send FEWER bytes than requested in a single call sendall() loops internally until everything is actually sent
"""
def send_framed(sock: socket.socket , data: bytes) -> None :
    length_prefix = len(data).to_bytes(4 , byteorder = 'big')
    sock.sendall(length_prefix + data)

"""
    this function Reads EXACTLY num_bytes from the socket, looping as many times as necessary. 
    A single sock.recv(n) call is allowed to return FEWER than n bytes even if more are eventually available 
    this is a normal, documented behavior of TCP sockets, not an error
    so we must loop until we've accumulated exactly what we asked for

    the function recv_exactly Raises ConnectionError if the socket closes before we've received enough bytes (the peer disconnected mid-message).
"""
def _recv_exactly(sock: socket.socket , num_bytes: int) -> bytes :
    chunks = []
    bytes_received = 0

    while bytes_received < num_bytes :
        chunk = sock.recv(num_bytes - bytes_received)
        if chunk == b'' :
            raise ConnectionError(
                "Socket closed unexpectedly while waiting for data "
                f"(wanted {num_bytes} bytes , got {bytes_received})")
        chunks.append(chunk)
        bytes_received += len(chunk)

    return b''.join(chunks)

"""
    receive_framed function Receives one complete length-prefixed message from 'sock': 
    reads the 4-byte length prefix first, then reads exactly that many bytes for the actual payload, and returns just the payload.
"""
def receive_framed(sock: socket.socket) -> bytes :
    length_prefix = _recv_exactly(sock , 4)
    message_length = int.from_bytes(length_prefix , byteorder = 'big')
    return _recv_exactly(sock , message_length)


# ----------------------
# WHAT THIS FILE DOES
# ----------------------
# TCP guarantees that bytes arrive IN ORDER and WITHOUT corruption
# but it does NOT guarantee that one send() call corresponds to one recv() call on the other end 
# A receiver calling recv() might get a partial message, multiple messages stuck together, or anything in between 
# TCP just sees one continuous stream of bytes, with no concept of "messages" at all.
#
# fix: every message we send is preceded by exactly 4 bytes stating its length. 
# The receiver ALWAYS reads those 4 length bytes first (looping with _recv_exactly if needed, since even reading 4 bytes isn't guaranteed to happen in a single recv() call), figures out how many payload bytes are coming, and then reads exactly that many bytes 
# This gives clean, complete, correctly- bounded messages every time, regardless of how the underlying network happened to chop up the data in transit
#
# This file has NOTHING to do with security or cryptography, it's pure plumbing. 
# The actual handshake.py and secure_message.py functions don't know or care that this framing exists
# they just receive a complete blob of bytes handed to them by client.py/server.py and return a complete blob of bytes to send. 
#
