"""
server.py
The "responder" side of SecureChannel
listens for an incoming TCP connection, completes the authenticated handshake, derives session keys, and then runs an interactive chat loop (sending and receiving secure messages).
"""

#Python doesn't search sibling directories by default
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from network.framing import send_framed , receive_framed
from protocol.handshake import perform_handshake_as_responder , HandshakeError
from protocol.key_schedule import derive_session_keys
from protocol.secure_message import (encrypt_message , decrypt_message , nonce_from_sequence_number , _parse_header , SecureMessageError)
from protocol.replay_guard import ReplayGuard , ReplayError

import socket
import threading

HOST = "127.0.0.1"
PORT = 5050

PSK_FILE_PATH = Path(__file__).resolve().parent.parent / "psk.secret"

"""
    Loads the pre-shared key from a local file (never committed to the repo (more info in READ)).
"""
def load_psk() -> bytes :
    if not PSK_FILE_PATH.exists() :
        raise FileNotFoundError(
            f"PSK file not found at {PSK_FILE_PATH}. "
            f"Generate one locally - see README.md for instructions.")
    return PSK_FILE_PATH.read_bytes()

"""
    receive_loop Runs in a background thread: 
    continuously waits for incoming framed messages, decrypts and verifies them, checks replay protection, and prints accepted messages.

    how we get the nonce?
    the header is sent in PLAINTEXT (it's the AAD, not the encrypted part)
    so we can parse just the header's sequence number first, derive the matching nonce from it, and ONLY THEN call decrypt_message with the correct nonce. 
    This works because the sender used nonce_from_sequence_number(their_sequence_number) when they encrypted  
    so as long as we read the SAME sequence number from the header, we'll derive the SAME nonce they used
"""
def receive_loop(connection , receive_key , replay_guard , stop_flag) :
    while not stop_flag.is_set() :
        try :
            wire_bytes = receive_framed(connection)
        except ConnectionError:
            print("\n[server] Connection closed by peer.")
            stop_flag.set()
            break

        #Peek at the header first (it's plaintext) purely to extract the sequence number, so we know which nonce to use for the actual decryption call.
        try :
            tag = wire_bytes[-16:]
            header_and_ciphertext = wire_bytes[:-16]
            header_fields_preview = _parse_header(header_and_ciphertext)
        except Exception :
            print("\n[server] REJECTED malformed message (cannot parse header)")
            continue

        nonce = nonce_from_sequence_number(header_fields_preview['sequence_number'])

        try :
            header_fields , plaintext = decrypt_message(receive_key , nonce , wire_bytes)
        except SecureMessageError as e :
            print(f"\n[server] REJECTED message (authentication failed): {e}")
            continue

        #Only AFTER successful authentication, we check for replay 
        #we never trust the sequence number from an unauthenticated message for any security decision.
        try :
            replay_guard.check_and_update(header_fields['sequence_number'])
        except ReplayError as e :
            print(f"\n[server] REJECTED message (replay detected): {e}")
            continue

        sender = header_fields['sender_id'].decode('utf-8', errors = 'replace')
        print(f"\n[{sender}] : {plaintext.decode('utf-8' , errors = 'replace')}")
        print("You: " , end = '' , flush = True)


def run_server() :
    psk = load_psk()

    server_socket = socket.socket(socket.AF_INET , socket.SOCK_STREAM)
    server_socket.setsockopt(socket.SOL_SOCKET , socket.SO_REUSEADDR , 1)
    server_socket.bind((HOST , PORT))
    server_socket.listen(1)

    print(f"[server] Listening on {HOST}:{PORT} ...")
    connection , address = server_socket.accept()
    print(f"[server] Connection accepted from {address}")

    try :
        #--- Handshake phase ---
        send_func = lambda data : send_framed(connection , data)
        receive_func = lambda : receive_framed(connection)

        shared_secret = perform_handshake_as_responder(my_id = b"server" , peer_id_expected = b"client" , psk = psk , send_func = send_func , receive_func = receive_func)
        print("[server] Handshake successful - shared secret established.")

        #--- Key derivation phase ---
        session_keys = derive_session_keys(shared_secret , psk)
        receive_key = session_keys['client_to_server_key']
        send_key = session_keys['server_to_client_key']

        #--- Secure messaging phase ---
        send_sequence_number = 0
        replay_guard = ReplayGuard()
        stop_flag = threading.Event()

        receiver_thread = threading.Thread(target = receive_loop , args = (connection , receive_key , replay_guard , stop_flag) , daemon = True)
        receiver_thread.start()

        print("[server] Ready to chat. Type a message and press Enter (type 'quit' to exit).")

        while not stop_flag.is_set() :
            try:
                message_text = input("You: ")
                if stop_flag.is_set() :
                    break
            except (EOFError , KeyboardInterrupt) :
                break

            if message_text.strip().lower() == 'quit' :
                break

            if stop_flag.is_set() :
                break
            nonce = nonce_from_sequence_number(send_sequence_number)
            wire_bytes = encrypt_message(key = send_key , nonce = nonce , sender_id = b"server" , sequence_number = send_sequence_number , message_type = 1 , plaintext = message_text.encode('utf-8'))
            try:
                send_framed(connection , wire_bytes)
            except (ConnectionError , OSError) as e :
                print(f"[server] Cannot send - connection is closed: {e}")
                break
            send_sequence_number += 1

    except HandshakeError as e :
        print(f"[server] Handshake failed: {e}")
    finally :
        connection.close()
        server_socket.close()


if __name__ == "__main__" :
    run_server()


# ----------------------
# WHAT THIS FILE DOES
# ----------------------
# This file is pure WIRING 
# it contains no cryptographic algorithms
# Its job is to:
# 1. Open a real TCP listening socket and accept one incoming connection.
# 2. Hand off to perform_handshake_as_responder, but THIS time, the send_func/receive_func it's given actually talk over a real socket (via send_framed/receive_framed), instead of in-memory queues.
# 3. Once the handshake succeeds, derive the two directional session keys via derive_session_keys.
# 4. Run a background thread that continuously listens for incoming encrypted messages, decrypts/verifies them, checks them against the ReplayGuard, and prints them while the main thread reads user input and sends outgoing encrypted messages.
#
# The one piece of genuinely new logic here (not just "calling
# functions I already wrote") is HOW to get the right nonce for an
# INCOMING message before we can decrypt it
# since the header (containing the sequence number) is sent in PLAINTEXT as the AAD, we can safely read just that sequence number first
# without trusting it yet for any security decision 
# to compute which nonce the sender must have used
# We only treat the sequence number as TRUSTED information AFTER decrypt_message's internal tag check has already succeeded 
# we authenticate first, and only act on the sequence number's value for security purposes second
#
#
