"""
client.py
The "initiator" side of SecureChannel: 
connects to the server over TCP, completes the authenticated handshake, derives session keys, and runs the same interactive chat loop as server.py, but as the other party.

This file is almost a mirror image of server.py 
same structure, but using perform_handshake_as_initiator instead of perform_handshake_as_responder, and connecting out instead of listening.
"""

#Python doesn't search sibling directories by default
import sys
from pathlib import Path

sys.path.append(str(Path(__file__).resolve().parent.parent))

from network.framing import send_framed , receive_framed
from protocol.handshake import perform_handshake_as_initiator , HandshakeError
from protocol.key_schedule import derive_session_keys
from protocol.secure_message import (encrypt_message , decrypt_message , nonce_from_sequence_number , _parse_header , SecureMessageError)
from protocol.replay_guard import ReplayGuard , ReplayError

import socket
import threading

HOST = "127.0.0.1"
PORT = 5050

PSK_FILE_PATH = Path(__file__).resolve().parent.parent / "psk.secret"


def load_psk() -> bytes :
    if not PSK_FILE_PATH.exists() :
        raise FileNotFoundError(
            f"PSK file not found at {PSK_FILE_PATH}. "
            f"Generate one locally - see README.md for instructions.")
    return PSK_FILE_PATH.read_bytes()


def receive_loop(connection , receive_key , replay_guard , stop_flag) :
    while not stop_flag.is_set() :
        try :
            wire_bytes = receive_framed(connection)
        except ConnectionError:
            print("\n[client] Connection closed by peer.")
            stop_flag.set()
            break

        try :
            tag = wire_bytes[-16:]
            header_and_ciphertext = wire_bytes[:-16]
            header_fields_preview = _parse_header(header_and_ciphertext)
        except Exception :
            print("\n[client] REJECTED malformed message (cannot parse header)")
            continue

        nonce = nonce_from_sequence_number(header_fields_preview['sequence_number'])

        try :
            header_fields , plaintext = decrypt_message(receive_key , nonce , wire_bytes)
        except SecureMessageError as e :
            print(f"\n[client] REJECTED message (authentication failed): {e}")
            continue

        try :
            replay_guard.check_and_update(header_fields['sequence_number'])
        except ReplayError as e :
            print(f"\n[client] REJECTED message (replay detected): {e}")
            continue

        sender = header_fields['sender_id'].decode('utf-8' , errors = 'replace')
        print(f"\n[{sender}]: {plaintext.decode('utf-8' , errors = 'replace')}")
        print("You: " , end = '' , flush = True)


def run_client() :
    psk = load_psk()

    client_socket = socket.socket(socket.AF_INET , socket.SOCK_STREAM)
    print(f"[client] Connecting to {HOST}:{PORT} ...")
    client_socket.connect((HOST, PORT))
    print("[client] Connected.")

    try :
        send_func = lambda data : send_framed(client_socket , data)
        receive_func = lambda : receive_framed(client_socket)

        shared_secret = perform_handshake_as_initiator(my_id = b"client" , peer_id_expected = b"server" , psk = psk , send_func=send_func , receive_func = receive_func)
        print("[client] Handshake successful - shared secret established.")

        session_keys = derive_session_keys(shared_secret , psk)
        
        #The CLIENT sends messages encrypted with client_to_server_key, and RECEIVES messages encrypted with server_to_client_key 
        #(exactly the mirror image of server.py's key assignment)
        send_key = session_keys['client_to_server_key']
        receive_key = session_keys['server_to_client_key']

        send_sequence_number = 0
        replay_guard = ReplayGuard()
        stop_flag = threading.Event()

        receiver_thread = threading.Thread(target = receive_loop , args = (client_socket , receive_key , replay_guard , stop_flag) , daemon = True)
        receiver_thread.start()

        print("[client] Ready to chat. Type a message and press Enter (type 'quit' to exit).")

        while not stop_flag.is_set() :
            try :
                message_text = input("You: ")
                if stop_flag.is_set() :
                    break
            except (EOFError , KeyboardInterrupt):
                break

            if message_text.strip().lower() == 'quit' :
                break

            if stop_flag.is_set() :
                break
            nonce = nonce_from_sequence_number(send_sequence_number)
            wire_bytes = encrypt_message(key = send_key , nonce = nonce , sender_id = b"client" , sequence_number = send_sequence_number , message_type = 1 , plaintext = message_text.encode('utf-8'))
            try:
                send_framed(client_socket , wire_bytes)
            except (ConnectionError , OSError) as e :
                print(f"[client] Cannot send - connection is closed: {e}")
                break
            send_sequence_number += 1

    except HandshakeError as e :
        print(f"[client] Handshake failed: {e}")
    finally :
        client_socket.close()


if __name__ == "__main__" :
    run_client()


# -----------------------
# WHAT THIS FILE DOES
# -----------------------
# This is the mirror image of server.py
# instead of LISTENING for a connection, it CONNECTS out to the server's address and port
# Instead of perform_handshake_as_responder, it calls perform_handshake_as_initiator
# Everything else key derivation, the receive loop, the send loop, replay protection is structurally identical, just with "client" and "server" roles (and the corresponding send_key/receive_key assignments) swapped to match.
#
# This symmetry directly reflects how handshake.py itself was designed (one function per
# role, both calling the same underlying build_transcript/ compute_handshake_tag/verify_handshake_tag logic) 
# the protocol itself is conceptually symmetric (both sides do real cryptographic work), it's only the ORDER of who-sends-first / who-listens that differs between the two roles.
