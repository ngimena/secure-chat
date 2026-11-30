"""
Troy Lopez, Nick Gimena

Run:  python server.py              (normal mode)
      python server.py --malicious  (lets you tamper with messages from the console)
"""

import sys
import json
import base64
import socket
import threading

HOST = "127.0.0.1"
PORT = 5000
MALICIOUS = "--malicious" in sys.argv

users = {}      # username to their public key pem and socket
attack = None     # command argument to apply to the next message
last_message = None   # last relayed message for the replay attack


"""
turns a dictionary into json and sends it to one client
a newline is added at the end so the client knows where each message stops
"""
def send(sock, obj):
    sock.sendall((json.dumps(obj) + "\n").encode())


"""
sends the list of online usernames to every connected client
called whenever someone joins or leaves
"""
def send_users():
    for c in list(users.values()):
        send(c["sock"], {"type": "users", "users": list(users)})


"""
sends a chat message on to the user named in its to field
an untouched copy is saved first so the replay attack can resend it
in malicious mode a set attack is applied before sending
flip changes a bit of the ciphertext num changes the message number
to changes the recipient in the header and redirect sends it to a different user
every message is printed to show the server only sees base64 data
"""
def forward(msg):
    global attack, last_message
    # keep an untouched copy for the replay attack
    last_message = dict(msg)
    to = msg["to"]

    if attack:
        cmd, arg = attack
        attack = None
        if cmd == "flip":
            ct = bytearray(base64.b64decode(msg["ciphertext"]))
            # flip one bit in the first byte of the ciphertext
            ct[0] ^= 1
            msg["ciphertext"] = base64.b64encode(ct).decode()
        elif cmd == "num":
            # change the message number in the header
            msg["msg_num"] += 100
        elif cmd == "to":
            msg["to"] = arg       # header changed still delivered to the real recipient
        elif cmd == "redirect":
            to = arg              # header unchanged delivered to someone else
        print(f"attack: {cmd} done")

    # log the message to show the server only sees base64 ciphertext
    print(f"relay -> {to}: {json.dumps(msg)}\n")
    if to in users:
        send(users[to]["sock"], msg)


"""
runs in its own thread for each connected client
register saves the username public key and connection and updates the online list
key requests are answered with the public key or an error if the user does not exist
chat messages are passed to forward without being read or decrypted
when the client disconnects it is removed and the online list is updated
"""
def client_thread(sock, addr):
    name = None
    try:
        for line in sock.makefile("r", encoding="utf-8"):
            msg = json.loads(line)

            if msg["type"] == "register":
                name = msg["username"]
                # save the users public key and connection
                users[name] = {"pem": msg["public_key"], "sock": sock}
                print(f"{name} joined")
                send_users()

            elif msg["type"] == "key_request":
                user = msg["username"]
                if user in users:
                    send(sock, {"type": "key_response", "username": user,
                                "public_key": users[user]["pem"]})
                else:
                    send(sock, {"type": "error", "username": user,
                                "error": f"no user named {user}"})

            elif msg["type"] == "msg":
                # the server never decrypts the message it only passes it on
                forward(msg)
    except (OSError, json.JSONDecodeError):
        pass

    if name:
        users.pop(name, None)
        print(f"{name} left")
        send_users()
    sock.close()


"""
only runs in malicious mode
reads commands typed into the server terminal
replay resends the last message right away
any other command is saved and applied to the next message by forward
"""
def read_attacks():
    global attack
    print("attacks: flip, num, to <user>, redirect <user>, replay")
    for line in sys.stdin:
        parts = line.split()
        if not parts:
            continue
        if parts[0] == "replay" and last_message:
            print("attack: replaying last message")
            send(users[last_message["to"]]["sock"], last_message)
        else:
            attack = [parts[0], parts[1] if len(parts) > 1 else None]
            print(f"attack set: {line.strip()} (next message)")


"""
creates the server socket and listens for connections
starts the attack reader if the malicious flag was given
then accepts clients forever and starts a new thread for each one
"""
def main():
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    # lets the server restart right away on the same port
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((HOST, PORT))
    server.listen()
    print(f"server running on {HOST}:{PORT}" + (" (malicious mode)" if MALICIOUS else ""))

    if MALICIOUS:
        threading.Thread(target=read_attacks, daemon=True).start()

    while True:
        sock, addr = server.accept()
        threading.Thread(target=client_thread, args=(sock, addr), daemon=True).start()


if __name__ == "__main__":
    main()
