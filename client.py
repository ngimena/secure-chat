"""
Troy Lopez, Nick Gimena

Send a message by typing   bob: hello there
"""

import json
import time
import socket
import getpass
import threading

import crypto_utils as cu

HOST = "127.0.0.1"
PORT = 5000

saved_keys = {}     # public key none if the user is unknown
waiting = {}       # messages waiting for the senders public key
last_nums = {}     # highest accepted message number


"""
turns a dictionary into json and sends it to the server
a newline is added at the end so the server knows where each message stops
"""
def send(sock, obj):
    sock.sendall((json.dumps(obj) + "\n").encode())


"""
returns the public key for a user
if it is already saved it is returned right away
otherwise it asks the server and waits up to 5 seconds for the listen thread to save it
returns none if the user does not exist so the caller can show an error
"""
def get_key(sock, user):
    if user not in saved_keys:
        send(sock, {"type": "key_request", "username": user})
        # wait up to 5 seconds for the server to send the key
        for _ in range(50):
            if user in saved_keys:
                break
            time.sleep(0.1)
    key = saved_keys.get(user)
    if key is None:
        saved_keys.pop(user, None)   # so you can ask again later
    return key


"""
handles one incoming chat message
first rejects it if the message number is not higher than the last one from that sender
then verifies and decrypts it using the senders public key
if it passes the number is saved and the text is printed
if anything fails the reason is printed and nothing from the message is shown
"""
def process_message(msg, private_key):
    sender, num = msg["from"], msg["msg_num"]

    # reject any message number already seen from this sender
    if num <= last_nums.get(sender, 0):
        print(f"rejected msg {num} from {sender}: replay, already got this number")
        return

    try:
        text = cu.decrypt_message(msg, private_key, saved_keys[sender])
    except cu.MessageError as e:
        print(f"rejected msg {num} from {sender}: {e}")
        return

    # only save the number after the message passes every check
    last_nums[sender] = num
    print(f"{sender} (verified): {text}")


"""
runs in its own thread and reads everything the server sends
online lists are printed
public keys from the server are saved and any messages waiting on that key are processed
errors mark the user as unknown so get_key stops waiting
chat messages are processed right away if the senders key is saved
otherwise they are held and the key is requested
"""
def listen(sock, private_key):
    for line in sock.makefile("r", encoding="utf-8"):
        msg = json.loads(line)

        if msg["type"] == "users":
            print(f"online: {', '.join(msg['users'])}")

        elif msg["type"] == "key_response":
            user = msg["username"]
            saved_keys[user] = cu.pem_to_key(msg["public_key"])
            # now that the key is here handle any messages that were waiting for it
            for m in waiting.pop(user, []):
                process_message(m, private_key)

        elif msg["type"] == "error":
            print(f"server: {msg['error']}")
            # mark the user as unknown so get_key stops waiting
            saved_keys[msg["username"]] = None

        elif msg["type"] == "msg":
            sender = msg["from"]
            if saved_keys.get(sender):
                process_message(msg, private_key)
            else:
                # hold the message until the senders public key arrives
                waiting.setdefault(sender, []).append(msg)
                send(sock, {"type": "key_request", "username": sender})

    print("disconnected")


"""
asks for a username and password and loads or makes the users keys
connects to the server registers the username and public key and starts the listen thread
then reads lines typed as name message
each one gets the recipients key a new message number and a timestamp
and is encrypted signed and sent to the server
"""
def main():
    username = input("Username: ").strip()
    password = getpass.getpass("Private key password: ").encode()
    private_key, public_key = cu.get_keys(username, password)

    sock = socket.create_connection((HOST, PORT))
    send(sock, {"type": "register", "username": username,
                "public_key": cu.key_to_pem(public_key)})
    # listen in the background so the user can keep typing
    threading.Thread(target=listen, args=(sock, private_key), daemon=True).start()

    print("type name: message to send, /quit to exit")
    msg_num = 0
    while True:
        line = input()
        if line == "/quit":
            break
        if ":" not in line:
            print("format is name: message")
            continue

        to, text = line.split(":", 1)
        to, text = to.strip(), text.strip()
        recipient_key = get_key(sock, to)
        if recipient_key is None:
            print(f"couldnt get key for {to}")
            continue

        # every message gets a higher number so replays can be detected
        msg_num += 1
        header = {"from": username, "to": to, "msg_num": msg_num, "timestamp": int(time.time())}
        packet = cu.encrypt_message(text, private_key, recipient_key, header)
        packet["type"] = "msg"
        send(sock, packet)

    sock.close()


if __name__ == "__main__":
    main()
