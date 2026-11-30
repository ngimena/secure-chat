Secure Chat Application

Troy Lopez, Nick Gimena


FILES

client.py - chat client

server.py - relay server

crypto_utils.py - encryption, decryption and key functions


SETUP

python3 -m venv venv

source venv/bin/activate

pip install -r requirements.txt

Run "source venv/bin/activate" in every new terminal.


RUN

Start the server: python server.py

In three more terminals run: python client.py

Log in as alice, bob and carol. Pick any password and use the same one next time.

Send a message by typing name: message (for example bob: hello)


ATTACK DEMO

Start the server with: python server.py --malicious

Type one of these commands in the server terminal, then send a message from Alice to Bob.

flip - changes one byte of the ciphertext, Bob rejects it

num - changes the message number, Bob rejects it

to carol - changes the recipient in the header, Bob rejects it

redirect carol - sends Bob's message to Carol, Carol rejects it

replay - resends the last message, Bob rejects it as a replay
