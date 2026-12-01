Secure Chat Application

Authors: Troy Lopez, Nick Gimena


**FILES**

client.py - Chat client

server.py - Relay server

crypto_utils.py - Contains the encryption, decryption, and key functions


**SETUP**

1. python3 -m venv venv

2. source venv/bin/activate

3. pip install -r requirements.txt

4. Run "source venv/bin/activate" in every new terminal.


**RUN**

1. Start the server: python server.py

2. In three more terminals run: python client.py

3. Log in as alice, bob and carol. Pick any password and use the same one next time.

4. Send a message by typing "name: message" (for example bob: hello)


**ATTACK DEMO**

1. Start the server with: python server.py --malicious

2. Type one of these commands in the server terminal, then send a message from Alice to Bob.

   flip - changes one byte of the ciphertext, Bob rejects it

   num - changes the message number, Bob rejects it

   to carol - changes the recipient in the header, Bob rejects it

   redirect carol - sends Bob's message to Carol, Carol rejects it

   replay - resends the last message, Bob rejects it as a replay
