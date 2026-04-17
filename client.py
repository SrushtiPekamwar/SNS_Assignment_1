"""
TCP client that talks to the SNS Lab 1 server
This file is a TCP networking wrapper that sends and receives messages to the server using a safe, framed format
This file is all about the transport layer and not the security

1. Connecting to server
2. Sending bytes over TCP
3. Receiving bytes from TCP
4. Handling framing (4-byte length prefix) 
"""

from __future__ import annotations

import argparse
import logging
import socket
import struct
from collections import deque
from typing import Deque, List, Optional

import crypto_utils
from protocol_fsm import (
	Direction,
	Opcode,
	Phase,
	ProtocolFSM,
	build_client_data_payload,
	build_client_hello_payload,
	parse_server_aggregate_payload,
	parse_server_challenge_payload,
)

# ANSI color codes for terminal output
COLOR_RED = "\033[91m"
COLOR_GREEN = "\033[92m"
COLOR_YELLOW = "\033[93m"
COLOR_CYAN = "\033[96m"
COLOR_BOLD = "\033[1m"
COLOR_RESET = "\033[0m"


HOST = "127.0.0.1"	# server ip 
PORT = 5000	# server port
BUFFER_SIZE = 4096	# number of bytes per recv()
_PREFIX_STRUCT = struct.Struct(">I")   # turns int into 4 bytes and vice-versa, > : big-endian, I : unsigned 32 bit int

#------------------------------------------------------------------------------------------------------------------------------------------------------------
#																	Helper functions
#------------------------------------------------------------------------------------------------------------------------------------------------------------
def encode_frame(payload: bytes) -> bytes:
	"""
	Prepend big-endian 4-byte length prefix
	Take a raw message (bytes) and add a 4-byte length prefix so TCP can decode it later
	"""

	# If someone passes "hello" instead of b"hello", it throws an error, this is type-checking
	if not isinstance(payload, (bytes, bytearray)):
		raise TypeError("payload must be bytes-like")
	length = len(payload)
	if length > 0xFFFFFFFF:
		raise ValueError("payload too large for framing")
	
	# packs the length so TCP knows how many bytes to read next
	return _PREFIX_STRUCT.pack(length) + bytes(payload)


def decode_frames(buffer: bytearray) -> List[bytes]:
	"""
	This functions looks at the buffer and extracts as many complete messages as possible and 
	then leave the incomplete bytes in the buffer for later so it will extract a message only when 
	it is present completely or else it will return empty frame
	"""
	frames: List[bytes] = []
	while True:
		if len(buffer) < _PREFIX_STRUCT.size:
			break
		(length,) = _PREFIX_STRUCT.unpack(buffer[:_PREFIX_STRUCT.size])
		if len(buffer) < _PREFIX_STRUCT.size + length:
			break
		start = _PREFIX_STRUCT.size
		end = start + length
		frames.append(bytes(buffer[start:end])) # contains just the payload and not the prefix
		del buffer[:end]
	return frames

#------------------------------------------------------------------------------------------------------------------------------------------------------------
#						Client:	This class acts as a thin wrapper around a TCP socket for future protocol messages
#------------------------------------------------------------------------------------------------------------------------------------------------------------
class Client:
	"""Thin wrapper around a TCP socket for future protocol messages"""

	def __init__(self, host: str = HOST, port: int = PORT, timeout: float = 5.0, client_id: int = 1, master_key: bytes = b"client1_master16") -> None:
		self.host = host
		self.port = port
		self.timeout = timeout
		self.client_id = client_id
		self.master_key = master_key
		self._sock: Optional[socket.socket] = None 	# NONE means no connections yet, this holds the actual socket
		self._recv_buffer = bytearray()	# holds raw bytes from the server since, we dump all recv() in this because TCP may not deliver everything at once
		self._pending_frames: Deque[bytes] = deque()	# queue that stores the complete decoded msg frames and waiting to be delivered to .receive(), _pending_frames = [b'message1', b'message2']
		self.fsm = ProtocolFSM(crypto_utils)
		self.session_active = False


	def connect(self) -> None:
		"""Function to connect to the server"""
		if self._sock is not None:
			raise RuntimeError("Client already connected")

		sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
		sock.settimeout(self.timeout)
		self._sock = sock
		self._recv_buffer.clear()
		self._pending_frames.clear()
		
		# Register with FSM
		self.fsm.register_client(self.client_id, self.master_key)
		self.session_active = True
		
		logging.info(f"{COLOR_GREEN} Connected to server %s:%s{COLOR_RESET}", self.host, self.port)

	def send(self, payload: bytes) -> None:
		"""Function send complete application message to the server over TCP"""
		sock = self.test_socket_connection()	# checks if client is connected with the server and if connected then returns live socket
		frame = encode_frame(payload)
		logging.debug("Sending frame with payload (%d bytes)", len(payload))
		sock.sendall(frame)	# sends all the bytes unlike send() this guarantees that full message is transmitted, blocks until all bytes are sent

	def receive(self) -> bytes:
		"""This function receives data from the server and then it returns a single complete payload as bytes"""
		sock = self.test_socket_connection()	

		# TCP data does not come all at once so we need to run infinite loop, we exit when we receive the complete msg or the server connection is closed
		while True:
			# check if we have pending decoded messages in the queue, if present then one message will be taken out from the pending frames in FIFO order
			if self._pending_frames:
				frame = self._pending_frames.popleft()
				logging.debug("Delivering buffered frame of (%d bytes)", len(frame))
				return frame

			# trying to extract as many complete framed messages possible from the buffer where recv() dumps raw data
			new_frames = decode_frames(self._recv_buffer)
			if new_frames:
				self._pending_frames.extend(new_frames)
				continue

			data = sock.recv(BUFFER_SIZE)	# reading more data using recv() and storing it in the buffer 
			if not data:
				raise ConnectionError("Server closed connection")
			logging.debug("Read %d bytes from socket", len(data))
			self._recv_buffer.extend(data)

	def send_and_receive(self, payload: bytes) -> bytes:
		"""
		This function sends exactly one message and waits for exactly one reply from the server
		send() does not wait for the reply so we use the receive() and so this fuction handles TCP buffering
		"""
		self.send(payload)
		return self.receive()

	def close(self) -> None:
		"""
		This function safely disconnects the TCP connection and also updates the client's internal state 
		such that it now shows that client is no longer connected to the server
		"""
		if self._sock:
			sock = self._sock
			self._sock = None
			sock.close()
			logging.info("Closed client socket")

	def test_socket_connection(self) -> socket.socket:
		"""This function checks whether the client is connected with the server and if so then returns the TCP socket or raises an ERROR"""
		if self._sock is None:
			raise RuntimeError("Client is not connected")
		return self._sock

	def perform_handshake(self) -> bool:
		"""Execute CLIENT_HELLO -> SERVER_CHALLENGE handshake."""
		try:
			# Send CLIENT_HELLO
			nonce = crypto_utils.secure_random(16)
			hello_payload = build_client_hello_payload(nonce)
			hello_msg = self.fsm.build_and_encrypt_message(
				self.client_id,
				Opcode.CLIENT_HELLO,
				Direction.CLIENT_TO_SERVER,
				hello_payload,
			)
			self.send(hello_msg)
			logging.info(f"{COLOR_CYAN} Sent CLIENT_HELLO{COLOR_RESET}")

			# Transition local FSM state to ACTIVE after sending CLIENT_HELLO
			# (server already transitions client's remote state when it receives CLIENT_HELLO)
			state = self.fsm.get_state(self.client_id)
			state.phase = Phase.ACTIVE

			# Receive SERVER_CHALLENGE
			response_frame = self.receive()
			parsed = self.fsm.parse_message(response_frame)
			accepted, plaintext = self.fsm.verify_and_process(parsed)

			if not accepted:
				logging.error(f"{COLOR_RED} SERVER_CHALLENGE rejected{COLOR_RESET}")
				self.session_active = False
				return False

			if parsed.opcode != Opcode.SERVER_CHALLENGE:
				logging.error(f"{COLOR_RED} Expected SERVER_CHALLENGE, got %s{COLOR_RESET}", parsed.opcode)
				self.session_active = False
				return False

			challenge, status = parse_server_challenge_payload(plaintext)
			logging.info(f"{COLOR_CYAN} Received SERVER_CHALLENGE with status=%d{COLOR_RESET}", status)
			return True

		except Exception:
			logging.exception(f"{COLOR_RED}Handshake failed{COLOR_RESET}")
			self.session_active = False
			return False

	def send_data(self, value: int) -> Optional[int]:
		"""Send CLIENT_DATA and receive SERVER_AGGR_RESPONSE."""
		if not self.session_active:
			logging.error(f"{COLOR_RED} Session not active{COLOR_RESET}")
			return None

		try:
			# Send CLIENT_DATA
			nonce = crypto_utils.secure_random(16)
			data_payload = build_client_data_payload(nonce, value)
			data_msg = self.fsm.build_and_encrypt_message(
				self.client_id,
				Opcode.CLIENT_DATA,
				Direction.CLIENT_TO_SERVER,
				data_payload,
			)
			self.send(data_msg)
			logging.info(f"{COLOR_CYAN} Sent CLIENT_DATA with value=%d{COLOR_RESET}", value)

			# Receive SERVER_AGGR_RESPONSE
			response_frame = self.receive()
			parsed = self.fsm.parse_message(response_frame)
			accepted, plaintext = self.fsm.verify_and_process(parsed)

			if not accepted:
				logging.error(f"{COLOR_RED} SERVER_AGGR_RESPONSE rejected{COLOR_RESET}")
				self.session_active = False
				return None

			if parsed.opcode != Opcode.SERVER_AGGR_RESPONSE:
				logging.error(f"{COLOR_RED} Expected SERVER_AGGR_RESPONSE, got %s{COLOR_RESET}", parsed.opcode)
				self.session_active = False
				return None

			total, status = parse_server_aggregate_payload(plaintext)
			logging.info(f"{COLOR_GREEN} Received aggregate total=%d status=%d{COLOR_RESET}", total, status)
			return total

		except Exception:
			logging.exception(f"{COLOR_RED}Send data failed{COLOR_RESET}")
			self.session_active = False
			return None

#------------------------------------------------------------------------------------------------------------------------------------------------------------
#																	Main function
#------------------------------------------------------------------------------------------------------------------------------------------------------------
def main() -> None:
	parser = argparse.ArgumentParser(description="SNS Lab 1 client scaffold")
	parser.add_argument("--host", default=HOST, help="Server host (default: %(default)s)")
	parser.add_argument("--port", type=int, default=PORT, help="Server port (default: %(default)s)")
	parser.add_argument("--timeout", type=float, default=5.0, help="Socket timeout in seconds")
	parser.add_argument("--client-id", type=int, default=1, help="Client ID (default: %(default)s)")
	parser.add_argument("--value", type=int, default=42, help="Data value to send (default: %(default)s)")
	parser.add_argument("--rounds", type=int, default=3, help="Number of data rounds (default: %(default)s)")
	args = parser.parse_args()

	logging.basicConfig(
		level=logging.INFO,
		format="[%(asctime)s] %(levelname)s %(message)s",
	)

	# Use predefined master keys matching server
	master_keys = {
		1: b"client1_master16",
		2: b"client2_master16",
		3: b"client3_master16",
	}
	master_key = master_keys.get(args.client_id, b"default_master16")

	client = Client(
		host=args.host,
		port=args.port,
		timeout=args.timeout,
		client_id=args.client_id,
		master_key=master_key,
	)

	try:
		client.connect()
		
		# Perform handshake
		if not client.perform_handshake():
			logging.error(f"{COLOR_RED} Handshake failed, exiting{COLOR_RESET}")
			return

		# Send data for multiple rounds
		for round_num in range(args.rounds):
			value = args.value + round_num
			total = client.send_data(value)
			if total is None:
				logging.error(f"{COLOR_RED} Failed to send data in round %d{COLOR_RESET}", round_num)
				break
			logging.info("Round %d: sent %d, aggregate=%d", round_num, value, total)

		logging.info("Client session completed successfully")

	except ConnectionRefusedError:
		logging.error("Unable to connect to %s:%s", args.host, args.port)
	except Exception:
		logging.exception("Client error")
	finally:
		client.close()


if __name__ == "__main__":
	main()
