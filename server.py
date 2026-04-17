"""TCP server scaffolding for SNS Lab 1 secure protocol"""

from __future__ import annotations

import logging
import socket
import struct
import threading
from contextlib import closing
from typing import Dict, List, Optional, Tuple

import crypto_utils
from protocol_fsm import (
	Direction,
	Opcode,
	Phase,
	ProtocolFSM,
	STATUS_DESYNC,
	STATUS_ERROR,
	STATUS_OK,
	build_server_aggregate_payload,
	build_server_challenge_payload,
	parse_client_data_payload,
	parse_client_hello_payload,
)

# ANSI color codes for terminal output
COLOR_RED = "\033[91m"
COLOR_GREEN = "\033[92m"
COLOR_YELLOW = "\033[93m"
COLOR_CYAN = "\033[96m"
COLOR_BOLD = "\033[1m"
COLOR_RESET = "\033[0m"

HOST = "127.0.0.1"
PORT = 5000
BACKLOG = 10	# number of pending connections the OS can queue
BUFFER_SIZE = 4096
_PREFIX_STRUCT = struct.Struct(">I")

# Master keys for clients (in production, load from secure storage)
MASTER_KEYS = {
	1: b"client1_master16",  # 16 bytes for demo
	2: b"client2_master16",
	3: b"client3_master16",
}

#------------------------------------------------------------------------------------------------------------------------------------------------------------
#																	Helper functions
#------------------------------------------------------------------------------------------------------------------------------------------------------------
def encode_frame(payload: bytes) -> bytes:
	"""Prepend a 4-byte big-endian length to payload"""

	if not isinstance(payload, (bytes, bytearray)):
		raise TypeError("payload must be bytes-like")
	length = len(payload)
	if length > 0xFFFFFFFF:
		raise ValueError("payload too large for 4-byte length prefix")
	return _PREFIX_STRUCT.pack(length) + bytes(payload)


def decode_frames(buffer: bytearray) -> List[bytes]:
	"""Extract as many complete frames as possible from buffer"""

	frames: List[bytes] = []
	while True:
		if len(buffer) < _PREFIX_STRUCT.size:
			break
		(length,) = _PREFIX_STRUCT.unpack(buffer[:_PREFIX_STRUCT.size])
		if len(buffer) < _PREFIX_STRUCT.size + length:
			break
		start = _PREFIX_STRUCT.size
		end = start + length
		frames.append(bytes(buffer[start:end]))
		del buffer[:end]
	return frames

def format_peer(addr: Tuple[str, int]) -> str:
	host, port = addr[:2]
	return f"{host}:{port}"

#------------------------------------------------------------------------------------------------------------------------------------------------------------
#														Server Class
#------------------------------------------------------------------------------------------------------------------------------------------------------------
class Server:
	"""Accepts TCP clients and hands raw bytes to the protocol layer"""

	def __init__(self, host: str = HOST, port: int = PORT) -> None:
		self.host = host
		self.port = port
		self._sock: Optional[socket.socket] = None	# listening socket
		self.is_shutdown = threading.Event()	# this is a thread safe flag to signal shutdown of the server, when set means server needs to be shutdown
		self.fsm = ProtocolFSM(crypto_utils)	# protocol state machine
		self.aggregator: Dict[int, List[int]] = {}	# per-round aggregated data from all clients
		self.aggregator_lock = threading.Lock()

	def start(self) -> None:
		"""Backward compatible wrapper so existing entry points keep working."""

		self.start_server()

	def start_server(self) -> None:
		"""Start the blocking server loop, once it starts it will run till the server stops"""

		# ensuring that server isn't already running
		if self._sock is not None:
			raise RuntimeError("Server already running")

		sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)	# creating the TCP socket 
		sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)	# enables SO_REUSEADDR so that server can be started without waiting
		sock.bind((self.host, self.port))	# binding socket to the server host and the port
		sock.listen(BACKLOG)	# start listening for the connections 
		self._sock = sock
		logging.info(f"{COLOR_GREEN}Server listening on %s:%s{COLOR_RESET}", self.host, self.port)

		try:
			self.accept_loop()
		finally:
			self.shutdown()

	def accept_loop(self) -> None:
		"""
		This function waits for the incoming client connections, accepts each connections,
		for every new client it will spawn a thread so that multiple clients can be served simultaneously
		"""
		if self._sock is None:
			raise RuntimeError("Server socket not initialized")
		sock = self._sock

		# while the server is not shutdown means its running, the loop keeps on looping
		while not self.is_shutdown.is_set():	
			conn, addr = sock.accept()	# blocking will be done till the client connects 

			logging.info(f"{COLOR_CYAN}Accepted connection from %s{COLOR_RESET}", self._format_peer(addr))

			# creating new thread, each client gets its own execution context and this thread will run the function handle_client
			thread = threading.Thread(
				target=self.handle_client,
				args=(conn, addr),
				daemon=True,	# threads will exit automatically when the main program exits, no need to manually join threads on shutdown
			)
			thread.start()	# creates new OS level thread

	def handle_client(self, conn: socket.socket, addr: Tuple[str, int]) -> None:
		"""
		This function runs in a separate thread for each client, it continuosly receives data from one client and safely handles the 
		TCP fragmentation, processes complete messages only and when the client disconnects or server shuts down, it will exit cleanly
		"""
		try:
			peer = format_peer(addr)
			logging.info(f"{COLOR_CYAN}Client %s connected{COLOR_RESET}", peer)
			buffer = bytearray()	# holds raw TCP bytes from this client, each client will have its own buffer

			# continue looping till the server is up
			while not self.is_shutdown.is_set():
				try:
					data = conn.recv(BUFFER_SIZE)	# read bytes from the client, this is a blocking call so it will be blocked until data arrives or client disconnects 
				except ConnectionResetError:
					logging.warning(f"{COLOR_YELLOW}  Connection reset by %s{COLOR_RESET}", peer)
					break

				if not data:
					logging.info(f"{COLOR_CYAN}Client %s disconnected{COLOR_RESET}", peer)
					break

				buffer.extend(data) # append the data read to the buffer
				for frame in decode_frames(buffer):
					logging.debug("Received framed payload (%d bytes) from %s", len(frame), peer)
					self.handle_frame(conn, frame)	# extracts all complete framed messages
		finally:
			conn.close()

		logging.info(f"{COLOR_YELLOW}Closed connection from %s{COLOR_RESET}", peer)

	def handle_frame(self, conn: socket.socket, payload: bytes) -> None:
		"""Process a complete protocol frame from a client."""

		try:
			# Parse the message
			parsed = self.fsm.parse_message(payload)
			logging.debug("Parsed message: opcode=%s client=%d round=%d", parsed.opcode, parsed.client_id, parsed.round)

			# Register client on first hello if not already registered
			if parsed.opcode == Opcode.CLIENT_HELLO and parsed.client_id not in self.fsm.sessions:
				master_key = MASTER_KEYS.get(parsed.client_id)
				if not master_key:
					logging.error(f"{COLOR_RED} Unknown client ID %d{COLOR_RESET}", parsed.client_id)
					return
				self.fsm.register_client(parsed.client_id, master_key)
				logging.info(f"{COLOR_GREEN} Registered client %d{COLOR_RESET}", parsed.client_id)

			# Verify and process the message
			accepted, plaintext = self.fsm.verify_and_process(parsed)

			if not accepted:
				logging.warning(f"{COLOR_RED}  ATTACK DETECTED: Message rejected from client %d{COLOR_RESET}", parsed.client_id)
				# Try to send termination message (if session not already terminated)
				try:
					term_msg = self.fsm.build_and_encrypt_message(
						parsed.client_id,
						Opcode.TERMINATE,
						Direction.SERVER_TO_CLIENT,
						b"",
					)
					conn.sendall(encode_frame(term_msg))
					logging.info(f"{COLOR_YELLOW} Sent TERMINATE to client %d{COLOR_RESET}", parsed.client_id)
				except ValueError as e:
					if "session terminated" in str(e):
						# Session already terminated, this is expected after first rejection
						logging.debug(f"{COLOR_YELLOW}Session already terminated for client %d{COLOR_RESET}", parsed.client_id)
					else:
						logging.error(f"{COLOR_RED}Failed to send termination: %s{COLOR_RESET}", e)
				except Exception as e:
					logging.error(f"{COLOR_RED}Failed to send termination: %s{COLOR_RESET}", e)
				return

			logging.info(f"{COLOR_GREEN} Message accepted from client %d{COLOR_RESET}, plaintext length=%d", parsed.client_id, len(plaintext) if plaintext else 0)

			# Handle based on opcode
			if parsed.opcode == Opcode.CLIENT_HELLO:
				self._handle_client_hello(conn, parsed, plaintext)
			elif parsed.opcode == Opcode.CLIENT_DATA:
				self._handle_client_data(conn, parsed, plaintext)
			elif parsed.opcode == Opcode.TERMINATE:
				logging.info("Client %d requested termination", parsed.client_id)

		except Exception:
			logging.exception("Error handling frame")

	def _handle_client_hello(self, conn: socket.socket, parsed, plaintext: bytes) -> None:
		"""Respond to CLIENT_HELLO with SERVER_CHALLENGE."""

		try:
			nonce = parse_client_hello_payload(plaintext)
			logging.info(f"{COLOR_CYAN}Client %d sent hello with nonce{COLOR_RESET}", parsed.client_id)

			# Send challenge
			challenge = crypto_utils.secure_random(16)
			challenge_payload = build_server_challenge_payload(challenge, STATUS_OK)
			response = self.fsm.build_and_encrypt_message(
				parsed.client_id,
				Opcode.SERVER_CHALLENGE,
				Direction.SERVER_TO_CLIENT,
				challenge_payload,
			)
			conn.sendall(encode_frame(response))
			logging.info(f"{COLOR_GREEN} Sent challenge to client %d{COLOR_RESET}", parsed.client_id)

		except Exception:
			logging.exception("Error handling client hello")

	def _handle_client_data(self, conn: socket.socket, parsed, plaintext: bytes) -> None:
		"""Handle CLIENT_DATA and send SERVER_AGGR_RESPONSE."""

		try:
			nonce, value = parse_client_data_payload(plaintext)
			logging.info(f"{COLOR_CYAN} Client %d sent data: value=%d{COLOR_RESET}", parsed.client_id, value)

			# Store data for aggregation
			with self.aggregator_lock:
				round_key = parsed.round
				if round_key not in self.aggregator:
					self.aggregator[round_key] = []
				self.aggregator[round_key].append(value)

				# Compute aggregate (simple sum for now)
				total = sum(self.aggregator[round_key])

			# Send aggregate response
			aggr_payload = build_server_aggregate_payload(total, STATUS_OK)
			response = self.fsm.build_and_encrypt_message(
				parsed.client_id,
				Opcode.SERVER_AGGR_RESPONSE,
				Direction.SERVER_TO_CLIENT,
				aggr_payload,
			)
			conn.sendall(encode_frame(response))
			logging.info(f"{COLOR_CYAN} Sent aggregate %d to client %d{COLOR_RESET}", total, parsed.client_id)

		except Exception:
			logging.exception("Error handling client data")

	def shutdown(self) -> None:
		"""
		This functions signals all the server threads to stop, it closed the listening socket and then shuts down the server
		"""
		self.is_shutdown.set()
		if self._sock:
			try:
				self._sock.close()
			except OSError:
				logging.exception("Error while closing server socket")
			finally:
				self._sock = None

	def _format_peer(self, addr: Tuple[str, int]) -> str:
		"""Helper that keeps older logging statements working."""

		return format_peer(addr)
	

#------------------------------------------------------------------------------------------------------------------------------------------------------------
#															Main function
#------------------------------------------------------------------------------------------------------------------------------------------------------------
def main() -> None:
	logging.basicConfig(
		level=logging.INFO,
		format="[%(asctime)s] %(levelname)s %(message)s",
	)
	server = Server()
	try:
		server.start()
	except KeyboardInterrupt:
		logging.info(f"{COLOR_YELLOW}Received Ctrl+C, shutting down server{COLOR_RESET}")
	finally:
		server.shutdown()


if __name__ == "__main__":
	main()
