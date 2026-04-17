"""Active MITM attack proxy for SNS Lab 1.

This script implements the assignment threat model by acting as a *real* man-in-the-middle
between `client.py` and `server.py`.

Capabilities (directly supported):
- Replay old messages
- Modify ciphertexts and MACs
- Drop packets
- Reorder packets
- Reflect messages back to the sender

It operates at the transport/message level only:
- Preserves your 4-byte length framing
- Treats the framed payload as an opaque blob (Header||Ciphertext||HMAC)
- Does NOT implement any crypto or protocol logic
"""

from __future__ import annotations

import argparse
import enum
import logging
import select
import socket
import struct
from collections import deque
from dataclasses import dataclass
from typing import Deque, Optional


# ANSI color codes for terminal output
COLOR_RED = "\033[91m"
COLOR_GREEN = "\033[92m"
COLOR_YELLOW = "\033[93m"
COLOR_CYAN = "\033[96m"
COLOR_BOLD = "\033[1m"
COLOR_RESET = "\033[0m"

_PREFIX_STRUCT = struct.Struct(">I")
BUFFER_SIZE = 4096


def encode_frame(payload: bytes) -> bytes:
	"""Prepend big-endian 4-byte length prefix."""
	if not isinstance(payload, (bytes, bytearray)):
		raise TypeError("payload must be bytes-like")
	length = len(payload)
	if length > 0xFFFFFFFF:
		raise ValueError("payload too large for framing")
	return _PREFIX_STRUCT.pack(length) + bytes(payload)

def decode_frames(buffer: bytearray) -> list[bytes]:
	"""Extract as many complete frames as possible from a TCP byte buffer."""
	frames: list[bytes] = []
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


class AttackType(enum.Enum):
	REPLAY = "replay"
	MODIFY = "modify"
	DROP = "drop"
	REORDER = "reorder"
	REORDER_STORE_FORWARD = "reorder_store_forward"
	REFLECT = "reflect"


class TargetDirection(enum.Enum):
	C2S = "c2s"  # client -> server
	S2C = "s2c"  # server -> client
	BOTH = "both"


@dataclass
class AttackConfig:
	attack: AttackType
	listen_host: str
	listen_port: int
	server_host: str
	server_port: int
	target: TargetDirection
	# DROP: drop every Nth targeted message (default 1 => drop all targeted)
	drop_every: int = 1
	# REORDER: buffer N messages then flush them reversed
	reorder_window: int = 2
	# MODIFY: flip a byte at this offset
	modify_offset: int = 40


class MITMProxy:
	def __init__(self, cfg: AttackConfig) -> None:
		self.cfg = cfg
		self._captured_c2s: Optional[bytes] = None
		self._captured_s2c: Optional[bytes] = None
		self._drop_count = 0
		self._reorder_c2s: Deque[bytes] = deque()
		self._reorder_s2c: Deque[bytes] = deque()
		self._store_forward_c2s: Deque[bytes] = deque()
		self._store_forward_s2c: Deque[bytes] = deque()

	def serve_once(self) -> None:
		"""Accept one client, connect to real server, and relay until either side closes."""
		with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as lsock:
			lsock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
			lsock.bind((self.cfg.listen_host, self.cfg.listen_port))
			lsock.listen(1)
			logging.info(f"{COLOR_GREEN}Proxy listening on %s:%d{COLOR_RESET}", self.cfg.listen_host, self.cfg.listen_port)
			client_sock, client_addr = lsock.accept()
			logging.info(f"{COLOR_CYAN}Accepted client from %s:%d{COLOR_RESET}", client_addr[0], client_addr[1])

			with client_sock:
				with socket.create_connection((self.cfg.server_host, self.cfg.server_port), timeout=5.0) as server_sock:
					logging.info(f"{COLOR_CYAN}Connected to real server %s:%d{COLOR_RESET}", self.cfg.server_host, self.cfg.server_port)
					client_sock.setblocking(False)
					server_sock.setblocking(False)
					self._relay_loop(client_sock, server_sock)

	def _relay_loop(self, client_sock: socket.socket, server_sock: socket.socket) -> None:
		cbuf = bytearray()
		sbuf = bytearray()

		while True:
			readable, _, exceptional = select.select([client_sock, server_sock], [], [client_sock, server_sock], 0.2)
			if exceptional:
				logging.info(f"{COLOR_RED}Socket error; stopping{COLOR_RESET}")
				return

			for sock in readable:
				try:
					data = sock.recv(BUFFER_SIZE)
				except BlockingIOError:
					continue
				if not data:
					return

				if sock is client_sock:
					cbuf.extend(data)
					for payload in decode_frames(cbuf):
						for outp in self._apply_attack(payload, direction=TargetDirection.C2S):
							server_sock.sendall(encode_frame(outp))
				else:
					sbuf.extend(data)
					for payload in decode_frames(sbuf):
						for outp in self._apply_attack(payload, direction=TargetDirection.S2C):
							client_sock.sendall(encode_frame(outp))

	def _is_targeted(self, direction: TargetDirection) -> bool:
		return self.cfg.target == TargetDirection.BOTH or self.cfg.target == direction

	def _apply_attack(self, payload: bytes, direction: TargetDirection) -> list[bytes]:
		"""Return list of payloads that should be forwarded to the other side."""
		# Always capture the latest message (so replay has something real)
		if direction == TargetDirection.C2S:
			self._captured_c2s = payload
		else:
			self._captured_s2c = payload

		if not self._is_targeted(direction):
			return [payload]

		attack = self.cfg.attack
		if attack == AttackType.MODIFY:
			return [self._attack_modify(payload)]
		if attack == AttackType.REPLAY:
			return self._attack_replay(payload, direction)
		if attack == AttackType.DROP:
			return self._attack_drop(payload)
		if attack == AttackType.REORDER:
			return self._attack_reorder(payload, direction)
		if attack == AttackType.REORDER_STORE_FORWARD:
			return self._attack_reorder_store_forward(payload, direction)
		if attack == AttackType.REFLECT:
			return self._attack_reflect(payload)

		return [payload]

	def _attack_modify(self, payload: bytes) -> bytes:
		mut = bytearray(payload)
		off = self.cfg.modify_offset
		if 0 <= off < len(mut):
			mut[off] ^= 0x01
			logging.info(f"{COLOR_RED} MODIFY: flipped byte at offset=%d{COLOR_RESET}", off)
		else:
			logging.info(f"{COLOR_YELLOW}MODIFY: offset=%d out of range (len=%d), no modification{COLOR_RESET}", off, len(mut))
		return bytes(mut)

	def _attack_replay(self, payload: bytes, direction: TargetDirection) -> list[bytes]:
		captured = self._captured_c2s if direction == TargetDirection.C2S else self._captured_s2c
		if captured is None:
			return [payload]
		logging.info(f"{COLOR_RED} REPLAY: forwarding current + replaying last captured (%d bytes){COLOR_RESET}", len(captured))
		return [payload, captured]

	def _attack_drop(self, payload: bytes) -> list[bytes]:
		# Extract opcode (first byte of protocol header)
		if len(payload) == 0:
			return [payload]

		opcode = payload[0]

		# Handshake opcodes: CLIENT_HELLO=10, SERVER_CHALLENGE=20
		if opcode in (10, 20):
			logging.info(
				f"{COLOR_CYAN} DROP: allowing handshake message (opcode={opcode}){COLOR_RESET}"
			)
			return [payload]

		# Apply drop only to post-handshake messages
		self._drop_count += 1
		n = max(1, self.cfg.drop_every)

		if self._drop_count % n == 0:
			logging.info(
				f"{COLOR_RED} DROP: dropped post-handshake message #%d (opcode=%d){COLOR_RESET}",
				self._drop_count,
				opcode,
			)
			return [] 

		return [payload]


	def _attack_reorder(self, payload: bytes, direction: TargetDirection) -> list[bytes]:
		# Skip buffering during handshake - only reorder CLIENT_DATA messages
		# Check opcode (first byte of payload after length prefix, which we don't have here)
		# In the framed payload, opcode is at byte 0
		if len(payload) > 0:
			opcode = payload[0]
			# CLIENT_HELLO=10, SERVER_CHALLENGE=20 - let handshake pass through
			# Only buffer CLIENT_DATA=30 and SERVER_AGGR_RESPONSE=40
			if opcode in (10, 20):  # Handshake messages
				logging.info(f"{COLOR_CYAN} REORDER: skipping handshake message (opcode={opcode}){COLOR_RESET}")
				return [payload]
		
		# Get the appropriate buffer for this direction
		buf = self._reorder_c2s if direction == TargetDirection.C2S else self._reorder_s2c
		window = max(2, self.cfg.reorder_window)
		buf.append(payload)
		if len(buf) < window:
			logging.info(f"{COLOR_YELLOW} REORDER: buffered %d/%d messages{COLOR_RESET}", len(buf), window)
			return []
		out = list(reversed(buf))
		buf.clear()
		logging.info(f"{COLOR_RED} REORDER: flushed %d messages reversed{COLOR_RESET}", len(out))
		return out

	def _attack_reorder_store_forward(self, payload: bytes, direction: TargetDirection) -> list[bytes]:
		"""
		Store-and-forward with reordering attack:
		1. Forward messages normally to server (client gets proper responses)
		2. Store copies in buffer
		3. When buffer full, replay stored messages in reversed order
		4. These replayed messages should fail due to wrong round numbers
		"""
		# Skip handshake messages - only store data messages
		if len(payload) > 0:
			opcode = payload[0]
			if opcode in (10, 20):  # CLIENT_HELLO, SERVER_CHALLENGE
				logging.info(f"{COLOR_CYAN}STORE_FORWARD: allowing handshake (opcode={opcode}){COLOR_RESET}")
				return [payload]
		
		# Get the appropriate buffer for this direction
		buf = self._store_forward_c2s if direction == TargetDirection.C2S else self._store_forward_s2c
		window = max(2, self.cfg.reorder_window)
		
		# Always forward the message normally first
		logging.info(f"{COLOR_GREEN}STORE_FORWARD: forwarding message normally (opcode={payload[0] if len(payload) > 0 else 'unknown'}){COLOR_RESET}")
		
		# Store a copy in buffer
		buf.append(payload)
		logging.info(f"{COLOR_YELLOW}STORE_FORWARD: stored copy in buffer ({len(buf)}/{window}){COLOR_RESET}")
		
		# If buffer not full yet, just return the original message
		if len(buf) < window:
			return [payload]
		
		# Buffer is full - replay stored messages in reversed order
		logging.info(f"{COLOR_RED}STORE_FORWARD: BUFFER FULL! Attempting replay attack...{COLOR_RESET}")
		stored_messages = list(reversed(buf))
		buf.clear()
		
		logging.info(f"{COLOR_RED}STORE_FORWARD: Replaying {len(stored_messages)} messages in REVERSED order{COLOR_RESET}")
		for i, msg in enumerate(stored_messages):
			if len(msg) >= 6:  # Need at least 6 bytes to read opcode + client_id + round
				opcode = msg[0]
				client_id = msg[1]
				# Round number is bytes 2-5 (4 bytes, big-endian)
				round_num = struct.unpack(">I", msg[2:6])[0]
				logging.info(f"{COLOR_RED} Replay #{i+1}: opcode={opcode}, round={round_num}, client_id={client_id}{COLOR_RESET}")
			else:
				opcode = msg[0] if len(msg) > 0 else 0
				logging.info(f"{COLOR_RED} Replay #{i+1}: opcode={opcode} (malformed){COLOR_RESET}")
		
		# Return: original message + all replayed messages in reversed order
		# Original goes through, replays should all fail with "round mismatch"
		return [payload] + stored_messages

	def _attack_reflect(self, payload: bytes) -> list[bytes]:
		# Reflect = send message back to the sender.
		# Since this proxy sits in the middle, the easiest demonstration is:
		#   - forward nothing to the other side
		#   - instead return an empty list here, and let the caller send back to sender
		# But our relay loop only forwards to the opposite peer.
		# Practical demo: forward the payload to the other side AND also inject a duplicate.
		# The duplicate will arrive out-of-context and should fail direction/round/HMAC checks.
		logging.info(f"{COLOR_RED} REFLECT: injecting duplicate payload to emulate reflection{COLOR_RESET}")
		return [payload, payload]


def parse_args() -> AttackConfig:
	parser = argparse.ArgumentParser(description="SNS Lab 1 active MITM attack proxy")
	parser.add_argument("attack", choices=[t.value for t in AttackType], help="Attack to perform")
	parser.add_argument("--listen-host", default="127.0.0.1", help="Proxy listen host")
	parser.add_argument("--listen-port", type=int, default=5001, help="Proxy listen port")
	parser.add_argument("--server-host", default="127.0.0.1", help="Real server host")
	parser.add_argument("--server-port", type=int, default=5000, help="Real server port")
	parser.add_argument(
		"--target",
		choices=[d.value for d in TargetDirection],
		default=TargetDirection.C2S.value,
		help="Which direction to attack: c2s, s2c, or both",
	)
	parser.add_argument("--drop-every", type=int, default=1, help="DROP: drop every Nth targeted msg")
	parser.add_argument("--reorder-window", type=int, default=2, help="REORDER: buffer size before reversing")
	parser.add_argument("--modify-offset", type=int, default=40, help="MODIFY: byte offset to flip")
	args = parser.parse_args()

	return AttackConfig(
		attack=AttackType(args.attack),
		listen_host=args.listen_host,
		listen_port=args.listen_port,
		server_host=args.server_host,
		server_port=args.server_port,
		target=TargetDirection(args.target),
		drop_every=args.drop_every,
		reorder_window=args.reorder_window,
		modify_offset=args.modify_offset,
	)


def main() -> None:
	cfg = parse_args()
	logging.basicConfig(level=logging.INFO, format="[%(asctime)s] %(levelname)s %(message)s")
	logging.info(f"{COLOR_YELLOW}{COLOR_BOLD}" + "=" * 72 + f"{COLOR_RESET}")
	logging.info(f"{COLOR_YELLOW}{COLOR_BOLD}MITM proxy attack=%s target=%s{COLOR_RESET}", cfg.attack.value, cfg.target.value)
	logging.info(f"{COLOR_CYAN}Client connects to proxy at %s:%d{COLOR_RESET}", cfg.listen_host, cfg.listen_port)
	logging.info(f"{COLOR_CYAN}Proxy connects to server at %s:%d{COLOR_RESET}", cfg.server_host, cfg.server_port)
	logging.info(f"{COLOR_YELLOW}{COLOR_BOLD}" + "=" * 72 + f"{COLOR_RESET}")

	proxy = MITMProxy(cfg)
	try:
		proxy.serve_once()
	except KeyboardInterrupt:
		logging.info(f"{COLOR_YELLOW}Stopping proxy{COLOR_RESET}")


if __name__ == "__main__":
	main()
