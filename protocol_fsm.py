from __future__ import annotations

import enum
import hmac
import struct
from dataclasses import dataclass
from typing import Dict, Optional, Tuple

IV_SIZE = 16

class Phase(enum.Enum):
	INIT = enum.auto()
	ACTIVE = enum.auto()
	TERMINATED = enum.auto()


class Direction(enum.IntEnum):
	CLIENT_TO_SERVER = 1
	SERVER_TO_CLIENT = 2


class Opcode(enum.IntEnum):
	CLIENT_HELLO = 10
	SERVER_CHALLENGE = 20
	CLIENT_DATA = 30
	SERVER_AGGR_RESPONSE = 40
	KEY_DESYNC_ERROR = 50
	TERMINATE = 60

# 23 bytes total header
"""
> : Big-endian - MSB in lower addr
B : 1 byte - Opcode
B : 1 byte - Client ID
I :	4 bytes - Round number
B :	1 byte - Direction
16s : 16 bytes - IV (AES-CBC)
"""
HEADER_STRUCT = struct.Struct(">BBIB16s")
HEADER_SIZE = HEADER_STRUCT.size

#------------------------------------------------------------------------------------------------------------------------------------------------------------
#									Payload helpers and status codes
#------------------------------------------------------------------------------------------------------------------------------------------------------------
CLIENT_HELLO_STRUCT = struct.Struct(">16s")
CLIENT_DATA_STRUCT = struct.Struct(">16sI")
SERVER_CHALLENGE_STRUCT = struct.Struct(">16sB")
SERVER_AGGR_STRUCT = struct.Struct(">IB")
STATUS_STRUCT = struct.Struct(">B")

STATUS_OK = 0
STATUS_ERROR = 1
STATUS_DESYNC = 2


def build_client_hello_payload(nonce: bytes) -> bytes:
	if len(nonce) != IV_SIZE:
		raise ValueError("Client hello nonce must be 16 bytes")
	return CLIENT_HELLO_STRUCT.pack(nonce)


def parse_client_hello_payload(blob: bytes) -> bytes:
	if len(blob) != CLIENT_HELLO_STRUCT.size:
		raise ValueError("Invalid client hello payload length")
	(nonce,) = CLIENT_HELLO_STRUCT.unpack(blob)
	return nonce


def build_client_data_payload(nonce: bytes, value: int) -> bytes:
	if len(nonce) != IV_SIZE:
		raise ValueError("Client data nonce must be 16 bytes")
	return CLIENT_DATA_STRUCT.pack(nonce, value & 0xFFFFFFFF)


def parse_client_data_payload(blob: bytes) -> Tuple[bytes, int]:
	if len(blob) != CLIENT_DATA_STRUCT.size:
		raise ValueError("Invalid client data payload length")
	return CLIENT_DATA_STRUCT.unpack(blob)


def build_server_challenge_payload(challenge: bytes, status: int) -> bytes:
	if len(challenge) != IV_SIZE:
		raise ValueError("Server challenge must be 16 bytes")
	return SERVER_CHALLENGE_STRUCT.pack(challenge, status & 0xFF)


def parse_server_challenge_payload(blob: bytes) -> Tuple[bytes, int]:
	if len(blob) != SERVER_CHALLENGE_STRUCT.size:
		raise ValueError("Invalid server challenge payload length")
	return SERVER_CHALLENGE_STRUCT.unpack(blob)


def build_server_aggregate_payload(total: int, status: int) -> bytes:
	return SERVER_AGGR_STRUCT.pack(total & 0xFFFFFFFF, status & 0xFF)


def parse_server_aggregate_payload(blob: bytes) -> Tuple[int, int]:
	if len(blob) != SERVER_AGGR_STRUCT.size:
		raise ValueError("Invalid aggregate payload length")
	return SERVER_AGGR_STRUCT.unpack(blob)


def _extract_c2s_nonce(opcode: Opcode, plaintext: bytes) -> bytes:
	"""Extract the Nonce_R used for C2S MAC ratchet from decrypted plaintext.

	Assignment rule: C2S_Mac_{R+1} = H(C2S_Mac_R || Nonce_R)
	where Nonce_R is the nonce carried in the client payload.
	"""
	if opcode == Opcode.CLIENT_HELLO:
		return parse_client_hello_payload(plaintext)
	if opcode == Opcode.CLIENT_DATA:
		nonce, _value = parse_client_data_payload(plaintext)
		return nonce
	# Should not happen if opcode validation is correct.
	raise ValueError("Unsupported C2S opcode for nonce extraction")


def _extract_s2c_aggregated_bytes(opcode: Opcode, plaintext: bytes) -> bytes:
	"""Extract AggregatedData_R bytes for S2C ENC ratchet.

	Assignment rule: S2C_Enc_{R+1} = H(S2C_Enc_R || AggregatedData_R)
	We treat AggregatedData_R as the 4-byte big-endian integer total.
	"""
	if opcode != Opcode.SERVER_AGGR_RESPONSE:
		raise ValueError("Unsupported S2C opcode for aggregated data extraction")
	# Pack to the same on-wire representation used in payload (network order).
	# This ensures both peers compute identical bytes.
	total, _status = parse_server_aggregate_payload(plaintext)
	return struct.pack(">I", total & 0xFFFFFFFF)


def build_status_payload(status: int) -> bytes:
	return STATUS_STRUCT.pack(status & 0xFF)


def parse_status_payload(blob: bytes) -> int:
	if len(blob) != STATUS_STRUCT.size:
		raise ValueError("Invalid status payload length")
	(status,) = STATUS_STRUCT.unpack(blob)
	return status

#------------------------------------------------------------------------------------------------------------------------------------------------------------
#														Helper classes
#------------------------------------------------------------------------------------------------------------------------------------------------------------
class Keys:
    def __init__(self, encryption_key, mac_key):
        self.encryption_key = encryption_key
        self.mac_key = mac_key


class ClientSessionState:
	def __init__(self, client_id: int, round: int = 0, phase: Phase = Phase.INIT, c2s_keys: Optional[Keys] = None,
		s2c_keys: Optional[Keys] = None, last_nonce: Optional[bytes] = None, last_status_code: Optional[int] = None
	) -> None:
		self.client_id = client_id
		self.round = round
		self.c2s_round = round
		self.s2c_round = round
		self.phase = phase
		self.c2s_keys = c2s_keys
		self.s2c_keys = s2c_keys
		self.last_nonce = last_nonce
		self.last_status_code = last_status_code

	def advance_round(self, direction: Direction) -> None:
		if direction == Direction.CLIENT_TO_SERVER:
			self.c2s_round += 1
			self.round = self.c2s_round
		else:
			self.s2c_round += 1

	def terminate(self) -> None:
		self.phase = Phase.TERMINATED

class ParsedMessage:
    def __init__(self, opcode: Opcode, client_id: int, round: int, direction: Direction, iv: bytes, ciphertext: bytes, mac: bytes,) -> None:
        self.opcode = opcode
        self.client_id = client_id
        self.round = round
        self.direction = direction
        self.iv = iv
        self.ciphertext = ciphertext
        self.mac = mac


@dataclass
class RatchetHint:
	nonce: Optional[bytes] = None
	aggregated_data: Optional[int] = None
	aggregated_blob: Optional[bytes] = None
	status_code: Optional[int] = None

#------------------------------------------------------------------------------------------------------------------------------------------------------------
#													Protocol Implementation
#------------------------------------------------------------------------------------------------------------------------------------------------------------
class ProtocolFSM:
	"""Holds per-client state and enforces opcode/round/HMAC checks."""

	def __init__(self, crypto):
		# crypto contains the crypto helpers like AES, HMAC which are implemented in crypto_utils.py
		self.crypto = crypto
		self.sessions: Dict[int, ClientSessionState] = {}	# this will store the client id and its corresponding session state

	# ********************************************************************************
	# 							Session helpers
	# ********************************************************************************
	def register_client(self, client_id: int, master_key: bytes) -> ClientSessionState:
		if client_id in self.sessions:
			raise ValueError(f"Client {client_id} already registered")

		c2s_bundle, s2c_bundle = self.generate_initial_keys(master_key)
		state = ClientSessionState(
			client_id = client_id,
			c2s_keys = c2s_bundle,
			s2c_keys = s2c_bundle,
		)
		self.sessions[client_id] = state
		return state

	# fetches states of the given client id
	def get_state(self, client_id: int) -> ClientSessionState:
		try:
			return self.sessions[client_id]
		except KeyError as exc:
			raise ValueError(f"Unknown client {client_id}") from exc

	# ********************************************************************************
	# 							Message parsing
	# ********************************************************************************
	def build_header(
		self,
		opcode: Opcode,
		client_id: int,
		round_: int,
		direction: Direction,
		iv: bytes,
	) -> bytes:
		if len(iv) != 16:
			raise ValueError("IV must be 16 bytes for AES-CBC")
		return HEADER_STRUCT.pack(opcode, client_id, round_, direction, iv)

	def parse_message(self, blob: bytes) -> ParsedMessage:
		if len(blob) < HEADER_SIZE + 32:
			raise ValueError("Message too short to contain header + HMAC")
		header = blob[:HEADER_SIZE]
		ciphertext = blob[HEADER_SIZE:-32]
		mac = blob[-32:]
		opcode_val, client_id, round_, direction_val, iv = HEADER_STRUCT.unpack(header)
		try:
			opcode = Opcode(opcode_val)
			direction = Direction(direction_val)
		except ValueError as exc:
			raise ValueError("Invalid opcode or direction") from exc
		return ParsedMessage(
			opcode=opcode,
			client_id=client_id,
			round=round_,
			direction=direction,
			iv=iv,
			ciphertext=ciphertext,
			mac=mac,
		)

	# ********************************************************************************
	# 								Message building
	# ********************************************************************************
	def build_and_encrypt_message(
		self,
		client_id: int,
		opcode: Opcode,
		direction: Direction,
		plaintext: bytes,
	) -> bytes:
		"""Build a complete encrypted and authenticated protocol message.
		
		Steps:
		1. Get session state and verify not terminated
		2. Select appropriate keys based on direction
		3. Pad plaintext with PKCS#7
		4. Generate random IV
		5. Encrypt padded plaintext
		6. Build header with opcode, client_id, current round, direction, IV
		7. Compute HMAC over header + ciphertext
		8. Assemble final message: header || ciphertext || HMAC
		9. Ratchet keys and advance round
		
		Returns complete message ready to send over transport.
		"""
		state = self.get_state(client_id)
		
		# Cannot send if session terminated
		if state.phase == Phase.TERMINATED:
			raise ValueError("Cannot send message: session terminated")
		
		# Select keys based on direction
		if direction == Direction.CLIENT_TO_SERVER:
			if state.c2s_keys is None:
				raise ValueError("C2S keys not initialized")
			encryption_key = state.c2s_keys.encryption_key
			mac_key = state.c2s_keys.mac_key
		elif direction == Direction.SERVER_TO_CLIENT:
			if state.s2c_keys is None:
				raise ValueError("S2C keys not initialized")
			encryption_key = state.s2c_keys.encryption_key
			mac_key = state.s2c_keys.mac_key
		else:
			raise ValueError(f"Invalid direction: {direction}")
		
		# Pad and encrypt
		padded = self.crypto.pkcs7_pad(plaintext)
		iv = self.crypto.secure_random(IV_SIZE)
		ciphertext = self.crypto.aes_cbc_encrypt(encryption_key, iv, padded)
		
		# Get direction-specific round counter
		if direction == Direction.CLIENT_TO_SERVER:
			current_round = state.c2s_round
		else:
			current_round = state.s2c_round
		
		# Build header
		header = self.build_header(opcode, client_id, current_round, direction, iv)
		
		# Compute HMAC over header + ciphertext
		mac = self.crypto.hmac_sha256(mac_key, header + ciphertext)
		
		# Assemble complete message
		message_blob = header + ciphertext + mac
		
		# Ratchet keys after building message
		if direction == Direction.CLIENT_TO_SERVER:
			if state.c2s_keys is None:
				raise ValueError("C2S keys not initialized for ratcheting")
			# C2S_Enc_R+1 = H(C2S_Enc_R || Ciphertext_R)
			# C2S_Mac_R+1 = H(C2S_Mac_R || Nonce_R)
			new_c2s_enc = self.crypto.sha256(state.c2s_keys.encryption_key + ciphertext)[:16]
			nonce = _extract_c2s_nonce(opcode, plaintext)
			new_c2s_mac = self.crypto.sha256(state.c2s_keys.mac_key + nonce)
			state.c2s_keys = Keys(new_c2s_enc, new_c2s_mac)
		else:
			if state.s2c_keys is None:
				raise ValueError("S2C keys not initialized for ratcheting")
			# S2C_Enc_R+1 = H(S2C_Enc_R || AggregatedData_R)
			# S2C_Mac_R+1 = H(S2C_Mac_R || StatusCode_R) - extract first byte as status code
			if opcode == Opcode.SERVER_AGGR_RESPONSE:
				aggr_bytes = _extract_s2c_aggregated_bytes(opcode, plaintext)
			else:
				# For messages without AggregatedData_R, evolve using empty bytes to keep determinism.
				aggr_bytes = b""
			new_s2c_enc = self.crypto.sha256(state.s2c_keys.encryption_key + aggr_bytes)[:16]
			status_code = plaintext[:1] if plaintext else b'\x00'
			new_s2c_mac = self.crypto.sha256(state.s2c_keys.mac_key + status_code)
			state.s2c_keys = Keys(new_s2c_enc, new_s2c_mac)
		
		# Advance round for this direction after building the message
		# This allows sender to track its round progression independently
		state.advance_round(direction)
		
		# NOTE: Sender ratchets and advances round after building the message.
		# Receiver will also ratchet and advance round after verifying in verify_and_process.
		# Both sides advance independently, ensuring synchronization as long as messages are received in order.
		return message_blob

	# ********************************************************************************
	# 					Verification & key evolution placeholders
	# ********************************************************************************
	def verify_and_process(self, message: ParsedMessage) -> Tuple[bool, Optional[bytes]]:
		"""Verify and process an incoming message.

		Returns tuple (accepted, plaintext or None).
		
		Verification steps:
		1. Check if session is terminated
		2. Verify round number matches expected round
		3. Verify opcode is valid for current phase
		4. Verify message direction is appropriate
		5. Verify HMAC before touching ciphertext
		6. Decrypt ciphertext
		7. Remove PKCS#7 padding
		8. Update keys and increment round on success
		
		Any failure permanently terminates the session.
		"""

		state = self.get_state(message.client_id)
		
		# Check if session already terminated
		if state.phase is Phase.TERMINATED:
			return False, None

		# Step 1: Verify round number matches expected round (direction-specific)
		if message.direction == Direction.CLIENT_TO_SERVER:
			expected_round = state.c2s_round
		elif message.direction == Direction.SERVER_TO_CLIENT:
			expected_round = state.s2c_round
		else:
			state.terminate()
			return False, None
		
		if message.round != expected_round:
			state.terminate()
			return False, None

		# Step 2: Verify direction is appropriate
		# Client messages should be CLIENT_TO_SERVER, server messages should be SERVER_TO_CLIENT
		if message.direction == Direction.CLIENT_TO_SERVER:
			if state.c2s_keys is None:
				state.terminate()
				return False, None
			mac_key = state.c2s_keys.mac_key
		elif message.direction == Direction.SERVER_TO_CLIENT:
			if state.s2c_keys is None:
				state.terminate()
				return False, None
			mac_key = state.s2c_keys.mac_key
		else:
			state.terminate()
			return False, None

		# Step 3: Verify opcode is valid for current phase
		if not self.is_opcode_valid(message.opcode, state.phase, message.direction):
			state.terminate()
			return False, None

		# Step 4: Verify HMAC before decryption (CRITICAL)
		# HMAC covers: opcode || client_id || round || direction || iv || ciphertext
		header = self.build_header(message.opcode, message.client_id, message.round, message.direction, message.iv)
		expected_mac = self.crypto.hmac_sha256(mac_key, header + message.ciphertext)
		
		if not hmac.compare_digest(expected_mac, message.mac):
			state.terminate()
			return False, None

		# Step 5: Decrypt ciphertext
		try:
			if message.direction == Direction.CLIENT_TO_SERVER:
				encryption_key = state.c2s_keys.encryption_key if state.c2s_keys else None
			else:
				encryption_key = state.s2c_keys.encryption_key if state.s2c_keys else None

			if encryption_key is None:
				state.terminate()
				return False, None

			plaintext_padded = self.crypto.aes_cbc_decrypt(encryption_key, message.iv, message.ciphertext)
		except (ValueError, Exception):
			state.terminate()
			return False, None

		# Step 6: Remove PKCS#7 padding
		try:
			plaintext = self.crypto.pkcs7_unpad(plaintext_padded)
		except ValueError:
			state.terminate()
			return False, None

		# Step 7: Ratchet keys based on message direction
		# Both sender (in build_and_encrypt_message) and receiver (here) ratchet independently.
		# They use the same message data (ciphertext/IV for C2S, plaintext for S2C) to compute new keys,
		# so they arrive at identical ratcheted keys, staying synchronized.
		if message.direction == Direction.CLIENT_TO_SERVER:
			# C2S_Enc_R+1 = H(C2S_Enc_R || Ciphertext_R)
			# C2S_Mac_R+1 = H(C2S_Mac_R || Nonce_R)
			if state.c2s_keys is None:
				state.terminate()
				return False, None
			new_c2s_enc = self.crypto.sha256(state.c2s_keys.encryption_key + message.ciphertext)[:16]
			try:
				nonce = _extract_c2s_nonce(message.opcode, plaintext)
			except Exception:
				state.terminate()
				return False, None
			new_c2s_mac = self.crypto.sha256(state.c2s_keys.mac_key + nonce)
			state.c2s_keys = Keys(new_c2s_enc, new_c2s_mac)
		else:
			# S2C_Enc_R+1 = H(S2C_Enc_R || AggregatedData_R)
			# S2C_Mac_R+1 = H(S2C_Mac_R || StatusCode_R) - extract status code from plaintext if available
			if state.s2c_keys is None:
				state.terminate()
				return False, None
			if message.opcode == Opcode.SERVER_AGGR_RESPONSE:
				try:
					aggr_bytes = _extract_s2c_aggregated_bytes(message.opcode, plaintext)
				except Exception:
					state.terminate()
					return False, None
			else:
				aggr_bytes = b""
			new_s2c_enc = self.crypto.sha256(state.s2c_keys.encryption_key + aggr_bytes)[:16]
			# For MAC ratcheting, we use the first byte of plaintext as status code if available
			status_code = plaintext[:1] if plaintext else b'\x00'
			new_s2c_mac = self.crypto.sha256(state.s2c_keys.mac_key + status_code)
			state.s2c_keys = Keys(new_s2c_enc, new_s2c_mac)

		# Step 8: Increment round and update phase on success
		state.advance_round(message.direction)
		
		# Update phase based on opcode
		if message.opcode == Opcode.CLIENT_HELLO:
			state.phase = Phase.ACTIVE
		elif message.opcode == Opcode.TERMINATE:
			state.phase = Phase.TERMINATED

		return True, plaintext

	# ********************************************************************************
	# 								Util functions
	# ********************************************************************************
	def is_opcode_valid(self, opcode: Opcode, phase: Phase, direction: Direction) -> bool:
		"""This functions validated the opcode based on the current phase and the direction of the message """

		if phase == Phase.TERMINATED:
			return False

		if phase == Phase.INIT:
			# Only CLIENT_HELLO from client is valid in INIT phase
			return opcode == Opcode.CLIENT_HELLO and direction == Direction.CLIENT_TO_SERVER

		if phase == Phase.ACTIVE:
			# Valid opcodes in ACTIVE phase depend on direction
			if direction == Direction.CLIENT_TO_SERVER:
				return opcode in (Opcode.CLIENT_DATA, Opcode.TERMINATE)
			else:  # SERVER_TO_CLIENT
				return opcode in (
					Opcode.SERVER_CHALLENGE,
					Opcode.SERVER_AGGR_RESPONSE,
					Opcode.KEY_DESYNC_ERROR,
					Opcode.TERMINATE,
				)

		return False

	def generate_initial_keys(self, master_key: bytes) -> Tuple[Keys, Keys]:
		# concatenating master key with binary C2S-ENC and take its hash and we will only take first 16 bytes (128 bits)
		c2s_encryption_key = self.crypto.sha256(master_key + b"C2S-ENC")[:16]
		c2s_mac_key = self.crypto.sha256(master_key + b"C2S-MAC")
		s2c_encryption_key = self.crypto.sha256(master_key + b"S2C-ENC")[:16]
		s2c_mac_key = self.crypto.sha256(master_key + b"S2C-MAC")
		return Keys(c2s_encryption_key, c2s_mac_key), Keys(s2c_encryption_key, s2c_mac_key)
