"""
This file contains all the cryptographic helper functions which will be useful for protocol
"""

from __future__ import annotations

import hmac
import secrets
from hashlib import sha256 as _sha256
from Crypto.Cipher import AES  # type: ignore

# these numbers are in bytes
BLOCK_SIZE = 16
IV_SIZE = 16	# IV and Block size must be same
HMAC_SIZE = 32	# SHA-256 produces 256 bits output which is 32 bytes

#------------------------------------------------------------------------------------------------------------------------------------------------------------
# 							what all will be exported from this file when someome imports this .py
#------------------------------------------------------------------------------------------------------------------------------------------------------------
__all__ = [
	"BLOCK_SIZE",
	"IV_SIZE",
	"HMAC_SIZE",
	"pkcs7_pad",
	"pkcs7_unpad",
	"aes_cbc_encrypt",
	"aes_cbc_decrypt",
	"hmac_sha256",
	"secure_random",
	"sha256",
]

#------------------------------------------------------------------------------------------------------------------------------------------------------------
#									Functions for manual PKCS#7 padding and unpadding of data
#------------------------------------------------------------------------------------------------------------------------------------------------------------
def pkcs7_pad(data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
	"""
	This functions take any length data and manually applies PKCS#7 padding and then returns data 
	whose length now will be a multiple of the block size
	In PKCS#7 if you want to add 8 extra bytes then each byte's numerical value would be 8 and this will be used for padding
	"""

	if block_size <= 0 or block_size > 255:
		raise ValueError("block_size must be between 1 and 255")
	pading_length = block_size - (len(data) % block_size)

	# PKCS#7 always adds padding so it data is already multiple of block size then we will add one more block as a padding block
	if pading_length == 0:
		pading_length = block_size

	# bytes([pading_length]) : appends one byte of data but we want to padding_length numeber of times
	return data + bytes([pading_length]) * pading_length


def pkcs7_unpad(padded_data: bytes, block_size: int = BLOCK_SIZE) -> bytes:
	"""
	This function removes the PKCS#7 padding from decrypted data and also detects if the data has been tampered, 
	if found then it raises errors 
	"""

	# checks if data is not empty and the length is multiple of block size 
	if not padded_data or len(padded_data) % block_size:
		raise ValueError("Invalid padded data length")
	
	pading_length = padded_data[-1]	# reading the last byte of the data

	# check if the padding length is in the range 1 <= padding_length <= block_size
	if pading_length == 0 or pading_length > block_size:
		raise ValueError("Invalid padding length")
	
	# checking the last bytes equal to the padding length and checking if they are equal to the padding_length value
	if padded_data[-pading_length:] != bytes([pading_length]) * pading_length:
		raise ValueError("Invalid padding bytes")
	
	# return the data without padding
	return padded_data[:-pading_length]

#------------------------------------------------------------------------------------------------------------------------------------------------------------
#								AES-128, CBC mode encryption and decryption functions
#------------------------------------------------------------------------------------------------------------------------------------------------------------
def aes_cbc_encrypt(key: bytes, iv: bytes, plaintext: bytes) -> bytes:
	"""We get padded data PT and this function will encrypt this PT using AES-128 in CBC mode"""

	# cipher : AES cipher object 
	cipher = require_cipher(key, iv)
	if len(plaintext) % BLOCK_SIZE:
		raise ValueError("Plaintext must be block-aligned; apply PKCS#7 first")
	return cipher.encrypt(plaintext)


def aes_cbc_decrypt(key: bytes, iv: bytes, ciphertext: bytes) -> bytes:
	"""This function will decrypt the cipher text but in the final decryption it will not remove the padding"""

	cipher = require_cipher(key, iv)
	# if len(ciphertext) % BLOCK_SIZE:
	# 	raise ValueError("Ciphertext length must be a multiple of block size")
	if len(ciphertext) % BLOCK_SIZE:
		raise ValueError("Ciphertext length must be a multiple of block size")
	return cipher.decrypt(ciphertext)

#------------------------------------------------------------------------------------------------------------------------------------------------------------
#										Hashing and message authentication utilities
#------------------------------------------------------------------------------------------------------------------------------------------------------------
def hmac_sha256(key: bytes, data: bytes) -> bytes:
	"""This function computes HMAC of the data message using key and algo used is SHA-256"""
	return hmac.new(key, data, digestmod="sha256").digest()


def sha256(data: bytes) -> bytes:
	"""This function takes data and returns its SHA-256 hash value which is 32 bytes or 256-bits"""
	return _sha256(data).digest()

#------------------------------------------------------------------------------------------------------------------------------------------------------------
#													Helper functions
#------------------------------------------------------------------------------------------------------------------------------------------------------------
# using secrets is secure as it generated the bytes by mixing noises from many events like timing of interrupts, disk io timings, 
# network jitter, etc and this will be impossible for attacker to guess unlike some random number generator where if the seed
# is known then the random number becomes deterministic
def secure_random(length: int) -> bytes:
	"""
	This function cryptographically generates secure random bytes using OS's random number generator
	returns random number of bytes of given lenght
	"""
	if length <= 0:
		raise ValueError("length must be positive")
	return secrets.token_bytes(length)

def require_cipher(key: bytes, iv: bytes):
	"""  
	This function validates the AES key, IV sizes and then creates and returns AES-128 cipher object in the CBC mode
	"""
	if AES is None:
		raise RuntimeError(
			"PyCryptodome is required for AES operations"
		)
	if len(key) != BLOCK_SIZE:
		raise ValueError("AES-128 key must be 16 bytes")
	if len(iv) != IV_SIZE:
		raise ValueError("AES-CBC IV must be 16 bytes")
	
	# using this object encrypt and decrypt functions can be called
	return AES.new(key, AES.MODE_CBC, iv=iv)  
