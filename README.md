# SNS Lab 1: Secure Multi-Client Communication with Symmetric Keys

This project implements a stateful cryptographic protocol for secure multi-client communication using symmetric key cryptography. The protocol features message authentication, replay protection, key ratcheting, and demonstrates resistance to common network attacks.

## Features

- **AES-128-CBC Encryption**: Manual PKCS#7 padding implementation
- **HMAC-SHA256 Authentication**: HMAC-before-decrypt with constant-time comparison
- **Stateful Protocol**: Phase-based FSM (INIT → ACTIVE → TERMINATED)
- **Key Ratcheting**: Direction-specific key evolution after successful verification
- **Replay Protection**: Per-direction round counters prevent message replay
- **Attack Resistance**: Detects and rejects replay, modification, reordering attacks
- **Multi-Client Support**: Server handles multiple concurrent clients with per-session state

## Requirements

- Python 3.7+
- PyCryptodome library
- Create a virtual environment

## Installation

```bash
# Install dependencies
pip install pycryptodome

# Verify installation
python3 -c "from Crypto.Cipher import AES; print('PyCryptodome installed successfully')"
```

## Project Structure

```
.
├── server.py           # Multi-client TCP server with FSM integration
├── client.py           # TCP client with handshake and data sending
├── crypto_utils.py     # Cryptographic primitives (AES, HMAC, padding)
├── protocol_fsm.py     # Protocol state machine and message handling
├── attacks.py          # Attack demonstration harness
├── README.md           
└── SECURITY.md         # Security analysis and threat model
```

## Usage

### Running the Server

Start the server on default port 5000:

```bash
python3 server.py
```

The server will:
- Accept multiple client connections
- Perform handshake with each client
- Aggregate numeric values from all clients per round
- Return aggregated totals to each client

### Running a Client

Start a client with specified parameters:

```bash
# Client 1 sending 5 rounds with value 100
python3 client.py --client-id 1 --value 100 --rounds 5

# Client 2 on custom host/port
python3 client.py --client-id 2 --value 200 --rounds 3 --host 192.168.1.100 --port 5000
```

Client arguments:
- `--host`: Server hostname (default: 127.0.0.1)
- `--port`: Server port (default: 5000)
- `--client-id`: Client identifier 1-3 (default: 1)
- `--value`: Base numeric value to send (default: 42)
- `--rounds`: Number of data rounds (default: 3)

### Running Multiple Clients

Open separate terminals:

```bash
# Terminal 1: Start server
python3 server.py

# Terminal 2: Client 1
python3 client.py --client-id 1 --value 100 --rounds 3

# Terminal 3: Client 2
python3 client.py --client-id 2 --value 200 --rounds 3
```

Each client will receive aggregated totals (e.g., round 1 aggregate = 100 + 200 = 300).

### Demonstrating Attacks

The `attacks.py` module demonstrates various attack scenarios by acting as a man-in-the-middle proxy between client and server.

#### Attack Setup

Three terminals are required:

```bash
# Terminal 1: Start the real server
python3 server.py

# Terminal 2: Start the MITM attack proxy (examples below)
python3 attacks.py <attack_type> [options]

# Terminal 3: Connect client to the proxy (not to the real server)
python3 client.py --client-id 1 --port 5001
```

#### Attack Commands

**Replay Attack** - Resends previously captured messages:
```bash
# Replay client-to-server messages (default)
python3 attacks.py replay --target c2s

# Replay server-to-client messages
python3 attacks.py replay --target s2c

# Replay messages in both directions
python3 attacks.py replay --target both
```

**Modify Attack** - Flips bits in messages to corrupt them:
```bash
# Modify client-to-server messages at byte offset 40
python3 attacks.py modify --target c2s --modify-offset 40

# Modify server-to-client messages at byte offset 50
python3 attacks.py modify --target s2c --modify-offset 50

# Modify all messages at offset 35
python3 attacks.py modify --target both --modify-offset 35
```

**Reorder Attack** - Buffers messages then delivers them in reversed order:
```bash
# Reorder client messages with window size of 2
python3 attacks.py reorder --target c2s --reorder-window 2

# Reorder server messages with window size of 3
python3 attacks.py reorder --target s2c --reorder-window 3

# Reorder all messages with larger window (more severe)
python3 attacks.py reorder --target both --reorder-window 4
```

**Store-and-Forward Reorder Attack** - More sophisticated reordering:
```bash
# Store and reorder client messages
python3 attacks.py reorder_store_forward --target c2s --reorder-window 3

# Store and reorder server messages
python3 attacks.py reorder_store_forward --target s2c --reorder-window 2
```

**Drop Attack** - Selectively drops messages:
```bash
# Drop every client-to-server message
python3 attacks.py drop --target c2s --drop-every 1

# Drop every 2nd server-to-client message
python3 attacks.py drop --target s2c --drop-every 2

# Drop every 3rd message in both directions
python3 attacks.py drop --target both --drop-every 3
```

**Reflect Attack** - Sends messages back to the sender:
```bash
# Reflect client messages back to client
python3 attacks.py reflect --target c2s

# Reflect server messages back to server
python3 attacks.py reflect --target s2c

# Reflect all messages
python3 attacks.py reflect --target both
```

#### Attack Parameters

- `--target`: Which direction to attack
  - `c2s`: Attack client-to-server messages only
  - `s2c`: Attack server-to-client messages only
  - `both`: Attack messages in both directions
  
- `--reorder-window N`: Number of messages to buffer before reversing (default: 2)
  - Larger windows create more severe reordering
  - Example: window=3 buffers messages 1,2,3 then sends 3,2,1
  
- `--modify-offset N`: Byte position to flip in message (default: 40)
  - Offset 0-54: Modifies header fields
  - Offset 55+: Modifies ciphertext or HMAC
  
- `--drop-every N`: Drop every Nth targeted message (default: 1)
  - 1: Drop all targeted messages
  - 2: Drop every other message
  - 3: Drop every third message

- `--listen-port`: Proxy listening port (default: 5001)
- `--server-port`: Real server port (default: 5000)

#### Expected Behavior

All attacks should be **detected and rejected** by the protocol:
- **Replay**: Rejected due to round counter mismatch
- **Modify**: Rejected due to HMAC verification failure
- **Reorder**: Rejected due to round counter enforcement
- **Drop**: Client/server timeout or incomplete handshake
- **Reflect**: Rejected due to direction field validation

Session terminates immediately upon detection of any attack.

## Protocol Flow

### Handshake Phase (INIT → ACTIVE)

1. **Client → Server**: `CLIENT_HELLO` with 16-byte nonce
2. **Server → Client**: `SERVER_CHALLENGE` with 16-byte challenge + status

### Data Exchange Phase (ACTIVE)

3. **Client → Server**: `CLIENT_DATA` with nonce + numeric value
4. **Server → Client**: `SERVER_AGGR_RESPONSE` with aggregated total + status

Steps 3-4 repeat for multiple rounds.

### Termination Phase (ACTIVE → TERMINATED)

5. Either side sends `TERMINATE` opcode
6. Session state transitions to TERMINATED (permanent)

## Message Format

All messages follow this structure (55+ bytes):

```
| Opcode (1) | Client ID (1) | Round (4) | Direction (1) | IV (16) | Ciphertext (variable) | HMAC (32) |
```

- **Opcode**: Message type (CLIENT_HELLO=10, SERVER_CHALLENGE=20, etc.)
- **Client ID**: 1-3 for clients, 0 for server
- **Round**: Current round number (big-endian uint32)
- **Direction**: CLIENT_TO_SERVER=1 or SERVER_TO_CLIENT=2
- **IV**: Random 16-byte initialization vector
- **Ciphertext**: AES-128-CBC encrypted payload
- **HMAC**: HMAC-SHA256 over all preceding fields

## Master Keys

Hardcoded for demonstration purpose

```python
MASTER_KEYS = {
    1: b"client1_master16",  # Client 1 (16 bytes)
    2: b"client2_master16",  # Client 2 (16 bytes)
    3: b"client3_master16",  # Client 3 (16 bytes)
}
```

## Key Derivation

Master key derives initial keys:

```
C2S_Enc_0 = SHA256(K || "C2S-ENC")[:16]
C2S_Mac_0 = SHA256(K || "C2S-MAC")
S2C_Enc_0 = SHA256(K || "S2C-ENC")[:16]
S2C_Mac_0 = SHA256(K || "S2C-MAC")
```

Keys ratchet after each successful message verification:

```
C2S_Enc_{R+1} = SHA256(C2S_Enc_R || Ciphertext_R || IV_R)[:16]
C2S_Mac_{R+1} = SHA256(C2S_Mac_R || Nonce_R)
S2C_Enc_{R+1} = SHA256(S2C_Enc_R || Plaintext_R)[:16]
S2C_Mac_{R+1} = SHA256(S2C_Mac_R || StatusCode_R)
```

## Security Features

- **HMAC-before-Decrypt**: Prevents padding oracle attacks
- **Constant-Time Comparison**: Uses `hmac.compare_digest()` to prevent timing attacks
- **Round Enforcement**: Rejects messages with incorrect round numbers
- **Key Ratcheting**: Forward secrecy - compromised keys don't reveal past messages
- **Session Termination**: Any verification failure permanently terminates session
- **Direction Validation**: Prevents message reflection attacks

See [SECURITY.md](SECURITY.md) for detailed threat model and mitigation analysis.
