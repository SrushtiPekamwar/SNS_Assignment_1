# Secure Multi-Client Network Communication Protocol
## Complete Project Documentation & Security Analysis

---
## Executive Summary

This project implements a **stateful cryptographic protocol** designed for secure multi-client communication using **symmetric key cryptography**. The system demonstrates how to defend against network attacks while maintaining confidentiality, integrity, and authentication properties.

**Key Innovation**: The protocol uses **cryptographic ratcheting** combined with **direction-specific round counters** to achieve forward secrecy while preventing common network attacks like replay, modification, reordering, and reflection attacks.

---

### Project Files

| File | Purpose | Lines |
|------|---------|-------|
| `server.py` | Multi-client TCP server with FSM integration | 
| `client.py` | TCP client with handshake and data sending | 
| `crypto_utils.py` | AES, HMAC, SHA256, PKCS#7 padding | 
| `protocol_fsm.py` | State machine, message building/parsing, opcodes | 
| `attacks.py` | MITM proxy with 6 attack types |

---

# High-level system architecture 
![Alt text](https://drive.google.com/thumbnail?id=1gtevpeMRXSMIHUJmq9vis1YvfX3GmzI8&sz=w1000)

### Multi-client server architecture
![Alt text](https://drive.google.com/thumbnail?id=1a2uNLN4IEL6uOmwMuqcbQ8RArU3R6h_O&sz=w1000)

### Protocol flow
![Alt text](https://drive.google.com/thumbnail?id=13DX5DNsKnlSRwaDjaSH4_CopXp0cL33Q&sz=w1000)
![Alt text](https://drive.google.com/thumbnail?id=18g9YwXU7jCbtADYBjSWdpkT1mIPboem3&sz=w1000)

### Finite state machine
![Alt text](https://drive.google.com/thumbnail?id=1f1o4lq7h2xVHsV4d89OR-vZQxpzlDaGJ&sz=w1000)

### Message Structure
![Alt text](https://drive.google.com/thumbnail?id=1hunp8khXrAmXY5_NS7G-H_jTHSwHZujT&sz=w1000)

### Key racheting
**Initial Key Generation:**

```
Master Key (16 bytes)
    │
    ├─► SHA256(Master_Key || "C2S-ENC")     = C2S_Enc_0[0:16]
    ├─► SHA256(Master_Key || "C2S-MAC")     = C2S_Mac_0 (all 32 bytes)
    ├─► SHA256(Master_Key || "S2C-ENC")     = S2C_Enc_0[0:16]
    └─► SHA256(Master_Key || "S2C-MAC")     = S2C_Mac_0 (all 32 bytes)

Result: 4 independent keys for initialization
```

![Alt text](https://drive.google.com/thumbnail?id=18g17k5kfuy61cOYbqa_Nvj7EnWQJt86Z&sz=w1000)

### Padding 
![Alt text](https://drive.google.com/thumbnail?id=1ddoZbMSiUt1JYxKvOsqQJony8DGA8fxD&sz=w1000)

### Encryption
**We use AES-128 in CBC Mode because -**
- Each ciphertext block depends on all previous plaintexts
- Same plaintext encrypts differently with random IV
- Prevents pattern analysis attacks

![Alt text](https://drive.google.com/thumbnail?id=1stIsKIhNXK-xXQEdWKF8T-n9QzFWu9ic&sz=w1000)

### Decryption
![Alt text](https://drive.google.com/thumbnail?id=1IYl8YXtTloRoGRNSrIvbrS6Fs3IMNUvk&sz=w1000)

---

## Threat Model

![Alt text](https://drive.google.com/thumbnail?id=1St0dLi6OJMwqsZT4vgbBN7fRlDLUANk_&sz=w1000)

### Adversary Profile

We assume an **active network adversary** (Man-in-the-Middle) with comprehensive capabilities:

#### **Adversary Capabilities**
| Capability | Description | Impact |
|---|---|---|
| **Eavesdropping** | Observe all network traffic | Passive threat to confidentiality |
| **Message Capture** | Store any message for later use | Enables replay attacks |
| **Message Injection** | Send arbitrary messages | Can attempt to inject malicious data |
| **Message Modification** | Alter message contents in transit | Threats to integrity |
| **Message Dropping** | Selectively drop packets | Can cause desynchronization |
| **Message Reordering** | Delay or reorder delivery | Attempts to break ordering guarantees |
| **Message Reflection** | Send captured messages back | Cross-direction attack vector |

#### **Adversary Limitations**
The adversary **CANNOT**:
- Break AES-128 encryption (128-bit security)
- Forge HMAC-SHA256 without the key (256-bit security)
- Access client/server memory or storage
- Perform chosen-plaintext attacks beyond what protocol allows
- Compromise master keys (assumed secure distribution)

---

## Attack Scenarios & Defenses

### Attack 1: Message Replay

![Alt text](https://drive.google.com/thumbnail?id=1biKixiL3O6YWrpCuhEE0eQJTg_N2IHfx&sz=w1000)

---

### Attack 2: Message Modification

![Alt text](https://drive.google.com/thumbnail?id=1m5RANLmpBfLc-w41oPLeq4abBl_RT99b&sz=w1000)

#### **Attack Outcome: PREVENTED**
- Modified ciphertext detected before decryption
- HMAC mismatch terminates session
- No "padding oracle" leak (never decrypt invalid HMAC)
- No timing attack possible (constant-time comparison)

---

### Attack 3: Message Dropping (Desynchronization)

![Alt text](https://drive.google.com/thumbnail?id=1P4kbr5Jvl3ZFYbWdplCV7gqKU9lR7-4N&sz=w1000)

#### **Attack Outcome: PREVENTED**
- Drop causes round mismatch
- Session terminates before next message
- Cannot recover from drop
- Prevention is complete

---

### Attack 4: Message Reordering

![Alt text](https://drive.google.com/thumbnail?id=1NpqGyAFtTAx2149A8h0hCFV-dgGdtujq&sz=w1000)

#### **Attack Outcome: PREVENTED**
- Out-of-order message rejected
- Session terminated
- Complete prevention

---

### Attack 5: Message Reordering (store and forward)

![Alt text](https://drive.google.com/thumbnail?id=1rJiCi5oPA5MuqFboKrcj2PMiGq8YLWcF&sz=w1000)

#### **Attack Outcome: PREVENTED**
- Out-of-order message rejected
- Session terminated
- Complete prevention

---

### Attack 6: Message Reflection

![Alt text](https://drive.google.com/thumbnail?id=1kLFaA6x8CEOkQq6bex16Nhy6LG9VwaFl&sz=w1000)

#### **Attack Outcome: PREVENTED**
- Direction field checked first
- If bypassed, HMAC fails (wrong key)
- Either way, session terminates
- Defense-in-depth approach

---

## Security Mechanisms

### Mechanism 1: HMAC-Before-Decrypt (Encrypt-Then-MAC)

If a system decrypts a message before verifying its authenticity, it becomes vulnerable to **padding oracle attacks**. In such a design, an attacker can modify the ciphertext and observe how the receiver reacts. If the receiver attempts decryption first and produces different errors for invalid padding versus invalid authentication, the attacker gains information about whether the padding was correct. By repeatedly modifying ciphertext bytes and observing these responses, an attacker can gradually recover information about the plaintext.

To prevent this, the protocol follows an **Encrypt-Then-MAC** design, where the HMAC is verified before any decryption occurs. Upon receiving a message, the receiver first recomputes the HMAC over the header and ciphertext and compares it to the received MAC. If the MAC does not match, the message is immediately rejected and decryption is never attempted.

This approach completely eliminates padding oracle attacks because modified ciphertexts are rejected solely based on HMAC verification. Since decryption and padding checks are never reached for unauthenticated messages, the attacker gains no information about padding validity or plaintext structure.

### Mechanism 2: Key Ratcheting (Forward Secrecy)

If the same encryption and MAC keys are reused for an entire session, a single key compromise completely breaks security. An attacker who obtains the key at any point can decrypt all past messages, the current message, and all future messages. This means there is no forward secrecy, and the entire session becomes compromised.

To prevent this, the protocol uses **cryptographic key ratcheting**, where encryption and MAC keys are updated after every successfully processed message. Each new key is derived using a one-way hash function (SHA-256) over the previous key and message-specific data. Because SHA-256 is one-way, a compromised key cannot be used to recover earlier keys.

As a result, if an attacker compromises the key at round *R*, they can only decrypt the current and future messages, but not any messages sent before round *R*. This significantly limits the damage of a key compromise. Compared to a non-ratcheting design, where a single leak exposes the entire session, key ratcheting ensures that past communication remains confidential.


### Mechanism 3: Direction-Specific Round Counters

The protocol maintains separate round counters for client-to-server and server-to-client messages instead of using a single global counter. This distinction is necessary because messages flow in both directions independently. With a single shared counter, a valid message in one direction could incorrectly invalidate a legitimate message in the opposite direction. By using per-direction counters, each side can correctly verify message freshness and ordering within its own flow. This design prevents cross-direction replay and reflection attacks, where an attacker might attempt to resend a message in the wrong direction or at an unexpected time.

### Mechanism 4: Permanent Session Termination

The protocol adopts a fail-secure design by permanently terminating a session upon any detected protocol violation, such as an invalid HMAC, unexpected round number, or invalid opcode. Instead of attempting to recover from errors, the session is immediately marked as terminated and all future messages are rejected. This prevents attackers from performing trial-and-error attacks to learn about the protocol’s behavior, avoids key desynchronization caused by processing invalid messages, and ensures a clear security boundary. Any abnormal behavior results in a clean shutdown, making attacks both ineffective and easily detectable through monitoring.

---

## Conclusion

This project demonstrates that **secure network communication requires careful integration of multiple cryptographic mechanisms**. No single defense is sufficient; instead, we use:

1. **Encryption (AES-128-CBC)** → Confidentiality
2. **Authentication (HMAC-SHA256)** → Integrity + Authenticity
3. **Replay Prevention (Round Counters)** → Freshness
4. **Key Evolution (Ratcheting)** → Forward Secrecy
5. **Strict Validation (Opcodes, Phases, Directions)** → Protocol Adherence
6. **Fail-Secure Design (Termination)** → Error Handling

---