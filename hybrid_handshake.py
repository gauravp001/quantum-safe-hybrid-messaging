import struct
import oqs
from crypto_utils import generate_ecdh_keypair, derive_ecdh_shared_secret, derive_final_key

# Standard ML-KEM-512 (Kyber) for Key Encapsulation
KEM_ALG = "ML-KEM-512" 
# Standard ML-DSA-44 (Dilithium) for Digital Signatures
SIG_ALG = "ML-DSA-44"

def send_msg(sock, msg: bytes):
    """ Helper to send length-prefixed protocol messages """
    msg_len = struct.pack("!I", len(msg))
    sock.sendall(msg_len + msg)

def recv_msg(sock) -> bytes:
    """ Helper to receive length-prefixed protocol messages """
    raw_msglen = _recvall(sock, 4)
    if not raw_msglen:
        return b""
    msglen = struct.unpack("!I", raw_msglen)[0]
    return _recvall(sock, msglen)

def _recvall(sock, n):
    """ Helper to ensure exactly n bytes are received """
    data = bytearray()
    while len(data) < n:
        packet = sock.recv(n - len(data))
        if not packet:
            return b""
        data.extend(packet)
    return bytes(data)

def perform_client_handshake(sock) -> bytes:
    """
    Initiator (Client) side of the Hybrid Key Exchange handshake.
    Returns: The final AES session key.
    """
    # 1. Generate client ECDH Keypair
    client_ecdh_priv, client_ecdh_pub_bytes = generate_ecdh_keypair()

    # 2. Generate client ML-KEM-512 (Kyber) Keypair
    with oqs.KeyEncapsulation(KEM_ALG) as client_kem:
        client_kem_pub = client_kem.generate_keypair()
        
        # --- SEND INITIATOR PUBLIC KEYS ---
        # Payload format: len(ecdh_pub) [4 bytes] || ecdh_pub || kem_pub (len derived by remaining bytes)
        payload_1 = struct.pack("!I", len(client_ecdh_pub_bytes)) + client_ecdh_pub_bytes + client_kem_pub
        send_msg(sock, payload_1)

        # --- RECV RESPONDER PAYLOAD ---
        # Wait for server's ECDH pub, Kyber ciphertext, and its static ML-DSA signature
        payload_2 = recv_msg(sock)
        if not payload_2:
            raise ConnectionError("Server disconnected during handshake.")

        # Payload format: 
        # len(srv_ecdh_pub) [4 bytes] || srv_ecdh_pub || len(ciphertext) [4 bytes] || ciphertext || len(sig) [4 bytes] || signature || srv_sig_pub_key
        offset = 0
        srv_ecdh_pub_len = struct.unpack("!I", payload_2[offset:offset+4])[0]
        offset += 4
        srv_ecdh_pub_bytes = payload_2[offset:offset+srv_ecdh_pub_len]
        offset += srv_ecdh_pub_len
        
        ciphertext_len = struct.unpack("!I", payload_2[offset:offset+4])[0]
        offset += 4
        ciphertext = payload_2[offset:offset+ciphertext_len]
        offset += ciphertext_len
        
        sig_len = struct.unpack("!I", payload_2[offset:offset+4])[0]
        offset += 4
        signature = payload_2[offset:offset+sig_len]
        offset += sig_len
        
        srv_sig_pub_key = payload_2[offset:] # Remaining is the public signing key


        # 3. Verify Server Signature using ML-DSA-44 (Dilithium)
        # The server signs: client_ecdh_pub_bytes + srv_ecdh_pub_bytes + ciphertext
        transcript = client_ecdh_pub_bytes + srv_ecdh_pub_bytes + ciphertext
        with oqs.Signature(SIG_ALG) as verifier:
            is_valid = verifier.verify(transcript, signature, srv_sig_pub_key)
            if not is_valid:
                raise ValueError("Digital Signature Verification Failed! Connection aborted to prevent MITM.")

        # 4. Derive ECDH Secret
        ecdh_secret = derive_ecdh_shared_secret(client_ecdh_priv, srv_ecdh_pub_bytes)

        # 5. Decapsulate Kyber Ciphertext to get PQ Secret
        kyber_secret = client_kem.decap_secret(ciphertext)

        # 6. Combine for Final Session Key
        final_key = derive_final_key(ecdh_secret, kyber_secret)
        
        # Handshake complete signal from server
        ack = recv_msg(sock)
        if ack != b"HANDSHAKE_OK":
             raise ConnectionError("Handshake failure protocol sync error.")
             
        # Send ack back
        send_msg(sock, b"HANDSHAKE_OK")

        return final_key


def perform_server_handshake(sock) -> bytes:
    """
    Responder (Server) side of the Hybrid Key Exchange handshake.
    Returns: The final AES session key.
    """
    # Create static authentication keys internally for testing purposes.
    # In a real deployed application, the server's static pubkey would be 
    # distributed securely beforehand via certificates.
    with oqs.Signature(SIG_ALG) as signer:
        srv_sig_pub_key = signer.generate_keypair()

        # --- RECV INITIATOR PUBLIC KEYS ---
        payload_1 = recv_msg(sock)
        if not payload_1:
            raise ConnectionError("Client disconnected during handshake.")

        # Parse client ECDH Pub and Kyber Pub
        client_ecdh_pub_len = struct.unpack("!I", payload_1[:4])[0]
        client_ecdh_pub_bytes = payload_1[4:4+client_ecdh_pub_len]
        client_kem_pub = payload_1[4+client_ecdh_pub_len:]

        # 1. Generate Server ECDH Keypair
        srv_ecdh_priv, srv_ecdh_pub_bytes = generate_ecdh_keypair()
        
        # 2. Derive Server ECDH Secret
        ecdh_secret = derive_ecdh_shared_secret(srv_ecdh_priv, client_ecdh_pub_bytes)

        # 3. Encapsulate Kyber Secret against Client Public Key
        with oqs.KeyEncapsulation(KEM_ALG) as server_kem:
            ciphertext, kyber_secret = server_kem.encap_secret(client_kem_pub)

        # 4. Sign the key exchange transcript
        # Transcript = client_ecdh_pub_bytes + srv_ecdh_pub_bytes + ciphertext
        transcript = client_ecdh_pub_bytes + srv_ecdh_pub_bytes + ciphertext
        signature = signer.sign(transcript)

        # --- SEND RESPONDER PAYLOAD ---
        # Payload format: 
        # len(srv_ecdh_pub) [4 bytes] || srv_ecdh_pub || len(ciphertext) [4 bytes] || ciphertext || len(sig) [4 bytes] || signature || srv_sig_pub_key
        payload_2 = (
            struct.pack("!I", len(srv_ecdh_pub_bytes)) + srv_ecdh_pub_bytes +
            struct.pack("!I", len(ciphertext)) + ciphertext +
            struct.pack("!I", len(signature)) + signature +
            srv_sig_pub_key
        )
        send_msg(sock, payload_2)

        # 5. Combine for Final Session Key
        final_key = derive_final_key(ecdh_secret, kyber_secret)
        
        # Send success acknowledgment
        send_msg(sock, b"HANDSHAKE_OK")
        
        # Recv success acknowledgment
        ack = recv_msg(sock)
        if ack != b"HANDSHAKE_OK":
            raise ConnectionError("Handshake failure protocol sync error.")
            
        return final_key
