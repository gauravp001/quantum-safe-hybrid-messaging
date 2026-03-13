import socket
import threading
from hybrid_handshake import perform_client_handshake, send_msg, recv_msg
from crypto_utils import aes_gcm_decrypt, aes_gcm_encrypt

HOST = '127.0.0.1'
PORT = 8443

def start_client():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        print(f"[*] Connecting to {HOST}:{PORT}...")
        try:
            s.connect((HOST, PORT))
        except ConnectionRefusedError:
            print(f"[-] Connection failed. Is the server running on {HOST}:{PORT}?")
            return

        print("[*] Initiating hybrid handshake (ECDH + Kyber + Dilithium)...")
        try:
            # 1. Perform Hybrid Key Exchange
            session_key = perform_client_handshake(s)
            print("[+] Handshake successful. Secure session established.")
            print("=========================================================")
            print("Type a message and press Enter to send. Type 'quit' to exit.")
            print("=========================================================\n")
            
            # 2. Start receiving thread
            def receive_messages():
                while True:
                    try:
                        payload = recv_msg(s)
                        if not payload:
                            print("\n[-] Server disconnected.")
                            # Exit the application gracefully
                            import os
                            os._exit(0)
                            
                        # Payload = Nonce (12 bytes) || Ciphertext
                        nonce = payload[:12]
                        ciphertext = payload[12:]
                        
                        # Decrypt Message
                        plaintext = aes_gcm_decrypt(session_key, nonce, ciphertext)
                        print(f"\r[Server]: {plaintext.decode('utf-8')}\n> ", end="")
                    except Exception as e:
                        print(f"\n[-] Receive error: {e}")
                        import os
                        os._exit(1)
            
            threading.Thread(target=receive_messages, daemon=True).start()
            
            # 3. Message sending loop
            while True:
                msg = input("> ")
                if not msg:
                    continue
                if msg.lower() == 'quit':
                    break
                
                # Encrypt Message
                nonce, ciphertext = aes_gcm_encrypt(session_key, msg.encode('utf-8'))
                
                # Send Nonce + Ciphertext
                payload = nonce + ciphertext
                send_msg(s, payload)
        except Exception as e:
            print(f"[-] Connection error: {e}")

if __name__ == "__main__":
    start_client()
