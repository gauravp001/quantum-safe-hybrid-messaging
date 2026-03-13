import socket
import threading
from hybrid_handshake import perform_server_handshake, send_msg, recv_msg
from crypto_utils import aes_gcm_decrypt, aes_gcm_encrypt

HOST = '127.0.0.1'
PORT = 8443

def handle_client(conn, addr):
    print(f"[+] Connection accepted from {addr}")
    try:
        # 1. Perform Hybrid Key Exchange
        print("[*] Initiating hybrid handshake (ECDH + Kyber + Dilithium)...")
        session_key = perform_server_handshake(conn)
        print("[+] Handshake successful. Secure session established.")
        
        # 2. Start receiving thread
        def receive_messages():
            while True:
                try:
                    payload = recv_msg(conn)
                    if not payload:
                        print(f"[-] Client {addr} disconnected.")
                        break
                        
                    # Payload = Nonce (12 bytes) || Ciphertext
                    nonce = payload[:12]
                    ciphertext = payload[12:]
                    
                    # Decrypt Message
                    plaintext = aes_gcm_decrypt(session_key, nonce, ciphertext)
                    print(f"\n[Client]: {plaintext.decode('utf-8')}")
                except Exception as e:
                    print(f"[-] Receive error: {e}")
                    break
        
        threading.Thread(target=receive_messages, daemon=True).start()
        
        # 3. Message sending loop
        while True:
            msg = input()
            if msg.lower() == 'quit':
                break
            
            # Encrypt Message
            nonce, ciphertext = aes_gcm_encrypt(session_key, msg.encode('utf-8'))
            
            # Send Nonce + Ciphertext
            payload = nonce + ciphertext
            send_msg(conn, payload)
            
    except Exception as e:
         print(f"[-] Connection error: {e}")
    finally:
        conn.close()

if __name__ == "__main__":
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind((HOST, PORT))
        s.listen()
        print(f"[*] Server listening on {HOST}:{PORT}")
        
        while True:
            conn, addr = s.accept()
            threading.Thread(target=handle_client, args=(conn, addr), daemon=True).start()
