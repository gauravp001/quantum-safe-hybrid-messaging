import time
import oqs
import os
from crypto_utils import generate_ecdh_keypair, derive_ecdh_shared_secret, derive_final_key, aes_gcm_encrypt, aes_gcm_decrypt

KEM_ALG = "ML-KEM-512"
SIG_ALG = "ML-DSA-44"
ITERATIONS = 100

def benchmark_crypto():
    print("  PQC SECURE MESSAGING BENCHMARK UTILITY")
    print("============================================================")
    print(f"KEM Algorithm:          {KEM_ALG}")
    print(f"Signature Algorithm:    {SIG_ALG}")
    print(f"Classical Algorithm:    ECDH (NIST P-256)")
    print(f"Symmetric Algorithm:    AES-256-GCM")
    print(f"Test Iterations:        {ITERATIONS}\n")

    # Get Sizes
    with oqs.KeyEncapsulation(KEM_ALG) as kem:
        kem_pk_size = kem.details.get('length_public_key', 800)
        kem_sk_size = kem.details.get('length_secret_key', 1632)
        kem_ct_size = kem.details.get('length_ciphertext', 768)
        kem_ss_size = kem.details.get('length_shared_secret', 32)
        
    with oqs.Signature(SIG_ALG) as sig:
        sig_pk_size = sig.details.get('length_public_key', 1312)
        sig_sig_size = sig.details.get('length_signature', 2420)

    print("[+] Running Key Generation benchmarks...")
    print(f"\n[Size Metrics (Bytes)]")
    print(f"- KEM Public Key Size:       {kem_pk_size}")
    print(f"- KEM Secret Key Size:       {kem_sk_size}")
    print(f"- Signature Public Key Size: {sig_pk_size}\n")
    
    print("[+] Running Kyber Encapsulation/Decapsulation benchmarks...")
    print(f"- KEM Ciphertext Size:       {kem_ct_size}")
    print(f"- Shared Secret Size:        {kem_ss_size}\n")
    
    print("[+] Running Dilithium Sign/Verify benchmarks...")
    print(f"- Signature Size:            {sig_sig_size}\n")
    
    print("[+] Running AES-256-GCM Data Plane benchmarks...")
    test_msg = b"This is a secret message to test AES-256-GCM performance !"
    print(f"- AES Ciphertext Size (input length={len(test_msg)}): {len(test_msg) + 28} bytes incl. Auth Tag and Nonce\n") # 12 byte nonce + 16 byte tag
    
    # Timing accumulation
    time_ecdh_keygen = 0
    time_kyber_keygen = 0
    time_dilithium_keygen = 0
    
    time_kyber_encap = 0
    time_kyber_decap = 0
    
    time_dilithium_sign = 0
    time_dilithium_verify = 0
    
    time_aes_encrypt = 0
    time_aes_decrypt = 0
    
    time_e2e_handshake = 0

    dummy_key = os.urandom(32)

    for i in range(ITERATIONS):
        # 1. ECDH KeyGen
        t0 = time.perf_counter()
        priv_c, pub_c_bytes = generate_ecdh_keypair()
        priv_s, pub_s_bytes = generate_ecdh_keypair()
        time_ecdh_keygen += (time.perf_counter() - t0) / 2 # average of both
        
        # 2. KeyGen Kyber
        with oqs.KeyEncapsulation(KEM_ALG) as kem:
            t0 = time.perf_counter()
            kem_pub = kem.generate_keypair()
            time_kyber_keygen += time.perf_counter() - t0
            
            # 3. KeyGen Dilithium 
            with oqs.Signature(SIG_ALG) as sig:
                t0 = time.perf_counter()
                sig_pub = sig.generate_keypair()
                time_dilithium_keygen += time.perf_counter() - t0
                
                # Full Simulated E2E Start (Server side processing)
                t_e2e_start = time.perf_counter()
                
                # Server deriving ECDH secret
                ecdh_secret = derive_ecdh_shared_secret(priv_s, pub_c_bytes)
                
                # Kyber Encap
                t0 = time.perf_counter()
                ciphertext, kyber_secret_s = kem.encap_secret(kem_pub)
                t_encap = time.perf_counter() - t0
                time_kyber_encap += t_encap
                
                # Dilithium Sign
                transcript = pub_c_bytes + pub_s_bytes + ciphertext
                t0 = time.perf_counter()
                signature = sig.sign(transcript)
                t_sign = time.perf_counter() - t0
                time_dilithium_sign += t_sign
                
                # --- Network Transmission Boundary ---
                # Client Verification
                t0 = time.perf_counter()
                is_valid = sig.verify(transcript, signature, sig_pub)
                t_verify = time.perf_counter() - t0
                time_dilithium_verify += t_verify
                
                # Kyber Decap
                t0 = time.perf_counter()
                kyber_secret_c = kem.decap_secret(ciphertext)
                t_decap = time.perf_counter() - t0
                time_kyber_decap += t_decap
                
                # Client ECDH Secret + Derivation
                ecdh_secret_c = derive_ecdh_shared_secret(priv_c, pub_s_bytes)
                final_session_key = derive_final_key(ecdh_secret_c, kyber_secret_c)
                
                # Full Simulated E2E End
                t_e2e_end = time.perf_counter()
                time_e2e_handshake += (t_e2e_end - t_e2e_start)

        # AES Encrypt/Decrypt
        t0 = time.perf_counter()
        nonce, ct = aes_gcm_encrypt(dummy_key, test_msg)
        time_aes_encrypt += time.perf_counter() - t0
        
        t0 = time.perf_counter()
        pt = aes_gcm_decrypt(dummy_key, nonce, ct)
        time_aes_decrypt += time.perf_counter() - t0

    # Calculate Averages (ms)
    avg_ecdh_keygen = (time_ecdh_keygen / ITERATIONS) * 1000
    avg_kyber_keygen = (time_kyber_keygen / ITERATIONS) * 1000
    avg_kyber_encap = (time_kyber_encap / ITERATIONS) * 1000
    avg_kyber_decap = (time_kyber_decap / ITERATIONS) * 1000
    
    avg_dil_keygen = (time_dilithium_keygen / ITERATIONS) * 1000
    avg_dil_sign = (time_dilithium_sign / ITERATIONS) * 1000
    avg_dil_verify = (time_dilithium_verify / ITERATIONS) * 1000
    
    avg_aes_enc = (time_aes_encrypt / ITERATIONS) * 1000
    avg_aes_dec = (time_aes_decrypt / ITERATIONS) * 1000
    
    avg_e2e = (time_e2e_handshake / ITERATIONS) * 1000

    print("============================================================")
    print("              PERFORMANCE RESULTS (Averages)")
    print("============================================================")
    print(f"ECDH Key Generation:     {avg_ecdh_keygen:.3f} ms")
    print(f"Kyber Key Generation:    {avg_kyber_keygen:.3f} ms")
    print(f"Kyber Encapsulation:     {avg_kyber_encap:.3f} ms")
    print(f"Kyber Decapsulation:     {avg_kyber_decap:.3f} ms")
    print("------------------------------------------------------------")
    print(f"Dilithium Key Generation:{avg_dil_keygen:.3f} ms")
    print(f"Dilithium Signing:       {avg_dil_sign:.3f} ms")
    print(f"Dilithium Verification:  {avg_dil_verify:.3f} ms")
    print("------------------------------------------------------------")
    print(f"AES-256-GCM Encryption:  {avg_aes_enc:.3f} ms")
    print(f"AES-256-GCM Decryption:  {avg_aes_dec:.3f} ms")
    print("------------------------------------------------------------")
    print(f"Simulated Hybrid E2E Handshake Latency: {avg_e2e:.3f} ms")
    print("  (Includes: Gen ECDH Shared Secret -> Kyber Encap -> Dilithium Sign ->")
    print("   Dilithium Verify -> Kyber Decap -> Derivation)")

if __name__ == "__main__":
    benchmark_crypto()
