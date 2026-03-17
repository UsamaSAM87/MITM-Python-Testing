#!/usr/bin/env python3
"""
Meet-in-the-Middle Attack on TC03 Cipher
Exercise 1.7 - Symmetric Cryptography

Student: Mohsin Khalid (e12443164@student.tuwien.ac.at)
Date: March 2026

TC03 is a 16-round Feistel cipher with:
- Block size: 8 bits (4-bit left + 4-bit right)
- Key size: 64 bits (16 round keys of 4 bits each)
- Round function: F(x) = ((x<<1) & (x<<2)) ^ x

Attack strategy:
1. Split the cipher at round 8 (first 8 rounds, last 8 rounds)
2. Forward phase: Try all 2^32 possibilities for first 8 rounds, store middle values
3. Backward phase: Try all 2^32 possibilities for last 8 rounds, match middle values
4. Verify candidates with multiple plaintext-ciphertext pairs
"""

import sys
from collections import defaultdict
import time

# TC03 cipher functions
def rotate_left(word, n, word_size=4):
    """Rotate left operation on word_size bits"""
    mask = (1 << word_size) - 1
    return ((word << n) & mask) | ((word >> (word_size - n)) & mask)

def rotate_right(word, n, word_size=4):
    """Rotate right operation on word_size bits"""
    mask = (1 << word_size) - 1
    return ((word >> n) & mask) | ((word << (word_size - n)) & mask)

def F(word):
    """TC03 round function F"""
    return (rotate_left(word, 2) & rotate_left(word, 1)) ^ word

def round_function(left, right, key):
    """One Feistel round: (new_left, new_right) = (F(left) ^ right ^ key, left)"""
    return ((F(left) ^ right ^ key), left)

def encrypt_rounds(word, key, num_rounds):
    """
    Encrypt only first num_rounds rounds
    Used for forward computation in MitM
    """
    left = (word >> 4) & 0xF
    right = word & 0xF
    current_key = key
    
    for i in range(num_rounds):
        round_key = current_key & 0xF
        new_left = F(left) ^ right ^ round_key
        new_right = left
        left, right = new_left, new_right
        # Rotate key right by 4 bits for next round
        current_key = ((current_key >> 4) | ((current_key & 0xF) << 60))
    
    return (left << 4) | right

def decrypt_rounds_from_end(word, key, rounds_from_end):
    """
    Decrypt last rounds_from_end rounds (going backwards)
    Used for backward computation in MitM
    """
    # Wind the key to the starting round (round 16 - rounds_from_end)
    current_key = key
    for i in range(16 - rounds_from_end):
        current_key = ((current_key >> 4) | ((current_key & 0xF) << 60))
    
    left = word & 0xF
    right = (word >> 4) & 0xF
    
    # Go backwards through the rounds
    for i in range(rounds_from_end):
        round_key = current_key & 0xF
        
        # Inverse of Feistel round
        new_right = left
        new_left = right ^ F(left) ^ round_key
        left, right = new_left, new_right
        
        # Move to previous round (rotate left to go backwards)
        current_key = ((current_key << 4) | (current_key >> 60)) & ((1 << 64) - 1)
    
    return (left << 4) | right

def full_encrypt(word, key):
    """Full 16-round encryption for verification"""
    left = (word >> 4) & 0xF
    right = word & 0xF
    current_key = key
    
    for i in range(16):
        round_key = current_key & 0xF
        new_left = F(left) ^ right ^ round_key
        new_right = left
        left, right = new_left, new_right
        current_key = ((current_key >> 4) | ((current_key & 0xF) << 60))
    
    return (left << 4) | right

def load_data(filename):
    """Load 80 plaintext-ciphertext pairs from file"""
    plaintexts = []
    ciphertexts = []
    try:
        with open(filename, 'r') as f:
            for line_num, line in enumerate(f, 1):
                line = line.strip()
                if line:
                    parts = line.split()
                    if len(parts) != 2:
                        print(f"Warning: Line {line_num} has {len(parts)} parts, expected 2")
                        continue
                    pt, ct = parts
                    plaintexts.append(int(pt, 16))
                    ciphertexts.append(int(ct, 16))
        
        print(f"Loaded {len(plaintexts)} plaintext-ciphertext pairs")
        return plaintexts, ciphertexts
    
    except FileNotFoundError:
        print(f"Error: File '{filename}' not found.")
        print("Please create this file with your 80 plaintext-ciphertext pairs.")
        print("Each line format: XX YY (hex values)")
        sys.exit(1)
    except ValueError as e:
        print(f"Error parsing file: {e}")
        print("Make sure each line contains two hex values (e.g., '39 BA')")
        sys.exit(1)

def mitm_attack(plaintexts, ciphertexts):
    """
    Meet-in-the-Middle attack on TC03
    Split at round 8: first 8 rounds, last 8 rounds
    
    Time complexity: O(2^32) operations
    Memory complexity: O(2^32) entries (stored in 256 buckets)
    """
    print("\n" + "="*60)
    print("MEET-IN-THE-MIDDLE ATTACK ON TC03")
    print("="*60)
    
    # Use first pair for the main attack
    pt = plaintexts[0]
    ct = ciphertexts[0]
    print(f"\nUsing first pair: {pt:02X} -> {ct:02X}")
    
    # Dictionary: middle_value (8 bits) -> list of first half keys (32 bits)
    # Since middle is 8 bits, we only need 256 buckets
    forward_table = defaultdict(list)
    
    # PHASE 1: Forward computation (first 8 rounds)
    print("\n[PHASE 1] Building forward lookup table...")
    print("Trying all 2^32 possibilities for first 8 round keys")
    print("Progress updates every 10 million keys:")
    
    start_time = time.time()
    total_first = 2**32
    batch_size = 10_000_000
    
    for start in range(0, total_first, batch_size):
        end = min(start + batch_size, total_first)
        batch_start_time = time.time()
        
        # Process this batch of keys
        for key_first in range(start, end):
            # First 32 bits of the 64-bit key
            middle = encrypt_rounds(pt, key_first, 8)
            forward_table[middle].append(key_first)
        
        # Progress report
        elapsed = time.time() - start_time
        percent = (end / total_first) * 100
        keys_per_sec = end / elapsed if elapsed > 0 else 0
        
        print(f"  Progress: {end:,} / 4,294,967,296 keys ({percent:.2f}%)")
        print(f"  Speed: {keys_per_sec:,.0f} keys/sec")
        print(f"  Time elapsed: {elapsed/60:.1f} minutes")
        
        # Show bucket statistics occasionally
        if end % 100_000_000 == 0:
            # Show distribution of middle values
            bucket_sizes = [len(v) for v in forward_table.values()]
            if bucket_sizes:
                avg_bucket = sum(bucket_sizes) / len(forward_table)
                print(f"  Buckets filled: {len(forward_table)}/256")
                print(f"  Avg candidates per bucket: {avg_bucket:.2f}")
    
    phase1_time = time.time() - start_time
    total_entries = sum(len(v) for v in forward_table.values())
    print(f"\n[PHASE 1 COMPLETE]")
    print(f"  Time: {phase1_time/60:.1f} minutes")
    print(f"  Total entries stored: {total_entries:,}")
    print(f"  Average candidates per middle value: {total_entries/256:.2f}")
    
    # PHASE 2: Backward computation and matching
    print("\n[PHASE 2] Matching with backward computation...")
    print("Trying all 2^32 possibilities for last 8 round keys")
    
    start_time = time.time()
    total_second = 2**32
    
    for key_second in range(0, total_second, batch_size):
        end_second = min(key_second + batch_size, total_second)
        batch_start_time = time.time()
        
        for ks in range(key_second, end_second):
            # Last 32 bits of the 64-bit key (in upper bits)
            key_64 = ks << 32
            middle = decrypt_rounds_from_end(ct, key_64, 8)
            
            # Check for matches
            if middle in forward_table:
                # Found potential matches
                for kf in forward_table[middle]:
                    # Combine to form full 64-bit key
                    full_key = kf | (ks << 32)
                    
                    # Quick verification with first 5 pairs
                    valid = True
                    for i in range(min(5, len(plaintexts))):
                        if full_encrypt(plaintexts[i], full_key) != ciphertexts[i]:
                            valid = False
                            break
                    
                    if valid:
                        # Full verification with ALL 80 pairs
                        print(f"\n  Found candidate key: {full_key:016X}")
                        print("  Verifying with all 80 pairs...")
                        
                        valid_all = True
                        for i in range(len(plaintexts)):
                            if full_encrypt(plaintexts[i], full_key) != ciphertexts[i]:
                                valid_all = False
                                break
                        
                        if valid_all:
                            print(f"  ✓ ALL 80 pairs verified!")
                            return full_key
        
        # Progress report for phase 2
        elapsed = time.time() - start_time
        percent = (end_second / total_second) * 100
        keys_per_sec = end_second / elapsed if elapsed > 0 else 0
        
        print(f"  Matching progress: {end_second:,} / 4,294,967,296 keys ({percent:.2f}%)")
        print(f"  Speed: {keys_per_sec:,.0f} keys/sec")
    
    return None

def main():
    """Main function"""
    print("="*60)
    print("TC03 MEET-IN-THE-MIDDLE ATTACK")
    print("="*60)
    print("\nStudent: Mohsin Khalid (e12443164@student.tuwien.ac.at)")
    print("Exercise 1.7 - Symmetric Cryptography")
    
    # Load the data
    filename = "data.txt"
    plaintexts, ciphertexts = load_data(filename)
    
    # Display first few pairs
    print("\nFirst 5 plaintext-ciphertext pairs:")
    for i in range(min(5, len(plaintexts))):
        print(f"  {i+1}: {plaintexts[i]:02X} -> {ciphertexts[i]:02X}")
    
    # Check for duplicates (common in the data)
    pairs = list(zip(plaintexts, ciphertexts))
    unique_pairs = set(pairs)
    if len(pairs) != len(unique_pairs):
        print(f"\nNote: There are {len(pairs) - len(unique_pairs)} duplicate pairs in the data")
    
    # Run the attack
    found_key = mitm_attack(plaintexts, ciphertexts)
    
    # Results
    print("\n" + "="*60)
    print("RESULTS")
    print("="*60)
    
    if found_key:
        print(f"\nSUCCESS! 64-bit key found: {found_key:016X}")
        print("\nThis key successfully encrypts ALL 80 plaintexts to their ciphertexts.")
        print("\nSubmit this key on the challenge website:")
        print(f"   Key: {found_key:016X}")
    else:
        print("\nAttack did not find the key.")
        print("Possible reasons:")
        print("  - The split point (round 8) might not be optimal")
        print("  - Need to try a different split (e.g., round 7 or 9)")
        print("  - The attack needs to run longer (this is a time-consuming process)")
    
    print("\n" + "="*60)

if __name__ == "__main__":
    main()