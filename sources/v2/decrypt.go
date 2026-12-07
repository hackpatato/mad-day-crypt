package main

import (
	"bufio"
	"encoding/hex"
	"fmt"
	"math/big"
	"os"
	"strings"
)

// decrypts decrypts blocks encrypted with Rabin + nonce XOR + key XOR.
func decrypts(ciphertexts [][]byte, nonces [][]byte, p, q, N *big.Int, masterKey string) (string, error) {
	if len(ciphertexts) != len(nonces) {
		return "", fmt.Errorf("ciphertext and nonce count mismatch: %d vs %d", len(ciphertexts), len(nonces))
	}
	keyBytes := []byte(masterKey)

	var plaintext []byte
	for i := range ciphertexts {
		ct := ciphertexts[i]
		nonce := nonces[i]

		c := new(big.Int).SetBytes(ct)
		roots := rabinRoots(c, p, q, N)
		if roots == nil {
			return "", fmt.Errorf("block %d: no Rabin root found", i)
		}

		found := false
		for _, r := range roots {
			block, ok := undoXor(r, nonce, keyBytes)
			if !ok {
				continue
			}

			// PKCS#7 padding check
			padLen := int(block[15])
			if padLen < 1 || padLen > 16 {
				continue
			}
			valid := true
			for j := 16 - padLen; j < 16; j++ {
				if int(block[j]) != padLen {
					valid = false
					break
				}
			}
			if !valid {
				continue
			}

			plaintext = append(plaintext, block[:16-padLen]...)
			found = true
			break
		}

		if !found {
			return "", fmt.Errorf("block %d: no valid padding found", i)
		}
	}

	return string(plaintext), nil
}

// undoXor converts r to 16 bytes and reverses the key and nonce XOR operations.
func undoXor(r *big.Int, nonce, keyBytes []byte) ([]byte, bool) {
	rBytes := r.Bytes()
	if len(rBytes) > 16 {
		return nil, false // does not fit in 16 bytes, wrong root
	}
	block := make([]byte, 16)
	copy(block[16-len(rBytes):], rBytes)

	// Encryption applied: chunk ^ nonce, then ^ key.
	// XOR is commutative, so undoing in any order works.
	for j := 0; j < 16; j++ {
		block[j] ^= keyBytes[j]
	}
	for j := 0; j < 16; j++ {
		block[j] ^= nonce[j]
	}
	return block, true
}

// rabinRoots finds the 4 square roots of c modulo N = p*q using CRT.
func rabinRoots(c, p, q, N *big.Int) []*big.Int {
	cp := new(big.Int).Mod(c, p)
	cq := new(big.Int).Mod(c, q)

	// Go's built-in ModSqrt works because p and q are prime
	mp := new(big.Int).ModSqrt(cp, p)
	mq := new(big.Int).ModSqrt(cq, q)
	if mp == nil || mq == nil {
		return nil
	}

	pInv := new(big.Int).ModInverse(p, q)
	if pInv == nil {
		return nil
	}

	// CRT: m ≡ a (mod p), m ≡ b (mod q)
	crt := func(a, b *big.Int) *big.Int {
		diff := new(big.Int).Sub(b, a)
		diff.Mod(diff, q)
		h := new(big.Int).Mul(diff, pInv)
		h.Mod(h, q)
		m := new(big.Int).Mul(h, p)
		m.Add(m, a)
		m.Mod(m, N)
		return m
	}

	mpNeg := new(big.Int).Sub(p, mp)
	mqNeg := new(big.Int).Sub(q, mq)

	return []*big.Int{
		crt(mp, mq),
		crt(mp, mqNeg),
		crt(mpNeg, mq),
		crt(mpNeg, mqNeg),
	}
}

// decryptInteractive reads inputs from the user and runs decryption.
func decryptInteractive() {
	reader := bufio.NewReader(os.Stdin)

	fmt.Println("=== DECRYPT MODE ===")

	fmt.Print("MasterKey (16 bytes): ")
	keyLine, _ := reader.ReadString('\n')
	masterKey := strings.TrimRight(keyLine, "\r\n")
	if len(masterKey) != 16 {
		fmt.Printf("Key must be 16 bytes, you entered %d bytes\n", len(masterKey))
		return
	}

	fmt.Print("p (hex): ")
	pLine, _ := reader.ReadString('\n')
	p, ok := new(big.Int).SetString(strings.TrimSpace(pLine), 16)
	if !ok || p == nil || p.Sign() <= 0 {
		fmt.Println("Invalid p")
		return
	}

	fmt.Print("q (hex): ")
	qLine, _ := reader.ReadString('\n')
	q, ok := new(big.Int).SetString(strings.TrimSpace(qLine), 16)
	if !ok || q == nil || q.Sign() <= 0 {
		fmt.Println("Invalid q")
		return
	}

	N := new(big.Int).Mul(p, q)

	fmt.Print("Number of blocks: ")
	nLine, _ := reader.ReadString('\n')
	var numBlocks int
	if _, err := fmt.Sscanf(strings.TrimSpace(nLine), "%d", &numBlocks); err != nil || numBlocks < 1 {
		fmt.Println("Invalid block count")
		return
	}

	var ciphertexts [][]byte
	var nonces [][]byte

	for i := 0; i < numBlocks; i++ {
		fmt.Printf("\n--- Block %d ---\n", i)

		fmt.Print("nonce (32 hex chars, 16 bytes): ")
		nonceLine, _ := reader.ReadString('\n')
		nonce, err := hex.DecodeString(strings.TrimSpace(nonceLine))
		if err != nil || len(nonce) != 16 {
			fmt.Println("Invalid nonce (must be 16 bytes)")
			return
		}

		fmt.Print("ct (64 hex chars, 32 bytes): ")
		ctLine, _ := reader.ReadString('\n')
		ct, err := hex.DecodeString(strings.TrimSpace(ctLine))
		if err != nil || len(ct) != 32 {
			fmt.Println("Invalid ciphertext (must be 32 bytes)")
			return
		}

		nonces = append(nonces, nonce)
		ciphertexts = append(ciphertexts, ct)
	}

	plaintext, err := decrypts(ciphertexts, nonces, p, q, N, masterKey)
	if err != nil {
		fmt.Println("\nDecryption error:", err)
		return
	}

	fmt.Println("\n=== DECRYPTED TEXT ===")
	fmt.Println(plaintext)
}