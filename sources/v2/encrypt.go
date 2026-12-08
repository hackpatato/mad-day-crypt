package main

import (
	"bytes"
	"fmt"
	"math/big"
	"io"
	"crypto/rand"
)
type EncryptedBlock struct {
    Nonce      []byte   // 16 byte
    Ciphertext []byte   // 32 byte
}

func encrypts() {

	// get key
	fmt.Println("write your key. it must 16 byte")
	var MasterKey string
	fmt.Scanln(&MasterKey)
	if len(MasterKey) != 16 {
		fmt.Println("ı wanted 16 byte key and you write :", MasterKey)
		return 	
	}

    // get text
	fmt.Println("write your text")
	var MasterText string
	fmt.Scanln(&MasterText)
	if len(MasterText) == 0 {
		fmt.Println("you write nothing")
	}

	// covert into binary
	MasterKeyByte := []byte(MasterKey)
	MasterTextByte := []byte(MasterText)


	MasterTextByte = padder(MasterTextByte, 16)
	
	// parse MasterTextByte to 16 bytes
	var encryptedChunks [][]byte
	var blockNonces [][]byte    
	chunkSize := 16
	for i := 0; i< len(MasterTextByte); i += chunkSize {
		end := i + chunkSize
		chunk := MasterTextByte[i:end]
		nonce, err := RandomNonce(16)
		if err != nil {
			fmt.Println("Nonce error:", err)
			return
		}
		blockNonces = append(blockNonces, nonce)

		encryptedChunk := make([]byte, chunkSize)
		for j := 0; j < chunkSize; j++ {
			encryptedChunk[j] = chunk[j] ^ nonce[j]
		}
		encryptedChunks = append(encryptedChunks, encryptedChunk)


	}

	//
	var MasterEncryptedData [][]byte
	for _, chunk := range encryptedChunks {
		processedChunk := make([]byte, len(chunk))
		for j := 0 ; j < len(chunk); j++ {
			processedChunk[j] = chunk[j] ^ MasterKeyByte[j%len(MasterKeyByte)]
		}
		MasterEncryptedData = append(MasterEncryptedData, processedChunk)
	}




	// create prime number
	randomprime1, err := rand.Prime(rand.Reader, 65)
	if err != nil {
		fmt.Println("prime error", err)
		return
	}

	randomprime2, err := rand.Prime(rand.Reader, 64)
	if err != nil {
		fmt.Println("prime error", err)
		return
	}

	N := new(big.Int).Mul(randomprime1, randomprime2)
		var FinalEncrypted [][]byte
	for _, block := range MasterEncryptedData {
    m := new(big.Int).SetBytes(block)   // 16 byte → big.Int
    if m.Cmp(N) >= 0 {
        fmt.Println("HATA: blok N'den büyük, asalları büyüt")
        return
    }
    c := new(big.Int).Mul(m, m)         // c = m²
    c.Mod(c, N)                          // c = m² mod N
    out := make([]byte, 32)              // N ~130 bit, 32 byte bol
    c.FillBytes(out)                     // big-endian, sağa hizalı
    FinalEncrypted = append(FinalEncrypted, out)




fmt.Printf("MasterKey: %s\n", MasterKey)
fmt.Printf("p  (hex)            : %s\n", randomprime1.Text(16))
fmt.Printf("q  (hex)            : %s\n", randomprime2.Text(16))
fmt.Printf("N  (hex)            : %s\n", N.Text(16))
fmt.Println("--------------------------------------------------")
for i := 0; i < len(FinalEncrypted); i++ {
    fmt.Printf("Blok %d:\n", i)
    fmt.Printf("  nonce = %x\n", blockNonces[i])
    fmt.Printf("  ct    = %x\n", FinalEncrypted[i])
}
}





	

}
// padder
func padder(MasterTextByte []byte, chunkSize int) []byte {
	padding := chunkSize - (len(MasterTextByte) % chunkSize)
	padText := bytes.Repeat([]byte{byte(padding)}, padding)
	return append(MasterTextByte, padText...)
}
// prime number creator
func FindQuadraticResidues(N *big.Int) []*big.Int {
	residueSet := make(map[string]*big.Int)

	one := big.NewInt(1)
	x := big.NewInt(0)

	for x.Cmp(N) < 0 {
		square := new(big.Int).Mul(x, x)
		square.Mod(square, N)

		residueSet[square.String()] = new(big.Int).Set(square)

		x.Add(x, one)
	}

	var residues []*big.Int
	for _, val := range residueSet {
		residues = append(residues, val)
	}

	return residues
}
//nonce
func RandomNonce(size int) ([]byte, error) {
    b := make([]byte, size)
    if _, err := io.ReadFull(rand.Reader, b); err != nil {
        return nil, err
    }
    return b, nil

}

