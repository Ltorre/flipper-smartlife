package protocol

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/md5"
	"encoding/hex"
	"fmt"
)

// AESEncryptECB encrypts data using AES-128-ECB
func AESEncryptECB(plaintext, key []byte) ([]byte, error) {
	// Ensure key is 16 bytes
	if len(key) != 16 {
		return nil, fmt.Errorf("key must be 16 bytes, got %d", len(key))
	}

	// PKCS7 padding
	padding := aes.BlockSize - len(plaintext)%aes.BlockSize
	padtext := make([]byte, len(plaintext)+padding)
	copy(padtext, plaintext)
	for i := len(plaintext); i < len(padtext); i++ {
		padtext[i] = byte(padding)
	}

	// Create cipher
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	// ECB encryption (encrypt each block independently)
	ciphertext := make([]byte, len(padtext))
	for i := 0; i < len(padtext); i += aes.BlockSize {
		block.Encrypt(ciphertext[i:i+aes.BlockSize], padtext[i:i+aes.BlockSize])
	}

	return ciphertext, nil
}

// AESDecryptECB decrypts data using AES-128-ECB
func AESDecryptECB(ciphertext, key []byte) ([]byte, error) {
	if len(key) != 16 {
		return nil, fmt.Errorf("key must be 16 bytes, got %d", len(key))
	}

	if len(ciphertext)%aes.BlockSize != 0 {
		return nil, fmt.Errorf("ciphertext is not a multiple of block size")
	}

	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	// ECB decryption
	plaintext := make([]byte, len(ciphertext))
	for i := 0; i < len(ciphertext); i += aes.BlockSize {
		block.Decrypt(plaintext[i:i+aes.BlockSize], ciphertext[i:i+aes.BlockSize])
	}

	// Remove PKCS7 padding
	if len(plaintext) > 0 {
		padding := int(plaintext[len(plaintext)-1])
		if padding > 0 && padding <= aes.BlockSize {
			plaintext = plaintext[:len(plaintext)-padding]
		}
	}

	return plaintext, nil
}

// AESEncryptGCM encrypts data using AES-128-GCM (for protocol 3.3+)
func AESEncryptGCM(plaintext, key, nonce []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	ciphertext := aesgcm.Seal(nil, nonce, plaintext, nil)
	return ciphertext, nil
}

// AESDecryptGCM decrypts data using AES-128-GCM
func AESDecryptGCM(ciphertext, key, nonce []byte) ([]byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}

	aesgcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	plaintext, err := aesgcm.Open(nil, nonce, ciphertext, nil)
	if err != nil {
		return nil, err
	}

	return plaintext, nil
}

// MD5LocalKey generates MD5 hash of local key
func MD5LocalKey(input string) []byte {
	hash := md5.Sum([]byte(input))
	return hash[:]
}

// DeriveKeyVariant1 derives key using DeviceID + LocalKey
func DeriveKeyVariant1(devID, localKey string) []byte {
	return MD5LocalKey(devID + localKey)
}

// DeriveKeyVariant2 derives key using LocalKey + DeviceID
func DeriveKeyVariant2(localKey, devID string) []byte {
	return MD5LocalKey(localKey + devID)
}

// DeriveKeyVariant3 derives key using just DeviceID
func DeriveKeyVariant3(devID string) []byte {
	return MD5LocalKey(devID)
}

// ParseHexKey parses a hex-encoded key string
func ParseHexKey(keyHex string) ([]byte, error) {
	key, err := hex.DecodeString(keyHex)
	if err != nil {
		return nil, fmt.Errorf("invalid hex key: %w", err)
	}
	if len(key) != 16 {
		return nil, fmt.Errorf("key must be 16 bytes, got %d", len(key))
	}
	return key, nil
}
