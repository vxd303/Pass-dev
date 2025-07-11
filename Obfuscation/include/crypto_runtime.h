#ifndef CRYPTO_RUNTIME_H
#define CRYPTO_RUNTIME_H

#include <cstddef>
#include <cstdint>
#include <vector>

// 编译时使用的加密函数
// Encrypts data and produces a 16-byte authentication tag using
// XChaCha20-Poly1305.
void xchacha20_poly1305_encrypt(
    const std::vector<uint8_t> &key,
    const std::vector<uint8_t> &nonce, // Now 24 bytes for XChaCha20
    const std::vector<uint8_t> &aad,   // Associated Authenticated Data
    const std::vector<uint8_t> &plaintext, std::vector<uint8_t> &ciphertext,
    std::vector<uint8_t> &tag);



// 运行时使用的解密函数，提供给LLVM Pass生成的代码调用
// NOTE: This function MUST be marked with 'extern "C"' to have a predictable
// C-style name.
extern "C" {
// Decrypts data in-place if the tag is valid.
// Returns 1 on success, 0 on authentication failure.
// On failure, it terminates the program.
int __aead_xchacha20_poly1305_decrypt(
    uint8_t *ciphertext, // The ciphertext to be decrypted in-place
    size_t text_len, const uint8_t *aad, size_t aad_len, const uint8_t *key,
    const uint8_t *nonce, // Now 24 bytes for XChaCha20
    const uint8_t *tag);
}

#endif // CRYPTO_RUNTIME_H