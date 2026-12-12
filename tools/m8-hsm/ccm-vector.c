/*
 * Known-answer vectors for crypto::hsmwrap from an independent AES-CCM
 * (OpenSSL's EVP_aes_256_ccm): the YubiHSM 2 "Wrap Data" layout, a
 * 13-byte nonce, a 16-byte tag, no AAD.
 *   cc -o ccm-vector ccm-vector.c -lcrypto && ./ccm-vector
 * Prints key, nonce, plaintext and nonce || ciphertext || tag, in hex.
 */
#include <openssl/evp.h>
#include <stdio.h>

static void hex(const char *k, const unsigned char *b, int n)
{
	printf("%s ", k);
	for (int i = 0; i < n; i++)
		printf("%02x", b[i]);
	printf("\n");
}

static int vector(int ptlen)
{
	unsigned char key[32], nonce[13], pt[64], ct[64], tag[16];
	int len, i;
	EVP_CIPHER_CTX *c = EVP_CIPHER_CTX_new();

	for (i = 0; i < 32; i++)
		key[i] = (unsigned char)i;
	for (i = 0; i < 13; i++)
		nonce[i] = (unsigned char)(0x40 + i);
	for (i = 0; i < ptlen; i++)
		pt[i] = (unsigned char)(0x20 + i);
	if (c == NULL ||
	    !EVP_EncryptInit_ex(c, EVP_aes_256_ccm(), NULL, NULL, NULL) ||
	    !EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_CCM_SET_IVLEN, 13, NULL) ||
	    !EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_CCM_SET_TAG, 16, NULL) ||
	    !EVP_EncryptInit_ex(c, NULL, NULL, key, nonce) ||
	    !EVP_EncryptUpdate(c, NULL, &len, NULL, ptlen) ||
	    !EVP_EncryptUpdate(c, ct, &len, pt, ptlen) ||
	    !EVP_EncryptFinal_ex(c, ct + len, &len) ||
	    !EVP_CIPHER_CTX_ctrl(c, EVP_CTRL_CCM_GET_TAG, 16, tag))
		return 1;
	EVP_CIPHER_CTX_free(c);
	hex("key", key, 32);
	hex("nonce", nonce, 13);
	hex("pt", pt, ptlen);
	printf("wrapped ");
	for (i = 0; i < 13; i++)
		printf("%02x", nonce[i]);
	for (i = 0; i < ptlen; i++)
		printf("%02x", ct[i]);
	for (i = 0; i < 16; i++)
		printf("%02x", tag[i]);
	printf("\n");
	return 0;
}

int main(void)
{
	return vector(32) || vector(5);
}
