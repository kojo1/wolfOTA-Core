/* entropy for wolfSSL's Hash-DRBG on the board (included into every wolfSSL
 * compilation unit by the SDK build): seeded from the secure side with
 * psa_generate_random() (board.c) */
#ifndef O4D_RAND_H
#define O4D_RAND_H
int o4d_rand_seed(unsigned char* out, unsigned int sz);
#endif
