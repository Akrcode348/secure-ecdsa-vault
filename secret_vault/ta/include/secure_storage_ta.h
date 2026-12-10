/* SPDX-License-Identifier: BSD-2-Clause */

#ifndef __SECURE_STORAGE_H__
#define __SECURE_STORAGE_H__

/* UUID of the trusted application */
#define TA_SECRET_VAULT_UUID \
{ 0xdeadbeef, 0x1234, 0x5678, \
  { 0x90, 0xab, 0xcd, 0xef, 0x12, 0x34, 0x56, 0x78 } }

/* Generate and permanently store an ECDSA P-256 keypair */
#define TA_SECRET_VAULT_CMD_GENERATE_KEY 0

/* Return the public key (X || Y, 64 bytes) */
#define TA_SECRET_VAULT_CMD_GET_PUBLIC_KEY 1

/* Sign data using the Secure World private key */
#define TA_SECRET_VAULT_CMD_SIGN 2

/* Verify a signature using the stored key */
#define TA_SECRET_VAULT_CMD_VERIFY 3

#endif /* __SECURE_STORAGE_H__ */
